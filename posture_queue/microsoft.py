"""Microsoft public cloud collectors. Only OAuth and read-only inventory requests."""

import os
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

import httpx

from . import patches
from .endpoint import guid, normalize

GRAPH = "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices"
MACHINES = "https://api.security.microsoft.com/api/machines"
FIELDS = (
    "id,deviceName,operatingSystem,azureADDeviceId,complianceState,isEncrypted,lastSyncDateTime"
)
SCOPES = {
    "intune": "https://graph.microsoft.com/.default",
    "defender": "https://api.securitycenter.microsoft.com/.default",
}
PAGE_SIZE = 1000
ATTEMPTS = 4


def request(client, stage, url, *, form=None, token=None, query=None):
    """Keep response bodies, page tokens and request headers out of errors."""
    for attempt in range(ATTEMPTS):
        delay = 2**attempt
        try:
            if form is not None:
                response = client.post(url, data=form)
            elif query is not None:
                response = client.post(
                    url, json=query, headers={"Authorization": f"Bearer {token}"}
                )
            else:
                response = client.get(url, headers={"Authorization": f"Bearer {token}"})
        except httpx.InvalidURL:
            raise ValueError(f"{stage}: invalid API URL") from None
        except httpx.TransportError:
            problem = "network or TLS failure"
        else:
            code = response.status_code
            if code == 200:
                try:
                    payload = response.json()
                except ValueError:
                    raise ValueError(f"{stage}: invalid JSON") from None
                if not isinstance(payload, dict) or "error" in payload:
                    raise ValueError(f"{stage}: invalid response")
                return payload
            problem = f"HTTP {code}"
            if code not in (408, 429, 500, 502, 503, 504):
                break
            value = response.headers.get("Retry-After")
            if value is not None:
                if (
                    not value.isascii()
                    or not value.isdecimal()
                    or len(value) > 3
                    or int(value) > 120
                ):
                    problem += " (retry later)"
                    break
                delay = max(delay, int(value))
        if attempt + 1 < ATTEMPTS:
            time.sleep(delay)
    raise ValueError(f"{stage}: {problem}")


def next_page(link, base):
    """Only follow opaque query strings on the original HTTPS API path."""
    if not isinstance(link, str) or not link.isascii() or not link.startswith(base + "?"):
        raise ValueError("untrusted continuation URL")
    if any(ord(c) < 33 or ord(c) == 127 for c in link) or "#" in link or not urlsplit(link).query:
        raise ValueError("invalid continuation URL")
    return link


def inventory(client, source, token):
    base = GRAPH if source == "intune" else MACHINES
    url = base + ("?$select=" + FIELDS if source == "intune" else f"?$top={PAGE_SIZE}&$skip=0")
    records = []
    urls = set()
    ids = set()
    while url:
        if url in urls or len(urls) >= 10000:
            raise ValueError(f"{source}: pagination cycle or page limit")
        urls.add(url)
        page = request(client, source, url, token=token)
        rows = page.get("value")
        if not isinstance(rows, list):
            raise TypeError(f"{source}: missing value array")
        for row in rows:
            if not isinstance(row, dict):
                raise TypeError(f"{source}: invalid record")
            record = normalize(source, row)
            if record["id"] in ids:
                raise ValueError(f"{source}: duplicate record ID; repeat collection")
            ids.add(record["id"])
            records.append(record)
        if "@odata.nextLink" in page:
            url = next_page(page["@odata.nextLink"], base)
        elif source == "defender" and len(rows) >= PAGE_SIZE:
            url = f"{base}?$top={PAGE_SIZE}&$skip={len(records)}"
        else:
            url = None
    if not records:
        raise ValueError(
            f"{source}: empty inventory; check scope and licenses before replacing baseline"
        )
    return records


def mac_attribute(client, token, attribute):
    base = f"{patches.MAC_BASE}/{attribute}/deviceRunStates"
    url = (
        base
        + "?$select=id,runState,resultMessage,lastStateUpdateDateTime&$expand=managedDevice($select=id)"
    )
    seen = set()
    while url:
        if url in seen or len(seen) >= 10000:
            raise ValueError("Intune patch attribute: pagination cycle or page limit")
        seen.add(url)
        page = request(client, "Intune patch attribute", url, token=token)
        rows = page.get("value")
        if not isinstance(rows, list):
            raise TypeError("Intune patch attribute: missing value array")
        yield from rows
        url = next_page(page["@odata.nextLink"], base) if "@odata.nextLink" in page else None


def collect(tenant, source, *, windows_workspace=None, macos_attribute=None):
    tenant = guid(tenant)
    patch_sources = {}
    if windows_workspace is not None:
        patch_sources["windows"] = guid(windows_workspace)
    if macos_attribute is not None:
        if source == "defender":
            raise ValueError("macOS patch attribute requires Intune")
        patch_sources["macos"] = guid(macos_attribute)
    app = os.environ.get("AZURE_CLIENT_ID")
    secret = os.environ.get("AZURE_CLIENT_SECRET")
    if not app or not secret:
        raise ValueError("set AZURE_CLIENT_ID and AZURE_CLIENT_SECRET in the runner environment")
    app = guid(app)
    sources = list(SCOPES) if source == "both" else [source]
    result = {"scope": {"schema": 1, "tenant": tenant, "app": app, "source": source}}
    auth = f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
    with httpx.Client(
        timeout=httpx.Timeout(30, connect=5),
        trust_env=False,
        follow_redirects=False,
        headers={"Accept": "application/json"},
    ) as client:
        if patch_sources:
            result["scope"]["patch_sources"] = patch_sources
            result["patches"] = {}

        def access_token(name, scope):
            form = {
                "grant_type": "client_credentials",
                "client_id": app,
                "client_secret": secret,
                "scope": scope,
            }
            token = request(client, f"{name} OAuth", auth, form=form).get("access_token")
            if (
                not isinstance(token, str)
                or not token.isascii()
                or not token.isprintable()
                or not token.strip()
            ):
                raise ValueError(f"{name}: missing or malformed access token")
            return token

        for name in sources:
            token = access_token(name, SCOPES[name])
            result[name] = inventory(client, name, token)
            if name == "intune" and "macos" in patch_sources:
                rows = mac_attribute(client, token, patch_sources["macos"])
                allowed = {row["id"] for row in result[name] if patches.platform(row) == "macos"}
                result["patches"]["macos"] = patches.mac_records(rows, allowed)
        if "windows" in patch_sources:
            url = f"{patches.LOGS}/v1/workspaces/{patch_sources['windows']}/query"
            token = access_token("Log Analytics", patches.LOGS + "/.default")
            payload = request(
                client, "Log Analytics", url, token=token, query=patches.windows_query(tenant)
            )
            allowed = {
                r["entra"]
                for provider in sources
                for r in result[provider]
                if patches.platform(r) == "windows" and r["entra"]
            }
            result["patches"]["windows"] = patches.windows_records(payload, allowed)
    result["collected_at"] = datetime.now(timezone.utc).isoformat(timespec="microseconds")
    return result
