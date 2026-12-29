"""Patch evidence from Windows Update for Business and Intune custom attributes."""

import re
from collections import Counter
from datetime import timedelta, timezone

from .endpoint import device_guid, guid, timestamp

LOGS = "https://api.loganalytics.azure.com"
MAC_BASE = "https://graph.microsoft.com/beta/deviceManagement/deviceCustomAttributeShellScripts"
STATUS = {
    "within": "30일 이내",
    "overdue": "30일 초과",
    "missing": "설치 기록 없음",
    "unlinked": "장치 ID 미확인",
    "ambiguous": "장치 ID 중복",
    "stale": "보고 후 7일 초과",
    "invalid": "설치 시각 확인 필요",
    "failed": "특성 수집 실패",
}


def windows_query(tenant):
    # Restrict the query to a validated GUID. Observation time only breaks ties
    # for repeated reports of the same installation, never determines patch age.
    return {
        "timespan": "P90D",
        "query": f"""UCClientUpdateStatus
| where AzureADTenantId =~ "{guid(tenant)}"
| where UpdateCategory =~ "WindowsQualityUpdate" and isnotempty(AzureADDeviceId)
| summarize ObservedAt=max(TimeGenerated) by DeviceKey=tolower(AzureADDeviceId), InstalledAt=UpdateInstalledTime, KB=TargetKBNumber
| summarize arg_max(InstalledAt, ObservedAt, KB) by DeviceKey
| project DeviceKey, InstalledAt, ObservedAt, KB""",
    }


def iso(value):
    if not value:
        return None
    try:
        dt = timestamp(value)
        if dt.year < 2000:
            return None
        return dt.astimezone(timezone.utc).isoformat()
    except (TypeError, ValueError, OverflowError):
        return None


def windows_records(payload, allowed):
    tables = payload.get("tables")
    if "error" in payload or not isinstance(tables, list) or len(tables) != 1:
        raise ValueError("Log Analytics: incomplete query response")
    table = tables[0]
    columns = [item["name"] for item in table["columns"]]
    if (
        table.get("name") != "PrimaryResult"
        or len(columns) != 4
        or set(columns) != {"DeviceKey", "InstalledAt", "ObservedAt", "KB"}
    ):
        raise ValueError("Log Analytics: unexpected columns")
    if not isinstance(table["rows"], list) or not table["rows"]:
        raise ValueError("Log Analytics: no Windows quality update reports for this tenant")
    records = {}
    for values in table["rows"]:
        if not isinstance(values, list) or len(values) != 4:
            raise ValueError("Log Analytics: incomplete row")
        row = dict(zip(columns, values))
        key = device_guid(row["DeviceKey"])
        if not key or key not in allowed:
            continue
        if key in records:
            raise ValueError("Log Analytics: duplicate device")
        kb = re.fullmatch(r"(?:KB)?([0-9]{4,10})", str(row["KB"]), re.IGNORECASE)
        records[key] = {
            "installed_at": iso(row["InstalledAt"]),
            "observed_at": iso(row["ObservedAt"]),
            "kb": "KB" + kb[1] if kb else None,
        }
    return records


def mac_records(rows, allowed):
    records = {}
    found = False
    for row in rows:
        found = True
        device = row.get("managedDevice") or {}
        key = device.get("id")
        if not isinstance(key, str) or not key:
            raise ValueError(
                "Intune patch attribute: missing managedDevice.id in expanded response"
            )
        if key not in allowed:
            continue
        if key in records:
            raise ValueError("Intune patch attribute: multiple results for one device")
        result = {"installed_at": None, "observed_at": iso(row.get("lastStateUpdateDateTime"))}
        if row.get("runState") != "success":
            result["error"] = "failed"
        else:
            # Never persist arbitrary script output. Accept only the bundled format.
            msg = row.get("resultMessage")
            match = re.fullmatch(
                r"PQPATCH1\|([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z|unknown)",
                msg.strip() if isinstance(msg, str) else "",
            )
            if not match:
                result["error"] = "invalid"
            else:
                result["installed_at"] = iso(match[1])
        records[key] = result
    if not found:
        raise ValueError("Intune patch attribute: empty response, check assignment")
    return records


def evaluate(record, now):
    if not record:
        return "missing", None
    if record.get("error") in ("failed", "invalid"):
        return record["error"], None
    if not record["installed_at"]:
        return "missing", None
    installed = timestamp(record["installed_at"])
    if not record["observed_at"]:
        return "invalid", None
    observed = timestamp(record["observed_at"])
    if installed.year < 2000 or installed > now or observed > now or installed > observed:
        return "invalid", None
    days = (now - installed).days
    if now - observed > timedelta(days=7):
        return "stale", days
    return ("overdue" if days > 30 else "within"), days


def platform(row):
    name = (row["os"] or "").casefold()
    if name.startswith("windows") and "server" not in name:
        return "windows"
    if name.startswith(("mac", "os x")):
        return "macos"
    return None


def assess(ep, add, shared):
    sources = ep["scope"].get("patch_sources")
    if sources is None:
        if "patches" in ep:
            raise ValueError("patch data outside scope")
        return None
    if (
        not isinstance(sources, dict)
        or not sources
        or set(sources) - {"macos", "windows"}
        or any(guid(v) != v for v in sources.values())
        or set(ep["patches"]) != set(sources)
        or ("macos" in sources and "intune" not in ep)
    ):
        raise ValueError("invalid patch source metadata")
    now = timestamp(ep["collected_at"])
    counts = [
        Counter(d["entra"] for d in ep.get(provider, [])) for provider in ("intune", "defender")
    ]
    items = []
    for provider in ("intune", "defender"):
        for row in ep.get(provider, []):
            kind = platform(row)
            if kind not in sources:
                continue
            if provider == "defender" and (kind == "macos" or row["entra"] in shared):
                continue
            key = row["entra"] if kind == "windows" else row["id"]
            linked = row["entra"] in shared
            record = None
            days = None
            if not key:
                status = "unlinked"
            elif kind == "windows" and any(c[key] > 1 for c in counts):
                status = "ambiguous"
            else:
                record = ep["patches"][kind].get(key)
                status, days = evaluate(record, now)
            record = record or {}
            item = {
                "device_id": row["id"],
                "asset": row["name"] or row["id"],
                "provider": provider,
                "platform": row["os"],
                "source": "WUFB" if kind == "windows" else "INTUNE_MAC",
                "installed_at": record.get("installed_at"),
                "observed_at": record.get("observed_at"),
                "kb": record.get("kb"),
                "patch_age_days": days,
                "status": status,
            }
            items.append(item)
            if status == "within":
                continue
            overdue = status == "overdue"
            action = (
                f"마지막 OS 업데이트 후 {days}일 경과 · 설치 상태 검토"
                if overdue
                else f"{STATUS[status]} · 패치 수집 근거 확인"
            )
            add(
                provider.upper(),
                item["asset"],
                "PATCH" if overdue else "PATCH_DATA",
                2,
                "IT",
                action,
                identity=row["id"],
                device_id=row["id"],
                platform=row["os"],
                linked=linked,
                entra_id=row["entra"],
                last_seen=row["seen"],
                patch_age_days=days,
                installed_at=item["installed_at"],
                patch_source=item["source"],
                patch_status=status,
            )
    return sorted(items, key=lambda x: (x["asset"], x["provider"], x["device_id"]))
