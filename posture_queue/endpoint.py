"""Offline endpoint assessment and conservative correlation by Entra device ID."""

import re
from collections import Counter
from datetime import datetime, timedelta
from uuid import UUID


def guid(value):
    try:
        uid = UUID(value) if isinstance(value, str) else None
    except ValueError:
        uid = None
    if not uid or not uid.int:
        raise ValueError("expected a nonzero tenant or application GUID")
    return str(uid)


def device_guid(value):
    try:
        return guid(value)
    except ValueError:
        return None


def timestamp(value):
    # Graph and MDE may emit seven fractional digits. Python 3.10 accepts 3 or 6.

    if not isinstance(value, str):
        raise TypeError("missing collection time")
    raw = value.removesuffix("Z") + "+00:00" if value.endswith("Z") else value
    raw = re.sub(r"\.(\d+)(?=[+-])", lambda m: "." + m[1][:6].ljust(6, "0"), raw)
    stamp = datetime.fromisoformat(raw)
    if stamp.tzinfo is None:
        raise ValueError("endpoint timestamps must have a timezone")
    return stamp


def field(value):
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise TypeError("invalid endpoint text field")
    return value.strip() or None


def normalize(source, row):
    """Minimize responses before persistence. Missing telemetry stays unknown."""
    intune = source == "intune"
    item = {
        "id": field(row.get("id")),
        "name": field(row.get("deviceName" if intune else "computerDnsName")),
        "os": field(row.get("operatingSystem" if intune else "osPlatform")),
        "entra": device_guid(row.get("azureADDeviceId" if intune else "aadDeviceId")),
        "seen": field(row.get("lastSyncDateTime" if intune else "lastSeen")),
    }
    if not item["id"]:
        raise ValueError(f"{source}: missing device ID")
    if intune:
        item.update(compliance=field(row.get("complianceState")), encrypted=row.get("isEncrypted"))
    else:
        item.update(
            onboarding=field(row.get("onboardingStatus")), health=field(row.get("healthStatus"))
        )
    return item


def validate(data):
    if "endpoint" not in data:
        return None, None
    ep = data["endpoint"]
    scope = ep["scope"]
    source = scope["source"]
    if (
        scope["schema"] != 1
        or source not in ("intune", "defender", "both")
        or guid(scope["tenant"]) != scope["tenant"]
        or guid(scope["app"]) != scope["app"]
        or data["devices"]
        or ("aws" in data and data["aws"]["scope"]["devices"])
        or ("aws" not in data and (data["iam"] or data["Findings"]))
    ):
        raise ValueError("invalid endpoint scope")
    for provider in ("intune", "defender"):
        if source not in ("both", provider):
            if provider in ep:
                raise ValueError("endpoint data outside scope")
            continue
        rows = ep[provider]
        if not isinstance(rows, list) or not rows:
            raise ValueError("missing endpoint records")
        seen = set()
        for row in rows:
            key = field(row["id"])
            if not key or key in seen:
                raise ValueError("missing or duplicate endpoint ID")
            seen.add(key)
            for name in ("name", "os", "seen", "entra"):
                field(row[name])
            if row["entra"] != device_guid(row["entra"]):
                raise ValueError("invalid normalized device GUID")
            if provider == "intune":
                field(row["compliance"])
                if row["encrypted"] is not None and type(row["encrypted"]) is not bool:
                    raise ValueError("invalid encryption flag")
            else:
                field(row["onboarding"])
                field(row["health"])
    return scope, timestamp(ep["collected_at"])


def rules(provider, row, now, matched, combined):
    if provider == "intune":
        state = (row["compliance"] or "unknown").lower()
        if state == "noncompliant":
            yield "COMPLIANCE", 1, "Intune 정책 미준수 사유 확인"
        elif state != "compliant":
            yield "COMPLIANCE", 2, "준수 판정 검토 · " + state
        if row["encrypted"] is False:
            yield "ENCRYPTION", 1, "암호화 미적용 보고 · 단말의 실제 암호화 상태 확인"
        elif row["encrypted"] is None:
            yield "ENCRYPTION", 2, "암호화 상태 미확인 · 관리 정책과 보고 여부 확인"
        os_name = (row["os"] or "").lower()
        if combined and not matched and os_name.startswith(("windows", "mac", "os x")):
            yield "MDE_LINK", 2, "Defender와 일대일 연결 불가 · Entra 장치 ID와 중복 등록 확인"
        kind = "Intune 동기화"
    else:
        onboarding = (row["onboarding"] or "unknown").lower()
        health = (row["health"] or "unknown").lower()
        if onboarding != "onboarded":
            yield "ONBOARDING", 2, "Defender 등록 상태와 적용 대상 확인 · " + onboarding
        elif health != "active":
            impaired = health in (
                "impairedcommunication",
                "nosensordata",
                "nosensordataimpairedcommunication",
            )
            yield "EDR", 1 if impaired else 2, "Defender 센서 상태 검토 · " + health
        kind = "Defender 전체 보고"
    if not row["seen"]:
        yield "FRESHNESS", 2, kind + " 시각 미확인"
    else:
        age = now - timestamp(row["seen"])
        if age > timedelta(days=7):
            yield "FRESHNESS", 2, f"{kind} 후 7일 초과 · 마지막 기록 {row['seen']}"
        elif age < timedelta(minutes=-5):
            yield "FRESHNESS", 2, kind + " 시각이 수집 시각보다 늦음 · 시스템 시간 확인"


def assess(ep, add):
    from . import patches

    first, second = ep.get("intune", []), ep.get("defender", [])
    a, b = (Counter(r["entra"] for r in rows if r["entra"]) for rows in (first, second))
    shared = {key for key in a.keys() & b.keys() if a[key] == b[key] == 1}
    now = timestamp(ep["collected_at"])
    for source, rows in (("intune", first), ("defender", second)):
        for row in rows:
            matched = row["entra"] in shared
            for rule, priority, action in rules(
                source, row, now, matched, ep["scope"]["source"] == "both"
            ):
                add(
                    source.upper(),
                    row["name"] or row["id"],
                    rule,
                    priority,
                    "IT",
                    action,
                    identity=row["id"],
                    device_id=row["id"],
                    platform=row["os"] or "Unknown",
                    linked=matched,
                    entra_id=row["entra"],
                    last_seen=row["seen"],
                )
    return {
        "patches": patches.assess(ep, add, shared),
        "intune": len(first) if "intune" in ep else None,
        "defender": len(second) if "defender" in ep else None,
        "matched": len(shared) if first and second else None,
        "groups": len(first) + len(second) - len(shared),
    }
