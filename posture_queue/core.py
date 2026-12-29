"""Snapshot validation, triage and coverage-aware comparison."""

import re
from datetime import datetime

from . import endpoint

RANK = {"CRITICAL": 0, "HIGH": 1, "UNRATED": 1, "MEDIUM": 2, "LOW": 3, "INFORMATIONAL": 3}


def label(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("expected a non-empty string")
    return value.strip()


def flag(row, key):
    if type(row[key]) is not bool:
        raise ValueError(f"{key} must be boolean")
    return row[key]


def actionable(row):
    return (
        row.get("RecordState", "ACTIVE") != "ARCHIVED"
        and row.get("Workflow", {}).get("Status") not in ("RESOLVED", "SUPPRESSED")
        and row.get("Compliance", {}).get("Status") != "PASSED"
        and not row.get("Sample", False)
    )


def coverage(data):
    if not isinstance(data, dict):
        raise TypeError("expected a JSON object")
    for field in ("iam", "devices", "Findings"):
        if not isinstance(data.get(field), list):
            raise TypeError(f"{field} must be an array")
    if "aws" not in data:
        return None, None
    scope = data["aws"]["scope"]
    stamp = datetime.fromisoformat(data["aws"]["collected_at"])
    regions = scope["regions"]
    if (
        stamp.tzinfo is None
        or scope["schema"] != 1
        or not re.fullmatch("[0-9]{12}", scope["account"])
        or scope["service"] not in ("securityhub", "both", "iam")
        or not isinstance(regions, list)
        or not regions
        or regions != sorted({label(r) for r in regions})
    ):
        raise ValueError("invalid AWS metadata")
    if (
        (not flag(scope, "devices") and data["devices"])
        or (scope["service"] == "iam" and data["Findings"])
        or (scope["service"] == "securityhub" and data["iam"])
    ):
        raise ValueError("data outside declared scope")
    return scope, stamp


def _inspect(data):
    scope, _ = coverage(data)
    issues = {}
    seen = set()

    def add(source, asset, rule, priority, team, action, *, identity=None, **details):
        key = (source, identity or asset, rule)
        if key not in issues or priority < issues[key]["priority"]:
            issues[key] = dict(
                source=source,
                asset=asset,
                rule=rule,
                priority=priority,
                team=team,
                action=action,
                **details,
            )

    for row in data["Findings"]:
        account = label(row["AwsAccountId"]) if "AwsAccountId" in row else ""
        region = label(row["Region"]) if "Region" in row else ""
        if scope and (account != scope["account"] or region not in scope["regions"]):
            raise ValueError("finding outside declared AWS scope")
        if not actionable(row):
            continue
        level = label(row.get("Severity", {}).get("Label", "UNRATED"))
        if level not in RANK:
            raise ValueError("unexpected severity label")
        product = label(row["ProductArn"])
        add(
            "AWS",
            product,
            label(row["Id"]),
            RANK[level],
            "SRE",
            "Security Hub에서 경보 근거와 영향 리소스 확인",
            identity=(account, region, product),
            account=account,
            region=region,
            severity=level,
            title=label(row["Title"]) if "Title" in row else "",
            updated_at=label(row["UpdatedAt"]) if "UpdatedAt" in row else "",
            resources=[label(resource["Id"]) for resource in row.get("Resources", [])],
        )

    for source in ("iam", "devices"):
        for row in data[source]:
            asset = label(row["id"])
            identity = label(row["user_id"]) if scope and source == "iam" else asset
            if (source, identity) in seen:
                raise ValueError(f"duplicate {source} id")
            seen.add((source, identity))
            if source == "iam":
                admin = False if scope else flag(row, "admin")
                if not flag(row, "mfa"):
                    add(
                        "IAM",
                        asset,
                        "MFA",
                        0 if admin else 1,
                        "Identity",
                        "MFA 등록 및 로그인 검증",
                        identity=identity,
                    )
                if not scope and not flag(row, "sso"):
                    add("IAM", asset, "SSO", 2, "Identity", "통합 인증 전환 대상 확인")
            else:
                if not flag(row, "edr"):
                    add("DEVICE", asset, "EDR", 1, "IT", "EDR 센서 상태와 마지막 통신 확인")
                days = row["patch_age_days"]
                if type(days) is not int or days < 0:
                    raise ValueError("invalid patch_age_days")
                if days > 30:
                    add("DEVICE", asset, "PATCH", 2, "IT", f"패치 후 {days}일 경과 · 업데이트 검토")
    stats = endpoint.assess(data["endpoint"], add) if "endpoint" in data else None
    return issues, stats


def inspect_snapshot(data):
    endpoint.validate(data)
    return _inspect(data)[0]


def compare(data, previous=None):
    scope, stamp = coverage(data)
    device_scope, device_time = endpoint.validate(data)
    if previous is not None:
        old_scope, old_stamp = coverage(previous)
        baseline_scope, baseline_time = endpoint.validate(previous)
        if baseline_scope != device_scope:
            raise ValueError(
                "endpoint scope mismatch. Check tenant, app, inventories and patch sources"
            )
        if device_time and baseline_time > device_time:
            raise ValueError("endpoint baseline is newer than current data")
        if scope != old_scope:
            raise ValueError(
                "snapshot scope mismatch. Use the same account, regions, services and inventory"
            )
        if stamp and old_stamp > stamp:
            raise ValueError("baseline is newer than current data")
    now, stats = _inspect(data)
    old = _inspect(previous)[0] if previous is not None else {}
    for key, item in now.items():
        item["status"] = "기준" if previous is None else "지속" if key in old else "신규"
        if key in old and item["priority"] != old[key]["priority"]:
            item["previous_priority"] = old[key]["priority"]

    def order(r):
        return (
            r["priority"],
            r["source"],
            r.get("account", ""),
            r.get("region", ""),
            r["asset"],
            r["rule"],
        )

    counts = {k: len(data[k]) for k in ("iam", "devices", "Findings")}
    report = {
        "queue": sorted(now.values(), key=order),
        "absent": sorted((old[k] for k in old.keys() - now.keys()), key=order),
        "counts": counts,
        "compared": previous is not None,
    }
    if scope:
        if scope["service"] == "iam":
            counts["Findings"] = None
        if scope["service"] == "securityhub":
            counts["iam"] = None
        if not scope["devices"]:
            counts["devices"] = None
        report["aws"] = data["aws"]
        if previous is not None:
            report["previous_at"] = previous["aws"]["collected_at"]
    if device_scope:
        if not scope:
            counts["iam"] = counts["Findings"] = None
        counts["devices"] = stats["groups"]
        patch_rows = stats.pop("patches")
        if patch_rows is not None:
            report["patches"] = patch_rows
        report["endpoint"] = {
            "scope": device_scope,
            "collected_at": data["endpoint"]["collected_at"],
            "counts": stats,
        }
        if previous is not None:
            report["endpoint"]["previous_at"] = previous["endpoint"]["collected_at"]
    return report
