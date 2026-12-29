"""Authenticated, read-only AWS collection. No credentials are accepted on the CLI."""

import re
from datetime import datetime, timezone

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from .core import actionable, label

CONFIG = Config(
    retries={"mode": "standard", "total_max_attempts": 5},
    connect_timeout=5,
    read_timeout=30,
    ignore_configured_endpoint_urls=True,
    user_agent_extra="posture-queue/0.4",
)


def pages(client, operation, **params):
    """Refuse truncated or cyclic page sequences instead of publishing a partial baseline."""
    seen = set()
    for page in client.get_paginator(operation).paginate(**params):
        token = page.get("NextToken") if operation == "get_findings" else page.get("Marker")
        if page.get("IsTruncated") and not token:
            raise ValueError(f"{operation}: missing pagination marker")
        if token:
            if token in seen:
                raise ValueError(f"{operation}: repeated pagination token")
            seen.add(token)
        yield page


def console_users(client):
    for page in pages(client, "list_users"):
        for user in page["Users"]:
            name = label(user["UserName"])
            try:
                profile = client.get_login_profile(UserName=name)["LoginProfile"]
            except client.exceptions.NoSuchEntityException:
                # No console password (or user removed since ListUsers).
                continue
            if profile["UserName"] != name:
                raise ValueError("unexpected login profile")
            registered = False
            for devices in pages(client, "list_mfa_devices", UserName=name):
                if devices["MFADevices"]:
                    registered = True
            yield {"id": name, "user_id": label(user["UserId"]), "mfa": registered}


def findings(client, account, region):
    filters = {
        key: [{"Value": value, "Comparison": "EQUALS"}]
        for key, value in (("AwsAccountId", account), ("Region", region), ("RecordState", "ACTIVE"))
    }
    for page in pages(client, "get_findings", Filters=filters, PaginationConfig={"PageSize": 100}):
        for row in page["Findings"]:
            if row["AwsAccountId"] != account or row["Region"] != region:
                raise ValueError("Security Hub returned a finding outside the requested scope")
            if not actionable(row):
                continue
            # Whitelist fields. Never copy raw descriptions, notes, resource details or tags.
            yield {
                "AwsAccountId": account,
                "Region": region,
                "Id": label(row["Id"]),
                "ProductArn": label(row["ProductArn"]),
                "Title": label(row["Title"]),
                "UpdatedAt": label(row["UpdatedAt"]),
                "Severity": {"Label": row.get("Severity", {}).get("Label", "UNRATED")},
                "Resources": [{"Id": label(r["Id"])} for r in row["Resources"]],
            }


def collect(*, account, regions, profile=None, service="securityhub", devices=None):
    if not re.fullmatch("[0-9]{12}", account):
        raise ValueError("--account-id must be a 12-digit AWS account ID")
    if service not in ("securityhub", "iam", "both"):
        raise ValueError("invalid AWS service")
    regions = sorted(set(regions))
    if not regions or (service == "iam" and len(regions) != 1):
        raise ValueError("specify one --region for IAM only, at least one for Security Hub")
    stage = "AWS session"
    try:
        session = boto3.Session(profile_name=profile)
        # Only SDK-known commercial AWS regions are supported in this version.
        endpoint = "sts" if service == "iam" else "securityhub"
        if not set(regions).issubset(session.get_available_regions(endpoint)):
            raise ValueError("unsupported AWS region for this SDK/service")
        stage = "STS GetCallerIdentity"
        sts = session.client("sts", region_name=regions[0], config=CONFIG)
        if sts.get_caller_identity()["Account"] != account:
            raise ValueError("AWS account mismatch. Check --account-id and the selected profile")
        data = {"iam": [], "Findings": [], "devices": devices if devices is not None else []}
        if service != "iam":
            for region in regions:
                stage = f"Security Hub CSPM ({region})"
                hub = session.client("securityhub", region_name=region, config=CONFIG)
                data["Findings"].extend(findings(hub, account, region))
        if service != "securityhub":
            stage = "IAM console MFA"
            iam = session.client("iam", region_name=regions[0], config=CONFIG)
            data["iam"] = list(console_users(iam))
        data["aws"] = {
            "scope": {
                "schema": 1,
                "account": account,
                "regions": regions,
                "service": service,
                "devices": devices is not None,
            },
            "collected_at": datetime.now(timezone.utc).isoformat(timespec="microseconds"),
        }
        return data
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "ClientError")
        raise ValueError(
            f"{stage}: {exc.operation_name} failed ({code}). Check access and service status"
        ) from None
    except BotoCoreError as exc:
        raise ValueError(
            f"{stage}: {type(exc).__name__}. Check AWS login, profile and network"
        ) from None
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError(f"{stage}: incomplete AWS response ({type(exc).__name__})") from None
