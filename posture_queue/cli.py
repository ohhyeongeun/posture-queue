"""Command-line interface. Cloud dependencies are loaded only for live collection."""

import argparse
import json
import os
import sys
import tempfile
import time
from copy import copy
from datetime import datetime, timezone
from pathlib import Path

from .core import compare, flag, label
from .report import render


def read(path):
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict):
        raise TypeError("input must be a JSON object")
    return data


def inventory(path):
    data = read(path)
    if not isinstance(data.get("devices"), list):
        raise TypeError("--devices requires an object with a devices array")
    return [
        {"id": label(row["id"]), "edr": flag(row, "edr"), "patch_age_days": row["patch_age_days"]}
        for row in data["devices"]
    ]


def atomic_write(path, text):
    """Replace one file only after successful serialization and flush."""
    with tempfile.NamedTemporaryFile(
        mode="w", dir=path.parent, encoding="utf-8", suffix=".tmp", delete=False
    ) as tmp:
        try:
            tmp.write(text)
            tmp.flush()
            os.fsync(tmp.fileno())
        except BaseException:
            tmp.close()
            Path(tmp.name).unlink(missing_ok=True)
            raise
    try:
        os.replace(tmp.name, path)
    finally:
        Path(tmp.name).unlink(missing_ok=True)


def paths_check(args):
    used = [p for p in (args.snapshot, args.previous, args.devices) if p]
    for path in (args.html, args.json_out, args.save_snapshot):
        if path is None:
            continue
        if path.is_symlink() or not path.parent.is_dir() or (path.exists() and not path.is_file()):
            raise ValueError("output must be a regular file in an existing directory")
        for other in used:
            if path.resolve() == other.resolve() or (
                path.exists() and other.exists() and path.samefile(other)
            ):
                raise ValueError("outputs must not overlap other files in this run")
        used.append(path)


def configure_history(args):
    directory = args.history
    if args.previous or args.html or args.json_out or args.save_snapshot:
        raise ValueError("--history manages --previous, --save-snapshot, --json-out and --html")
    directory.mkdir(exist_ok=True, parents=True, mode=0o700)
    # A snapshot is the commit marker. Failed attempts cannot become baselines.
    last = max(directory.glob("*.snapshot.json"), default=None, key=lambda path: path.name)
    run = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    if last and last.name >= run + ".snapshot.json":
        raise ValueError("history timestamp collision or clock rollback")
    args.previous = last
    args.save_snapshot = directory / (run + ".snapshot.json")
    args.json_out = directory / (run + ".queue.json")
    args.html = directory / (run + ".html")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Analyze a snapshot or collect AWS, Intune and Defender inventories."
    )
    parser.add_argument("snapshot", nargs="?", type=Path, help="local JSON input")
    parser.add_argument("--aws", action="store_true", help="read authenticated AWS data")
    parser.add_argument(
        "--endpoint", choices=("intune", "defender", "both"), help="Microsoft inventory sources"
    )
    parser.add_argument(
        "--windows-workspace-id", help="Windows Update for Business Log Analytics workspace GUID"
    )
    parser.add_argument("--macos-attribute-id", help="Intune macOS patch custom attribute GUID")
    parser.add_argument("--tenant-id", help="Microsoft Entra tenant GUID")
    parser.add_argument(
        "--history", type=Path, help="save timestamped reports and compare to last successful run"
    )
    parser.add_argument(
        "--every-minutes",
        type=int,
        help="repeat until stopped; requires --history (5–10080 minutes)",
    )
    aws = parser.add_argument_group("AWS collection")
    aws.add_argument("--account-id", help="required expected 12-digit account ID")
    aws.add_argument("--region", action="append", help="repeat for multiple Security Hub regions")
    aws.add_argument("--profile", help="named AWS profile (default: SDK provider chain)")
    aws.add_argument(
        "--service", choices=("securityhub", "iam", "both"), help="default: securityhub"
    )
    aws.add_argument("--devices", type=Path, help="optional endpoint inventory JSON")
    parser.add_argument(
        "--save-snapshot", type=Path, help="normalized baseline for later comparison"
    )
    parser.add_argument("--previous", type=Path)
    parser.add_argument("--html", type=Path)
    parser.add_argument("--json-out", type=Path, help="write JSON to a file instead of stdout")
    parser.add_argument(
        "--fail-on", type=int, choices=range(4), help="exit 1 for this priority or higher"
    )
    args = parser.parse_args(argv)
    live = args.aws or args.endpoint
    if bool(args.snapshot) == bool(live):
        parser.error("provide a snapshot OR --aws and/or --endpoint")
    if args.snapshot and (args.history or args.save_snapshot):
        parser.error("history and snapshot export require live collection")
    if bool(args.endpoint) != bool(args.tenant_id):
        parser.error("--endpoint and --tenant-id must be specified together")
    if args.windows_workspace_id is not None and not args.endpoint:
        parser.error("--windows-workspace-id requires --endpoint")
    if args.macos_attribute_id is not None and args.endpoint not in ("intune", "both"):
        parser.error("--macos-attribute-id requires --endpoint intune or both")
    if args.endpoint and args.devices:
        parser.error("choose --endpoint or --devices")
    if args.aws and not (args.account_id and args.region):
        parser.error("--aws requires --account-id and --region")
    if not args.aws and any(
        value is not None
        for value in (
            args.account_id,
            args.region,
            args.profile,
            args.service,
            args.devices,
        )
    ):
        parser.error("AWS collection options require --aws")
    if args.every_minutes is not None:
        if not args.history or not 5 <= args.every_minutes <= 10080:
            parser.error("--every-minutes requires --history and 5 to 10080 minutes")
        if args.previous or args.html or args.json_out or args.save_snapshot:
            parser.error("use only --history for scheduled output")
        return repeat(args, parser)
    return run_once(args, parser)


def repeat(args, parser):
    """Single foreground worker. Never start a second run while collection is in progress."""
    try:
        while True:
            try:
                code = run_once(copy(args), parser)
            except SystemExit as exc:
                if exc.code != 2:
                    raise
                code = 2
            stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
            status = ("ok", "threshold", "error")[code]
            print(f"{stamp} posture-queue {status} ({code})", file=sys.stderr, flush=True)
            time.sleep(args.every_minutes * 60)
    except KeyboardInterrupt:
        return 130


def run_once(args, parser):
    try:
        if args.history:
            configure_history(args)
        paths_check(args)
        previous = read(args.previous) if args.previous else None
        if args.aws:
            try:
                from .aws import collect
            except ImportError:
                parser.error('AWS SDK unavailable. Install with python -m pip install ".[aws]"')
            data = collect(
                account=args.account_id,
                regions=args.region,
                profile=args.profile,
                service=args.service or "securityhub",
                devices=inventory(args.devices) if args.devices else None,
            )
        elif args.endpoint:
            data = {"iam": [], "devices": [], "Findings": []}
        else:
            data = read(args.snapshot)
        if args.endpoint:
            try:
                from .microsoft import collect as collect_endpoint
            except ImportError:
                parser.error('install the endpoint extra with python -m pip install ".[endpoint]"')
            data["endpoint"] = collect_endpoint(
                args.tenant_id,
                args.endpoint,
                windows_workspace=args.windows_workspace_id,
                macos_attribute=args.macos_attribute_id,
            )
        report = compare(data, previous)
        if args.html:
            atomic_write(args.html, render(report))
        if args.json_out:
            atomic_write(args.json_out, json.dumps(report, ensure_ascii=False, indent=2) + "\n")
        elif not args.html:
            print(json.dumps(report, indent=2))
        if args.save_snapshot:
            atomic_write(args.save_snapshot, json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    except (OSError, ValueError, KeyError, AttributeError, TypeError) as exc:
        parser.error(str(exc))
    return int(
        args.fail_on is not None and any(r["priority"] <= args.fail_on for r in report["queue"])
    )
