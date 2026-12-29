"""Command-line interface. AWS dependencies are loaded only for live collection."""

import argparse
import json
import os
import tempfile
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


def main(argv=None):
    parser = argparse.ArgumentParser(description="Triage a local snapshot or collect from AWS.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("snapshot", nargs="?", type=Path, help="local JSON input")
    mode.add_argument("--aws", action="store_true", help="read authenticated AWS data")
    aws = parser.add_argument_group("AWS collection")
    aws.add_argument("--account-id", help="required expected 12-digit account ID")
    aws.add_argument("--region", action="append", help="repeat for multiple Security Hub regions")
    aws.add_argument("--profile", help="named AWS profile (default: SDK provider chain)")
    aws.add_argument(
        "--service", choices=("securityhub", "iam", "both"), help="default: securityhub"
    )
    aws.add_argument("--devices", type=Path, help="optional endpoint inventory JSON")
    aws.add_argument("--save-snapshot", type=Path, help="normalized baseline for later comparison")
    parser.add_argument("--previous", type=Path)
    parser.add_argument("--html", type=Path)
    parser.add_argument("--json-out", type=Path, help="write JSON to a file instead of stdout")
    parser.add_argument(
        "--fail-on", type=int, choices=range(4), help="exit 1 for this priority or higher"
    )
    args = parser.parse_args(argv)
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
            args.save_snapshot,
        )
    ):
        parser.error("AWS collection options require --aws")
    try:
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
        else:
            data = read(args.snapshot)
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
