#!/bin/bash
# Exercise the exact collector against synthetic binary plists on a macOS runner.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -f "$tmp/fixture.plist" "$tmp/test.sh"; rmdir "$tmp"' EXIT
sed 's|^history_file=.*|history_file="$1"|' scripts/macos-last-update.sh > "$tmp/test.sh"
python3 - "$tmp/fixture.plist" <<'PY'
import datetime
import plistlib
import sys

items = [{"date": datetime.datetime(2026, 1, day), "displayName": title}
         for day, title in [(2, "macOS Sequoia 15.3.1"), (3, "XProtectPayloads"),
                            (4, "Safari 18.3"), (1, "macOS Sequoia 15.3")]]
with open(sys.argv[1], "wb") as stream:
    plistlib.dump(items, stream, fmt=plistlib.FMT_BINARY)
PY
test "$(/bin/bash "$tmp/test.sh" "$tmp/fixture.plist")" = "PQPATCH1|2026-01-02T00:00:00Z"
printf '%s\n' '<?xml version="1.0"?><plist version="1.0"><array/></plist>' > "$tmp/fixture.plist"
test "$(/bin/bash "$tmp/test.sh" "$tmp/fixture.plist")" = "PQPATCH1|unknown"
