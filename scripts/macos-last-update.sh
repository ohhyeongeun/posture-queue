#!/bin/bash
# Intune custom attribute (String). Read local receipts, emit only a UTC timestamp.
set -eo pipefail
export LC_ALL=C
history_file=/Library/Receipts/InstallHistory.plist
/usr/bin/plutil -convert xml1 -o - "$history_file" | /usr/bin/awk '
function value(line) {
    sub(/^[^>]*>/, "", line)
    sub(/<.*/, "", line)
    return line
}
function os_update(title) {
    # Exclude ordinary apps, security definitions and installer packages.
    if (title ~ /Installer|Assistant|Beta|beta|Command Line|Safari/) return 0
    return (title ~ /^macOS( [A-Za-z]+)* [0-9]+[.][0-9]+([.][0-9]+)?( \([a-z]\))?$/ ||
            title ~ /^Security Update [0-9][0-9][0-9][0-9]-[0-9][0-9][0-9]( |$)/ ||
            title ~ /^Rapid Security Response macOS [0-9]/)
}
/<dict>/ { depth++; if (depth == 1) { name=""; stamp=""; key="" }; next }
/<\/dict>/ {
    if (depth == 1 && os_update(name) && stamp ~ /^[0-9T:-]+Z$/ && stamp > latest) latest=stamp
    depth--; next
}
depth != 1 { next }
/<key>/ { key=value($0); next }
key=="date" && /<date>/ { stamp=value($0); key=""; next }
key=="displayName" && /<string>/ { name=value($0); key=""; next }
END { print "PQPATCH1|" (latest == "" ? "unknown" : latest) }
'
