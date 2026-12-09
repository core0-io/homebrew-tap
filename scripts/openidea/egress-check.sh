#!/usr/bin/env bash
# Runs the built app on a macOS runner, records every connection it (or WebKit's networking
# process) makes, and fails on any destination not in vet/runtime-egress-allowlist.txt.
#
#   egress-check.sh <app.zip> <out-dir> [seconds=120]
#   (macOS runner with passwordless sudo; writes <out>/egress.md, egress.json, capture.txt)
#
# Capture: tcpdump on pktap, which tags each packet with the process that sent it. The DNS cache
# is flushed first so every lookup is on the wire and its answer maps IPs back to names. The app
# runs with an empty HOME, as on a first launch.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
zip="${1:?app zip}"
out="$(mkdir -p "${2:?out dir}" && cd "$2" && pwd)"
seconds="${3:-120}"
work="$(mktemp -d)"

ditto -x -k "$zip" "$work/x"
app="$(find "$work/x" -maxdepth 1 -name '*.app' -print -quit)"
bin="$app/Contents/MacOS/$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$app/Contents/Info.plist")"

ifconfig | awk '$1 == "inet" || $1 == "inet6" {print $2}' > "$work/local"
sudo dscacheutil -flushcache
sudo killall -HUP mDNSResponder || true
sudo tcpdump -i pktap,all -k NP -n -s 600 -w "$work/capture.pcapng" 2> "$work/tcpdump.err" &
capture=$!
sleep 3

mkdir -p "$work/home"
HOME="$work/home" "$bin" > "$out/app.log" 2>&1 &
app_pid=$!
echo "$app_pid" > "$work/pids"
# The app's process tree, sampled each second (helpers it starts are its connections too).
for _ in $(seq "$seconds"); do
  sleep 1
  ps -A -o pid=,ppid= | awk -v root="$app_pid" '
    { parent[$1] = $2 } END { mine[root] = 1; changed = 1
      while (changed) { changed = 0; for (p in parent) if (!(p in mine) && (parent[p] in mine)) { mine[p] = 1; changed = 1 } }
      for (p in mine) print p }' >> "$work/pids"
  kill -0 "$app_pid" 2>/dev/null || { echo "::warning::the app exited after $((SECONDS))s; see app.log"; break; }
done
sort -u "$work/pids" -o "$work/pids"
pkill -TERM -P "$app_pid" 2>/dev/null || true
kill -TERM "$app_pid" 2>/dev/null || true
sleep 3
sudo kill -INT "$capture" || true
wait "$capture" 2>/dev/null || true

# WebKit loads the app's pages in shared out-of-process services; nothing else on the runner uses them.
echo "com.apple.WebKit" >> "$work/pids"
# shellcheck disable=SC2024 # the output is ours to write; only reading the capture needs root
sudo tcpdump -n -k NP -r "$work/capture.pcapng" > "$out/capture.txt" 2>> "$work/tcpdump.err" || true
cp "$work/pids" "$out/pids.txt"
cp "$work/tcpdump.err" "$out/tcpdump.log"
echo "$(wc -l < "$out/capture.txt") packets captured; app processes: $(grep -c '^[0-9]' "$work/pids")"
python3 -I "$here/egress_report.py" --tcpdump "$out/capture.txt" --pids "$work/pids" --local "$work/local" \
  --allow "$here/vet/runtime-egress-allowlist.txt" --out "$out"
