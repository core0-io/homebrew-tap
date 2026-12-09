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
echo "starting capture"
sudo tcpdump -i pktap,all -k NP -n -s 600 -w "$work/capture.pcapng" 2> "$work/tcpdump.err" < /dev/null &
sleep 3
pgrep -x tcpdump >/dev/null || { cat "$work/tcpdump.err"; echo "tcpdump didn't start" >&2; exit 1; }

mkdir -p "$work/home"
echo "starting the app for ${seconds}s"
HOME="$work/home" "$bin" > "$out/app.log" 2>&1 < /dev/null &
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
echo "stopping the app ($(grep -c . "$work/pids") processes seen)"
# Each process the app started, then the app; whatever ignores TERM gets KILL.
while read -r p; do kill -TERM "$p" 2>/dev/null || true; done < "$work/pids"
sleep 5
while read -r p; do kill -KILL "$p" 2>/dev/null || true; done < "$work/pids"
echo "stopping capture"
sudo pkill -INT -x tcpdump || true
for _ in $(seq 15); do pgrep -x tcpdump >/dev/null || break; sleep 1; done
sudo pkill -KILL -x tcpdump || true

# WebKit loads the app's pages in shared out-of-process services; nothing else on the runner uses them.
echo "com.apple.WebKit" >> "$work/pids"
# shellcheck disable=SC2024 # the output is ours to write; only reading the capture needs root
sudo tcpdump -n -k NP -r "$work/capture.pcapng" > "$out/capture.txt" 2>> "$work/tcpdump.err" < /dev/null || true
cp "$work/pids" "$out/pids.txt"
cp "$work/tcpdump.err" "$out/tcpdump.log"
echo "$(wc -l < "$out/capture.txt") packets captured; app processes: $(grep -c '^[0-9]' "$work/pids")"
python3 -I "$here/egress_report.py" --tcpdump "$out/capture.txt" --pids "$work/pids" --local "$work/local" \
  --allow "$here/vet/runtime-egress-allowlist.txt" --out "$out"
