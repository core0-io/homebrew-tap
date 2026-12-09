#!/usr/bin/env python3
"""Reads what the app connected to from a packet capture, and checks it against an allowlist.

  egress_report.py --tcpdump <text> --pids <file> --local <file> --allow <allowlist> --out <dir>

<text> is `tcpdump -n -k NP -r capture.pcapng` output: each packet carries the process that sent
or received it (macOS pktap). <pids> lists the app's process ids (its own and its children's),
one per line, plus process names to count as the app's (WebKit's out-of-process networking).

A connection is the app's when its process is: the destination of an outgoing TCP SYN (not
SYN-ACK) or of a UDP/QUIC packet from one of the runner's own addresses (<local>, one per line). DNS answers in the capture (from mDNSResponder, which resolves for every app) map IPs to
names. A destination counts as allowed when one of its names matches the allowlist (exact or
*.domain). Loopback is ignored. Anything else, including an IP no DNS answer explains (a hardcoded
address), fails the check.

Writes <out>/egress.json and <out>/egress.md; exits 1 when anything isn't allowed.
"""

import argparse
import ipaddress
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

PROC = re.compile(r"\(proc ([^:,()]+):(\d+)")
EPROC = re.compile(r"\beproc ([^:,()]+):(\d+)")
FLAGS = re.compile(r"Flags \[([^\]]*)\]")
# 12:00:00.000000 (proc ...) IP 10.0.0.2.51234 > 1.2.3.4.443: Flags [S], ...
FLOW = re.compile(r"\bIP6? (\S+)\.(\d+) > (\S+)\.(\d+): (.*)$")
QUERY = re.compile(r"^(\d+)\+?\s+(?:\[[^\]]*\]\s+)?(A|AAAA|HTTPS|SVCB|CNAME)\? (\S+?)\.? ")
ANSWER = re.compile(r"^(\d+)(?:\*|-|\$|\|)*\s+(?:q: \S+ \S+\. )?\d+/\d+/\d+ (.*)$")
RECORD = re.compile(r"\b(A|AAAA|CNAME) (\S+?)\.?(?=,|\s|$)")


def load_allow(path):
    out = []
    for line in Path(path).read_text().splitlines():
        line = line.split("#", 1)[0].strip().lower()
        if line:
            out.append(line)
    return out


def allowed(host, allow):
    host = host.lower().rstrip(".")
    for a in allow:
        if a.startswith("*."):
            if host == a[2:] or host.endswith(a[1:]):
                return True
        elif host == a:
            return True
    return False


def ip_of(addr):
    try:
        return ipaddress.ip_address(addr)
    except ValueError:
        return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tcpdump", required=True)
    ap.add_argument("--pids", required=True)
    ap.add_argument("--local", required=True)
    ap.add_argument("--allow", required=True)
    ap.add_argument("--out", required=True, type=Path)
    a = ap.parse_args()

    ours_pids, ours_names = set(), set()
    for line in Path(a.pids).read_text().split():
        (ours_pids if line.isdigit() else ours_names).add(line)
    allow = load_allow(a.allow)
    local = {str(ip_of(x.split("%")[0])) for x in Path(a.local).read_text().split() if ip_of(x.split("%")[0])}

    queries = {}  # dns id -> name
    names = defaultdict(set)  # ip -> names
    cname = defaultdict(set)  # target -> aliases
    conns = defaultdict(lambda: {"ports": set(), "procs": set(), "packets": 0})
    app_dns = set()  # names the app looked up itself, bypassing mDNSResponder
    looked_up = set()  # names the system resolver looked up for the app

    for line in Path(a.tcpdump).read_text(errors="replace").splitlines():
        flow = FLOW.search(line)
        if not flow:
            continue
        src, sport, dst, dport, rest = flow.groups()
        # pktap names the process that sent the packet (proc) and the one it was sent for (eproc:
        # mDNSResponder resolves on an app's behalf). The kernel truncates names to 15 characters.
        def is_ours(m):
            if not m:
                return False
            name, pid = m.group(1).strip(), m.group(2)
            return pid in ours_pids or any(name == n or name.startswith(n) or (len(name) >= 15 and n.startswith(name))
                                           for n in ours_names)
        proc_m, eproc_m = PROC.search(line), EPROC.search(line)
        sender_ours, for_ours = is_ours(proc_m), is_ours(eproc_m)
        ours = sender_ours or for_ours
        procs = [(m.group(1), m.group(2)) for m in (proc_m, eproc_m) if m]
        if sport == "53" or dport == "53":
            q = QUERY.match(rest)
            if q:
                queries[q.group(1)] = q.group(3)
                if sender_ours:
                    app_dns.add(q.group(3))
                elif for_ours:
                    looked_up.add(q.group(3))
            ans = ANSWER.match(rest)
            if ans and sport == "53":
                asked = queries.get(ans.group(1))
                for kind, value in RECORD.findall(ans.group(2)):
                    if kind == "CNAME":
                        if asked:
                            cname[value].add(asked)
                        asked = value
                    elif asked and ip_of(value):
                        names[value].add(asked)
            continue
        if not ours:
            continue
        dst_ip = ip_of(dst)
        if dst_ip is None or dst_ip.is_loopback:
            continue
        flags = FLAGS.search(rest)
        # A connection opens with SYN and no ACK ("." in tcpdump's flags; ECN adds E and W).
        opening = flags and "S" in flags.group(1) and "." not in flags.group(1)
        if (opening and str(ip_of(src)) in local) or (not flags and str(ip_of(src)) in local and str(dst_ip) not in local):
            c = conns[str(dst_ip)]
            c["ports"].add(int(dport))
            c["procs"].update(f"{n.strip()}:{p}" for n, p in procs)
            c["packets"] += 1

    def all_names(ip):
        found, todo = set(), list(names.get(ip, ()))
        while todo:
            n = todo.pop()
            if n not in found:
                found.add(n)
                todo.extend(cname.get(n, ()))
        return sorted(found)

    results = []
    for ip, c in sorted(conns.items()):
        hosts = all_names(ip)
        ok = any(allowed(h, allow) for h in hosts)
        results.append({"ip": ip, "names": hosts, "ports": sorted(c["ports"]), "processes": sorted(c["procs"]),
                        "allowed": ok, "why": "allowlisted" if ok else ("not on the allowlist" if hosts else "no DNS name (hardcoded address?)")})
    connected = {h for r in results for h in r["names"]}
    for n in sorted(looked_up - connected):
        ok = allowed(n, allow)
        results.append({"ip": "", "names": [n], "ports": [], "processes": [], "allowed": ok,
                        "why": "looked up (no connection seen)" if ok else "looked up, not on the allowlist"})
    for n in sorted(app_dns):
        results.append({"ip": "", "names": [n], "ports": [53], "processes": [], "allowed": False,
                        "why": "the app sent its own DNS query, bypassing the system resolver"})

    a.out.mkdir(parents=True, exist_ok=True)
    bad = [r for r in results if not r["allowed"]]
    (a.out / "egress.json").write_text(json.dumps({"connections": results, "blocked": len(bad)}, indent=1))
    md = ["## Runtime egress", "",
          f"{len(results)} destinations; {len(bad)} not allowed." if results else "The app made no outside connections.", ""]
    if results:
        md += ["| | Destination | Names | Ports | Processes | |", "|---|---|---|---|---|---|"]
        for r in sorted(results, key=lambda r: (r["allowed"], r["ip"])):
            md.append(f"| {'✅' if r['allowed'] else '❌'} | `{r['ip'] or '-'}` | {', '.join(r['names']) or '-'} | "
                      f"{', '.join(map(str, r['ports']))} | {', '.join(r['processes'][:4])} | {r['why']} |")
    (a.out / "egress.md").write_text("\n".join(md) + "\n")
    print("\n".join(md))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
