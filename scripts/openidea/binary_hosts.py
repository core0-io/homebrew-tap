#!/usr/bin/env python3
"""Hosts and IP addresses the built app names, compared with the previous release's.

  binary_hosts.py --new <app.zip> [--old <app.zip>] --allow <list> [--allow <list>] [--deny <list>] --out <dir>

Reads every Mach-O file in each zip (read as data, never run or extracted) and collects URL hosts,
bare domain names and IP addresses written as destinations. Dependencies' hosts are invisible to
the source vet, which only reads upstream's own diff; here they show up whatever wrote them.
The Rust code is covered; the front end is stored compressed in the binary and isn't (its code
and its packages are read by the vet instead).

Writes <out>/binary-hosts.md and binary-hosts.json, and prints `new=<n>`: the hosts and IP
addresses new since the previous release that no allowlist covers (all of them without --old),
plus any on a --deny list whether new or not: destinations patch.sh takes out of the app
(upstream's account service, mirror and relay), so finding one means a patch stopped working.
"""

import argparse
import importlib.util
import json
import re
import sys
import zipfile
from pathlib import Path

_spec = importlib.util.spec_from_file_location("vet", Path(__file__).with_name("vet.py"))
vet = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(vet)

MACHO = (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca")
# Generic and common top-level domains for bare names (no scheme). File extensions that are also
# country codes (rs, md, sh, so, py, pl, ...) are left out on purpose.
# Only top-level domains that rarely end an English word or a code identifier (not .run, .page, .me, ...).
BARE_TLDS = "com|net|org|io|dev|ai|link|cloud|cn|ru|xyz|top|computer|tech|cool"
GTLDS = set(BARE_TLDS.split("|")) | {"app", "co", "me", "info", "biz", "site", "online", "page", "services", "systems",
                                     "network", "run", "host", "website", "eu", "de", "uk", "jp", "kr", "tw", "hk", "edu", "gov", "mil", "int", "arpa", "box", "local", "lan", "internal", "invalid",
                                     "test", "example", "localhost", "pages", "workers", "global", "zone", "foundation"}
URL = re.compile(rb"(?:https?|wss?|quic|ftp)://(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)")
BARE = re.compile(rb"(?<![A-Za-z0-9._/-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:" + BARE_TLDS.encode() + rb"))(?![A-Za-z0-9-])")
IPV4_PORT = re.compile(rb"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3}):\d{2,5}(?!\d)")


def clean_host(raw):
    """A URL's host with what rustc's packed strings run into it trimmed off (trailing labels
    that aren't top-level domains, e.g. `relay.example.comhttps` -> `relay.example.com`)."""
    host = raw.lower().strip(".-")
    if host.startswith("["):
        return host.strip("[]")
    if vet.IPV4.fullmatch(host):
        return host
    # An IP address with the next packed string run into it: `1.2.3.4OpenIDEA relay` -> `1.2.3.4`.
    if m := re.match(r"(\d{1,3}(?:\.\d{1,3}){3})(?![\d])", host):
        if vet.IPV4.fullmatch(m.group(1)):
            return m.group(1)
    labels = [l for l in host.split(".") if l]
    while labels and not (labels[-1].isalpha() and (len(labels[-1]) == 2 or labels[-1] in GTLDS)):
        labels.pop()
    return ".".join(labels) if len(labels) >= 2 else None


def sample(data, start, end):
    s = data[max(0, start - 30):end + 50]
    return "".join(chr(b) if 32 <= b < 127 else " " for b in s).strip()


def hosts_in(zip_path):
    """{host or IP: {"kind", "sample", "files"}} across the Mach-O files in an app zip."""
    out = {}
    with zipfile.ZipFile(zip_path) as z:
        for info in z.infolist():
            if info.is_dir() or info.file_size < 4096:
                continue
            with z.open(info) as f:
                if not f.read(4).startswith(MACHO):
                    continue
            data = z.read(info)
            name = info.filename.split(".app/", 1)[-1]

            def found(host, kind, m):
                e = out.setdefault(host, {"kind": kind, "sample": sample(data, m.start(), m.end()), "files": []})
                if name not in e["files"]:
                    e["files"].append(name)

            for m in URL.finditer(data):
                host = clean_host(m.group(1).decode("ascii", "replace"))
                if not host:
                    continue
                if vet.IPV4.fullmatch(host) or ":" in host:
                    if vet.is_public_ip(host):
                        found(host, "IP", m)
                elif host not in ("localhost",):
                    found(host, "host", m)
            for m in BARE.finditer(data):
                host = m.group(1).decode()
                if m.start() and data[m.start() - 1] == ord(":"):
                    host = re.sub(r"^\d+", "", host)  # a port packed against the next string: ...:443api.example.com
                if len(host.split(".")[-2]) >= 3 or host.count(".") >= 2:
                    found(host, "host", m)
            for m in IPV4_PORT.finditer(data):
                ip = m.group(1).decode()
                if vet.is_public_ip(ip):
                    found(ip, "IP", m)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--new", required=True, type=Path)
    ap.add_argument("--old", type=Path)
    ap.add_argument("--old-label", default="the previous release")
    ap.add_argument("--allow", action="append", default=[], type=Path)
    ap.add_argument("--deny", action="append", default=[], type=Path)
    ap.add_argument("--out", required=True, type=Path)
    a = ap.parse_args()
    allow = [h for p in a.allow for h in vet.load_list(p)]
    new = hosts_in(a.new)
    old = hosts_in(a.old) if a.old else {}
    added = {h: e for h, e in new.items() if h not in old}
    flagged = {h: e for h, e in added.items() if e["kind"] == "IP" or not vet.host_allowed(h, allow)}
    deny = [h for p in a.deny for h in vet.load_list(p)]
    for h, e in new.items():
        if vet.host_allowed(h, deny):
            flagged[h] = {**e, "denied": True}
    for ip, e in flagged.items():
        if e["kind"] == "IP":
            e["owner"] = vet.rdap_owner(ip)
    gone = sorted(h for h in old if h not in new)

    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "binary-hosts.json").write_text(json.dumps(
        {"compared_with": a.old_label if a.old else None, "hosts": new, "added": sorted(added), "flagged": flagged,
         "gone": gone}, indent=1))
    md = ["## Hosts in the app binary", ""]
    md.append(f"{len(new)} hosts and IP addresses in the app's executables; compared with {a.old_label}: "
              f"{len(added)} new ({len(flagged)} not covered by an allowlist), {len(gone)} gone." if a.old else
              f"{len(new)} hosts and IP addresses in the app's executables; no previous release to compare with, so all "
              f"{len(flagged)} not covered by an allowlist are listed.")
    md += ["", "These come from upstream's code and every dependency compiled in (the front end, stored compressed, isn't "
           "read here). New ones hold the release for a person to look at; most are documentation links in error "
           "messages, but a relay, telemetry endpoint or hard-coded address would show up here too.", ""]
    if flagged:
        md += ["| | Destination | Where | Context |", "|---|---|---|---|"]
        for h, e in sorted(flagged.items(), key=lambda x: (not x[1].get("denied"), x[1]["kind"] != "IP", x[0]))[:300]:
            owner = f" ({e['owner']})" if e.get("owner") else ""
            ctx = e["sample"][:140].replace("|", "¦").replace("`", "´")
            mark = "⛔ removed by patch.sh" if e.get("denied") else "⚠️ IP" if e["kind"] == "IP" else ""
            md.append(f"| {mark} | `{h}`{owner.replace('|', '¦')} | `{e['files'][0]}` | `{ctx}` |")
        if len(flagged) > 300:
            md.append(f"| | … {len(flagged) - 300} more in binary-hosts.json | | |")
        md.append("")
    (a.out / "binary-hosts.md").write_text("\n".join(md) + "\n")
    print(f"new={len(flagged)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
