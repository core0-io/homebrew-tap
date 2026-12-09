#!/usr/bin/env python3
"""Pre-build vet of upstream source, looking for malicious intent first and risky change second.

  vet.py --repo <upstream-checkout> --head <sha> [--base <sha>] --config <dir> --out <dir>

With --base (the last upstream commit a person approved), only what changed since is reviewed:
every added line in code is checked against the rules below, and changed files against the
critical paths. Without it (the first run), the whole tree is inventoried, to be approved as the
baseline.

Writes <out>/findings.json and <out>/report.md. Reads upstream only as data: nothing from the
checkout is run, and git runs with external diff drivers and textconv disabled.

Rules (a finding under a rule marked * is listed in the report but doesn't hold the build; any
other finding needs a person's approval before anything is built):
  egress        a URL host not in egress-allowlist.txt
  tls           certificate or hostname checking turned off
  secrets       reads SSH keys, keychains, browser data, cloud or token env vars
  persistence   launch agents, cron, shell profiles, login items
  obfuscation   long encoded literals, byte-array strings, eval / new Function
  process *     starts other programs
  network *     opens sockets or HTTP clients directly
  native *      unsafe, FFI, dynamic loading, inline assembly
  embed         include_bytes! (embeds files in the binary)
  build-time    build.rs, proc-macro crates, package install scripts, cargo/pnpm config,
                git or out-of-tree dependencies
  binary        executable binaries (Mach-O, ELF, PE, wasm, jar/class) added or changed
  critical      a change under critical-paths.txt (signature checks, sandbox, updaters, SSH, ...)
In full mode process/network/native/embed/build-time are counted per crate, not listed.
An IDE adds these * patterns by the hundred each release; holding on them would bury the few
findings that matter. Network behaviour is checked when the built app runs instead.

The report shows the diff of every changed critical path, so it can be reviewed in place.
"""

import argparse
import fnmatch
import json
import posixpath
import re
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

CODE = re.compile(r"\.(rs|ts|tsx|js|mjs|cjs|jsx|vue|svelte|html|json|toml|py|sh|java|kt|kts|swift|c|h|cc|cpp|m|mm|go|ps1|bat|cmd|xml|yaml|yml|gradle)$")
# Not shipped or not run: tests, fixtures, docs, lockfiles (dependencies are checked by OSV).
SKIP = re.compile(r"(^|/)(tests?|e2e|__tests__|fixtures|testdata|test-data|benches|examples|docs?|\.github|\.agents|\.claude)/"
                  r"|\.(test|spec)\.[jt]sx?$|_test\.rs$|(^|/)(Cargo\.lock|pnpm-lock\.yaml|package-lock\.json)$")
EXEC_MAGIC = {b"\xcf\xfa\xed\xfe": "Mach-O", b"\xce\xfa\xed\xfe": "Mach-O", b"\xca\xfe\xba\xbe": "Mach-O universal or Java class",
              b"\x7fELF": "ELF", b"MZ": "PE", b"\x00asm": "wasm", b"PK\x03\x04": "zip/jar"}

R = lambda p: re.compile(p)
RULES = {
    "tls": R(r"danger_accept_invalid|accept_invalid_(certs|hostnames)|dangerous\(\)|ServerCertVerifier|NoCertificateVerification"
             r"|SSL_VERIFY_NONE|verify_mode\s*\(\s*SslVerifyMode::NONE|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED"
             r"|InsecureSkipVerify|check_hostname\s*=\s*False|StrictHostKeyChecking\s*=?\s*no|UserKnownHostsFile\s*=?\s*/dev/null"),
    "secrets": R(r"\.ssh/|id_(rsa|ed25519|ecdsa)\b|\.aws/|\.kube/config|\.docker/config|\.netrc|\.npmrc|\.git-credentials|gnupg"
                 r"|Keychains?/|find-(generic|internet)-password|SecItemCopyMatching|Login Data|Cookies\b|Local State|wallet"
                 r"|env::var(_os)?\(\s*\"[A-Z_]*(TOKEN|SECRET|PASSWORD|AWS_|GITHUB_|NPM_|API_KEY)[A-Z_]*\""),
    "persistence": R(r"LaunchAgents|LaunchDaemons|launchctl|crontab|[~/\"\'`]\.(bash_profile|bashrc|zshrc|zprofile|profile)\b"
                     r"|LoginItems|SMAppService|SMLoginItem|systemd/user|autostart/|CurrentVersion\\\\Run"),
    "obfuscation": R(r"[\"'][A-Za-z0-9+/]{160,}={0,2}[\"']|[\"'][0-9a-fA-F]{128,}[\"']|(\\x[0-9a-fA-F]{2}){16,}"
                     r"|from_utf8(_lossy)?\(\s*(&)?vec!\[\s*\d|String::from_utf8\(\s*\[\s*\d|\beval\s*\(|new\s+Function\s*\("
                     r"|fromCharCode\s*\(\s*\d+\s*,\s*\d+|\.rev\(\)\.collect::<String>"),
    "process": R(r"Command::new|std::process|tokio::process|async_process|\bexecv?p?e?\s*\(|posix_spawn|ShellExecute|CreateProcess"
                 r"|child_process|\bspawn(Sync)?\s*\(|\bexecSync\s*\(|Deno\.run|subprocess|os\.system|osascript|AppleScript"),
    "network": R(r"TcpStream|TcpListener|UdpSocket|UnixStream|reqwest::|ureq::|hyper::|isahc|surf::|attohttpc|curl::"
                 r"|tokio_tungstenite|tungstenite::|ToSocketAddrs|lookup_host|\bfetch\s*\(|XMLHttpRequest|new\s+WebSocket|navigator\.sendBeacon"
                 r"|socket\.socket|urllib|requests\.(get|post)|HttpClient|URLSession"),
    "native": R(r"\bunsafe\b|extern\s+\"(C|system)\"|#\[link\b|#\[no_mangle\]|libloading|dlopen|dlsym|LoadLibrary|GetProcAddress"
                r"|\basm!|global_asm!|naked_asm!|transmute"),
    "embed": R(r"include_bytes!"),
}
INVENTORY = {"process", "network", "native", "embed", "build-time"}
LISTED_ONLY = {"process", "network", "native"}  # reported, but don't hold the build
CRITICAL_DIFF_LINES = 400  # per file, in the report
URL = re.compile(r"\b(?:https?|wss?|ftp)://([A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+)")


def git(repo, *args, binary=False):
    out = subprocess.run(["git", "-C", repo, "-c", "core.quotepath=off", *args], check=True, capture_output=True).stdout
    return out if binary else out.decode("utf-8", "replace")


def load_list(path):
    if not path.exists():
        return []
    return [l.split("#", 1)[0].strip() for l in path.read_text().splitlines() if l.split("#", 1)[0].strip()]


def host_allowed(host, allow):
    host = host.lower().rstrip(".")
    for a in allow:
        if a.startswith("*.") and (host == a[2:] or host.endswith(a[1:])):
            return True
        if host == a:
            return True
    return False


def crate_of(path):
    parts = path.split("/")
    if parts[0] in ("crates", "plugins", "java", "sdk") and len(parts) > 2:
        return "/".join(parts[:2]) if parts[0] != "plugins" else "/".join(parts[:3])
    return parts[0] if len(parts) > 1 else "(root)"


def build_time(path):
    """Files that change how things build, or run at build or install time."""
    name = path.rsplit("/", 1)[-1]
    return (name in ("build.rs", ".npmrc", "pnpm-workspace.yaml", "rust-toolchain", "rust-toolchain.toml", "mise.toml", ".tool-versions")
            or path.startswith(".cargo/") or "/.cargo/" in path)


BUILD_LINE = R(r"proc-macro\s*=\s*true|\bgit\s*=\s*\"|\bbranch\s*=|\brev\s*=\s*\"|^\s*\[patch"
               r"|\"(pre|post)?install\"\s*:|\"prepare\"\s*:|onlyBuiltDependencies|neverBuiltDependencies|dangerouslyAllowAllBuilds"
               r"|source\s*=\s*\"git\+|registry\s*=|\[registries|\[source")


def scan_line(path, line, allow):
    hits = []
    for host in URL.findall(line):
        if not host_allowed(host, allow):
            hits.append(("egress", host))
    for rule, rx in RULES.items():
        m = rx.search(line)
        if m:
            hits.append((rule, m.group(0)[:80]))
    if (path.endswith(("Cargo.toml", "package.json", "Cargo.lock")) or build_time(path)) and BUILD_LINE.search(line):
        hits.append(("build-time", BUILD_LINE.search(line).group(0)))
    # A path dependency that resolves outside the repository.
    if path.endswith("Cargo.toml"):
        for dep in re.findall(r"\bpath\s*=\s*\"([^\"]+)\"", line):
            if dep.startswith("/") or posixpath.normpath(posixpath.join(posixpath.dirname(path), dep)).startswith(".."):
                hits.append(("build-time", f"path dependency outside the repo: {dep}"))
    return hits


TEST_ATTR = re.compile(r"^\s*#\[cfg\(test\)\]\s*$")
TEST_MOD = re.compile(r"^\s*(pub(\([^)]*\))?\s+)?mod\s+\w+\s*\{")


def rust_test_lines(text):
    """Line numbers (1-based) inside `#[cfg(test)] mod x { ... }` blocks: compiled only for tests.

    Braces are counted with a small tokenizer that skips comments, strings, raw strings and char
    literals, so a brace inside a string can't stretch a test module over real code.
    """
    lines = text.splitlines()
    out = set()
    i = 0
    while i < len(lines):
        if TEST_ATTR.match(lines[i]):
            j = i + 1
            while j < len(lines) and (not lines[j].strip() or lines[j].lstrip().startswith(("#[", "//"))):
                j += 1
            if j < len(lines) and TEST_MOD.match(lines[j]):
                end = block_end(lines, j)
                if end is not None:
                    out.update(range(i + 1, end + 2))
                    i = end + 1
                    continue
        i += 1
    return out


def block_end(lines, start):
    """Index of the line where the block opened on lines[start] closes, or None if unsure."""
    src = "\n".join(lines[start:])
    depth, k, n, line = 0, 0, len(src), start
    while k < n:
        c = src[k]
        if c == "\n":
            line += 1
        elif src.startswith("//", k):
            k = src.find("\n", k)
            if k < 0:
                return None
            continue
        elif src.startswith("/*", k):
            e = src.find("*/", k + 2)
            if e < 0:
                return None
            line += src.count("\n", k, e)
            k = e + 2
            continue
        elif c == "r" and re.match(r"r(#*)\"", src[k:k + 260]) and not (k and (src[k - 1].isalnum() or src[k - 1] == "_")):
            hashes = re.match(r"r(#*)\"", src[k:]).group(1)
            e = src.find('"' + hashes, k + 2 + len(hashes))
            if e < 0:
                return None
            line += src.count("\n", k, e)
            k = e + 1 + len(hashes)
            continue
        elif c == '"':
            e = k + 1
            while e < n and src[e] != '"':
                e += 2 if src[e] == "\\" else 1
            if e >= n:
                return None
            line += src.count("\n", k, e)
            k = e + 1
            continue
        elif c == "'":
            m = re.match(r"'(\\.[^']*|[^\\'])'", src[k:k + 12])
            if m:
                k += len(m.group(0))
                continue
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return line
        k += 1
    return None


def is_code(path):
    return bool(CODE.search(path)) and not SKIP.search(path)


def is_scanned(path):
    """Code, or a file that changes how things build; never tests, fixtures or docs."""
    return not SKIP.search(path) and (is_code(path) or build_time(path) or path.endswith(("Cargo.toml", "package.json")))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True)
    ap.add_argument("--head", required=True)
    ap.add_argument("--base")
    ap.add_argument("--config", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--ignore-binaries", action="append", default=[], help="globs of binaries we rebuild or remove")
    a = ap.parse_args()
    allow = load_list(a.config / "egress-allowlist.txt")
    critical = load_list(a.config / "critical-paths.txt")
    rebuilt = load_list(a.config / "rebuilt-binaries.txt") + a.ignore_binaries
    a.out.mkdir(parents=True, exist_ok=True)
    findings, inventory = [], defaultdict(Counter)

    def add(rule, path, line, text, detail):
        if a.base is None and rule in INVENTORY:
            inventory[rule][crate_of(path)] += 1
        else:
            findings.append({"rule": rule, "path": path, "line": line, "detail": detail, "text": text.strip()[:240],
                             "holds": rule not in LISTED_ONLY})

    def check_binary(path, sha):
        if any(fnmatch.fnmatch(path, g) for g in rebuilt) or SKIP.search(path):
            return
        head = git(a.repo, "cat-file", "-p", f"{sha}:{path}", binary=True)[:4]
        for magic, kind in EXEC_MAGIC.items():
            if head.startswith(magic):
                add("binary", path, 0, "", kind)
                return

    if a.base:
        names = git(a.repo, "diff", "--no-ext-diff", "--no-textconv", "--name-status", "--no-renames", a.base, a.head).splitlines()
        changed = [(l.split("\t")[0], l.split("\t")[1]) for l in names if l]
        for status, path in changed:
            if any(fnmatch.fnmatch(path, g) for g in critical):
                add("critical", path, 0, "", {"A": "added", "D": "deleted"}.get(status, "modified"))
            if status != "D":
                if build_time(path) and status == "A" and not SKIP.search(path):
                    add("build-time", path, 0, "", "new build-time file")
                check_binary(path, a.head)
        cache = {}

        def test_lines(path):
            if path not in cache:
                cache[path] = rust_test_lines(git(a.repo, "cat-file", "-p", f"{a.head}:{path}"))
            return cache[path]

        diff = git(a.repo, "diff", "--no-ext-diff", "--no-textconv", "--no-color", "-U0", "--no-renames", a.base, a.head)
        path, lineno = None, 0
        for l in diff.splitlines():
            if l.startswith("+++ "):
                path = l[6:] if l.startswith("+++ b/") else None
            elif l.startswith("@@"):
                m = re.search(r"\+(\d+)", l)
                lineno = int(m.group(1)) if m else 0
            elif l.startswith("+") and path:
                if path.endswith(".rs") and lineno in test_lines(path):
                    lineno += 1
                    continue
                if is_scanned(path):
                    for rule, detail in scan_line(path, l[1:], allow):
                        add(rule, path, lineno, l[1:], detail)
                lineno += 1
        mode = f"changes {a.base[:12]}..{a.head[:12]} ({len(changed)} files)"
    else:
        files = git(a.repo, "ls-tree", "-r", "--name-only", a.head).splitlines()
        for path in files:
            check_binary(path, a.head)
            if build_time(path) and not SKIP.search(path):
                add("build-time", path, 0, "", "build-time file")
            if not is_scanned(path):
                continue
            text = git(a.repo, "cat-file", "-p", f"{a.head}:{path}", binary=True)
            if b"\0" in text[:8000]:
                continue
            body = text.decode("utf-8", "replace")
            skip = rust_test_lines(body) if path.endswith(".rs") else set()
            for n, line in enumerate(body.splitlines(), 1):
                if n in skip:
                    continue
                for rule, detail in scan_line(path, line, allow):
                    add(rule, path, n, line, detail)
        mode = f"full tree at {a.head[:12]} ({len(files)} files), the baseline"

    (a.out / "findings.json").write_text(json.dumps(
        {"mode": "diff" if a.base else "full", "base": a.base, "head": a.head, "findings": findings,
         "holding": sum(f["holds"] for f in findings),
         "inventory": {k: dict(v) for k, v in inventory.items()}}, indent=1))

    by_rule = defaultdict(list)
    for f in findings:
        by_rule[f["rule"]].append(f)
    holding = sum(f["holds"] for f in findings)
    out = [f"## Vet: {mode}", ""]
    if not findings and not inventory:
        out.append("No findings.")
    if by_rule:
        out += [f"{holding} findings hold the build; {len(findings) - holding} are listed only.", "",
                "| Rule | Findings | Holds the build |", "|---|---|---|"]
        out += [f"| {r} | {len(v)} | {'no' if r in LISTED_ONLY else 'yes'} |" for r, v in sorted(by_rule.items())] + [""]
    order = ["egress", "tls", "secrets", "persistence", "obfuscation", "binary", "critical", "build-time", "embed", "process", "network", "native"]
    for rule in order:
        items = by_rule.get(rule, [])
        if not items:
            continue
        out += [f"### {rule} ({len(items)}{', listed only' if rule in LISTED_ONLY else ''})", "", "| Where | Match | Line |", "|---|---|---|"]
        for f in items[:150]:
            where = f"`{f['path']}:{f['line']}`" if f["line"] else f"`{f['path']}`"
            out.append(f"| {where} | `{str(f['detail']).replace('|', '¦')}` | `{f['text'][:120].replace('|', '¦').replace('`', '´')}` |")
        if len(items) > 150:
            out.append(f"| … {len(items) - 150} more in findings.json | | |")
        out.append("")
    crit = [f for f in by_rule.get("critical", []) if f["detail"] != "deleted"]
    if a.base and crit:
        out += ["### Critical-path diffs", ""]
        for f in crit:
            d = git(a.repo, "diff", "--no-ext-diff", "--no-textconv", "--no-color", "--no-renames", a.base, a.head, "--", f["path"]).splitlines()
            shown = d[:CRITICAL_DIFF_LINES]
            more = f"\n… {len(d) - len(shown)} more lines in the artifact's critical/ folder" if len(d) > len(shown) else ""
            fence = "````" if any(l.lstrip("+- ").startswith("```") for l in shown) else "```"
            out += [f"<details><summary><code>{f['path']}</code> ({f['detail']}, {len(d)} diff lines)</summary>", "",
                    fence + "diff", *shown, fence + more, "", "</details>", ""]
            (a.out / "critical").mkdir(exist_ok=True)
            (a.out / "critical" / (f["path"].replace("/", "__") + ".diff")).write_text("\n".join(d) + "\n")
    if inventory:
        out += ["### Inventory (counted, not listed)", "", "| Area | " + " | ".join(sorted(inventory)) + " |",
                "|---|" + "---|" * len(inventory)]
        areas = sorted({c for v in inventory.values() for c in v})
        for c in areas:
            out.append(f"| {c} | " + " | ".join(str(inventory[r].get(c, "")) for r in sorted(inventory)) + " |")
        out.append("")
    (a.out / "report.md").write_text("\n".join(out) + "\n")
    print(f"{mode}: {len(findings)} findings" + (f", inventory of {sum(sum(v.values()) for v in inventory.values())}" if inventory else ""))
    for r, v in sorted(by_rule.items()):
        print(f"  {r}: {len(v)}")


if __name__ == "__main__":
    sys.exit(main())
