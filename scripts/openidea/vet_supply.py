#!/usr/bin/env python3
"""Supply-chain checks on what upstream's lockfiles pull in, beyond the advisories OSV knows of.

  vet_supply.py --repo <upstream> --head <sha> [--base <sha>] --config <dir> --out <dir> [--sdk-git <url>]

  - Sources: every package must come from crates.io or the npm registry with an integrity hash.
    A git dependency must be a fork listed in <config>/git-deps.txt.
  - Forks: each git dependency is compared with the project it forks. The fork's own commits
    are listed, written out as a diff and scanned with vet.py's rules. Any new fork revision
    holds the release. With --sdk-git (an extra plugin), a git dependency on that repository is
    allowed: the build replaces it with the SDK of the vetted upstream commit.
  - New packages: names that weren't in the lockfile before (diff mode).
  - Crate build code: every added or upgraded crate is downloaded from static.crates.io and
    checked against Cargo.lock's checksum. Build scripts, proc macros, native links and prebuilt
    binaries are recorded. A crate that gains a build script or becomes a proc macro in an
    upgrade holds the release: that code runs on our runners during the build.
  - Publishers: for every upgraded crate and npm package, who published the new version
    (crates.io: the trusted-publishing repository or the account; npm: the account or trusted
    publisher, and whether it has provenance). A version from a publisher that published none of
    the previous PUBLISHER_HISTORY versions, or an npm version that lost the provenance its
    predecessor had, holds the release: that is how stolen accounts and tokens show up.
  - Contents: every upgraded crate and npm package is diffed against the version it replaces
    (both downloaded and checked against the lockfiles' hashes) and the added lines scanned with
    vet.py's rules. Obfuscation, credential access, persistence, TLS changes, new binaries and
    build-time files hold the release; hosts and process, network or native use are listed only
    (the runtime egress check covers connections). In a build script, which runs on our runners,
    every rule holds; its diff is shown in the report.
  - Destinations: the hosts and IP addresses that new crates name in their code (all of it) and
    upgrades add (their diffs), with vet.py's rules for what counts. A hard-coded public IP holds
    the release; hosts are listed. Dependencies' connections are invisible to the source vet.
  - Capabilities: new packages grouped by what they can do (<config>/capabilities.txt: peer-to-peer,
    port mapping, script engines, ...), so a release that adds a new kind of behaviour says so.

Packages are read as data and never run: diffed packages are written to a scratch git repository
that only git and vet.py read. Writes <out>/supply.json
({"findings": [...], "crates": [...], "forks": [...]}), <out>/supply.md, <out>/supply-overview.md
(destinations and capabilities, for the top of the summary), and per-fork diffs and vet output
under <out>/forks/.
"""

import argparse
import difflib
import fnmatch
import hashlib
import importlib.util
import io
import json
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import urllib.parse
import urllib.request
from pathlib import Path

LOCKFILES = ["Cargo.lock", "pnpm-lock.yaml", "plugins/official/*/Cargo.lock",
             "plugins/official/*/web-src/pnpm-lock.yaml", "sdk/*/*/Cargo.lock", "sdk/*/Cargo.lock"]
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
EXEC_MAGIC = (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\x7fELF", b"MZ", b"\x00asm", b"!<arch>\n")
VET = Path(__file__).with_name("vet.py")
_spec = importlib.util.spec_from_file_location("vet", VET)
vet = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(vet)
USER_AGENT = "homebrew-tap-vet (https://github.com/core0-io/homebrew-tap)"
PUBLISHER_HISTORY = 20
# vet.py rules that hold the release when they fire in a dependency's diff (others are listed).
DEP_HOLD = {"tls", "secrets", "persistence", "obfuscation", "binary", "build-time"}  # IP literals hold as dep-ip
MAX_NEW_NPM = 300  # new npm packages downloaded to read their destinations
MAX_PACKAGE = 256 << 20


def get(url, accept="application/json"):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": accept})
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read()


def get_json(url):
    return json.loads(get(url))


def crate_publisher_history(name):
    """[(version, created_at, publisher)] of a crate, oldest first."""
    out, page = [], f"?per_page=100&sort=date"
    while page:
        d = get_json(f"https://crates.io/api/v1/crates/{urllib.parse.quote(name, safe='')}/versions{page}")
        for v in d["versions"]:
            tp, by = v.get("trustpub_data"), v.get("published_by")
            who = (f"trusted publishing from {tp.get('provider')}:{tp.get('repository')}" if tp
                   else f"account {by['login']}" if by else None)
            out.append((v["num"], v["created_at"], who, bool(tp)))
        page = (d.get("meta") or {}).get("next_page")
        if len(out) >= 400:
            break
    return sorted(out, key=lambda x: x[1])


def npm_publisher_history(name):
    """[(version, published, publisher, has_provenance)] of an npm package, oldest first."""
    d = get_json(f"https://registry.npmjs.org/{urllib.parse.quote(name, safe='@')}")
    out = []
    for v, meta in d.get("versions", {}).items():
        user = meta.get("_npmUser") or {}
        tp = user.get("trustedPublisher")
        who = (f"trusted publisher {tp.get('id', tp) if isinstance(tp, dict) else tp}" if tp
               else f"account {user['name']}" if user.get("name") else None)
        out.append((v, d.get("time", {}).get(v, ""), who, bool((meta.get("dist") or {}).get("attestations"))))
    return sorted(out, key=lambda x: x[1])


def publisher_concerns(history, version, previous):
    """Why `version`'s publisher is unusual given the versions published before it."""
    by_version = {h[0]: h for h in history}
    new = by_version.get(version)
    if not new:
        return [f"{version} is not in the registry's version list"]
    earlier = [h for h in history if h[1] < new[1]][-PUBLISHER_HISTORY:]
    seen = {h[2] for h in earlier if h[2]}
    out = []
    if new[2] and seen and new[2] not in seen:
        out.append(f"{version} was published by {new[2]}, who published none of the previous {len(earlier)} versions "
                   f"(those were: {', '.join(sorted(seen))})")
    old = by_version.get(previous)
    if old and old[3] and not new[3]:
        out.append(f"{version} has no provenance; {previous} had")
    return out


def package_files(data, ecosystem):
    """A .crate or npm .tgz as {relative path: bytes}, top folder stripped; links and unsafe paths dropped."""
    files, total = {}, 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        for m in tar.getmembers():
            if not m.isfile():
                continue
            parts = m.name.split("/")[1:]
            if not parts or any(p in ("", ".", "..") for p in parts) or m.name.startswith("/"):
                continue
            rel = "/".join(parts)
            if parts[0] == ".git" or parts[-1] in (".gitattributes", ".gitmodules"):
                continue
            total += m.size
            if total > MAX_PACKAGE:
                raise ValueError("package too large to diff")
            files[rel] = tar.extractfile(m).read()
    return files


def diff_scan(old, new, config):
    """vet.py's findings on what changed from `old` to `new` ({path: bytes}), and changed build scripts."""
    tmp = Path(tempfile.mkdtemp(prefix="dep-"))
    g = ["git", "-C", str(tmp), "-c", "core.hooksPath=/dev/null", "-c", "user.name=vet", "-c", "user.email=vet@localhost",
         "-c", "commit.gpgsign=false"]
    subprocess.run(["git", "init", "-q", str(tmp)], check=True)
    commits = []
    for files in (old, new):
        for f in tmp.iterdir():
            if f.name != ".git":
                subprocess.run(["rm", "-rf", str(f)], check=True)
        for rel, data in files.items():
            dest = tmp / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
        subprocess.run([*g, "add", "-A", "-f"], check=True, capture_output=True)
        subprocess.run([*g, "commit", "-q", "--allow-empty", "-m", "v"], check=True, capture_output=True)
        commits.append(subprocess.run([*g, "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip())
    out = tmp / "_vet"
    subprocess.run([sys.executable, "-I", str(VET), "--repo", str(tmp), "--base", commits[0], "--head", commits[1],
                    "--config", str(config), "--out", str(out), "--no-rdap"], check=True, stdout=subprocess.DEVNULL)
    found = [f for f in json.loads((out / "findings.json").read_text())["findings"] if f["rule"] != "critical"]
    changed_build = {}
    for p in sorted(new):
        if p.rsplit("/", 1)[-1] == "build.rs" and old.get(p) != new[p]:
            a = old.get(p, b"").decode("utf-8", "replace").splitlines(True)
            changed_build[p] = "".join(difflib.unified_diff(a, new[p].decode("utf-8", "replace").splitlines(True), f"a/{p}", f"b/{p}"))
    subprocess.run(["rm", "-rf", str(tmp)], check=True)
    return found, changed_build


def npm_tarball(name, version, integrity):
    """An npm package's tarball from the registry, checked against the lockfile's integrity hash."""
    algo, _, want = integrity.partition("-")
    if algo not in ("sha512", "sha384", "sha256", "sha1"):
        raise ValueError(f"unsupported integrity {integrity}")
    short = name.rsplit("/", 1)[-1]
    data = get(f"https://registry.npmjs.org/{name}/-/{short}-{version}.tgz", accept="application/octet-stream")
    import base64
    if base64.b64encode(hashlib.new(algo, data).digest()).decode() != want:
        raise ValueError(f"{name}@{version}: download doesn't match the lockfile's integrity hash")
    return data


def git(repo, *args, check=True):
    r = subprocess.run(["git", "-C", repo, "-c", "core.quotepath=off", *args], capture_output=True)
    if check and r.returncode:
        raise RuntimeError(f"git {' '.join(args[:2])}: {r.stderr.decode(errors='replace').strip()}")
    return r.stdout.decode("utf-8", "replace") if r.returncode == 0 else None


ALL_LOCKFILES = False  # --all-lockfiles: a plugin repository, where any folder may hold one
NOT_BUILT = re.compile(r"(^|/)(tests?|fixtures|examples|e2e|benches|docs?)/")


def lockfiles(repo, rev):
    names = git(repo, "ls-tree", "-r", "--name-only", rev).splitlines()
    if ALL_LOCKFILES:
        return sorted(n for n in names if n.rsplit("/", 1)[-1] in ("Cargo.lock", "pnpm-lock.yaml") and not NOT_BUILT.search(n))
    return sorted(n for n in names if any(fnmatch.fnmatchcase(n, p) and n.count("/") == p.count("/") for p in LOCKFILES))


def cargo_packages(text):
    return [{"name": p["name"], "version": p["version"], "source": p.get("source"), "checksum": p.get("checksum")}
            for p in tomllib.loads(text).get("package", [])]


PNPM_KEY = re.compile(r"^  '?((?:@[^/@'\s]+/)?[^@'\s]+)@([^'(\s]+)[^']*'?:\s*$")


def pnpm_packages(text):
    """The packages section of a pnpm v9 lockfile: name, version and how each resolves."""
    out, cur, section = [], None, None
    for line in text.splitlines():
        if line and not line.startswith(" "):
            section = line.rstrip(":")
            cur = None
            continue
        if section != "packages":
            continue
        m = PNPM_KEY.match(line)
        if m:
            cur = {"name": m.group(1), "version": m.group(2), "resolution": None}
            out.append(cur)
        elif cur is not None and line.strip().startswith("resolution:"):
            cur["resolution"] = line.split(":", 1)[1].strip()
    return out


def packages(repo, rev, path):
    text = git(repo, "cat-file", "-p", f"{rev}:{path}", check=False) if rev else None
    if text is None:
        return None
    return cargo_packages(text) if path.endswith("Cargo.lock") else pnpm_packages(text)


def fetch_crate(name, version, checksum):
    url = f"https://static.crates.io/crates/{name}/{name}-{version}.crate"
    with urllib.request.urlopen(url, timeout=60) as r:
        data = r.read()
    if hashlib.sha256(data).hexdigest() != checksum:
        raise RuntimeError(f"{name} {version}: download doesn't match Cargo.lock's checksum")
    return data


def crate_facts(data, name, version):
    """What in a .crate runs at build time, read from memory."""
    prefix = f"{name}-{version}/"
    facts = {"build_script": False, "proc_macro": False, "links": None, "binaries": []}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        members = {m.name: m for m in tar.getmembers() if m.isfile()}
        manifest = tomllib.loads(tar.extractfile(members[prefix + "Cargo.toml"]).read().decode())
        pkg = manifest.get("package", {})
        build = pkg.get("build")
        facts["build_script"] = isinstance(build, str) or (build is None and prefix + "build.rs" in members)
        facts["proc_macro"] = bool(manifest.get("lib", {}).get("proc-macro") or manifest.get("lib", {}).get("proc_macro"))
        facts["links"] = pkg.get("links")
        facts["categories"] = [c for c in pkg.get("categories") or [] if isinstance(c, str)]
        facts["keywords"] = [k for k in pkg.get("keywords") or [] if isinstance(k, str)]
        for path, m in members.items():
            head = tar.extractfile(m).read(8)
            if head.startswith(EXEC_MAGIC):
                facts["binaries"].append(path[len(prefix):])
    return facts


PACKAGE_CODE = re.compile(r"\.(rs|c|h|cc|cpp|hpp|m|mm|js|mjs|cjs|jsx|ts|tsx|vue|svelte|html)$")


def package_destinations(files, allow):
    """{host or IP: kind} named in a package's code (not manifests' metadata, scripts, tests,
    docs, examples or comments)."""
    out = {}
    for path, data in files.items():
        if (not PACKAGE_CODE.search(path) or not vet.is_scanned(path) or vet.TESTISH.search(path)
                or path.endswith(".d.ts") or b"\0" in data[:8000]):
            continue
        text = data.decode("utf-8", "replace")
        skip = vet.rust_test_lines(text) if path.endswith(".rs") else set()
        for n, line in enumerate(text.splitlines(), 1):
            if n not in skip:
                for rule, host in vet.destinations(path, line, allow):
                    out.setdefault(host, {"kind": "IP" if rule == "ip-literal" else "host", "where": f"{path}:{n}"})
    return out


def load_capabilities(path):
    """[(capability, [(kind, compiled regex or slug)])] from capabilities.txt."""
    caps = []
    for line in vet.load_list(path):
        name, _, spec = line.partition("|")
        matchers = []
        for m in spec.split():
            kind, _, value = m.partition(":")
            matchers.append((kind, value if kind == "category" else re.compile(rf"(?:{value})")))
        caps.append((name.strip(), matchers))
    return caps


def capability_of(caps, name, categories=(), keywords=()):
    for cap, matchers in caps:
        for kind, m in matchers:
            if (kind == "name" and m.fullmatch(name) or kind == "category" and m in categories
                    or kind == "keyword" and any(m.fullmatch(k.lower()) for k in keywords)):
                return cap
    return None


def load_forks(path):
    forks = {}
    for line in path.read_text().splitlines():
        line = line.split("#", 1)[0].split()
        if line:
            fork, upstream, branch = line
            forks[fork.rstrip("/").removesuffix(".git")] = (upstream, branch)
    return forks


GIT_SOURCE = re.compile(r"^git\+(https://[^?#]+?)(?:\.git)?(?:\?[^#]*)?#([0-9a-f]{40}|[0-9a-f]{64})$")


def review_fork(fork, rev, upstream, branch, config, out):
    """Fetches a fork revision and the project it forks; diffs and scans the fork's own commits."""
    tmp = tempfile.mkdtemp(prefix="fork-")
    git(tmp, "init", "-q")
    git(tmp, "remote", "add", "fork", fork)
    git(tmp, "remote", "add", "upstream", upstream)
    # Commits without file contents; git fetches the blobs a diff needs on demand.
    git(tmp, "fetch", "-q", "--filter=blob:none", "fork", rev)
    git(tmp, "fetch", "-q", "--filter=blob:none", "upstream", f"refs/heads/{branch}:refs/remotes/upstream/{branch}")
    base = (git(tmp, "merge-base", f"upstream/{branch}", rev, check=False) or "").strip()
    slug = fork.rsplit("/", 2)[-2] + "-" + fork.rsplit("/", 1)[-1]
    if not base:
        return {"fork": fork, "rev": rev, "upstream": upstream, "error": f"no common history with {upstream} {branch}"}
    commits = git(tmp, "log", "--format=%h %an: %s", f"{base}..{rev}").splitlines()
    (out / "forks").mkdir(parents=True, exist_ok=True)
    diff = git(tmp, "diff", "--no-ext-diff", "--no-textconv", "--no-color", "--no-renames", base, rev)
    (out / "forks" / f"{slug}.diff").write_text(diff)
    stat = git(tmp, "diff", "--shortstat", "--no-renames", base, rev).strip()
    vet_out = out / "forks" / slug
    subprocess.run([sys.executable, "-I", str(VET), "--repo", tmp, "--base", base, "--head", rev,
                    "--config", str(config), "--out", str(vet_out)], check=True, stdout=subprocess.DEVNULL)
    found = json.loads((vet_out / "findings.json").read_text())["findings"]
    return {"fork": fork, "rev": rev, "upstream": upstream, "branch": branch, "merge_base": base,
            "commits": commits, "stat": stat, "diff": f"forks/{slug}.diff", "findings": found}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True)
    ap.add_argument("--head", required=True)
    ap.add_argument("--base")
    ap.add_argument("--config", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--sdk-git", help="a git source the build replaces with the vetted upstream SDK")
    ap.add_argument("--all-lockfiles", action="store_true", help="every Cargo.lock and pnpm-lock.yaml outside tests and examples")
    a = ap.parse_args()
    global ALL_LOCKFILES
    ALL_LOCKFILES = a.all_lockfiles
    sdk_git = (a.sdk_git or "").rstrip("/").removesuffix(".git")
    a.out.mkdir(parents=True, exist_ok=True)
    known_forks = load_forks(a.config / "git-deps.txt")

    allow = vet.load_list(a.config / "egress-allowlist.txt")
    caps = load_capabilities(a.config / "capabilities.txt")
    findings, crates, forks, versions_changed = [], {}, {}, 0
    npm_upgrades = {}  # (name, version) -> {previous, integrity, old_integrity, lockfiles}
    new_npm = {}  # (name, version) -> integrity, for packages new to a pnpm lockfile
    dep_dests = {}  # host or IP -> {kind, packages, where}

    def dest(host, d, package):
        e = dep_dests.setdefault(host, {"kind": d["kind"], "packages": set(), "where": f"{package}: {d['where']}"})
        e["packages"].add(package)
    INTEGRITY = re.compile(r"integrity:\s*([A-Za-z0-9]+-[A-Za-z0-9+/=]+)")

    def add(rule, path, detail, text=""):
        findings.append({"rule": rule, "path": path, "line": 0, "detail": detail, "text": text})

    for lock in lockfiles(a.repo, a.head):
        head = packages(a.repo, a.head, lock)
        base = packages(a.repo, a.base, lock) if a.base else None
        before_names = {p["name"] for p in base} if base is not None else None
        before = {(p["name"], p.get("source")): p for p in base} if base is not None else {}
        before_versions, before_integrity = {}, {}
        for p in base or []:
            before_versions.setdefault((p["name"], p.get("source")), set()).add(p["version"])
            if p.get("resolution"):
                m = INTEGRITY.search(p["resolution"])
                if m:
                    before_integrity[(p["name"], p["version"])] = m.group(1)
        for p in head:
            name, version = p["name"], p["version"]
            if lock.endswith("Cargo.lock"):
                src = p["source"]
                if src and src != CRATES_IO:
                    m = GIT_SOURCE.match(src)
                    if m and sdk_git and m.group(1).rstrip("/") == sdk_git:
                        pass  # replaced at build time by the vetted upstream SDK
                    elif not m:
                        add("dep-source", lock, f"{name} {version}", f"not from crates.io: {src}")
                    elif m.group(1).rstrip("/") not in known_forks:
                        add("dep-source", lock, f"{name} {version}", f"git dependency on an unlisted repository: {src}")
                    else:
                        forks.setdefault((m.group(1).rstrip("/"), m.group(2)), set()).add(name)
            elif not (p["resolution"] or "").startswith("{integrity:"):
                add("dep-source", lock, f"{name}@{version}", f"not from the registry with an integrity hash: {p['resolution']}")
            if before_names is None:
                continue
            if name not in before_names:
                add("dep-new", lock, f"{name} {version}", "new package")
                m = INTEGRITY.search(p.get("resolution") or "")
                if lock.endswith("pnpm-lock.yaml") and m:
                    new_npm[(name, version)] = m.group(1)
            old = before_versions.get((name, p.get("source")), set())
            if version in old:
                continue
            if lock.endswith("Cargo.lock") and p["source"] == CRATES_IO:
                prev = max(old, key=lambda v: [int(x) if x.isdigit() else 0 for x in re.split(r"[.+-]", v)], default=None)
                crates[(name, version)] = {"name": name, "version": version, "previous": prev, "checksum": p["checksum"],
                                           "lockfiles": crates.get((name, version), {}).get("lockfiles", []) + [lock]}
            else:
                versions_changed += 1
                m = INTEGRITY.search(p.get("resolution") or "")
                if lock.endswith("pnpm-lock.yaml") and m and old:
                    prev = max(old, key=lambda v: [int(x) if x.isdigit() else 0 for x in re.split(r"[.+-]", v)])
                    if (name, prev) in before_integrity:
                        e = npm_upgrades.setdefault((name, version), {"previous": prev, "integrity": m.group(1),
                                                                     "old_integrity": before_integrity[(name, prev)],
                                                                     "lockfiles": []})
                        e["lockfiles"].append(lock)

    # Download each added or upgraded crate, and its previous version, to compare build code.
    base_checksums = {}
    if a.base:
        for lock in lockfiles(a.repo, a.base):
            if lock.endswith("Cargo.lock"):
                for p in packages(a.repo, a.base, lock):
                    if p["source"] == CRATES_IO:
                        base_checksums[(p["name"], p["version"])] = p["checksum"]
    upgrades = []  # (ecosystem, name, previous, version, lockfile, old bytes, new bytes)
    for c in crates.values():
        try:
            new_data = fetch_crate(c["name"], c["version"], c["checksum"])
            c["facts"] = crate_facts(new_data, c["name"], c["version"])
            if c["previous"]:
                old_data = fetch_crate(c["name"], c["previous"], base_checksums[(c["name"], c["previous"])])
                upgrades.append(("crates.io", c["name"], c["previous"], c["version"], c["lockfiles"][0], old_data, new_data))
                prev = crate_facts(old_data, c["name"], c["previous"])
                for k, what in (("build_script", "gains a build script"), ("proc_macro", "becomes a proc macro")):
                    if c["facts"][k] and not prev[k]:
                        add("dep-build", c["lockfiles"][0], f"{c['name']} {c['previous']} → {c['version']}", what)
                new_bins = sorted(set(c["facts"]["binaries"]) - set(prev["binaries"]))
                if new_bins:
                    add("dep-build", c["lockfiles"][0], f"{c['name']} {c['previous']} → {c['version']}",
                        f"new prebuilt binaries: {', '.join(new_bins[:5])}")
            else:
                if c["facts"]["build_script"] or c["facts"]["proc_macro"] or c["facts"]["binaries"]:
                    add("dep-build", c["lockfiles"][0], f"{c['name']} {c['version']}", "new crate with build-time code or prebuilt binaries")
                for host, d in package_destinations(package_files(new_data, "crates.io"), allow).items():
                    dest(host, d, f"{c['name']} {c['version']}")
        except Exception as e:  # noqa: BLE001 - a crate we can't check holds the release
            c["error"] = str(e)
            add("dep-build", c["lockfiles"][0], f"{c['name']} {c['version']}", f"couldn't check: {e}")

    for (name, version), integrity in sorted(new_npm.items())[:MAX_NEW_NPM]:
        try:
            for host, d in package_destinations(package_files(npm_tarball(name, version, integrity), "npm"), allow).items():
                dest(host, d, f"{name}@{version}")
        except Exception as ex:  # noqa: BLE001 - its destinations are unknown; the new package holds anyway
            dest(f"(couldn't read {name}@{version}: {ex})", {"kind": "error", "where": ""}, f"{name}@{version}")

    for (name, version), e in sorted(npm_upgrades.items()):
        try:
            upgrades.append(("npm", name, e["previous"], version, e["lockfiles"][0],
                             npm_tarball(name, e["previous"], e["old_integrity"]), npm_tarball(name, version, e["integrity"])))
        except Exception as ex:  # noqa: BLE001 - a package we can't check holds the release
            add("dep-diff", e["lockfiles"][0], f"{name} {e['previous']} → {version}", f"couldn't download to compare: {ex}")

    # Publishers and contents of every upgrade.
    histories, dep_listed, build_diffs = {}, [], []
    for eco, name, previous, version, lock, old_data, new_data in upgrades:
        what = f"{name} {previous} → {version}"
        try:
            if (eco, name) not in histories:
                histories[(eco, name)] = crate_publisher_history(name) if eco == "crates.io" else npm_publisher_history(name)
            for why in publisher_concerns(histories[(eco, name)], version, previous):
                add("dep-publisher", lock, what, why)
        except Exception as ex:  # noqa: BLE001
            add("dep-publisher", lock, what, f"couldn't check the publisher ({eco}): {ex}")
        try:
            found, changed_build = diff_scan(package_files(old_data, eco), package_files(new_data, eco), a.config)
        except Exception as ex:  # noqa: BLE001
            add("dep-diff", lock, what, f"couldn't diff: {ex}")
            continue
        for path, d in changed_build.items():
            build_diffs.append({"package": what, "path": path, "diff": d})
        for f in found:
            entry = {"package": what, "ecosystem": eco, **f}
            if f["rule"] in ("egress", "ip-literal") and f.get("holds", True):
                dest(f["detail"], {"kind": "IP" if f["rule"] == "ip-literal" else "host", "where": f"{f['path']}:{f['line']}"}, what)
            if f["rule"] in DEP_HOLD and f.get("holds", True) or f["path"].rsplit("/", 1)[-1] == "build.rs":
                add("dep-diff", lock, what, f"{f['rule']} in {f['path']}:{f['line']}: {f['detail']} | {f['text'][:120]}")
            else:
                dep_listed.append(entry)

    # Forks: every revision we haven't approved before (all of them for a baseline).
    base_fork_revs = set()
    if a.base:
        for lock in lockfiles(a.repo, a.base):
            if lock.endswith("Cargo.lock"):
                for p in packages(a.repo, a.base, lock):
                    m = GIT_SOURCE.match(p["source"] or "")
                    if m:
                        base_fork_revs.add((m.group(1).rstrip("/"), m.group(2)))
    fork_reports = []
    for (fork, rev), names in sorted(forks.items()):
        if (fork, rev) in base_fork_revs:
            continue
        upstream, branch = known_forks[fork]
        try:
            r = review_fork(fork, rev, upstream, branch, a.config, a.out)
        except Exception as e:  # noqa: BLE001
            r = {"fork": fork, "rev": rev, "upstream": upstream, "error": str(e)}
        r["crates"] = sorted(names)
        fork_reports.append(r)
        if "error" in r:
            add("fork", fork, rev[:12], f"couldn't review: {r['error']}")
        else:
            add("fork", fork, rev[:12], f"{len(r['commits'])} commits on top of {upstream} {branch}: {r['stat']}")
            for f in r["findings"]:
                add("fork", f"{fork}/{f['path']}:{f['line']}", f"{f['rule']}: {f['detail']}", f["text"])

    # A dependency that hard-codes a public IP address holds the release, with who holds the address.
    for host, d in sorted(dep_dests.items()):
        if d["kind"] == "IP":
            d["owner"] = vet.rdap_owner(host)
            add("dep-ip", d["where"].split(":", 1)[0], host, f"hard-coded IP address ({d['owner']}) in {d['where']}")

    # New packages by what they can do.
    new_by_cap = {}
    for c in crates.values():
        if not c["previous"]:
            f = c.get("facts") or {}
            cap = capability_of(caps, c["name"], f.get("categories", []), f.get("keywords", []))
            new_by_cap.setdefault(cap, []).append(f"{c['name']} {c['version']}")
    for name, version in sorted(new_npm):
        new_by_cap.setdefault(capability_of(caps, name), []).append(f"{name}@{version}")

    crate_list = sorted(crates.values(), key=lambda c: c["name"])
    (a.out / "supply.json").write_text(json.dumps({"findings": findings, "crates": crate_list, "forks": fork_reports,
                                                   "upgrades": [u[:4] for u in upgrades], "listed": dep_listed,
                                                   "build_diffs": build_diffs,
                                                   "destinations": {h: {**d, "packages": sorted(d["packages"])}
                                                                    for h, d in dep_dests.items()},
                                                   "capabilities": new_by_cap}, indent=1, default=list))

    ov = ["## Dependencies: destinations and capabilities", ""]
    if not a.base:
        ov.append("Baseline: dependencies aren't downloaded for a baseline.")
    else:
        ov += ["### Network destinations in dependencies", ""]
        if dep_dests:
            ov += [f"Hosts and IP addresses that new packages name in their code, or that upgrades add ({len(dep_dests)}). "
                   "A hard-coded IP address holds the release; hosts are listed (connections show in the runtime egress check "
                   "and the app binary comparison).", "",
                   "| | Destination | Packages | First seen |", "|---|---|---|---|"]
            for host, d in sorted(dep_dests.items(), key=lambda x: (x[1]["kind"] != "IP", x[0]))[:200]:
                pk = sorted(d["packages"])
                mark = "⚠️ IP" if d["kind"] == "IP" else ("error" if d["kind"] == "error" else "")
                owner = f" ({d['owner']})" if d.get("owner") else ""
                ov.append(f"| {mark} | `{host}`{owner.replace('|', '¦')} | {', '.join(pk[:4])}{f' (+{len(pk) - 4})' if len(pk) > 4 else ''} | "
                          f"`{d['where'].replace('|', '¦')[:120]}` |")
            if len(dep_dests) > 200:
                ov.append(f"| | … {len(dep_dests) - 200} more in supply.json | | |")
        else:
            ov.append("New and upgraded packages name no hosts outside the allowlist.")
        ov.append("")
        if new_by_cap:
            ov += ["### New dependencies by capability", "", "| Capability | Packages |", "|---|---|"]
            order = [c for c, _ in caps] + [None]
            for cap in sorted(new_by_cap, key=order.index):
                pk = sorted(new_by_cap[cap])
                ov.append(f"| {cap or 'Other'} | {len(pk)}: {', '.join(pk[:25])}{f', … (+{len(pk) - 25})' if len(pk) > 25 else ''} |")
            ov.append("")
    (a.out / "supply-overview.md").write_text("\n".join(ov) + "\n")

    md = ["## Supply chain", ""]
    md.append(f"{len(findings)} findings; {len(crate_list)} crates added or upgraded; {versions_changed} other version changes; "
              f"{len(fork_reports)} fork revision(s) to review." if a.base else
              f"Baseline: sources checked, {len(fork_reports)} fork revision(s) reviewed; crates aren't downloaded for a baseline.")
    md.append("")
    if findings:
        md += ["| Check | Where | What | Detail |", "|---|---|---|---|"]
        for f in findings[:300]:
            md.append(f"| {f['rule']} | `{f['path']}` | `{f['detail']}` | {f['text'][:160].replace('|', '¦').replace(chr(10), ' ')} |")
        if len(findings) > 300:
            md.append(f"| … {len(findings) - 300} more in supply.json | | | |")
        md.append("")
    for r in fork_reports:
        md += [f"### Fork `{r['fork']}` @ `{r['rev'][:12]}` ({', '.join(r['crates'])})", ""]
        if "error" in r:
            md += [f"Couldn't review: {r['error']}", ""]
            continue
        md += [f"Forks {r['upstream']} `{r['branch']}` at `{r['merge_base'][:12]}`; {r['stat']}. "
               f"The full diff is `{r['diff']}` in the vet-report artifact.", ""]
        md += [f"- {c}" for c in r["commits"][:50]] + [""]
    risky = [c for c in crate_list if c.get("facts") and (c["facts"]["build_script"] or c["facts"]["proc_macro"] or c["facts"]["binaries"])]
    if risky:
        md += ["### Added or upgraded crates with build-time code", "", "| Crate | From | Build script | Proc macro | Links | Prebuilt binaries |",
               "|---|---|---|---|---|---|"]
        for c in risky:
            f = c["facts"]
            md.append(f"| {c['name']} {c['version']} | {c['previous'] or 'new'} | {'yes' if f['build_script'] else ''} | "
                      f"{'yes' if f['proc_macro'] else ''} | {f['links'] or ''} | {len(f['binaries']) or ''} |")
        md.append("")
    if build_diffs:
        md += ["### Changed build scripts in upgrades", "",
               "Every rule holds on their added lines; nothing flagged them unless listed above.", ""]
        for b in build_diffs:
            lines = b["diff"].splitlines()
            md += [f"<details><summary>{b['package']}: <code>{b['path']}</code> ({len(lines)} diff lines)</summary>", "",
                   "```diff", *lines[:200], "```" + (f"\n… {len(lines) - 200} more lines in supply.json" if len(lines) > 200 else ""),
                   "", "</details>", ""]
    if upgrades:
        md += [f"### Upgraded dependencies: {len(upgrades)} diffed, publishers checked", ""]
        if dep_listed:
            md += ["Listed, not holding the build (new hosts, process, network and native use in their changes):", "",
                   "| Package | Rule | Where | Match |", "|---|---|---|---|"]
            for f in dep_listed[:150]:
                md.append(f"| {f['package']} | {f['rule']} | `{f['path']}:{f['line']}` | `{str(f['detail']).replace('|', '¦')[:80]}` |")
            if len(dep_listed) > 150:
                md.append(f"| … {len(dep_listed) - 150} more in supply.json | | | |")
            md.append("")
    (a.out / "supply.md").write_text("\n".join(md) + "\n")
    print(md[2])
    return 0


if __name__ == "__main__":
    sys.exit(main())
