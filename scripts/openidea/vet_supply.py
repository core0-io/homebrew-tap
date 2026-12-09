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
  - Cooldown: an added or upgraded crate or npm package published less than COOLDOWN_DAYS before
    the vet holds the release. Most malicious versions are found and pulled within days.
  - Crate build code: every added or upgraded crate is downloaded from static.crates.io and
    checked against Cargo.lock's checksum. Build scripts, proc macros, native links and prebuilt
    binaries are recorded. A crate that gains a build script or becomes a proc macro in an
    upgrade holds the release: that code runs on our runners during the build.

The crates are read as data from memory and never unpacked or run. Writes <out>/supply.json
({"findings": [...], "crates": [...], "forks": [...]}), <out>/supply.md, and per-fork diffs and
vet output under <out>/forks/.
"""

import argparse
import fnmatch
import hashlib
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
from datetime import datetime, timedelta, timezone
from pathlib import Path

LOCKFILES = ["Cargo.lock", "pnpm-lock.yaml", "plugins/official/*/Cargo.lock",
             "plugins/official/*/web-src/pnpm-lock.yaml", "sdk/*/*/Cargo.lock", "sdk/*/Cargo.lock"]
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
EXEC_MAGIC = (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\x7fELF", b"MZ", b"\x00asm", b"!<arch>\n")
VET = Path(__file__).with_name("vet.py")
COOLDOWN_DAYS = 7
USER_AGENT = "homebrew-tap-vet (https://github.com/core0-io/homebrew-tap)"


def get_json(url):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def published(ecosystem, name, version):
    """When the registry first published this version (aware datetime)."""
    if ecosystem == "crates.io":
        t = get_json(f"https://crates.io/api/v1/crates/{urllib.parse.quote(name, safe='')}/{urllib.parse.quote(version, safe='')}")["version"]["created_at"]
    else:
        t = get_json(f"https://registry.npmjs.org/{urllib.parse.quote(name, safe='@')}")["time"][version]
    return datetime.fromisoformat(t.replace("Z", "+00:00"))


def git(repo, *args, check=True):
    r = subprocess.run(["git", "-C", repo, "-c", "core.quotepath=off", *args], capture_output=True)
    if check and r.returncode:
        raise RuntimeError(f"git {' '.join(args[:2])}: {r.stderr.decode(errors='replace').strip()}")
    return r.stdout.decode("utf-8", "replace") if r.returncode == 0 else None


def lockfiles(repo, rev):
    names = git(repo, "ls-tree", "-r", "--name-only", rev).splitlines()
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
        for path, m in members.items():
            head = tar.extractfile(m).read(8)
            if head.startswith(EXEC_MAGIC):
                facts["binaries"].append(path[len(prefix):])
    return facts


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
    a = ap.parse_args()
    sdk_git = (a.sdk_git or "").rstrip("/").removesuffix(".git")
    a.out.mkdir(parents=True, exist_ok=True)
    known_forks = load_forks(a.config / "git-deps.txt")

    findings, crates, forks, versions_changed = [], {}, {}, 0
    npm_changed = {}  # (name, version) -> lockfiles

    def add(rule, path, detail, text=""):
        findings.append({"rule": rule, "path": path, "line": 0, "detail": detail, "text": text})

    for lock in lockfiles(a.repo, a.head):
        head = packages(a.repo, a.head, lock)
        base = packages(a.repo, a.base, lock) if a.base else None
        before_names = {p["name"] for p in base} if base is not None else None
        before = {(p["name"], p.get("source")): p for p in base} if base is not None else {}
        before_versions = {}
        for p in base or []:
            before_versions.setdefault((p["name"], p.get("source")), set()).add(p["version"])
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
            old = before_versions.get((name, p.get("source")), set())
            if version in old:
                continue
            if lock.endswith("Cargo.lock") and p["source"] == CRATES_IO:
                prev = max(old, key=lambda v: [int(x) if x.isdigit() else 0 for x in re.split(r"[.+-]", v)], default=None)
                crates[(name, version)] = {"name": name, "version": version, "previous": prev, "checksum": p["checksum"],
                                           "lockfiles": crates.get((name, version), {}).get("lockfiles", []) + [lock]}
            else:
                versions_changed += 1
                if lock.endswith("pnpm-lock.yaml") and (p["resolution"] or "").startswith("{integrity:"):
                    npm_changed.setdefault((name, version), []).append(lock)

    # Download each added or upgraded crate, and its previous version, to compare build code.
    base_checksums = {}
    if a.base:
        for lock in lockfiles(a.repo, a.base):
            if lock.endswith("Cargo.lock"):
                for p in packages(a.repo, a.base, lock):
                    if p["source"] == CRATES_IO:
                        base_checksums[(p["name"], p["version"])] = p["checksum"]
    for c in crates.values():
        try:
            c["facts"] = crate_facts(fetch_crate(c["name"], c["version"], c["checksum"]), c["name"], c["version"])
            if c["previous"]:
                prev = crate_facts(fetch_crate(c["name"], c["previous"], base_checksums[(c["name"], c["previous"])]),
                                   c["name"], c["previous"])
                for k, what in (("build_script", "gains a build script"), ("proc_macro", "becomes a proc macro")):
                    if c["facts"][k] and not prev[k]:
                        add("dep-build", c["lockfiles"][0], f"{c['name']} {c['previous']} → {c['version']}", what)
                new_bins = sorted(set(c["facts"]["binaries"]) - set(prev["binaries"]))
                if new_bins:
                    add("dep-build", c["lockfiles"][0], f"{c['name']} {c['previous']} → {c['version']}",
                        f"new prebuilt binaries: {', '.join(new_bins[:5])}")
            elif c["facts"]["build_script"] or c["facts"]["proc_macro"] or c["facts"]["binaries"]:
                add("dep-build", c["lockfiles"][0], f"{c['name']} {c['version']}", "new crate with build-time code or prebuilt binaries")
        except Exception as e:  # noqa: BLE001 - a crate we can't check holds the release
            c["error"] = str(e)
            add("dep-build", c["lockfiles"][0], f"{c['name']} {c['version']}", f"couldn't check: {e}")

    # Cooldown: fresh releases wait until the registries and researchers have had a look.
    now = datetime.now(timezone.utc)
    fresh = []
    for eco, items in (("crates.io", [((c["name"], c["version"]), c["lockfiles"]) for c in crates.values()]),
                       ("npm", list(npm_changed.items()))):
        for (name, version), locks in items:
            try:
                when = published(eco, name, version)
            except Exception as e:  # noqa: BLE001 - an age we can't check holds the release
                add("dep-fresh", locks[0], f"{name} {version}", f"couldn't check when it was published ({eco}): {e}")
                continue
            age = now - when
            if age < timedelta(days=COOLDOWN_DAYS):
                fresh.append((eco, name, version, when))
                add("dep-fresh", locks[0], f"{name} {version}",
                    f"published on {eco} {when:%Y-%m-%d %H:%M} UTC, {age.days}d {age.seconds // 3600}h ago (cooldown {COOLDOWN_DAYS} days)")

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

    crate_list = sorted(crates.values(), key=lambda c: c["name"])
    (a.out / "supply.json").write_text(json.dumps({"findings": findings, "crates": crate_list, "forks": fork_reports}, indent=1))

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
    (a.out / "supply.md").write_text("\n".join(md) + "\n")
    print(md[2])
    return 0


if __name__ == "__main__":
    sys.exit(main())
