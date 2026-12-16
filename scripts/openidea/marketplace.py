#!/usr/bin/env python3
"""Resolves the community plugins we build (marketplace-plugins.txt) to source commits.

  marketplace.py --list <marketplace-plugins.txt> --versions <versions.json> [--registry <url>]

For each plugin id: the newest version upstream's registry lists, the release tag in the author's
repository it was built from (the tag in the package's GitHub release URL, else a tag named after
the version), that tag's commit, and the folder in the repository whose plugin.toml has that id.
Prints a JSON list in extra-plugins.sh's format (key, id, repo, ref, commit, vetted, publisher,
name, dir, subdir). A plugin that can't be resolved is left out with a warning on stderr.

Reads repositories as data only (git ls-remote, a blob-less clone and git show); runs nothing.
"""

import argparse
import json
import re
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

REGISTRY = "https://github.com/l0ng-ai/openidea-plugins"
GITHUB = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$")
RELEASE_TAG = re.compile(r"^https://github\.com/[^/]+/[^/]+/releases/download/([^/]+)/")


def git(*args, cwd=None, check=True):
    return subprocess.run(["git", "-c", "advice.detachedHead=false", *args], cwd=cwd, check=check,
                          capture_output=True, text=True, timeout=300).stdout


def warn(msg):
    print(f"::warning::{msg}", file=sys.stderr)


def version_key(v):
    return [int(x) if x.isdigit() else -1 for x in re.split(r"[.+-]", v)]


def tags(repo_url):
    """{tag: commit}, annotated tags peeled to their commit."""
    out = {}
    for line in git("ls-remote", "--tags", repo_url).splitlines():
        sha, ref = line.split("\t")
        name = ref.removeprefix("refs/tags/")
        if name.endswith("^{}"):
            out[name[:-3]] = sha
        else:
            out.setdefault(name, sha)
    return out


def find_tag(all_tags, pid, version, package):
    m = RELEASE_TAG.match(package or "")
    if m and m.group(1) in all_tags:
        return m.group(1)
    short = pid.split(".", 1)[1] if "." in pid else pid
    last = pid.rsplit(".", 1)[-1]
    for t in (f"v{version}", version, f"{short}-v{version}", f"{short}-{version}", f"{pid}-v{version}", f"{pid}-{version}",
              f"{last}-v{version}", f"{last}-{version}", f"{short}/v{version}", f"{short}@{version}", f"{short}@v{version}"):
        if t in all_tags:
            return t
    return None


def plugin_dir(repo_url, tag, pid):
    """The folder (relative, "" for the root) whose plugin.toml declares `pid`, at `tag`."""
    with tempfile.TemporaryDirectory() as tmp:
        git("clone", "-q", "--filter=blob:none", "--no-checkout", "--depth", "1", "--branch", tag, repo_url, tmp)
        for path in git("ls-tree", "-r", "--name-only", "HEAD", cwd=tmp).splitlines():
            if path.rsplit("/", 1)[-1] != "plugin.toml" or re.search(r"(^|/)(tests?|fixtures|examples|node_modules)/", path):
                continue
            text = git("show", f"HEAD:{path}", cwd=tmp)
            if re.search(rf'^id\s*=\s*"{re.escape(pid)}"', text, re.M):
                return path.rsplit("/", 1)[0] if "/" in path else ""
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--list", required=True, type=Path)
    ap.add_argument("--versions", required=True, type=Path)
    ap.add_argument("--registry", default=REGISTRY)
    a = ap.parse_args()
    ids = [l.split("#", 1)[0].strip() for l in a.list.read_text().splitlines()]
    ids = [i for i in ids if i]
    vetted = (json.loads(a.versions.read_text()).get("openidea", {}).get("extra_plugins") or {})
    out = []
    with tempfile.TemporaryDirectory() as reg:
        git("clone", "-q", "--depth", "1", a.registry, reg)
        reg = Path(reg)
        print(f"registry {a.registry} @ {git('rev-parse', 'HEAD', cwd=reg).strip()[:12]}", file=sys.stderr)
        for pid in ids:
            entry = reg / "plugins" / f"{pid}.toml"
            if not entry.is_file():
                warn(f"{pid}: not in the registry (delisted?); left out")
                continue
            try:
                t = tomllib.loads(entry.read_text())
                repo_url = t.get("repository", "")
                m = GITHUB.match(repo_url)
                if not m:
                    warn(f"{pid}: repository {repo_url} is not on GitHub; left out")
                    continue
                versions = sorted(t.get("versions", []), key=lambda v: version_key(v.get("version", "")))
                if not versions:
                    warn(f"{pid}: the registry lists no versions; left out")
                    continue
                newest = versions[-1]
                version = newest["version"]
                all_tags = tags(repo_url)
                tag = find_tag(all_tags, pid, version, newest.get("package"))
                if not tag:
                    warn(f"{pid} {version}: no release tag for it in {repo_url}; left out")
                    continue
                sub = plugin_dir(repo_url, tag, pid)
                if sub is None:
                    warn(f"{pid} {version}: no plugin.toml with that id at {tag} in {repo_url}; left out")
                    continue
                publisher = pid.split(".", 1)[0]
                pub = reg / "publishers" / f"{publisher}.toml"
                name = tomllib.loads(pub.read_text()).get("name", publisher) if pub.is_file() else publisher
                out.append({"key": pid, "id": pid, "repo": m.group(1), "ref": tag, "commit": all_tags[tag], "version": version,
                            "vetted": (vetted.get(pid) or {}).get("vetted", ""), "publisher": publisher,
                            "name": name, "dir": pid, "subdir": sub})
                print(f"{pid} {version}: {m.group(1)} {tag} ({all_tags[tag][:12]}){' ' + sub if sub else ''}", file=sys.stderr)
            except Exception as e:  # noqa: BLE001 - one plugin's problem doesn't stop the others
                warn(f"{pid}: couldn't resolve ({e}); left out")
    json.dump(out, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
