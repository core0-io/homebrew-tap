#!/usr/bin/env python3
"""The plugin store: one release of this repository (tag openidea-plugins) that holds the newest
signed package of each plugin we build, the index the app reads (plugins-index.json), and the
store's own manifest (plugins.json). A plugin is rebuilt only when something that goes into its
package changed; otherwise the stored package is reused.

  plugin_store.py plan --extras <json> --upstream <dir> --locks <dir> --store <plugins.json or ''>
                       --recipe <file> --rust <v> --node <v> --pnpm <v> [--force]
      prints the plan: {"store_sha256": ..., "plugins": {<key>: {"build_key", "reuse", "sha256"}}}
      for each plugin extra-plugins.sh fetched into <upstream>/plugins/extra/
  plugin_store.py uploads --dist <dir> --store <plugins.json or ''> --plan <json>
      lists the files of <dist> the store doesn't have yet (new or changed packages, the index,
      the manifest, SHA256SUMS), and fails if the store changed since the plan in a way that
      publishing would undo
  plugin_store.py stale --dist <dir> --assets <file>
      lists the store's packages (<file>: its asset names) that the new manifest no longer has
  plugin_store.py notes --dist <dir>
      the store release's notes: each plugin, its version, source and the build it came from

A plugin's build key is the hash of everything its package is made from:
  - its source: repository, commit and folder; its signing publisher; the vet's fixes to its
    lockfiles (plugin-locks/<dir>.patch); our recipe (extra-plugins.sh);
  - with code (Cargo.toml, or a web page in web-src/): upstream's plugin SDK and WIT (git trees),
    upstream's plugins/build.sh, the plugin API version, and the Rust, Node and pnpm versions;
  - without code (themes, icons, snippets): the major plugin API version only, since nothing of
    upstream goes into the package and the app judges compatibility from its manifest.
The store's manifest records each package's key, SHA-256 and index entry. The plan only trusts a
manifest whose build provenance was verified (plugin-store.sh); sign_plugins.py checks every
reused package again (SHA-256, digest, our signature) before it goes into the index.

Reads repositories and files as data only; runs nothing. Standard library only.
"""

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

FORMAT = 1
STATIC = {"SHA256SUMS", "plugins-index.json", "plugins.json"}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def git_object(upstream, spec):
    r = subprocess.run(["git", "-C", str(upstream), "rev-parse", f"HEAD:{spec}"], capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else "absent"


def api_version(upstream):
    for rel in ("sdk/rust/openidea-plugin/src/lib.rs", "crates/ide-plugin/src/runtime.rs"):
        p = Path(upstream) / rel
        if p.is_file():
            m = re.search(r'pub const API_VERSION: &str = "([^"]+)";', p.read_text())
            if m:
                return m.group(1)
    # Unknown: never matches a stored key, so everything is rebuilt.
    return "unknown " + git_object(upstream, "")


def load_store(path):
    if not path:
        return None, {}
    data = Path(path).read_bytes()
    manifest = json.loads(data)
    if manifest.get("format") != FORMAT or not isinstance(manifest.get("plugins"), dict):
        raise SystemExit(f"{path}: not a plugin store manifest of format {FORMAT}")
    return hashlib.sha256(data).hexdigest(), manifest["plugins"]


def plan(a):
    upstream = Path(a.upstream).resolve()
    store_sha, stored = load_store(a.store)
    api = api_version(upstream)
    common = {
        "format": FORMAT,
        "recipe": sha256_file(a.recipe),
    }
    code_inputs = {
        "api": api,
        "sdk": git_object(upstream, "sdk"),
        "wit": git_object(upstream, "wit"),
        "build.sh": git_object(upstream, "plugins/build.sh"),
        "rust": a.rust,
        "node": a.node,
        "pnpm": a.pnpm,
    }
    out = {}
    for e in json.loads(Path(a.extras).read_text()):
        key = e.get("key") or e["repo"]
        d = upstream / "plugins" / "extra" / e["dir"]
        if not d.is_dir():
            continue  # extra-plugins.sh fetch left it out (with a warning)
        plugin = d / e["subdir"] if e.get("subdir") else d
        code = (plugin / "Cargo.toml").is_file() or (plugin / "web-src" / "package.json").is_file()
        lock = Path(a.locks) / f"{e['dir']}.patch" if a.locks else None
        parts = dict(common)
        parts.update({
            "source": [e["repo"], e["commit"], e.get("subdir", "")],
            "publisher": e["publisher"],
            "locks": sha256_file(lock) if lock and lock.is_file() and lock.stat().st_size else "none",
        })
        parts.update(code_inputs if code else {"api": api.split(".")[0]})
        build_key = hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()
        s = stored.get(key)
        reuse = bool(not a.force and s and s.get("build_key") == build_key)
        out[key] = {"build_key": build_key, "reuse": reuse, "sha256": s["sha256"] if reuse else "", "dir": e["dir"]}
        print(f"{key}: {'unchanged since ' + s.get('built_for', '?') + ', reused' if reuse else 'rebuilding'}"
              f"{'' if reuse or not s else ' (changed: ' + ('forced' if a.force else 'build key') + ')'}", file=sys.stderr)
    print(json.dumps({"store_sha256": store_sha or "", "plugins": out}, separators=(",", ":")))


def uploads(a):
    dist = Path(a.dist)
    the_plan = json.loads(Path(a.plan).read_text())
    store_sha, stored = load_store(a.store)
    new_manifest = json.loads((dist / "plugins.json").read_text())["plugins"]
    if store_sha != (the_plan["store_sha256"] or None):
        # Another run published since this one planned. Publishing is fine as long as it only
        # replaces what that run left as this run expects: the plugins this run reused must be
        # the same packages, and no plugin that run added may disappear.
        for key, p in the_plan["plugins"].items():
            if p["reuse"] and stored.get(key, {}).get("sha256") != p["sha256"]:
                raise SystemExit(f"the store's {key} changed since this run planned; rerun to rebuild on top of it")
        dropped = sorted(set(stored) - set(new_manifest))
        if dropped:
            raise SystemExit(f"the store gained {dropped} since this run planned; rerun to keep them")
    have = {m["file"]: m["sha256"] for m in stored.values()}
    for path in sorted(dist.iterdir()):
        if path.name in STATIC or have.get(path.name) != sha256_file(path):
            print(path.name)


def stale(a):
    keep = {m["file"] for m in json.loads((Path(a.dist) / "plugins.json").read_text())["plugins"].values()}
    for name in Path(a.assets).read_text().split():
        if name.endswith(".oiplugin") and name not in keep:
            print(name)


def notes(a):
    manifest = json.loads((Path(a.dist) / "plugins.json").read_text())["plugins"]
    print("Signed plugin packages for OpenIDEA builds from this repository: the newest version of each")
    print("plugin we follow, built from its author's source at the commit vetted and signed with our key.")
    print("The app reads `plugins-index.json`. A package is rebuilt only when its source, the vet's")
    print("dependency fixes, our recipe or (for plugins with code) upstream's plugin SDK or toolchain change.")
    print()
    print("| Plugin | Version | Source | Built for | Build run |")
    print("|---|---|---|---|---|")
    for key in sorted(manifest, key=lambda k: manifest[k]["id"]):
        m = manifest[key]
        src = m["source"]
        print(f"| `{m['id']}` | {m['version']} | [`{src['repo']}`](https://github.com/{src['repo']}/tree/{src['commit']}) "
              f"`{src['commit'][:12]}` | {m['built_for']} | [run]({m['run']}) |")
    print()
    print("Verify a package: `gh attestation verify <file> --repo <this repository>`.")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan")
    for opt in ("--extras", "--upstream", "--recipe", "--rust", "--node", "--pnpm"):
        p.add_argument(opt, required=True)
    p.add_argument("--locks", default="")
    p.add_argument("--store", default="")
    p.add_argument("--force", action="store_true")
    u = sub.add_parser("uploads")
    u.add_argument("--dist", required=True)
    u.add_argument("--store", default="")
    u.add_argument("--plan", required=True)
    s = sub.add_parser("stale")
    s.add_argument("--dist", required=True)
    s.add_argument("--assets", required=True)
    n = sub.add_parser("notes")
    n.add_argument("--dist", required=True)
    a = ap.parse_args()
    {"plan": plan, "uploads": uploads, "stale": stale, "notes": notes}[a.cmd](a)


if __name__ == "__main__":
    main()
