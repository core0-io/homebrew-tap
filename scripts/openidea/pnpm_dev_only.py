#!/usr/bin/env python3
"""Packages in a pnpm v9 lockfile that only devDependencies bring in.

  pnpm_dev_only.py <pnpm-lock.yaml>...

Prints a JSON object: {lockfile: ["name@version", ...]} for every package no importer's
`dependencies` or `optionalDependencies` reach (through the snapshots' own dependencies and
optional dependencies). Those are test, lint and build tools: the app's front end is bundled
from what `dependencies` reach, so an advisory in a dev-only package isn't in what we ship.
Reads the lockfile as text (no YAML library: the layout pnpm writes is fixed).
"""

import json
import re
import sys

KEY = re.compile(r"^( *)(?:'([^']+)'|([^:\s][^:]*?)):(?: (.*))?$")


def unquote(v):
    v = (v or "").strip()
    return v[1:-1] if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"" else v


def base(ref):
    """`name@1.2.3(peer@4)` -> `name@1.2.3`."""
    return ref.split("(", 1)[0]


def parse(text):
    importers, snapshots, packages = {}, {}, set()
    section = importer = group = name = snap = None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = KEY.match(line)
        if not m:
            continue
        indent, key, value = len(m.group(1)), m.group(2) or m.group(3), unquote(m.group(4))
        if indent == 0:
            section = key
            continue
        if section == "importers":
            if indent == 2:
                importer = importers.setdefault(key, {})
            elif indent == 4:
                group = importer.setdefault(key, {})
            elif indent == 6:
                name = key
            elif indent == 8 and key == "version" and name is not None:
                group[name] = value
        elif section == "packages" and indent == 2:
            packages.add(base(key))
        elif section == "snapshots":
            if indent == 2:
                snap = snapshots.setdefault(key, {"deps": []})
                group = None
            elif indent == 4:
                group = key
            elif indent == 6 and group in ("dependencies", "optionalDependencies"):
                snap["deps"].append(f"{key}@{value}")
    return importers, snapshots, packages


def dev_only(text):
    importers, snapshots, packages = parse(text)
    todo = [f"{n}@{v}" for imp in importers.values() for g in ("dependencies", "optionalDependencies")
            for n, v in imp.get(g, {}).items() if not v.startswith(("link:", "file:", "workspace:"))]
    seen = set()
    while todo:
        ref = todo.pop()
        if ref in seen:
            continue
        seen.add(ref)
        todo += snapshots.get(ref, {"deps": []})["deps"]
    shipped = {base(r) for r in seen}
    return sorted(packages - shipped)


def main():
    out = {}
    for path in sys.argv[1:]:
        with open(path, encoding="utf-8") as f:
            out[path] = dev_only(f.read())
    json.dump(out, sys.stdout, indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
