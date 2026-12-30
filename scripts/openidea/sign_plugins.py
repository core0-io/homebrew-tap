#!/usr/bin/env python3
"""Signs the plugin packages with our key, in a job that runs nothing built from upstream, and puts
together the plugin store's index and manifest (plugin_store.py).

  sign_plugins.py --in <dir> --out <dir> --key <seed-file> --public <base64> --download-base <url>
                  --plan <json> --extras <json> --store <dir> --built-for <text> --run <url>
                  --publisher openidea=OpenIDEA [--publisher <id>=<name> ...]
  sign_plugins.py --selftest <dir>      (checks the BLAKE3 digests of signed packages against their index)

The build job packs each plugin it rebuilt and writes their index with a throwaway key, using
upstream's openidea-plugin tool (<in>; empty when every plugin was reused). This script then, for
each new package:
  - reads plugin.toml for the id and version: <publisher>.<name> for an allowed publisher (the
    publishers of extra-plugins.txt and marketplace-plugins.txt), in <id>-<version>.oiplugin;
  - recomputes the package digest from the package's own files (BLAKE3 over the sorted paths and
    contents, as ide-extension does), and requires the index to list exactly that digest;
  - signs "openidea-plugin/1\\n<id>\\n<version>\\n<digest>" with Ed25519 (openssl) and verifies it;
  - rewrites the package with our SIGNATURE.json.
  - matches it to the plugin of the plan it was built for (by id, or for a repository of
    extra-plugins.txt by its publisher), which must be one the plan rebuilt.
Each plugin the plan reuses comes from the store (<store>/plugins.json, the manifest the plan read,
and its package): the package must have the SHA-256 the plan and the manifest record, its digest
must be the manifest's index entry's, and its SIGNATURE.json must verify with our key.
The index's publishers are replaced by the allowed ones, all with our key. Every index entry must
match a package one for one, and must download from the store. <out> gets every package, the index
and the store's new manifest (plugins.json).

The digest is recomputed here, so the key never signs a digest the build job just asserts: only
the content of the package we publish. Only the standard library and openssl are used.
"""

import argparse
import base64
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import tomllib
import zipfile
from pathlib import Path

SIGNATURE_FILE, MANIFEST_FILE = "SIGNATURE.json", "plugin.toml"
# Added by `openidea-plugin pack` after the digest is taken; part of the digest only if the
# manifest references them, so both sets are tried.
EXTRAS = {"LICENSE", "LICENSE.md", "LICENSE.txt", "NOTICE", "NOTICE.md", "COPYING", "README.md"}
MAX_ENTRIES, MAX_TOTAL = 10_000, 512 << 20

# --- BLAKE3 (default hash mode, 32-byte output), after the reference implementation ---
IV = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
CHUNK_START, CHUNK_END, PARENT, ROOT = 1, 2, 4, 8
M32 = 0xFFFFFFFF


def _compress(cv, block, counter, block_len, flags):
    m = list(memoryview(block.ljust(64, b"\0")).cast("I"))
    s = cv[:8] + IV[:4] + [counter & M32, (counter >> 32) & M32, block_len, flags]
    for r in range(7):
        for a, b, c, d, x, y in ((0, 4, 8, 12, 0, 1), (1, 5, 9, 13, 2, 3), (2, 6, 10, 14, 4, 5), (3, 7, 11, 15, 6, 7),
                                 (0, 5, 10, 15, 8, 9), (1, 6, 11, 12, 10, 11), (2, 7, 8, 13, 12, 13), (3, 4, 9, 14, 14, 15)):
            sa, sb, sc, sd = s[a], s[b], s[c], s[d]
            sa = (sa + sb + m[x]) & M32; sd ^= sa; sd = ((sd >> 16) | (sd << 16)) & M32
            sc = (sc + sd) & M32; sb ^= sc; sb = ((sb >> 12) | (sb << 20)) & M32
            sa = (sa + sb + m[y]) & M32; sd ^= sa; sd = ((sd >> 8) | (sd << 24)) & M32
            sc = (sc + sd) & M32; sb ^= sc; sb = ((sb >> 7) | (sb << 25)) & M32
            s[a], s[b], s[c], s[d] = sa, sb, sc, sd
        if r < 6:
            m = [m[i] for i in PERM]
    return [s[i] ^ s[i + 8] for i in range(8)]


class Blake3:
    def __init__(self):
        self.stack, self.chunks, self.buf = [], 0, bytearray()

    def _chunk(self, data, counter):
        """(cv, last block, its length, flags) of one chunk, its last block not yet compressed."""
        cv, blocks = IV[:], [data[i:i + 64] for i in range(0, max(len(data), 1), 64)]
        for i, blk in enumerate(blocks[:-1]):
            cv = _compress(cv, blk, counter, 64, CHUNK_START if i == 0 else 0)
        return cv, blocks[-1], len(blocks[-1]), (CHUNK_START if len(blocks) == 1 else 0) | CHUNK_END

    def update(self, data):
        self.buf += data
        while len(self.buf) > 1024:  # keep the last chunk: it may be the root
            cv, blk, n, flags = self._chunk(bytes(self.buf[:1024]), self.chunks)
            cv = _compress(cv, blk, self.chunks, n, flags)
            del self.buf[:1024]
            self.chunks += 1
            total = self.chunks
            while total & 1 == 0:
                cv = _compress(IV, b"".join(x.to_bytes(4, "little") for x in self.stack.pop() + cv), 0, 64, PARENT)
                total >>= 1
            self.stack.append(cv)
        return self

    def hexdigest(self):
        cv, blk, n, flags = self._chunk(bytes(self.buf), self.chunks)
        out = (cv, blk, self.chunks, n, flags)
        for left in reversed(self.stack):
            right = _compress(*out)
            out = (IV, b"".join(x.to_bytes(4, "little") for x in left + right), 0, 64, PARENT)
        words = _compress(out[0], out[1], out[2], out[3], out[4] | ROOT)
        return b"".join(w.to_bytes(4, "little") for w in words).hex()


def digest(files):
    """ide-extension's package_hash: BLAKE3 over relative paths and contents, sorted the way Rust
    sorts PathBufs: component by component (`settings/x` before `settings-preview.json`)."""
    h = Blake3()
    for name in sorted(files, key=lambda n: n.split("/")):
        h.update(name.encode() + b"\0").update(files[name]).update(b"\0")
    return h.hexdigest()


def read_package(path):
    with zipfile.ZipFile(path) as z:
        infos = [i for i in z.infolist() if not i.is_dir()]
        if len(infos) > MAX_ENTRIES or sum(i.file_size for i in infos) > MAX_TOTAL:
            raise ValueError("package too large")
        files = {}
        for i in infos:
            parts = i.filename.split("/")
            if i.filename.startswith("/") or any(p in ("", ".", "..") for p in parts) or "\\" in i.filename:
                raise ValueError(f"unsafe path {i.filename!r}")
            if i.filename in files:
                raise ValueError(f"duplicate entry {i.filename!r}")
            files[i.filename] = z.read(i)
    return files


def manifest_of(files):
    m = tomllib.loads(files[MANIFEST_FILE].decode())
    return str(m["id"]), str(m["version"])


def candidates(files):
    body = {k: v for k, v in files.items() if k != SIGNATURE_FILE}
    yield digest(body)
    trimmed = {k: v for k, v in body.items() if k not in EXTRAS}
    if len(trimmed) != len(body):
        yield digest(trimmed)


def openssl(*args, data=None):
    return subprocess.run(["openssl", *args], input=data, capture_output=True, check=True).stdout


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def publisher_of(pid, version, name, allowed):
    m = re.fullmatch(r"([a-z0-9][a-z0-9-]*)\.[a-z0-9][a-z0-9.-]*", pid)
    if not m or not re.fullmatch(r"[0-9A-Za-z.+-]+", version):
        raise SystemExit(f"{name}: unexpected id or version {pid!r} {version!r}")
    if m.group(1) not in allowed:
        raise SystemExit(f"{name}: publisher {m.group(1)!r} is not allowed")
    if name != f"{pid}-{version}.oiplugin":
        raise SystemExit(f"{name}: should be named {pid}-{version}.oiplugin")
    return m.group(1)


def sign_all(a):
    seed = base64.b64decode(Path(a.key).read_text().strip())
    if len(seed) != 32:
        raise SystemExit("key: expected a 32-byte seed")
    work = Path(tempfile.mkdtemp())
    der = work / "key.der"
    der.touch(mode=0o600)
    der.write_bytes(bytes.fromhex("302e020100300506032b657004220420") + seed)
    try:
        pub = base64.b64encode(openssl("pkey", "-inform", "DER", "-in", str(der), "-pubout", "-outform", "DER")[-32:]).decode()
        if pub != a.public:
            raise SystemExit("the signing key does not match versions.json .openidea.plugin_key")
        pub_der = work / "pub.der"
        pub_der.write_bytes(openssl("pkey", "-inform", "DER", "-in", str(der), "-pubout", "-outform", "DER"))

        def verify(message, sig):
            (work / "msg").write_bytes(message)
            (work / "sig").write_bytes(sig)
            openssl("pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", str(pub_der), "-rawin",
                    "-in", str(work / "msg"), "-sigfile", str(work / "sig"))

        src, out, store = Path(a.input), Path(a.out), Path(a.store)
        out.mkdir(parents=True, exist_ok=True)
        plan = json.loads(Path(a.plan).read_text())["plugins"]
        extras = {(e.get("key") or e["repo"]): e for e in json.loads(Path(a.extras).read_text())}
        base = a.download_base.rstrip("/")
        built_index = json.loads((src / "plugins-index.json").read_text()) if (src / "plugins-index.json").is_file() else {"plugins": []}
        entries = {(e["id"], e["version"]): e for e in built_index["plugins"]}
        if len(entries) != len(built_index["plugins"]):
            raise SystemExit("index lists a plugin version twice")
        index_entries, manifest, used, seen = [], {}, set(), set()

        # Rebuilt plugins: sign what the build job packed.
        for path in sorted(src.glob("*.oiplugin")):
            files = read_package(path)
            pid, version = manifest_of(files)
            publisher = publisher_of(pid, version, path.name, a.publishers)
            entry = entries.get((pid, version))
            if entry is None:
                raise SystemExit(f"{path.name}: not in the index")
            if entry["digest"] not in set(candidates(files)):
                raise SystemExit(f"{path.name}: the index's digest is not the package's")
            if entry["download"] != f"{base}/{path.name}" or entry.get("publisher") != publisher:
                raise SystemExit(f"{path.name}: index entry points elsewhere ({entry['download']}, {entry.get('publisher')})")
            # The plugin of the plan it was built for: by id (registry plugins), else the one
            # repository of extra-plugins.txt with its publisher.
            keys = [k for k in plan if k == pid] or \
                   [k for k, e in extras.items() if k in plan and not e.get("id") and e["publisher"] == publisher]
            if len(keys) != 1 or plan[keys[0]]["reuse"]:
                raise SystemExit(f"{path.name}: no plugin of this run's plan was rebuilt as it")
            key = keys[0]
            if key in manifest:
                raise SystemExit(f"{path.name}: a second package for {key}")
            message = f"openidea-plugin/1\n{pid}\n{version}\n{entry['digest']}".encode()
            (work / "msg").write_bytes(message)
            sig = openssl("pkeyutl", "-sign", "-keyform", "DER", "-inkey", str(der), "-rawin", "-in", str(work / "msg"))
            verify(message, sig)
            signature = {"publisher": publisher, "key": pub, "signature": base64.b64encode(sig).decode()}
            with zipfile.ZipFile(out / path.name, "w", zipfile.ZIP_DEFLATED) as z:
                for name in sorted(files):
                    if name != SIGNATURE_FILE:
                        z.writestr(name, files[name])
                z.writestr(SIGNATURE_FILE, json.dumps(signature, indent=2))
            e = extras[key]
            manifest[key] = {"id": pid, "version": version, "file": path.name, "sha256": sha256_file(out / path.name),
                             "build_key": plan[key]["build_key"],
                             "source": {"repo": e["repo"], "commit": e["commit"], "subdir": e.get("subdir", "")},
                             "built_for": a.built_for, "run": a.run, "entry": entry}
            index_entries.append(entry)
            seen.add((pid, version))
            used.add(publisher)
            print(f"signed {pid} {version} as {publisher}")
        if seen != set(entries):
            raise SystemExit(f"index entries without a package: {sorted(set(entries) - seen)}")

        # Reused plugins: the store's packages, checked again.
        reused = [k for k, p in plan.items() if p["reuse"]]
        stored = {}
        if reused:
            stored = json.loads((store / "plugins.json").read_text())["plugins"]
        for key in reused:
            m = stored.get(key)
            if not m or m.get("build_key") != plan[key]["build_key"] or m.get("sha256") != plan[key]["sha256"]:
                raise SystemExit(f"{key}: the store's manifest doesn't record the package the plan reuses")
            path = store / m["file"]
            if sha256_file(path) != m["sha256"]:
                raise SystemExit(f"{m['file']}: not the package the store's manifest records")
            files = read_package(path)
            pid, version = manifest_of(files)
            publisher = publisher_of(pid, version, path.name, a.publishers)
            entry = m["entry"]
            if (pid, version) != (m["id"], m["version"]) or (entry["id"], entry["version"]) != (pid, version):
                raise SystemExit(f"{m['file']}: the manifest says {m['id']} {m['version']}")
            if (pid, version) in seen:
                raise SystemExit(f"{m['file']}: {pid} {version} was also rebuilt")
            if entry["digest"] not in set(candidates(files)):
                raise SystemExit(f"{m['file']}: the manifest's digest is not the package's")
            if entry["download"] != f"{base}/{path.name}" or entry.get("publisher") != publisher:
                raise SystemExit(f"{m['file']}: manifest entry points elsewhere ({entry['download']}, {entry.get('publisher')})")
            sig = json.loads(files[SIGNATURE_FILE])
            if sig.get("publisher") != publisher or sig.get("key") != pub:
                raise SystemExit(f"{m['file']}: not signed with our key as {publisher}")
            verify(f"openidea-plugin/1\n{pid}\n{version}\n{entry['digest']}".encode(), base64.b64decode(sig["signature"]))
            (out / path.name).write_bytes(path.read_bytes())
            manifest[key] = m
            index_entries.append(entry)
            seen.add((pid, version))
            used.add(publisher)
            print(f"reused {pid} {version} (built for {m['built_for']})")

        missing = sorted(set(plan) - set(manifest))
        for key in missing:
            print(f"::warning::{key}: no package (it didn't build); it is not in the store")
        if not index_entries:
            raise SystemExit("no plugins to publish")
        index = {
            "format": built_index.get("format", 1),
            "publishers": [{"id": p, "name": n, "keys": [{"key": pub, "revoked": False}]}
                           for p, n in a.publishers.items() if p in used],
            "plugins": sorted(index_entries, key=lambda e: e["id"]),
            "revoked": [],
        }
        (out / "plugins-index.json").write_text(json.dumps(index, indent=2, ensure_ascii=False) + "\n")
        (out / "plugins.json").write_text(json.dumps({"format": 1, "plugins": manifest}, indent=2, ensure_ascii=False) + "\n")
        print(f"{len(index_entries)} plugins ({len(reused)} reused); index lists {', '.join(sorted(used))}, all with key {pub}")
    finally:
        der.unlink(missing_ok=True)


def selftest(directory):
    d = Path(directory)
    index = {(e["id"], e["version"]): e["digest"] for e in json.loads((d / "plugins-index.json").read_text())["plugins"]}
    for path in sorted(d.glob("*.oiplugin")):
        files = read_package(path)
        ok = index[manifest_of(files)] in set(candidates(files))
        print(f"{'ok ' if ok else 'BAD'} {path.name}")
        if not ok:
            return 1
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest")
    ap.add_argument("--in", dest="input")
    ap.add_argument("--out")
    ap.add_argument("--key")
    ap.add_argument("--public")
    ap.add_argument("--download-base")
    ap.add_argument("--plan")
    ap.add_argument("--extras")
    ap.add_argument("--store")
    ap.add_argument("--built-for")
    ap.add_argument("--run")
    ap.add_argument("--publisher", action="append", default=[], help="<id>=<display name>, allowed to publish")
    a = ap.parse_args()
    a.publishers = dict(p.split("=", 1) for p in a.publisher)
    if a.selftest:
        return selftest(a.selftest)
    if not all((a.input, a.out, a.key, a.public, a.download_base, a.plan, a.extras, a.store, a.built_for, a.run, a.publishers)):
        ap.error("--in, --out, --key, --public, --download-base, --plan, --extras, --store, --built-for, --run and --publisher are required")
    sign_all(a)
    return 0


if __name__ == "__main__":
    sys.exit(main())
