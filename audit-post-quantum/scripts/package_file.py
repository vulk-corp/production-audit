#!/usr/bin/env python3
"""Fetch the exact published file of a package version, check its hash, and unpack it for reading.

Read-only towards the project: nothing is installed, imported or run. For the
question "what does this exact version do when my code sets no option?": the
default of a TLS option in a database driver, whether a scraping library
checks certificates, which TLS library a binary package carries.

A lockfile names a version and a hash. The public registry serves a file with
that hash, even when the lockfile points at a private mirror: same hash, same
file. This downloads it into a new folder, compares the hash you give with the
file, and unpacks it without executing anything.

Usage:
  package_file.py pypi asyncpg 0.31.0 --sha256 <hash from the lockfile>
  package_file.py pypi crawl4ai 0.6.3                 # no hash: it prints the registry's own
  package_file.py pypi cryptography 44.0.0 --file manylinux_2_28_x86_64
  package_file.py npm @supabase/auth-js 2.117.3 --integrity sha512-<base64 from the lockfile>
  package_file.py npm postgres 3.4.9 --only "src/*.js"

Then read the files with your usual tools. `strings FILE | grep '^OpenSSL'` on
a compiled library inside a wheel shows the TLS library it carries.

When a project has no lockfile, or one without hashes, there is nothing to
compare with: say so, since the build then takes whatever is newest that day.

Needs Python 3.8+. No dependency.
"""

import argparse
import base64
import fnmatch
import hashlib
import json
import os
import sys
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile

AGENT = "package-file/1.0 (read-only audit)"


def get(url, timeout, limit=None):
    request = urllib.request.Request(url, headers={"User-Agent": AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read() if limit is None else response.read(limit + 1)


def choose_pypi(name, version, wanted_hash, pattern, timeout):
    data = json.loads(get("https://pypi.org/pypi/%s/%s/json" % (urllib.parse.quote(name), urllib.parse.quote(version)),
                          timeout).decode())
    note = None
    files = data.get("urls") or []
    if not files:
        raise ValueError("the registry lists no file for %s %s" % (name, version))
    listing = ["%s  sha256 %s" % (f["filename"], f["digests"]["sha256"]) for f in files]
    chosen = None
    if wanted_hash:
        chosen = next((f for f in files if f["digests"]["sha256"] == wanted_hash.lower()), None)
        if not chosen:
            raise ValueError("no published file of %s %s has that sha256. Published files:\n  %s"
                             % (name, version, "\n  ".join(listing)))
    elif pattern:
        matching = [f for f in files if pattern in f["filename"]]
        if not matching:
            raise ValueError("no published file name contains %r. Published files:\n  %s" % (pattern, "\n  ".join(listing)))
        # Several architectures can match: take Linux on x86-64 when it is among them, and say what else matched.
        chosen = next((f for f in matching if "x86_64" in f["filename"] and "linux" in f["filename"]), matching[0])
        if len(matching) > 1:
            note = "%d published files match %r; took %s. Others: %s" % (
                len(matching), pattern, chosen["filename"],
                ", ".join(f["filename"] for f in matching if f is not chosen)[:400])
    else:  # a pure-Python wheel reads best, then the source archive, then whatever comes first
        chosen = (next((f for f in files if f["filename"].endswith("none-any.whl")), None)
                  or next((f for f in files if f.get("packagetype") == "sdist"), None) or files[0])
    return {"url": chosen["url"], "filename": chosen["filename"], "registry_sha256": chosen["digests"]["sha256"],
            "others": len(files) - 1, "size": chosen.get("size"), "note": note}


def choose_npm(name, version, timeout):
    data = json.loads(get("https://registry.npmjs.org/%s/%s" % (urllib.parse.quote(name, safe="@"),
                                                                urllib.parse.quote(version)), timeout).decode())
    dist = data.get("dist") or {}
    if not dist.get("tarball"):
        raise ValueError("the registry lists no file for %s %s" % (name, version))
    return {"url": dist["tarball"], "filename": dist["tarball"].rsplit("/", 1)[-1],
            "registry_integrity": dist.get("integrity"), "others": 0, "size": dist.get("unpackedSize")}


def safe(member_name):
    """True when an archive member would stay inside the folder it is unpacked into."""
    return not (os.path.isabs(member_name) or ".." in member_name.replace("\\", "/").split("/"))


def unpack(path, folder, only):
    """Unpack without executing anything. Returns (names written, names skipped)."""
    written, skipped = [], []

    def wanted(name):
        return not only or any(fnmatch.fnmatch(name, p) or fnmatch.fnmatch(name.split("/", 1)[-1], p) for p in only)

    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist():
                if info.is_dir() or not wanted(info.filename):
                    continue
                if not safe(info.filename):
                    skipped.append(info.filename)
                    continue
                archive.extract(info, folder)
                written.append(info.filename)
    else:
        with tarfile.open(path) as archive:
            for member in archive:
                if not member.isfile() or not wanted(member.name):
                    if member.issym() or member.islnk():
                        skipped.append(member.name)
                    continue
                if not safe(member.name):
                    skipped.append(member.name)
                    continue
                target = os.path.join(folder, member.name)
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with archive.extractfile(member) as source, open(target, "wb") as out:
                    out.write(source.read())
                written.append(member.name)
    return written, skipped


def main():
    parser = argparse.ArgumentParser(description="Fetch a published package file, check its hash, unpack it (nothing is run).")
    parser.add_argument("registry", choices=["pypi", "npm"])
    parser.add_argument("name")
    parser.add_argument("version")
    parser.add_argument("--sha256", help="hash the lockfile gives for this file (PyPI: hex)")
    parser.add_argument("--integrity", help="integrity string the lockfile gives (npm: sha512-<base64>)")
    parser.add_argument("--file", metavar="TEXT", help="PyPI: pick the published file whose name contains this")
    parser.add_argument("--only", action="append", default=[], metavar="GLOB",
                        help="unpack only the members matching this pattern (the whole file is still downloaded); "
                             "repeatable")
    parser.add_argument("--out", metavar="DIR", help="folder to use (default: a new temporary folder)")
    parser.add_argument("--max-mb", type=int, default=150, help="refuse to download a larger file")
    parser.add_argument("--timeout", type=int, default=60, help="seconds per request")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args()

    result = {"registry": args.registry, "name": args.name, "version": args.version}
    try:
        chosen = (choose_pypi(args.name, args.version, args.sha256, args.file, args.timeout) if args.registry == "pypi"
                  else choose_npm(args.name, args.version, args.timeout))
        result.update(chosen)
        limit = args.max_mb * 1024 * 1024
        data = get(chosen["url"], args.timeout, limit)
        if len(data) > limit:
            raise ValueError("the file is larger than %d MB: raise --max-mb to fetch it" % args.max_mb)
    except (urllib.error.URLError, OSError, ValueError) as error:
        result["error"] = str(error)
        print(json.dumps(result, indent=2) if args.json else "could not fetch %s %s: %s" % (args.name, args.version, error))
        return 1

    folder = args.out or tempfile.mkdtemp(prefix="package-file-")
    os.makedirs(folder, exist_ok=True)
    archive_path = os.path.join(folder, chosen["filename"])
    with open(archive_path, "wb") as handle:
        handle.write(data)
    sha256 = hashlib.sha256(data).hexdigest()
    integrity = "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()
    result.update({"saved": archive_path, "sha256": sha256, "integrity": integrity})

    given = args.sha256.lower() if args.sha256 else args.integrity
    if given:
        result["matches_given_hash"] = given in (sha256, integrity)
    registry_hash = chosen.get("registry_sha256") or chosen.get("registry_integrity")
    result["matches_registry_hash"] = registry_hash in (sha256, integrity) if registry_hash else None

    unpack_dir = os.path.join(folder, "unpacked")
    try:
        written, skipped = unpack(archive_path, unpack_dir, args.only)
    except (tarfile.TarError, zipfile.BadZipFile, OSError) as error:
        written, skipped = [], []
        result["unpack_error"] = str(error)
    result.update({"unpacked_to": unpack_dir, "files": len(written), "skipped": skipped[:20]})

    if args.json:
        print(json.dumps(result, indent=2))
        return 0
    print("== %s %s (%s)" % (args.name, args.version, args.registry))
    print("   file: %s%s" % (chosen["filename"], ", one of %d published for this version (--file picks another)"
                             % (chosen["others"] + 1) if chosen["others"] else ""))
    if chosen.get("note"):
        print("   note: %s" % chosen["note"])
    print("   sha256: %s" % sha256)
    print("   integrity: %s" % integrity)
    if given:
        print("   hash you gave: %s" % ("MATCHES: this is the file the lockfile names" if result["matches_given_hash"]
                                        else "DOES NOT MATCH this file. Do not read it as the locked one"))
    else:
        print("   no hash given: compared with the registry's own record only (%s)"
              % ("matches" if result["matches_registry_hash"] else "DOES NOT MATCH"))
    if result.get("unpack_error"):
        print("   could not unpack: %s" % result["unpack_error"])
    else:
        print("   unpacked %d files to: %s" % (len(written), unpack_dir))
        for name in sorted(written)[:25]:
            print("     %s" % name)
        if len(written) > 25:
            print("     ... and %d more" % (len(written) - 25))
    if skipped:
        print("   skipped %d links or unsafe paths" % len(skipped))
    print("   note: read these files, do not import or run them.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
