#!/usr/bin/env python3
"""Say what a container image tag points to today, without pulling the image.

Read-only. It asks the registry for the tag's manifest and its small config
record, as `docker pull` does before downloading anything, and prints what
they state: when the image was built, the version variables set inside it, and
the first build steps, which name the base distribution and its release.

Why it matters for a cryptography audit: each process negotiates with the TLS
library inside its image, so the base release decides what a service can
offer. A tag such as `python:3.12-slim` or `node:20` moves from one
distribution release to the next on a day nobody announces, and an old tag
that is never rebuilt keeps the library it was built with. Read the tag
instead of assuming.

Usage:
  image_tag.py python:3.12-slim-bookworm nginx:1.18 node:20-alpine
  image_tag.py ghcr.io/owner/image:tag
  image_tag.py python:3.12-slim --platform linux/arm64
  image_tag.py python:3.12-slim --json

It does not read the image's files. It then looks up which OpenSSL goes with
what it found: the version packaged in the Debian or Alpine release the image
is built on, and the one bundled with the Node.js version it declares. That is
derived, and it is today's package: an image built earlier carries an older
build of the same series. A measurement inside the image beats it, where
Docker is available and the owner agrees: `docker run --rm IMAGE openssl
version`. Use --no-lookup to skip these extra requests.

Works with Docker Hub and registries that follow the same token scheme (GitHub,
Quay, Google, Microsoft) for public images. Needs Python 3.8+. No dependency.
"""

import argparse
import io
import json
import re
import sys
import tarfile
import urllib.error
import urllib.parse
import urllib.request

ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])
AGENT = "image-tag/1.0 (read-only audit)"
VERSION_KEY = re.compile(r"VERSION|RELEASE|_SHA|CHANNEL", re.I)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


PLAIN = urllib.request.build_opener(NoRedirect)


def parse_reference(reference):
    """'python:3.12' -> (registry, repository, tag-or-digest)."""
    name, digest = (reference.split("@", 1) + [None])[:2]
    first, _, rest = name.partition("/")
    if rest and ("." in first or ":" in first or first == "localhost"):
        registry, path = first, rest
    else:
        registry, path = "registry-1.docker.io", name
    tag = "latest"
    if ":" in path.rsplit("/", 1)[-1]:
        path, tag = path.rsplit(":", 1)
    if registry in ("docker.io", "index.docker.io"):
        registry = "registry-1.docker.io"
    if registry == "registry-1.docker.io" and "/" not in path:
        path = "library/" + path
    return registry, path, digest or tag


def get(url, token, accept, timeout):
    """One GET. Returns (status, headers, body). Follows one redirect without the token (blob storage)."""
    headers = {"User-Agent": AGENT, "Accept": accept}
    if token:
        headers["Authorization"] = "Bearer " + token
    try:
        with PLAIN.open(urllib.request.Request(url, headers=headers), timeout=timeout) as response:
            return response.status, response.headers, response.read()
    except urllib.error.HTTPError as error:
        if error.code in (301, 302, 303, 307, 308) and error.headers.get("Location"):
            target = urllib.parse.urljoin(url, error.headers["Location"])
            request = urllib.request.Request(target, headers={"User-Agent": AGENT, "Accept": accept})
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return response.status, response.headers, response.read()
        return error.code, error.headers, error.read()


def token_for(challenge, timeout):
    """Anonymous token from a 'WWW-Authenticate: Bearer realm=...,service=...,scope=...' challenge."""
    fields = dict(re.findall(r'(\w+)="([^"]*)"', challenge or ""))
    if "realm" not in fields:
        return None
    query = urllib.parse.urlencode({k: fields[k] for k in ("service", "scope") if k in fields})
    request = urllib.request.Request(fields["realm"] + ("?" + query if query else ""), headers={"User-Agent": AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        data = json.loads(response.read().decode())
    return data.get("token") or data.get("access_token")


def describe(reference, platform, timeout):
    registry, repository, tag = parse_reference(reference)
    base = "https://%s/v2/%s" % (registry, repository)
    result = {"image": reference, "registry": registry, "repository": repository, "reference": tag, "notes": []}
    token = None

    def fetch(path, accept):
        nonlocal token
        status, headers, body = get(base + path, token, accept, timeout)
        if status == 401 and token is None:
            token = token_for(headers.get("WWW-Authenticate"), timeout)
            if token:
                status, headers, body = get(base + path, token, accept, timeout)
        return status, headers, body

    status, headers, body = fetch("/manifests/" + tag, ACCEPT)
    if status != 200:
        result["error"] = "the registry answered %s for this tag (private image, or no such tag)" % status
        return result
    result["tag_digest"] = headers.get("Docker-Content-Digest")
    manifest = json.loads(body.decode())

    if "manifests" in manifest:  # one tag, several platforms
        wanted_os, _, wanted_arch = platform.partition("/")
        entries = [m for m in manifest["manifests"]
                   if m.get("platform", {}).get("os") not in (None, "unknown")]
        result["platforms"] = sorted({"%s/%s" % (m["platform"]["os"], m["platform"]["architecture"]) for m in entries})
        chosen = next((m for m in entries if m["platform"]["os"] == wanted_os
                       and m["platform"]["architecture"] == wanted_arch.split("/")[0]), None)
        if not chosen:
            result["error"] = "no %s build under this tag (available: %s)" % (platform, ", ".join(result["platforms"]))
            return result
        result["platform"] = platform
        result["platform_digest"] = chosen["digest"]
        status, headers, body = fetch("/manifests/" + chosen["digest"], ACCEPT)
        if status != 200:
            result["error"] = "could not read the %s manifest (%s)" % (platform, status)
            return result
        manifest = json.loads(body.decode())

    config_digest = manifest.get("config", {}).get("digest")
    if not config_digest:
        result["error"] = "old manifest format without a config record: nothing to read without pulling"
        return result
    result["layers"] = len(manifest.get("layers", []))
    result["size_mb"] = round(sum(layer.get("size", 0) for layer in manifest.get("layers", [])) / 1e6, 1)
    status, headers, body = fetch("/blobs/" + config_digest, "*/*")
    if status != 200:
        result["error"] = "could not read the image's config record (%s)" % status
        return result
    config = json.loads(body.decode())
    result["built"] = config.get("created")
    inner = config.get("config", {})
    result["versions"] = [entry for entry in inner.get("Env") or [] if VERSION_KEY.search(entry.split("=", 1)[0])]
    result["labels"] = {k: v for k, v in (inner.get("Labels") or {}).items()
                        if any(word in k for word in ("version", "base", "revision", "created", "ref.name"))}
    steps = [h for h in config.get("history", []) if h.get("created_by")]
    result["first_steps"] = [{"when": h.get("created"), "step": " ".join(h["created_by"].split())[:200]}
                             for h in steps[:3]]
    result["last_step_when"] = steps[-1].get("created") if steps else None
    return result


def fetch_json(url, timeout):
    request = urllib.request.Request(url, headers={"User-Agent": AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode())


def tls_library(result, timeout):
    """Which OpenSSL goes with what the image declares. Each line is derived from a public index, read today."""
    lines = []
    versions = dict(entry.split("=", 1) for entry in result.get("versions", []) if "=" in entry)
    # The release is named in the first build steps, in a package suffix such as PKG_RELEASE=2~buster,
    # or only in the tag (python:3.9-slim-buster).
    steps = " ".join([step["step"] for step in result.get("first_steps", [])] + list(versions.values()))
    words = set(re.split(r"[^a-z0-9.]+", (steps + " " + result.get("image", "")).lower()))
    built = (result.get("built") or "")[:10]

    def series(version):
        parts = re.match(r"(\d+)\.(\d+)(?:\.(\d+))?", version or "")
        if not parts:
            return version
        return ".".join(parts.groups()[:2]) if int(parts.group(1)) >= 3 else ".".join(p for p in parts.groups() if p)

    def packaged(release, version, source):
        line = "%s: OpenSSL %s series (its package today is %s, %s)" % (release, series(version), version, source)
        if built:
            line += ". This image was built on %s and carries the build of that day" % built
        return line

    try:  # Debian: the first build step names the suite
        index = fetch_json("https://sources.debian.org/api/src/openssl/", timeout)
        suites = {}
        for entry in index.get("versions", []):  # newest first: keep the first hit per suite
            for suite in entry.get("suites", []):
                suites.setdefault(suite, entry["version"])
        for suite in sorted(suites, key=len, reverse=True):
            if len(suite) >= 4 and suite not in ("experimental", "unstable", "testing", "stable", "oldstable") \
                    and suite in words:
                lines.append(packaged("Debian %s" % suite, suites[suite], "sources.debian.org"))
                break
    except (urllib.error.URLError, OSError, ValueError, KeyError):
        pass

    alpine = re.search(r"alpine-minirootfs-(\d+\.\d+)", steps)
    if alpine:
        branch = "v" + alpine.group(1)
        try:
            url = "https://dl-cdn.alpinelinux.org/alpine/%s/main/x86_64/APKINDEX.tar.gz" % branch
            request = urllib.request.Request(url, headers={"User-Agent": AGENT})
            with urllib.request.urlopen(request, timeout=timeout) as response:
                archive = tarfile.open(fileobj=io.BytesIO(response.read()))
            text = archive.extractfile("APKINDEX").read().decode("utf-8", "replace")
            found = re.search(r"\nP:openssl\nV:([^\n]+)", text)
            if found:
                lines.append(packaged("Alpine %s" % alpine.group(1), found.group(1), "its package index"))
        except (urllib.error.URLError, OSError, ValueError, KeyError, tarfile.TarError):
            lines.append("Alpine %s: look up `openssl` in its package index (pkgs.alpinelinux.org)" % alpine.group(1))

    node = versions.get("NODE_VERSION")
    if node:
        try:
            for release in fetch_json("https://nodejs.org/dist/index.json", timeout):
                if release.get("version") == "v" + node.lstrip("v"):
                    lines.append("Node.js %s bundles OpenSSL %s (nodejs.org release index): Node negotiates with "
                                 "that one, not the system library" % (node, release.get("openssl")))
                    break
        except (urllib.error.URLError, OSError, ValueError, KeyError):
            pass
    return lines


def render(result):
    lines = ["== %s" % result["image"]]
    if result.get("tag_digest"):
        lines.append("   tag points to: %s" % result["tag_digest"])
    if result.get("platforms"):
        lines.append("   platforms under this tag: %s" % ", ".join(result["platforms"]))
    if result.get("error"):
        lines.append("   could not read: %s" % result["error"])
        return "\n".join(lines)
    if result.get("platform"):
        lines.append("   read for %s: %s" % (result["platform"], result.get("platform_digest")))
    lines.append("   built: %s (%d layers, %s MB compressed)" % (result.get("built"), result["layers"], result["size_mb"]))
    if result.get("versions"):
        lines.append("   version variables set in the image:")
        lines += ["     %s" % entry for entry in result["versions"]]
    if result.get("labels"):
        lines.append("   labels:")
        lines += ["     %s = %s" % (k, v) for k, v in sorted(result["labels"].items())]
    if result.get("first_steps"):
        lines.append("   first build steps (they name the base distribution and its release):")
        lines += ["     %s  %s" % ((step["when"] or "")[:10], step["step"]) for step in result["first_steps"]]
    if result.get("tls_library"):
        lines.append("   TLS library that goes with it (derived, not read from the image):")
        lines += ["     %s" % line for line in result["tls_library"]]
    lines.append("   note: an image is what it was on its build date: a tag that is no longer rebuilt keeps the "
                 "libraries of that day, security fixes included. Hybrid post-quantum key exchange needs "
                 "OpenSSL 3.5 or later.")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="Say what a container image tag points to today (read-only).")
    parser.add_argument("images", nargs="+", help="image reference, e.g. python:3.12-slim or ghcr.io/owner/image:tag")
    parser.add_argument("--platform", default="linux/amd64", help="platform to read when a tag has several")
    parser.add_argument("--timeout", type=int, default=20, help="seconds per request")
    parser.add_argument("--no-lookup", action="store_true",
                        help="do not look up the OpenSSL version that goes with the base release and the runtime")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args()
    results = []
    for image in args.images:
        try:
            result = describe(image, args.platform, args.timeout)
            if not result.get("error") and not args.no_lookup:
                result["tls_library"] = tls_library(result, args.timeout)
            results.append(result)
        except (urllib.error.URLError, OSError, ValueError) as error:
            results.append({"image": image, "error": str(error)})
    if args.json:
        print(json.dumps(results, indent=2))
        return 0
    for index, result in enumerate(results):
        if index:
            print()
        print(render(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
