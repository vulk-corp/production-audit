#!/usr/bin/env python3
"""List the hostnames a web page makes a browser talk to.

Read-only. It does what a browser does when it opens the page, minus running
anything: it fetches the page, the scripts and stylesheets the page names, and
the script chunks those scripts name in turn (sign-in and API hosts are often
only in a chunk loaded later). It then prints every hostname it found, and
where: something the page loads, a response header, elsewhere in the page's
HTML, or the text of a script. A module the page imports at run time from
another host is read too, since it runs in the visitor's browser like the
page's own scripts. It also prints the response headers that show who
answered (a CDN, a platform edge).

The address someone gives you is rarely the only one that serves their app.
The hosts printed here are the candidates for a TLS probe. They are leads, not
findings: script text also names documentation sites and hosts that are never
called. Judge each one, and remember what this cannot see: hostnames built at
run time, pages behind a login, and anything the server calls.

Usage:
  page_hosts.py https://example.com
  page_hosts.py https://example.com https://app.example.com/login
  page_hosts.py https://example.com --context     # what is loaded from each host, or where its name appears
  page_hosts.py https://example.com --json
  page_hosts.py https://example.com --max-files 120 --depth 3

Needs Python 3.8+. No dependency.
"""

import argparse
import gzip
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
import zlib

AGENT = "Mozilla/5.0 (compatible; page-hosts/1.0; read-only audit)"
MAX_BYTES = 6 * 1024 * 1024

# Absolute URLs, with the slashes possibly escaped as they are inside JSON and minified scripts.
ABSOLUTE = re.compile(r"""(?:https?|wss?):(?:\\?/){2}([A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)""")
# Protocol-relative references in markup: src="//cdn.example.com/x.js"
RELATIVE_SCHEME = re.compile(r"""(?:src|href|action|content)\s*=\s*["']//([A-Za-z0-9][A-Za-z0-9.-]*[A-Za-z0-9])""", re.I)
# What a page asks the browser to load or send to: scripts, styles, preloads, images, frames, media, forms.
LOADED = re.compile(r"""<(?:script|link|img|iframe|source|video|audio|embed|form)\b[^>]*?\b(?:src|href|action)\s*=\s*"""
                    r"""["']([^"'<>\s]+)["'][^>]*>""", re.I)
# A script the page pulls in from an inline block: import("https://cdn.example.com/x.js")
INLINE_IMPORT = re.compile(r"""\bimport\(\s*["'`]((?:https?:)?//[^"'`\s)]+)["'`]""")
# Anything long enough to be a key or a token is hidden when text is quoted back.
SECRET_LIKE = re.compile(r"eyJ[A-Za-z0-9_.\-]{10,}|[A-Za-z0-9_\-+=]{28,}")
ASSET = re.compile(r"""<(?:script|link)\b[^>]*?\b(?:src|href)\s*=\s*["']([^"'<>\s]+)["'][^>]*>""", re.I)
# Names that identify a format or are reserved for examples: never contacted.
NEVER_CALLED = {"www.w3.org", "example.com", "example.org", "example.net", "localhost"}
# Script chunks named inside a script: "assets/auth-3f9c.js", "./chunk-abc.mjs", "/_next/static/chunks/12.js"
CHUNK = re.compile(r"""["'`]((?:\.{0,2}/)?[A-Za-z0-9_@~./-]{1,160}\.m?js)["'`]""")
HEADER_SOURCES = ("content-security-policy", "content-security-policy-report-only", "link", "location",
                  "access-control-allow-origin", "report-to", "nel", "alt-svc")
TLD = re.compile(r"\.[A-Za-z]{2,}$")


class Redirects(urllib.request.HTTPRedirectHandler):
    """Follow 308 like 307: Python before 3.11 does not."""

    def http_error_308(self, req, fp, code, msg, headers):
        return self.http_error_302(req, fp, 307, msg, headers)


OPENER = urllib.request.build_opener(Redirects)


def fetch(url, timeout):
    """Return (final_url, headers, text) or raise. One ordinary GET, redirects followed."""
    request = urllib.request.Request(url, headers={"User-Agent": AGENT, "Accept": "*/*",
                                                   "Accept-Encoding": "gzip, deflate"})
    with OPENER.open(request, timeout=timeout) as response:
        raw = response.read(MAX_BYTES)
        encoding = (response.headers.get("Content-Encoding") or "").lower()
        if "gzip" in encoding:
            raw = gzip.decompress(raw)
        elif "deflate" in encoding:
            try:
                raw = zlib.decompress(raw)
            except zlib.error:
                raw = zlib.decompress(raw, -zlib.MAX_WBITS)
        return response.geturl(), response.headers, raw.decode("utf-8", errors="replace")


def hosts_in(text):
    found = set()
    for pattern in (ABSOLUTE, RELATIVE_SCHEME):
        for name in pattern.findall(text):
            name = name.lower().strip(".")
            if TLD.search(name) and ".." not in name and name not in NEVER_CALLED:
                found.add(name)
    return found


def context_of(name, text, width=70):
    """A short piece of the text around the first mention of a hostname, with long tokens hidden."""
    at = text.lower().find(name)
    if at < 0:
        return None
    before, after = text[max(0, at - width): at], text[at + len(name): at + len(name) + width]
    return " ".join((SECRET_LIKE.sub("***", before) + name + SECRET_LIKE.sub("***", after)).split())


def looks_like_script(url):
    path = urllib.parse.urlparse(url).path.lower()
    return path.endswith((".js", ".mjs")) or "/_next/static/" in path


def looks_like_style(url):
    return urllib.parse.urlparse(url).path.lower().endswith(".css")


STATIC_IMPORT = re.compile(r"""(?:\bfrom|\bimport)\s*["']([^"'\s]+\.m?js|/[^"'\s]+)["']""")
MODULE_FILES = 4  # files read per module loaded from another host: enough for a CDN's wrapper and its bundle


def survey(page_url, max_files, depth, timeout, seen_pages=None):
    result = {"page": page_url, "final_url": None, "answered_by": {}, "files_read": 0, "hosts": {}, "notes": []}

    def record(name, where, source, text=None):
        entry = result["hosts"].setdefault(name, {"loads": [], "header": [], "html": [], "script": [],
                                                   "context": None, "first_load": None})
        if source not in entry[where]:
            entry[where].append(source)
        if text is not None and entry["context"] is None:
            entry["context"] = context_of(name, text)

    try:
        final_url, headers, html = fetch(page_url, timeout)
    except (urllib.error.URLError, OSError, ValueError) as error:
        result["notes"].append("could not fetch the page: %s" % error)
        return result
    result["final_url"] = final_url
    if seen_pages is not None:
        if final_url in seen_pages:  # two addresses that lead to the same page are read once
            result["notes"].append("leads to %s, already read above: not repeated" % final_url)
            return result
        seen_pages.add(final_url)
    page_host = urllib.parse.urlparse(final_url).hostname or ""
    record(page_host, "loads", "the page itself")
    # Who answered: the values of the two standard headers, and the names of the non-standard ones.
    standard = {"date", "content-type", "content-length", "content-encoding", "cache-control", "etag", "expires",
                "last-modified", "vary", "age", "connection", "accept-ranges", "set-cookie", "transfer-encoding",
                "strict-transport-security", "content-security-policy", "x-frame-options", "referrer-policy",
                "x-content-type-options", "permissions-policy", "link", "alt-svc", "location", "server", "via"}
    result["answered_by"] = {
        "server": headers.get("server"), "via": headers.get("via"),
        "strict_transport_security": headers.get("strict-transport-security"),
        "other_headers": sorted({k.lower() for k in headers.keys()} - standard)}
    if urllib.parse.urlparse(page_url).hostname not in (None, page_host):
        record(urllib.parse.urlparse(page_url).hostname, "header", "redirects to %s" % page_host)

    for header in HEADER_SOURCES:
        for value in headers.get_all(header) or []:
            for name in hosts_in(value):
                record(name, "header", header)
            if header.startswith("content-security-policy"):
                # A policy also lists bare hosts and wildcards: connect-src api.example.com *.example.net
                for token in re.findall(r"(?<![\w/.-])(\*?\.?[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(?![\w/-])", value):
                    token = token.lower()
                    if TLD.search(token) and not token.startswith(("'", "data", "blob")):
                        record(token.lstrip("."), "header", header)

    queue, seen, modules = [], set(), {}

    def loaded(reference, source, text=None, module=False):
        target = urllib.parse.urljoin(final_url, reference)
        name = (urllib.parse.urlparse(target).hostname or "").lower()
        if name and TLD.search(name) and name not in NEVER_CALLED:
            record(name, "loads", source, text)
            if module and name != page_host and target not in modules:
                # A module the page imports at run time runs in the visitor's browser like the page's own scripts:
                # read it too, for the hosts it calls.
                modules[target] = MODULE_FILES
                queue.append((target, depth))
            if name != page_host and result["hosts"][name]["first_load"] is None:
                # What is loaded from there: the address without its query, long tokens hidden.
                result["hosts"][name]["first_load"] = SECRET_LIKE.sub("***", target.split("?")[0].split("#")[0])[:140]

    for reference in LOADED.findall(html):
        loaded(reference, "page HTML")
    for reference in INLINE_IMPORT.findall(html):
        loaded(reference, "import() in an inline script", html, module=True)
    for name in hosts_in(html):
        if not result["hosts"].get(name, {}).get("loads"):
            record(name, "html", "page HTML", html)

    for reference in ASSET.findall(html):
        target = urllib.parse.urljoin(final_url, reference)
        if looks_like_script(target) or looks_like_style(target):
            queue.append((target, 1))

    while queue and result["files_read"] < max_files:
        target, level = queue.pop(0)
        if target in seen:
            continue
        seen.add(target)
        try:
            _, _, text = fetch(target, timeout)
        except (urllib.error.URLError, OSError, ValueError):
            continue
        result["files_read"] += 1
        short = urllib.parse.urlparse(target)
        source = (short.hostname or "") + short.path
        for reference in INLINE_IMPORT.findall(text):
            loaded(reference, "import() in %s" % source, module=True)
        if target in modules:  # follow what the module imports on its own host, within its budget
            for reference in STATIC_IMPORT.findall(text):
                following = urllib.parse.urljoin(target, reference)
                if (modules[target] > 1 and following not in modules
                        and urllib.parse.urlparse(following).hostname == short.hostname):
                    modules[following] = modules[target] = modules[target] - 1
                    queue.append((following, depth))
        for name in hosts_in(text):
            record(name, "script", source, text)
        # Follow chunks only on the page's own site: other sites' scripts are theirs to load.
        if looks_like_script(target) and level < depth and short.hostname == page_host:
            for reference in set(CHUNK.findall(text)):
                candidates = [urllib.parse.urljoin(target, reference)]
                if not reference.startswith(("/", ".")):
                    candidates.append(urllib.parse.urljoin(final_url, "/" + reference))
                for candidate in candidates:
                    if candidate not in seen and urllib.parse.urlparse(candidate).hostname == page_host:
                        queue.append((candidate, level + 1))
    if queue:
        result["notes"].append("stopped at %d files with %d left unread: raise --max-files to go further"
                               % (result["files_read"], len(queue)))
    return result


def render(result, context=False):
    lines = ["== %s" % result["page"]]
    if result["final_url"] and result["final_url"] != result["page"]:
        lines.append("   served from: %s" % result["final_url"])
    if not result["hosts"]:
        return "\n".join(lines + ["   note: %s" % note for note in result["notes"]])
    lines.append("   %d files read (the page, its scripts and stylesheets, and the chunks they name)"
                 % (result["files_read"] + 1))

    who = result.get("answered_by") or {}
    if who:
        parts = ["%s=%s" % (k, who[k]) for k in ("server", "via") if who.get(k)]
        if who.get("other_headers"):
            parts.append("other headers: " + ", ".join(who["other_headers"][:14]))
        lines.append("   answered by: %s" % ("; ".join(parts) or "no identifying header"))
        lines.append("   strict-transport-security: %s" % (who.get("strict_transport_security") or "not sent"))

    def rank(item):
        name, where = item
        return (-len(where["script"]), name)

    groups = (("loaded by the page (scripts, styles, images, frames, forms): the browser contacts these",
               lambda w: w["loads"]),
              ("named in a response header (a security policy lists what the page may call)",
               lambda w: w["header"] and not w["loads"]),
              ("named elsewhere in the page's HTML (links, inline scripts, settings)",
               lambda w: w["html"] and not w["loads"] and not w["header"]),
              ("named in script text only: called at some point, or merely mentioned",
               lambda w: not w["loads"] and not w["header"] and not w["html"]))
    for title, test in groups:
        chosen = [item for item in sorted(result["hosts"].items(), key=rank) if test(item[1])]
        if not chosen:
            continue
        lines.append("   %s" % title)
        for name, where in chosen:
            count = len(where["script"])
            elsewhere = where["loads"] or where["header"] or where["html"]
            detail = ("also in %d script%s" % (count, "" if count == 1 else "s") if count and elsewhere else
                      "in %d script%s, e.g. %s" % (count, "" if count == 1 else "s", where["script"][0]) if count
                      else "")
            lines.append(("     %-44s %s" % (name, detail)).rstrip())
            if context and where["loads"] and where.get("first_load"):
                lines.append("         loads e.g. %s" % where["first_load"])
            elif context and where.get("context") and not where["loads"]:
                lines.append("         ... %s ..." % where["context"])
    for note in result["notes"]:
        lines.append("   note: %s" % note)
    lines.append("   note: not visible from here: hostnames built at run time, pages behind a login, "
                 "and whatever the server calls.")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="List the hostnames a web page makes a browser talk to (read-only).")
    parser.add_argument("pages", nargs="+", help="page address, e.g. https://example.com")
    parser.add_argument("--max-files", type=int, default=80, help="scripts and stylesheets to read per page")
    parser.add_argument("--depth", type=int, default=3, help="how many levels of script chunks to follow")
    parser.add_argument("--timeout", type=int, default=15, help="seconds per request")
    parser.add_argument("--context", action="store_true",
                        help="under each name the page does not load itself, show the text around its first mention "
                             "(long tokens hidden): tells a host that is called from one that is only cited")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args()
    results, seen_pages = [], set()
    for page in args.pages:
        if "://" not in page:
            page = "https://" + page
        results.append(survey(page, args.max_files, args.depth, args.timeout, seen_pages))
    if args.json:
        print(json.dumps(results, indent=2))
        return 0
    for index, result in enumerate(results):
        if index:
            print()
        print(render(result, args.context))
    return 0


if __name__ == "__main__":
    sys.exit(main())
