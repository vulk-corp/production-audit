#!/usr/bin/env python3
"""Measure what a TLS endpoint actually negotiates and serves.

Read-only. For each target it performs a handful of ordinary TLS handshakes
(the same thing any browser or client does), sends no application data, and
prints what it observed:

  - which protocol versions the server accepts
  - which key-establishment group is negotiated when a modern client offers a
    post-quantum hybrid, and when an older client offers only classical groups
  - the certificate chain as served: key type and size, signature algorithm,
    issuer, names and lifetime of every certificate
  - whether the server holds a second certificate that it serves to clients
    offering a different signature family (many edges keep an RSA and an
    elliptic-curve certificate side by side and pick one per client)

It first checks whether the local OpenSSL can itself speak the hybrid groups.
A prober that cannot offer a group cannot tell you whether a server supports
it, so in that case the hybrid results are reported as "cannot test", never
as "not supported".

Usage:
  tls_probe.py example.com api.example.com:8443
  tls_probe.py example.com --on 2027-03-15        # is today's certificate still in service on that date?
  tls_probe.py api.vendor.com --quick             # one single handshake (for hosts that are not yours)
  tls_probe.py a.example.com b.example.com --flag-ca-key "EC P-256"   # mark the authority keys a rule targets
  tls_probe.py a.example.com b.example.com c.example.com --quick --summary   # many hosts, one row each
  tls_probe.py db.example.com:5432 --starttls postgres
  tls_probe.py db.example.com:5432 --starttls postgres --cafile provider-ca.pem   # would verification pass?
  tls_probe.py standby.host.example --servername api.example.com   # another address that answers for the name
  tls_probe.py example.com --h3                   # also the HTTP/3 handshake, where the host advertises it
  tls_probe.py --chain-file /path/to/fullchain.pem   # read a certificate file, no network
  tls_probe.py example.com --json
  tls_probe.py example.com --openssl /path/to/openssl
  tls_probe.py example.com --hybrid X25519MLKEM768,SecP384r1MLKEM1024

A full probe makes about a dozen handshakes per target. Use --quick for services
the owner does not control. With several targets a summary table closes the
output, one row per host.

--flag-ca-key takes the key type a dated rule names, as this script prints it
("EC P-256", "RSA 2048"). It is a text match on the keys of the certificates
above the leaf, nothing more: the rule itself is yours to read at its source.

Needs Python 3.8+ and an `openssl` binary. Hybrid tests need OpenSSL 3.5 or
newer (macOS ships LibreSSL as /usr/bin/openssl, which cannot do them).
Group names change over time: pass --hybrid / --classical to test others.
"""

import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

DEFAULT_HYBRID = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"]
DEFAULT_CLASSICAL = ["X25519", "P-256", "P-384"]

# What a client says it can verify decides which certificate a multi-certificate server sends.
SIGNATURE_FAMILIES = {
    "RSA signatures only": "rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:"
                           "rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512",
    "elliptic-curve signatures only": "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512",
}

CANDIDATES = [
    "openssl",
    "/opt/homebrew/bin/openssl",
    "/opt/homebrew/opt/openssl@3/bin/openssl",
    "/usr/local/opt/openssl@3/bin/openssl",
    "/usr/local/bin/openssl",
    "/usr/local/ssl/bin/openssl",
    "/usr/bin/openssl",
]

PEM = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)


def run(cmd, stdin_data=None, timeout=15):
    """Run a command, never raise. Returns (returncode, combined output)."""
    try:
        proc = subprocess.run(
            cmd,
            input=stdin_data if stdin_data is not None else b"",
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
        )
        return proc.returncode, proc.stdout.decode("utf-8", "replace")
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode("utf-8", "replace") if exc.stdout else ""
        return 124, out + "\n[tls_probe: timed out]"
    except OSError as exc:
        return 127, "[tls_probe: cannot run %s: %s]" % (cmd[0], exc)


def describe_openssl(path):
    """Return a dict describing one openssl binary, or None if unusable."""
    resolved = shutil.which(path) if os.sep not in path else (path if os.access(path, os.X_OK) else None)
    if not resolved:
        return None
    code, version = run([resolved, "version"], timeout=5)
    if code != 0:
        return None
    _, groups = run([resolved, "list", "-tls-groups"], timeout=5)
    _, kems = run([resolved, "list", "-kem-algorithms"], timeout=5)
    known = set()
    if "invalid command" not in groups.lower() and "error" not in groups.lower()[:40]:
        known = {g.strip() for g in re.split(r"[:\s]+", groups) if g.strip()}
    return {
        "path": os.path.realpath(resolved),
        "version": version.strip().splitlines()[0] if version.strip() else "unknown",
        "known_groups": sorted(known),
        "speaks_mlkem": "mlkem" in (groups + kems).lower(),
    }


def find_openssl(explicit=None):
    """Pick the most capable openssl available. Returns (chosen, all_found)."""
    paths = [explicit] if explicit else ([os.environ["OPENSSL"]] if os.environ.get("OPENSSL") else []) + CANDIDATES
    found, seen = [], set()
    for path in paths:
        info = describe_openssl(path)
        if info and info["path"] not in seen:
            seen.add(info["path"])
            found.append(info)
    if not found:
        return None, []
    capable = [f for f in found if f["speaks_mlkem"]]
    return (capable[0] if capable else found[0]), found


def handshake(openssl, host, port, sni, groups=None, version=None, starttls=None, showcerts=False, sigalgs=None,
              timeout=15):
    cmd = [openssl, "s_client", "-connect", "%s:%s" % (host, port), "-servername", sni]
    if groups:
        cmd += ["-groups", ":".join(groups)]
    if sigalgs:
        cmd += ["-sigalgs", sigalgs]
    if version:
        cmd += ["-" + version]
    if starttls:
        cmd += ["-starttls", starttls]
    if showcerts:
        cmd += ["-showcerts"]
    _, out = run(cmd, timeout=timeout)

    result = {"ok": False}
    match = re.search(r"New, (\S+), Cipher is (\S+)", out)
    if match and match.group(2) != "(NONE)":
        result["ok"] = True
        result["protocol"] = match.group(1)
        result["cipher"] = match.group(2)
    group = re.search(r"Negotiated TLS1\.3 group: (\S+)", out)
    temp = re.search(r"(?:Server|Peer) Temp Key: ([^\n]+)", out)
    if group and group.group(1) not in ("<NULL>", "(null)"):
        result["group"] = group.group(1)
    elif temp:
        result["group"] = normalise_group(temp.group(1))
    sig = re.search(r"Peer signature type: (\S+)", out)
    if sig:
        result["peer_signature"] = sig.group(1)
    if not result["ok"]:
        low = out.lower()
        if "timed out" in low:
            result["error"] = "no answer (timeout)"
        elif "alert" in low:
            result["error"] = "refused by server (TLS alert)"
            result["refused"] = True
        elif "connection refused" in low or "errno" in low or "connect:" in low:
            result["error"] = "could not connect"
        else:
            reason = next((l.strip()[:160] for l in out.splitlines() if "error" in l.lower()), None)
            result["error"] = reason or "handshake did not complete"
    if showcerts:
        result["pems"] = PEM.findall(out)
    return result


def advertises_h3(host, timeout):
    """True when the host's HTTPS answer names h3 in an alt-svc header, False when it does not, None when unread."""
    request = urllib.request.Request("https://%s/" % host, headers={"User-Agent": "tls-probe/1.0 (read-only audit)"})
    try:
        response = urllib.request.urlopen(request, timeout=timeout)
    except urllib.error.HTTPError as error:
        response = error
    except (urllib.error.URLError, OSError, ValueError):
        return None
    with response:
        return "h3" in (response.headers.get("alt-svc") or "").lower()


def http3(openssl, host, port, sni, hybrids, classical, timeout, quick=False):
    """HTTP/3 is a separate handshake over UDP. OpenSSL's QUIC client does not print the group it negotiated, so
    each family is offered alone and the answer is whether the handshake completes."""
    result = {"advertised": advertises_h3(host, timeout)}
    if not result["advertised"]:
        # Without the header the command hangs or ends on a protocol error, which says nothing about the server.
        return result
    if "-quic" not in run([openssl, "s_client", "-help"], timeout=10)[1]:
        result["error"] = "this openssl has no QUIC client (3.2 or later needed)"
        return result

    def completes(groups):
        _, out = run([openssl, "s_client", "-quic", "-alpn", "h3", "-connect", "%s:%s" % (host, port),
                      "-servername", sni, "-groups", ":".join(groups)], timeout=min(timeout, 12))
        return bool(re.search(r"New, \S+, Cipher is (?!\(NONE\))", out)) and "ALPN protocol: h3" in out

    result["hybrid_alone"] = {group: completes([group]) for group in hybrids[:1 if quick else None]}
    if not quick:
        result["classical_alone"] = completes(classical)
    return result


def validates(openssl, host, port, sni, cafile, starttls=None, timeout=15):
    """Would a client that trusts only this CA file, and checks the name, accept the server?"""
    cmd = [openssl, "s_client", "-connect", "%s:%s" % (host, port), "-servername", sni, "-CAfile", cafile]
    if "libressl" not in run([openssl, "version"], timeout=5)[1].lower():
        cmd += ["-verify_hostname", sni]
    if starttls:
        cmd += ["-starttls", starttls]
    _, out = run(cmd, timeout=timeout)
    code = re.search(r"Verify return code: (\d+) \(([^)]*)\)", out)
    if not code:
        return {"file": cafile, "ok": None, "detail": "no verification result (handshake did not complete)"}
    result = {"file": cafile, "ok": code.group(1) == "0", "detail": code.group(2)}
    if result["ok"] and "-verify_hostname" in cmd:
        # Some runtimes verify more strictly than OpenSSL's default (Python 3.13's default context does):
        # a private authority's chain can pass here and still be refused there.
        _, strict_out = run(cmd + ["-x509_strict"], timeout=timeout)
        strict = re.search(r"Verify return code: (\d+) \(([^)]*)\)", strict_out)
        if strict:
            result["strict_ok"], result["strict_detail"] = strict.group(1) == "0", strict.group(2)
    return result


def normalise_group(temp_key):
    """'X25519, 253 bits' -> 'X25519'; 'ECDH, prime256v1, 256 bits' -> 'P-256'."""
    parts = [p.strip() for p in temp_key.split(",")]
    if parts and parts[0].upper() == "ECDH" and len(parts) > 1:
        parts = parts[1:]
    name = parts[0] if parts else temp_key.strip()
    return {"prime256v1": "P-256", "secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}.get(name, name)


def parse_date(text):
    try:
        return datetime.strptime(" ".join(text.split()), "%b %d %H:%M:%S %Y %Z")
    except ValueError:
        return None


def short_name(distinguished_name):
    """'C=US, O=Example, CN=E1' or '/C=US/O=Example/CN=E1' -> 'E1'."""
    match = re.search(r"CN\s*=\s*([^,/]+)", distinguished_name or "")
    return match.group(1).strip() if match else (distinguished_name or "?")


def describe_cert(openssl, pem):
    _, text = run([openssl, "x509", "-noout", "-subject", "-issuer", "-startdate", "-enddate", "-text"],
                  stdin_data=pem.encode(), timeout=10)

    def first(pattern):
        match = re.search(pattern, text)
        return match.group(1).strip() if match else None

    algo = first(r"Public Key Algorithm: ([^\n]+)")
    bits = first(r"Public-Key: \((\d+) bit")
    curve = first(r"NIST CURVE: (\S+)") or first(r"ASN1 OID: (\S+)")
    if algo and "rsa" in algo.lower():
        key = "RSA %s" % (bits or "?")
    elif algo and ("ecpublickey" in algo.lower() or algo.lower().startswith("ec")):
        key = "EC %s" % (curve or (bits + " bit" if bits else "?"))
    else:
        key = algo or "unknown"
        if bits and bits not in key:
            key += " (%s bit)" % bits
    start, end = first(r"notBefore=([^\n]+)"), first(r"notAfter=([^\n]+)")
    start_dt, end_dt = (parse_date(start) if start else None), (parse_date(end) if end else None)
    names = first(r"Subject Alternative Name:[^\n]*\n\s*([^\n]+)")
    usage = first(r"X509v3 Extended Key Usage:[^\n]*\n\s*([^\n]+)")
    return {
        "subject": first(r"subject=\s*([^\n]+)"),
        "issuer": first(r"issuer=\s*([^\n]+)"),
        "key": key,
        "signature_algorithm": first(r"Signature Algorithm: ([^\n]+)"),
        "is_ca": bool(re.search(r"CA:TRUE", text)),
        "names": [n.strip().replace("DNS:", "") for n in names.split(",")] if names else [],
        "usages": [u.strip().replace("TLS Web ", "").lower() for u in usage.split(",")] if usage else [],
        "not_before": start_dt.strftime("%Y-%m-%d") if start_dt else start,
        "not_after": end_dt.strftime("%Y-%m-%d") if end_dt else end,
        "lifetime_days": (end_dt - start_dt).days if start_dt and end_dt else None,
        "days_left": (end_dt.date() - datetime.now(timezone.utc).date()).days if end_dt else None,
    }


def address_note(host):
    """Explain a failed connection when the name resolves to one address family only."""
    try:
        families = {info[0] for info in socket.getaddrinfo(host, None)}
    except OSError:
        return "the name does not resolve from this machine"
    if families == {socket.AF_INET6}:
        return "the name has IPv6 addresses only: a machine without IPv6 cannot reach it"
    return None


def split_target(target, starttls):
    host, _, port = target.partition(":")
    if target.startswith("["):  # [ipv6]:port
        host, _, port = target[1:].partition("]")
        port = port.lstrip(":")
    return host, port or ("5432" if starttls == "postgres" else "443")


def probe(target, chosen, hybrid, classical, starttls, timeout, quick=False, servername=None, cafile=None,
          h3=False):
    host, port = split_target(target, starttls)
    sni = servername or host
    openssl = chosen["path"]
    can_hybrid = chosen["speaks_mlkem"]
    known = set(chosen["known_groups"])
    usable = [g for g in hybrid if not known or g in known] if can_hybrid else []
    report = {"target": "%s:%s" % (host, port), "starttls": starttls, "notes": [], "quick": quick}
    if servername:
        report["servername"] = servername

    def shake(**kwargs):
        res = handshake(openssl, host, port, sni, starttls=starttls, timeout=timeout, **kwargs)
        if not res["ok"] and not res.get("refused"):
            res = handshake(openssl, host, port, sni, starttls=starttls, timeout=timeout, **kwargs)
        return res

    def outcome(res):
        return res.get("group", "ok (group not shown)") if res["ok"] else res.get("error", "failed")

    # The first handshake is the one a current client makes: hybrid first, classical after.
    base = shake(showcerts=True, groups=(usable + classical) if usable else None)
    if not base["ok"] and not base.get("pems"):
        report["reachable"] = False
        report["error"] = base.get("error")
        note = address_note(host)
        if note:
            report["notes"].append(note)
        return report
    report["reachable"] = True
    report["default_handshake"] = {k: v for k, v in base.items() if k != "pems"}
    report["chain"] = [describe_cert(openssl, pem) for pem in base.get("pems", [])]
    if cafile:
        report["validates_against"] = validates(openssl, host, port, sni, cafile, starttls, timeout)
    if h3 and not starttls:
        report["http3"] = http3(openssl, host, port, sni, usable, classical, timeout, quick)

    key = {}
    if usable:
        key["modern client (hybrid offered first)"] = outcome(base)
    elif not can_hybrid:
        key["hybrid"] = "CANNOT TEST: local OpenSSL has no ML-KEM support (need OpenSSL 3.5+)"
        report["notes"].append("Hybrid support was not measured. This says nothing about the server.")
    report["key_establishment"] = key
    skipped = [g for g in hybrid if can_hybrid and g not in usable]
    if skipped:
        report["notes"].append("local OpenSSL does not know these groups, not tested: " + ", ".join(skipped))

    if quick:
        report["notes"].append("Quick mode: one handshake. Protocol versions, the classical-only fallback and "
                               "other certificates were not tested.")
        return report

    report["versions"] = {}
    for label, flag in (("TLS 1.3", "tls1_3"), ("TLS 1.2", "tls1_2")):
        report["versions"][label] = shake(version=flag)["ok"]

    key["classical-only client (%s)" % ", ".join(classical)] = outcome(shake(groups=classical))
    accepted, declined = [], []
    for group in usable:
        (accepted if shake(groups=[group], version="tls1_3")["ok"] else declined).append(group)
    if usable:
        key["hybrids accepted when offered alone"] = ", ".join(accepted) or "none"
        if declined:
            key["hybrids not accepted"] = ", ".join(declined) + (
                " (normal: one accepted hybrid is enough)" if accepted else "")
    report["hybrids_accepted"], report["hybrids_declined"] = accepted, declined
    # A server limited to one classical group (a single-curve setting) shows here, not in the fallback above.
    alone = [group for group in classical if shake(groups=[group])["ok"]]
    key["classical groups accepted when offered alone"] = ", ".join(alone) or "none"
    report["classical_accepted"] = alone

    # A server can hold several certificates and choose by what the client offers.
    report["other_chains"] = {}
    seen = {tuple(base.get("pems", []))}
    for label, sigalgs in SIGNATURE_FAMILIES.items():
        res = shake(showcerts=True, sigalgs=sigalgs)
        pems = tuple(res.get("pems", []))
        if res["ok"] and pems and pems not in seen:
            seen.add(pems)
            report["other_chains"][label] = [describe_cert(openssl, pem) for pem in pems]

    if not report["versions"].get("TLS 1.3"):
        report["notes"].append("TLS 1.3 not accepted: hybrid key establishment is defined for TLS 1.3 only.")
    report["notes"].append("Chain is as served to this client. A proxy or CDN in front means the origin's own "
                           "certificate and the edge-to-origin handshake are not visible from here.")
    return report


def flagged_authorities(chain, flags):
    """Names of the certificates above the leaf whose key matches one of the flagged key types."""
    wanted = [f.lower().replace(" ", "") for f in flags or []]
    return [short_name(c["subject"]) for c in chain[1:]
            if any(w in c["key"].lower().replace(" ", "") for w in wanted)]


def expiry_versus(leaf, on_date):
    """'expired', 'valid' or None when the dates cannot be compared."""
    try:
        before = datetime.strptime(leaf["not_after"], "%Y-%m-%d") < datetime.strptime(on_date, "%Y-%m-%d")
        return "expired" if before else "valid"
    except (TypeError, ValueError):
        return None


def issued_from(on_date, lifetime_days):
    """Earliest issue date of a certificate of that lifetime still in service on the date, or None."""
    try:
        return (datetime.strptime(on_date, "%Y-%m-%d") - timedelta(days=int(lifetime_days))).strftime("%Y-%m-%d")
    except (TypeError, ValueError):
        return None


def chain_summary(chain, on_date=None, flags=None):
    """A few plain lines: the leaf, the authority keys above it, a date check, and any flagged key."""
    if not chain:
        return ["no certificate was read"]
    leaf, lines = chain[0], []
    names = ", ".join(leaf["names"][:3]) + (" and %d more" % (len(leaf["names"]) - 3) if len(leaf["names"]) > 3 else "")
    left = " (%s days left)" % leaf["days_left"] if leaf.get("days_left") is not None else ""
    life = ", issued for %s days" % leaf["lifetime_days"] if leaf.get("lifetime_days") is not None else ""
    usable = ""
    if leaf.get("usages"):
        usable = ", usable for %s%s" % (" and ".join(leaf["usages"]), " only" if len(leaf["usages"]) == 1 else "")
    lines.append("leaf: key %s%s, expires %s%s%s%s" % (leaf["key"], " for " + names if names else "",
                                                       leaf["not_after"], left, life, usable))
    above = ["%s = %s" % (short_name(c["subject"]), c["key"]) for c in chain[1:]]
    lines.append("authority keys above it, as served: " + ("; ".join(above) if above else
                 "none sent (only the leaf was served)"))
    state = expiry_versus(leaf, on_date) if on_date else None
    if on_date:
        lines.append("on %s: %s" % (on_date, {
            "expired": "this certificate will have expired, so the one in service then has not been issued yet",
            "valid": "this certificate is still valid, so it will be in service unless replaced",
        }.get(state, "could not compare dates")))
        earliest = issued_from(on_date, leaf.get("lifetime_days"))
        if state == "expired" and earliest:
            lines.append("  a certificate issued for %s days is in service on %s only if issued on or after %s: "
                         "a renewal made earlier expires before that date too"
                         % (leaf["lifetime_days"], on_date, earliest))
    if flags:
        hits = flagged_authorities(chain, flags)
        wanted = " or ".join(flags)
        if hits:
            lines.append("FLAGGED: authority key of type %s in this chain: %s%s" % (wanted, ", ".join(hits), {
                "expired": ". This certificate expires before %s: read the chain again after it renews, "
                           "and the new expiry with it" % on_date,
                "valid": ". This certificate is still in service on %s" % on_date,
            }.get(state, "")))
        else:
            lines.append("no authority key of type %s in this chain" % wanted)
    return lines


def chain_lines(chain):
    lines = []
    for index, cert in enumerate(chain):
        life = " (%s days)" % cert["lifetime_days"] if cert.get("lifetime_days") is not None else ""
        lines.append("     %d %-4s key %-14s signed with %-24s valid %s to %s%s" % (
            index, "CA" if cert["is_ca"] else "leaf", cert["key"], cert["signature_algorithm"],
            cert["not_before"], cert["not_after"], life))
        lines.append("            subject: %s" % cert["subject"])
        lines.append("            issuer:  %s" % cert["issuer"])
    return lines


def summary_table(reports, on_date=None, flags=None):
    """One row per reachable host: what a current client negotiates and the chain it is served."""
    rows = []
    for report in reports:
        if not report.get("reachable"):
            rows.append([report["target"], "not reachable", "", "", "", "", ""])
            continue
        chain = report.get("chain") or []
        leaf = chain[0] if chain else {}
        exchange = report["key_establishment"].get("modern client (hybrid offered first)", "not tested")
        above = "; ".join("%s %s" % (short_name(c["subject"]), c["key"]) for c in chain[1:]) or "none sent"
        state = {"expired": "expired by then", "valid": "still valid"}.get(
            expiry_versus(leaf, on_date) if on_date and leaf else None, "")
        hits = ", ".join(flagged_authorities(chain, flags)) if flags else ""
        rows.append([report["target"], exchange, leaf.get("key", "?"), above, leaf.get("not_after", "?"),
                     state, hits or ("-" if flags else "")])
    head = ["host", "key exchange", "leaf key", "authority keys above it", "leaf expires",
            "on %s" % on_date if on_date else "", "flagged" if flags else ""]
    keep = [i for i, title in enumerate(head) if title]
    widths = [max(len(str(r[i])) for r in [head] + rows) for i in keep]
    lines = ["== summary: the chain served to a current client, one row per host"]
    for row in [head] + rows:
        lines.append("   " + "  ".join(str(row[i]).ljust(w) for i, w in zip(keep, widths)).rstrip())
    if flags:
        lines.append("   flagged = an authority key of that type is in the chain served to this client. A browser's "
                     "rule binds what a browser opens: for a host only a server calls, that server's trust store "
                     "decides.")
    if on_date:
        lifetimes = sorted({r["chain"][0]["lifetime_days"] for r in reports
                            if r.get("chain") and r["chain"][0].get("lifetime_days") is not None
                            and expiry_versus(r["chain"][0], on_date) == "expired"})
        spans = ["%s days: issued on or after %s" % (days, issued_from(on_date, days)) for days in lifetimes]
        if spans:
            lines.append("   expired by then = the certificate in service on %s has not been issued yet. "
                         "To be in service that day, one issued for %s." % (on_date, "; ".join(spans)))
    return "\n".join(lines)


def render(report, on_date=None, flags=None):
    lines = ["== %s%s%s" % (report["target"],
                           " asked for %s" % report["servername"] if report.get("servername") else "",
                           " (starttls %s)" % report["starttls"] if report.get("starttls") else "")]
    if not report.get("reachable"):
        lines.append("   not reachable: %s" % report.get("error"))
        lines += ["   note: %s" % note for note in report.get("notes", [])]
        return "\n".join(lines)
    if report.get("versions"):
        lines.append("   protocol versions accepted: %s" % ", ".join(
            "%s %s" % (k, "yes" if v else "no") for k, v in report["versions"].items()))
    else:
        lines.append("   protocol negotiated: %s" % report["default_handshake"].get("protocol", "?"))
    lines.append("   key establishment:")
    for label, value in report["key_establishment"].items():
        lines.append("     %-46s -> %s" % (label, value))
    quic = report.get("http3")
    if quic is not None:
        if quic.get("advertised") is None:
            lines.append("   HTTP/3: could not read the host's headers, not tried")
        elif not quic["advertised"]:
            lines.append("   HTTP/3: not advertised by this host (no alt-svc header naming h3), not tried")
        elif quic.get("error"):
            lines.append("   HTTP/3: advertised, not tested: %s" % quic["error"])
        else:
            parts = ["%s offered alone %s" % (group, "completes" if ok else "does NOT complete")
                     for group, ok in quic.get("hybrid_alone", {}).items()]
            if "classical_alone" in quic:
                parts.append("classical groups alone %s" % ("complete" if quic["classical_alone"] else "do NOT complete"))
            lines.append("   HTTP/3 (a separate handshake, over UDP): %s" % ("; ".join(parts) or
                         "advertised, hybrid not testable with this openssl"))
    for line in chain_summary(report["chain"], on_date, flags):
        lines.append("   %s" % line)
    check = report.get("validates_against")
    if check:
        verdict = {True: "yes (chain and name)", None: "could not tell: %s" % check["detail"]}.get(
            check["ok"], "NO: %s. A client told to verify with this file would refuse the connection" % check["detail"])
        lines.append("   validates against %s: %s" % (check["file"], verdict))
        if check.get("strict_ok") is False:
            lines.append("     but NOT under strict X.509 checks (%s): a runtime that applies them by default, such "
                         "as Python 3.13's default context, would refuse this chain. Test with the service's own "
                         "runtime before tightening" % check["strict_detail"])
        elif check.get("strict_ok"):
            lines.append("     and under strict X.509 checks too")
    for label, chain in report.get("other_chains", {}).items():
        lines.append("   a second certificate is served to a client offering %s:" % label)
        for line in chain_summary(chain, on_date)[:2]:
            lines.append("     %s" % line)
    lines.append("   certificate chain as served to a current client (leaf first):")
    lines += chain_lines(report["chain"])
    for label, chain in report.get("other_chains", {}).items():
        lines.append("   chain served to a client offering %s:" % label)
        lines += chain_lines(chain)
    for note in report["notes"]:
        lines.append("   note: %s" % note)
    return "\n".join(lines)


def read_chain_file(openssl, path, on_date, flags=None):
    with open(path, "r", errors="replace") as handle:
        pems = PEM.findall(handle.read())
    chain = [describe_cert(openssl, pem) for pem in pems]
    lines = ["== %s (file, %d certificate%s)" % (path, len(chain), "" if len(chain) == 1 else "s")]
    lines += ["   %s" % line for line in chain_summary(chain, on_date, flags)]
    lines.append("   certificates in the file, in order:")
    lines += chain_lines(chain)
    lines.append("   note: a file shows what is installed, not what a server sends. The root is usually absent, "
                 "and a client may build its own path to a different root.")
    return {"file": path, "chain": chain}, "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="Measure TLS key establishment and certificate chains (read-only).")
    parser.add_argument("targets", nargs="*", help="host or host:port (default port 443)")
    parser.add_argument("--quick", action="store_true",
                        help="one handshake per target (hybrid first, classical after) with the chain: "
                             "for services the owner does not control")
    parser.add_argument("--on", metavar="YYYY-MM-DD",
                        help="say whether the certificate served today is still in service on that date")
    parser.add_argument("--flag-ca-key", action="append", default=[], metavar="KEYTYPE",
                        help='mark certificates above the leaf whose key matches, e.g. "EC P-256"; repeatable')
    parser.add_argument("--summary", action="store_true",
                        help="print only the closing table, one row per host (useful with many hosts)")
    parser.add_argument("--chain-file", action="append", default=[], metavar="PEM",
                        help="describe the certificates in a local PEM file (no network); repeatable")
    parser.add_argument("--starttls", help="protocol for STARTTLS, e.g. postgres, smtp, imap, mysql, ldap")
    parser.add_argument("--servername", metavar="NAME",
                        help="server name to ask for when it differs from the address connected to "
                             "(a standby edge, an origin behind a CDN)")
    parser.add_argument("--cafile", metavar="PEM",
                        help="also say whether a client trusting only this CA file would accept the server: "
                             "test it before recommending that certificate verification be switched on")
    parser.add_argument("--h3", action="store_true",
                        help="also try the HTTP/3 handshake, on hosts whose alt-svc header advertises it")
    parser.add_argument("--openssl", help="path to the openssl binary to use")
    parser.add_argument("--hybrid", default=",".join(DEFAULT_HYBRID), help="comma-separated hybrid groups to test")
    parser.add_argument("--classical", default=",".join(DEFAULT_CLASSICAL), help="comma-separated classical groups")
    parser.add_argument("--timeout", type=int, default=15, help="seconds per handshake")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args()
    if not args.targets and not args.chain_file:
        parser.error("give at least one host, or --chain-file")

    chosen, found = find_openssl(args.openssl)
    if not chosen:
        print("No usable openssl binary found. Install OpenSSL 3.5+ or pass --openssl PATH.", file=sys.stderr)
        return 2
    hybrid = [g for g in args.hybrid.split(",") if g]
    classical = [g for g in args.classical.split(",") if g]
    flags = args.flag_ca_key
    files = [read_chain_file(chosen["path"], path, args.on, flags) for path in args.chain_file]
    reports = [probe(t, chosen, hybrid, classical, args.starttls, args.timeout, args.quick, args.servername,
                     args.cafile, args.h3) for t in args.targets]

    prober = {"openssl": chosen["path"], "version": chosen["version"], "can_test_hybrid": chosen["speaks_mlkem"],
              "other_openssl_found": [f["path"] + " (" + f["version"] + ")" for f in found if f is not chosen]}
    if flags:
        for item in reports + [f[0] for f in files]:
            if item.get("chain"):
                item["flagged_authority_keys"] = flagged_authorities(item["chain"], flags)
    if args.json:
        print(json.dumps({"prober": prober, "results": reports, "files": [f[0] for f in files]}, indent=2))
        return 0
    print("prober: %s at %s" % (prober["version"], prober["openssl"]))
    if args.targets:
        print("prober can test post-quantum hybrids: %s" % ("yes" if prober["can_test_hybrid"] else
              "NO. Hybrid results below are 'cannot test', not 'unsupported'. Use OpenSSL 3.5+."))
    for _, text in files:
        print()
        print(text)
    for report in reports:
        if args.summary:
            continue
        print()
        print(render(report, args.on, flags))
    if len(reports) > 1 or (reports and args.summary):
        print()
        print(summary_table(reports, args.on, flags))
    return 0


if __name__ == "__main__":
    sys.exit(main())
