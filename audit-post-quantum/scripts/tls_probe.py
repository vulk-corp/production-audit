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
  tls_probe.py db.example.com:5432 --starttls postgres
  tls_probe.py --chain-file /path/to/fullchain.pem   # read a certificate file, no network
  tls_probe.py example.com --json
  tls_probe.py example.com --openssl /path/to/openssl
  tls_probe.py example.com --hybrid X25519MLKEM768,SecP384r1MLKEM1024

A full probe makes about ten handshakes per target. Use --quick for services
the owner does not control.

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
from datetime import datetime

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
    return {
        "subject": first(r"subject=\s*([^\n]+)"),
        "issuer": first(r"issuer=\s*([^\n]+)"),
        "key": key,
        "signature_algorithm": first(r"Signature Algorithm: ([^\n]+)"),
        "is_ca": bool(re.search(r"CA:TRUE", text)),
        "names": [n.strip().replace("DNS:", "") for n in names.split(",")] if names else [],
        "not_before": start_dt.strftime("%Y-%m-%d") if start_dt else start,
        "not_after": end_dt.strftime("%Y-%m-%d") if end_dt else end,
        "lifetime_days": (end_dt - start_dt).days if start_dt and end_dt else None,
        "days_left": (end_dt - datetime.utcnow()).days if end_dt else None,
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


def probe(target, chosen, hybrid, classical, starttls, timeout, quick=False):
    host, port = split_target(target, starttls)
    openssl = chosen["path"]
    can_hybrid = chosen["speaks_mlkem"]
    known = set(chosen["known_groups"])
    usable = [g for g in hybrid if not known or g in known] if can_hybrid else []
    report = {"target": "%s:%s" % (host, port), "starttls": starttls, "notes": [], "quick": quick}

    def shake(**kwargs):
        res = handshake(openssl, host, port, host, starttls=starttls, timeout=timeout, **kwargs)
        if not res["ok"] and not res.get("refused"):
            res = handshake(openssl, host, port, host, starttls=starttls, timeout=timeout, **kwargs)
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


def chain_summary(chain, on_date=None):
    """Two or three plain lines: the leaf, the authority keys above it, and a date check."""
    if not chain:
        return ["no certificate was read"]
    leaf, lines = chain[0], []
    names = ", ".join(leaf["names"][:3]) + (" and %d more" % (len(leaf["names"]) - 3) if len(leaf["names"]) > 3 else "")
    left = " (%s days left)" % leaf["days_left"] if leaf.get("days_left") is not None else ""
    life = ", issued for %s days" % leaf["lifetime_days"] if leaf.get("lifetime_days") is not None else ""
    lines.append("leaf: key %s%s, expires %s%s%s" % (leaf["key"], " for " + names if names else "",
                                                     leaf["not_after"], left, life))
    above = ["%s = %s" % (short_name(c["subject"]), c["key"]) for c in chain[1:]]
    lines.append("authority keys above it, as served: " + ("; ".join(above) if above else
                 "none sent (only the leaf was served)"))
    if on_date:
        try:
            expired = datetime.strptime(leaf["not_after"], "%Y-%m-%d") < datetime.strptime(on_date, "%Y-%m-%d")
            lines.append("on %s: %s" % (on_date, (
                "this certificate will have expired, so the one in service then has not been issued yet"
                if expired else "this certificate is still valid, so it will be in service unless replaced")))
        except (TypeError, ValueError):
            lines.append("on %s: could not compare dates" % on_date)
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


def render(report, on_date=None):
    lines = ["== %s%s" % (report["target"], " (starttls %s)" % report["starttls"] if report.get("starttls") else "")]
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
    for line in chain_summary(report["chain"], on_date):
        lines.append("   %s" % line)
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


def read_chain_file(openssl, path, on_date):
    with open(path, "r", errors="replace") as handle:
        pems = PEM.findall(handle.read())
    chain = [describe_cert(openssl, pem) for pem in pems]
    lines = ["== %s (file, %d certificate%s)" % (path, len(chain), "" if len(chain) == 1 else "s")]
    lines += ["   %s" % line for line in chain_summary(chain, on_date)]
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
    parser.add_argument("--chain-file", action="append", default=[], metavar="PEM",
                        help="describe the certificates in a local PEM file (no network); repeatable")
    parser.add_argument("--starttls", help="protocol for STARTTLS, e.g. postgres, smtp, imap, mysql, ldap")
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
    files = [read_chain_file(chosen["path"], path, args.on) for path in args.chain_file]
    reports = [probe(t, chosen, hybrid, classical, args.starttls, args.timeout, args.quick) for t in args.targets]

    prober = {"openssl": chosen["path"], "version": chosen["version"], "can_test_hybrid": chosen["speaks_mlkem"],
              "other_openssl_found": [f["path"] + " (" + f["version"] + ")" for f in found if f is not chosen]}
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
        print()
        print(render(report, args.on))
    return 0


if __name__ == "__main__":
    sys.exit(main())
