# Measuring a live app

How to observe what an app's endpoints actually do. Everything here is read-only and consists of ordinary client behaviour: a handshake, a public metadata fetch, a DNS lookup.

## Contents

1. First, check your own tool
2. Which hosts
3. TLS endpoints
4. Reading the results
5. The client's half
6. Non-HTTP endpoints
7. Published keys and metadata
8. SSH
9. DNS
10. Tokens
11. The hop you cannot see
12. Without a shell, and checks an owner can do

## 1. First, check your own tool

A client can only observe an algorithm it can offer. Before any negative conclusion:

```bash
openssl version                       # OpenSSL 3.5+ is needed for ML-KEM hybrids
openssl list -tls-groups              # should list the hybrid groups you mean to test
```

On macOS `/usr/bin/openssl` is LibreSSL and cannot test hybrids. Look for another build (`which -a openssl`, Homebrew's `openssl@3`), or use a runtime that bundles a recent TLS stack. If nothing capable is available, report hybrid support as unverified and give the owner the command to run elsewhere.

## 2. Which hosts

The address someone gives you is rarely the only one. To find the others from outside:

- follow redirects (`curl -sIL https://HOST`): the apex and `www` are often served differently;
- read the page's HTML and its scripts for the hosts the browser will call: API, sign-in, storage, analytics, scripts loaded from a CDN;
- look at DNS: a `CNAME` names the platform behind a custom domain;
- read response headers (`server`, `via`, and platform-specific ones) to see who answered.

From code, the same list comes from environment templates, client configuration and deployment files.

Sort them before probing: what serves this app (the owner's domains and the addresses a platform created for this project) gets the full probe, and a shared service the app merely uses gets `--quick`.

## 3. TLS endpoints

The bundled script runs the handshakes below and reads the chain in one pass:

```bash
python3 scripts/tls_probe.py example.com api.example.com:8443
python3 scripts/tls_probe.py example.com --on 2027-03-15     # is today's certificate still in service that day?
python3 scripts/tls_probe.py api.vendor.com --quick          # a single handshake, for a host that is not the owner's
python3 scripts/tls_probe.py --chain-file fullchain.pem      # a certificate file, when there is no server to reach
python3 scripts/tls_probe.py example.com --json
```

A full probe makes about ten handshakes. It reports the key establishment for a current and for a classical-only client, the protocol versions, a summary of the chain (the leaf, the keys of the authorities above it, the expiry), the full chain, and any second certificate served to clients that offer a different signature family.

The manual equivalents, for when the script cannot run, when you need something it does not cover, or when you hand a check to the owner:

```bash
# Does the server accept a hybrid when it is the only thing offered?
openssl s_client -connect HOST:443 -servername HOST -groups X25519MLKEM768 -tls1_3 </dev/null 2>&1 \
  | grep -E 'Negotiated TLS1.3 group|Temp Key|New, '

# What does a modern client get (hybrid first, classical after)?
openssl s_client -connect HOST:443 -servername HOST -groups X25519MLKEM768:X25519:P-256:P-384 </dev/null 2>&1 \
  | grep -E 'Negotiated TLS1.3 group|Temp Key|New, '

# What does an older, classical-only client get?
openssl s_client -connect HOST:443 -servername HOST -groups X25519:P-256:P-384 </dev/null 2>&1 \
  | grep -E 'Negotiated TLS1.3 group|Temp Key|New, '

# Which protocol versions are accepted?
openssl s_client -connect HOST:443 -servername HOST -tls1_3 </dev/null 2>&1 | grep 'New, '
openssl s_client -connect HOST:443 -servername HOST -tls1_2 </dev/null 2>&1 | grep 'New, '

# The chain as served, leaf first. OpenSSL 3 prints the key type of each certificate on the "a:PKEY" line.
openssl s_client -connect HOST:443 -servername HOST -showcerts </dev/null 2>/dev/null \
  | grep -E '^ *[0-9]+ s:|i:|a:PKEY|v:Not'

# Is a second certificate served to clients that only verify RSA signatures?
openssl s_client -connect HOST:443 -servername HOST -sigalgs rsa_pss_rsae_sha256:rsa_pkcs1_sha256 </dev/null 2>/dev/null \
  | grep -E '^ *[0-9]+ s:|i:|a:PKEY'

# Every certificate in a file
openssl crl2pkcs7 -nocrl -certfile fullchain.pem | openssl pkcs7 -print_certs -text -noout \
  | grep -E 'Subject:|Issuer:|Not After|Public Key Algorithm|Public-Key|NIST CURVE'
```

Always pass `-servername`: many hosts serve a different certificate without it.

## 4. Reading the results

- **Negotiated group** is the key establishment actually used. A hybrid name (for example one containing `MLKEM`) means the session key survives the failure of either half.
- **Other hybrids refused** is normal. One accepted hybrid is enough, and X25519MLKEM768 is the one browsers offer.
- **Classical-only fallback** working is normal and usually desirable, since old clients still need to connect. It becomes a finding only when the owner needs to guarantee a hybrid, which is rare.
- **Protocol versions**: hybrids exist for TLS 1.3 only. A server that refuses TLS 1.3 cannot offer one, whatever its library version.
- **Chain**: read every certificate, not just the first. Dated browser decisions have targeted the issuer's keys rather than the site's own. The key type and size of each certificate, and the algorithm each was signed with, are separate facts. An issuer's name does not tell you its key type: read the key. The root is usually not sent, and different clients may build a different path to a different root: say "as served".
- **Two certificates for one name**: the chain that matters for a browser rule is the one a browser is served, which is normally what a default modern handshake gets. A second chain for other clients is worth reporting and does not clear the first.
- **Expiry against a date**: if today's certificate expires before a cut-off, the certificate in service on that day does not exist yet. Report what is served today, say when it renews, and give the date on which to check again. If today's certificate outlives the cut-off, it is the one that will be judged.
- **Lifetime and renewal**: a certificate valid for 90 days or less from an automated issuer will pick up the issuer's changes at the next renewal. One issued by hand, or whose key file is copied around, will not.
- **Who terminates TLS**: response headers and the certificate's issuer usually show whether a CDN or platform edge answered. If so, you measured the edge.

One handshake can fail for reasons that have nothing to do with support (rate limits, a flaky network, a name that only resolves over IPv6). Repeat a surprising negative once before reporting it, and word a single observation as what it is: "not negotiated when offered", not "unsupported".

## 5. The client's half

For every outbound call the app makes, its own TLS library decides half of the outcome, and the server-side probe says nothing about it. Three ways to measure it, in order of preference:

```bash
# Inside the running service: which library, and what it negotiates with a host that reports it.
# Any site behind Cloudflare answers /cdn-cgi/trace with the "kex=" the caller negotiated.
python -c "import ssl,urllib.request as u; print(ssl.OPENSSL_VERSION); print([l for l in u.urlopen('https://www.cloudflare.com/cdn-cgi/trace').read().decode().split() if l.startswith(('tls=','kex='))])"
node -e "console.log(process.versions.openssl); fetch('https://www.cloudflare.com/cdn-cgi/trace').then(r=>r.text()).then(t=>console.log(t.match(/(tls|kex)=.*/g)))"

# On your own machine: run the same runtime version against a local server and read what it offers.
openssl s_server -accept 48443 -cert c.pem -key k.pem -groups X25519MLKEM768:X25519 -www   # then connect with the runtime
```

Failing both, read the base image and package versions and say the result is derived, not measured. Give the owner the one-liner to run in their container: it settles the question in a minute.

## 6. Non-HTTP endpoints

Databases, mail and directories often upgrade to TLS inside their own protocol:

```bash
python3 scripts/tls_probe.py db.example.com:5432 --starttls postgres
openssl s_client -connect db.example.com:5432 -starttls postgres -groups X25519MLKEM768 </dev/null
# also: -starttls smtp | imap | mysql | ldap
```

Managed databases frequently sit behind a pooler with its own TLS endpoint: the direct port and the pooler port are two separate measurements. Their certificates often come from the provider's private authority, so `Verify return code` will not be 0 with the system trust store. That is expected, and it means the client needs the provider's CA file to verify anything. The client's side of the question is in the code: does the driver verify the server certificate, with which CA file, and which TLS library does that process use?

## 7. Published keys and metadata

Systems that issue tokens usually publish their verification keys. The path varies by platform, so start from the discovery document when there is one:

```bash
curl -s https://ISSUER/.well-known/openid-configuration   # jwks_uri, supported signing algorithms
curl -s https://ISSUER/.well-known/jwks.json              # or the jwks_uri found above; some platforms nest it under a path such as /auth/v1/
```

For each key note `kty`, `crv` or the modulus size, `alg` and `kid`. More than one key, or keys with identifiers, suggests rotation is possible. An empty key set can mean a shared secret is in use. SAML metadata (`/metadata`, `/saml/metadata`) shows the signing certificate and its algorithm in the same way.

These are public by design. Fetch them, do not guess them, and never print a private key or a token you come across.

## 8. SSH

```bash
ssh -Q kex                                           # what your client can offer
ssh -F /dev/null -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no \
    -o BatchMode=yes -o PreferredAuthentications=none -vv HOST exit 2>&1 \
  | grep -E 'kex: algorithm|kex: host key algorithm|Server host key'
ssh-keyscan -t rsa,ecdsa,ed25519 HOST 2>/dev/null    # host key types on offer
```

The key exchange line shows whether a post-quantum hybrid was negotiated. The host key type is a signature question and is classical almost everywhere today. The command connects without logging in and without touching the user's SSH configuration or known hosts. The same limits apply as for TLS: the owner's servers freely, and a single connection to a service the app depends on, such as its code host.

## 9. DNS

```bash
dig +short TXT SELECTOR._domainkey.example.com   # mail-signing (DKIM) key: type and size
dig +short DNSKEY example.com                    # DNSSEC, if enabled: algorithm number
dig +short CAA example.com                       # which CAs may issue: who controls the chain
dig +short CNAME www.example.com                 # which platform serves the name
```

Mail-signing keys are short-lived signatures: low stakes, but an undersized key (RSA 1024) is worth a line as hygiene.

## 10. Tokens

When the owner provides a token from their own session, decode only its header to read `alg` and `kid`. Never print a token or its signature, and never decode someone else's.

```bash
echo "$TOKEN" | cut -d. -f1 | base64 -d 2>/dev/null    # header only
```

## 11. The hop you cannot see

From outside you measure the first TLS termination. Behind it there may be an edge-to-origin connection, service-to-service calls, and connections to databases and queues on private networks. Establish these from config, platform settings or the owner. An origin reachable directly, bypassing the edge, is a separate endpoint to measure. Whatever remains unknown goes in "Could not verify" with the question that would settle it.

## 12. Without a shell, and checks an owner can do

If you cannot run commands, mark everything not observed as unverified, and do not fill the gap with what a platform's documentation says it does. Hand over a check instead. The same checks are what you give an owner who has to look again on a later date, so write them for the person who will do them.

For someone comfortable with a terminal: the commands of section 3, with what each answer would mean.

For someone who is not:

- **The certificate chain, in a desktop browser.** Open the site, click the icon at the left of the address bar, then "Connection is secure", then "Certificate is valid" (wording varies by browser). The details view lists the chain from the site's certificate up to the root. Select each certificate above the site's own and read its public key field: the algorithm and the curve or size are what matter, not the issuer's name.
- **The key exchange, in a Chromium browser.** Open developer tools (F12), then the "Privacy and security" or "Security" panel, and reload: the connection line names the key exchange, for example X25519MLKEM768.
- **A message to send.** When the fix belongs to a host, write the question for them to paste: which chain will this site's next renewal use, and by when. An owner who cannot read a chain can still ask, and a written answer is evidence.

Say what each possible answer means and what to do in each case. A check with a wrong rule of thumb ("fine if the issuer's name changed") is worse than no check.
