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
12. What an image tag or a package contains
13. Stored ciphertext: backups and files
14. Without a shell, and checks an owner can do

## 1. First, check your own tool

A client can only observe an algorithm it can offer. Before any negative conclusion:

```bash
openssl version                       # OpenSSL 3.5+ is needed for ML-KEM hybrids
openssl list -tls-groups              # should list the hybrid groups you mean to test
```

On macOS `/usr/bin/openssl` is LibreSSL and cannot test hybrids. Look for another build (`which -a openssl`, Homebrew's `openssl@3`), or use a runtime that bundles a recent TLS stack. If nothing capable is available, report hybrid support as unverified and give the owner the command to run elsewhere.

## 2. Which hosts

The address someone gives you is rarely the only one. The bundled script does the first pass from outside:

```bash
python3 scripts/page_hosts.py https://example.com https://app.example.com/login
```

It follows redirects (the apex and `www` are often served differently), reads the page, its scripts and stylesheets and the script chunks those name in turn, and prints every hostname with where it was found: loaded by the page, listed in a response header such as a security policy, named elsewhere in the HTML, or only present in script text. It also prints the headers that show who answered. Sign-in and API hosts often sit only in a chunk loaded after the first click, which is why reading the page alone misses them. Script text also names documentation sites and hosts that are never called: judge each name, and add `--context` to see what is loaded from a host, or the text around a name that is only mentioned. A name sitting next to a setting such as an API or sign-in address is called. One inside an error message or a licence comment is not.

What it cannot see: hostnames assembled at run time, pages behind a login, and anything the server calls. For those:

- look at DNS: a `CNAME` names the platform behind a custom domain;
- search the certificate-transparency logs for the owner's domain. Every publicly issued certificate is recorded there, so they show subdomains that no page links to, such as a sign-in or API name on a custom domain. `https://crt.sh/?q=%25.example.com&output=json` is one public search (each row's `name_value` holds the names on one certificate); it is often slow or unavailable, so retry. A name found there may be retired: resolve it before probing;
- from code, read environment templates, client configuration and deployment files;
- a platform's naming convention gives the rest (a project reference found in a page gives the name of its database host). A name obtained that way is derived, not read: say so.

If you do this by hand with `curl` and `grep`, minified bundles are long single lines that some `grep` builds treat as binary: use `LC_ALL=C grep -a`.

The same files show whether the live app is the code you were given: a release or commit identifier passed to an error-monitoring library, a version string, a build identifier in a response header, or simply the hash of a public file that also exists in the repository.

Sort them before probing: what serves this app (the owner's domains and the addresses a platform created for this project) gets the full probe, and a shared service the app merely uses gets `--quick`.

## 3. TLS endpoints

The bundled script runs the handshakes below and reads the chain in one pass:

```bash
python3 scripts/tls_probe.py example.com api.example.com:8443
python3 scripts/tls_probe.py example.com --on 2027-03-15     # is today's certificate still in service that day?
python3 scripts/tls_probe.py a.example.com b.example.com --on 2027-03-15 --flag-ca-key "EC P-256"
python3 scripts/tls_probe.py a.example.com b.example.com c.example.com --quick --summary   # many hosts, one row each
python3 scripts/tls_probe.py api.vendor.com --quick          # a single handshake, for a host that is not the owner's
python3 scripts/tls_probe.py standby.host.example --servername api.example.com   # another address answering for the name
python3 scripts/tls_probe.py --chain-file fullchain.pem      # a certificate file, when there is no server to reach
python3 scripts/tls_probe.py example.com --json
```

A full probe makes about a dozen handshakes. It reports the key establishment for a current and for a classical-only client, which hybrid and classical groups the server accepts when each is offered alone (a server frozen on one curve shows there), the protocol versions, a summary of the chain (the leaf with what it may be used for, the keys of the authorities above it, the expiry), the full chain, and any second certificate served to clients that offer a different signature family. With several hosts it closes with one row per host. With `--on`, it also gives the earliest issue date a certificate of that lifetime needs to be in service on the date: a renewal made before it expires before the date too, and is not the one that counts.

`--flag-ca-key` takes the key type a dated rule names, written as the script prints key types. It is a text match on the certificates above the leaf: which key type a rule targets is yours to read at its source.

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

Three things about this output trip people up, and matter when you hand a command to someone else:

- The key exchange shows on a `Negotiated TLS1.3 group` line for a hybrid and on a `Temp Key` line for a classical one (`Peer Temp Key: X25519`). The `grep` above catches both.
- The `a:PKEY` line changes with the OpenSSL version. A P-256 key reads `EC, (prime256v1)` on recent 3.x and `id-ecPublicKey, 256 (bit)` on older 3.x; P-384 reads `secp384r1` or `384 (bit)`. Give both spellings.
- LibreSSL, which is `/usr/bin/openssl` on macOS, prints no `a:PKEY` line at all: the reader sees subjects and no key types, and may conclude that nothing is wrong. Say which `openssl` to use, or hand over the command below.

To hand someone a chain check on a live host, this form works with LibreSSL and with every OpenSSL:

```bash
H=www.example.com
openssl s_client -connect $H:443 -servername $H -showcerts </dev/null 2>/dev/null \
  | openssl crl2pkcs7 -nocrl -certfile /dev/stdin | openssl pkcs7 -print_certs -text -noout \
  | grep -E 'Subject:|Not After|Public-Key|NIST CURVE'
```

It prints one block per certificate, each starting with its `Not After` line, followed by the subject, the key size and, for an elliptic-curve key, the curve. The first block is the site's own certificate: every later one is an authority. Tell the reader which block to look at, what it shows today and what each answer would mean. A server usually does not send the root, and a rule about authority keys covers it too: say that a clean result is strong and not final, and what completes it (the root's key read in a certificate viewer, or the host's written answer).

Browsers also use HTTP/3 where a host advertises it (an `alt-svc` header), and that is a separate handshake on UDP. `tls_probe.py HOST --h3` tests it where the header is present. By hand, `openssl s_client -quic -alpn h3 -connect HOST:443 -groups X25519MLKEM768` (OpenSSL 3.2 or later) does the same. That mode does not print the negotiated group, so offer the hybrid alone and see whether the handshake completes. Try it only where the header advertises `h3`: elsewhere the command hangs or ends on a protocol error, which says nothing about the server. Put a time limit on it. macOS has no `timeout` command: `perl -e 'alarm 15; exec @ARGV' openssl s_client ...` does the same.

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

A chain as served, or a `fullchain` file, usually stops below the root, and a rule about authority keys covers the root too. The `issuer` of the top certificate names it. Read its key in a browser's certificate viewer, in the operating system's trust store, or on the authority's own repository page. On macOS: `security find-certificate -a -c "ROOT NAME" -p /System/Library/Keychains/SystemRootCertificates.keychain | openssl x509 -noout -text | grep -E 'Subject:|Public-Key|NIST CURVE'`.

When the certificate itself is out of reach and only its issue date and lifetime are known (a renewal note, a README), the arithmetic still answers the dated question: `python3 -c "from datetime import date, timedelta; print(date(2026, 10, 2) + timedelta(days=199))"` gives the day it expires.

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

Failing both, read the base image and package versions (section 12) and say the result is derived, not measured. Give the owner the one-liner to run in their container: it settles the question in a minute. Name the command that really runs inside the running service: several platform tools also have one that runs on the owner's machine with the service's variables, and that one measures a laptop.

On a platform with no shell, the only place to run that line is a function deployed for the purpose. Deploying is a change: propose it, and leave the item unverified until the owner has done it. Pulling and running the owner's image on your own machine is their call as well: with nobody to ask, hand over the command. The same goes for pulling public images or installing the project's dependencies to rehearse a fix: it runs other people's code on the machine and takes time the question rarely asks for. Hand over the test (`nginx -t` on the new image) unless the owner asked for the rehearsal.

## 6. Non-HTTP endpoints

Databases, mail and directories often upgrade to TLS inside their own protocol:

```bash
python3 scripts/tls_probe.py db.example.com:5432 --starttls postgres
openssl s_client -connect db.example.com:5432 -starttls postgres -groups X25519MLKEM768 </dev/null
# also: -starttls smtp | imap | mysql | ldap
```

Managed databases frequently sit behind a pooler with its own TLS endpoint: the direct port and the pooler port are two separate measurements. Their certificates often come from the provider's private authority, so `Verify return code` will not be 0 with the system trust store. That is expected, and it means the client needs the provider's CA file to verify anything. The client's side of the question is in the code: does the driver verify the server certificate, with which CA file, and which TLS library does that process use?

Before recommending a stricter mode, test that it would pass, because a client told to verify fails closed:

```bash
python3 scripts/tls_probe.py db.example.com:5432 --starttls postgres --cafile provider-ca.pem
```

It says whether a client trusting only that file, and checking the name, would accept the server, and whether the chain also passes strict X.509 checks. Some runtimes apply those by default (Python 3.13's default context does) and refuse a private authority's chain that plain OpenSSL accepts: when the two answers differ, test the fix with the runtime the service runs. The provider publishes the file in its documentation or its dashboard. A driver that carries its own TLS library may be too old to know a mode or a setting that the documentation of the current version describes: read the version that is pinned. LibreSSL's `s_client` has no `-starttls postgres`. Some managed database names resolve over IPv6 only: from a machine without IPv6 they look unreachable, so check `dig +short AAAA` before concluding.

## 7. Published keys and metadata

Systems that issue tokens usually publish their verification keys. The path varies by platform, so start from the discovery document when there is one:

```bash
curl -s https://ISSUER/.well-known/openid-configuration   # jwks_uri, supported signing algorithms
curl -s https://ISSUER/.well-known/jwks.json              # or the jwks_uri found above; some platforms nest it under a path such as /auth/v1/
```

For each key note `kty`, `crv` or the modulus size, `alg` and `kid`. The discovery document lists what the platform is able to sign with, often the same list for every customer: the key set shows what this project actually uses. More than one key, or keys with identifiers, suggests rotation is possible. An empty key set can mean a shared secret is in use. SAML metadata (`/metadata`, `/saml/metadata`) shows the signing certificate and its algorithm in the same way.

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

Mail-signing keys are short-lived signatures: low stakes, but an undersized key (RSA 1024) is worth a line as hygiene. To read the size: `dig +short TXT SELECTOR._domainkey.example.com | tr -d '" \n' | sed 's/.*p=//; s/;.*//' | base64 -d | openssl pkey -pubin -inform DER -noout -text | head -1`. The selector cannot be listed from DNS. It is the `s=` value of the `DKIM-Signature` header in any message the domain has sent, and failing that the provider's documented default names.

## 10. Tokens

When the owner provides a token from their own session, decode only its header to read `alg` and `kid`. Never print a token or its signature, and never decode someone else's.

```bash
echo "$TOKEN" | cut -d. -f1 | base64 -d 2>/dev/null    # header only
```

## 11. The hop you cannot see

From outside you measure the first TLS termination. Behind it there may be an edge-to-origin connection, service-to-service calls, and connections to databases and queues on private networks. Establish these from config, platform settings or the owner. An origin reachable directly, bypassing the edge, is a separate endpoint to measure. Whatever remains unknown goes in "Could not verify" with the question that would settle it.

## 12. What an image tag or a package contains

A service negotiates with the TLS library inside its image, so "which release is this tag today, and which OpenSSL goes with it?" comes up in every audit of a containerised app. Without pulling anything:

```bash
python3 scripts/image_tag.py python:3.12-slim-bookworm nginx:1.18 node:18-alpine ghcr.io/owner/image:tag
```

It prints the build date, the version variables set in the image and the first build steps, which name the base distribution and its release. It then looks up the OpenSSL packaged in that Debian or Alpine release today, and the one bundled with the Node.js version the image declares (Node negotiates with its own, not the system's). Three things to read there:

- a floating tag (`python:3.12-slim`) may already point to a newer release than the one a neighbouring service pins by name;
- an old tag that is no longer rebuilt carries the libraries of its build date, with no security fixes since;
- the library version is derived from public indexes, not read from the image. Say so, and give the owner the one-liner of section 5 to turn it into a measurement.

For other bases, the distribution's package index for that release answers the same question. Compare the digests of two tags to see whether they are the same image.

When you recommend a newer base image, read the build file against it: packages installed by name may have been renamed or dropped in the new release, and the build then fails on the first line you did not touch. For Debian, the public package index answers by name and release: `curl -s "https://qa.debian.org/madison.php?package=libcups2,libcups2t64&table=debian&s=bookworm,trixie&a=amd64&text=on"` prints one line per package that exists in each release, so a name with no line for the new release is the one to fix.

For a library, the question is usually "what does this exact version do when my code sets no option?":

```bash
python3 scripts/package_file.py pypi asyncpg 0.31.0 --sha256 <hash from the lockfile>
python3 scripts/package_file.py npm @scope/name 2.1.0 --integrity sha512-<base64 from the lockfile> --only "package/src/*.js"
```

It downloads the published file into a new temporary folder (`--out DIR` chooses one, such as a working folder you were given), compares the hash you give with it, and unpacks it. Nothing is installed, imported or run. The public registry serves the same file as a private mirror named in a lockfile: the hash settles it. Then read the option's default, and the arguments the library hard-codes, which can override the option. `strings FILE | grep '^OpenSSL'` on a compiled library inside a package shows the TLS library it carries (with OpenSSL 3 the version string is in the `libcrypto` file, not in `libssl`).

A project with no lockfile, or one without hashes, gives nothing to compare with. That is worth a line in the report: the build takes whatever is newest that day, trust store and cryptography packages included.

## 13. Stored ciphertext: backups and files

What a file was encrypted to is written at its start, and reading it needs no key:

```bash
gpg --list-packets --list-only backup.sql.gpg      # "pubkey enc packet: ... algo 1" is RSA, 18 is elliptic-curve, 8 is the ML-KEM hybrid
gpg --list-keys --with-subkey-fingerprint ADDRESS  # the recipient key: algorithm, size, creation date
gpg --version                                      # 2.5 and later can encrypt to a post-quantum hybrid key
gpg --quick-generate-key "test <test@example.invalid>" pqc   # a throwaway hybrid key, in a temporary GNUPGHOME, to rehearse
head -c 300 backup.age | strings | head -3         # an age file names its recipient type on the second line
age-keygen -pq                                     # age 1.3 and later: a hybrid ML-KEM-768 recipient, starting with age1pq1
```

Add `--no-auto-key-locate` to any `gpg` command that names a recipient, or it may look the address up on the network. A new key protects new files only: the copies already stored stay encrypted to the old one until they are re-encrypted or expire. Ask how long they are kept and when a restore was last tried, since a key nobody has used to decrypt for years is a risk of its own.

## 14. Without a shell, and checks an owner can do

If you cannot run commands, mark everything not observed as unverified, and do not fill the gap with what a platform's documentation says it does. Hand over a check instead. The same checks are what you give an owner who has to look again on a later date, so write them for the person who will do them.

For someone comfortable with a terminal: the commands of section 3, with what each answer would mean and which `openssl` they need.

For someone who is not:

- **The certificate chain, in a desktop browser.** Open the site, click the icon at the left of the address bar, then "Connection is secure", then "Certificate is valid" (wording varies by browser and version). The details view lists the chain from the site's certificate up to the root. Select each certificate above the site's own and read its public key field: the algorithm and the curve or size are what matter, not the issuer's name. Chrome's details view has usually called that field "Subject Public Key Info"; Firefox ("Connection secure", "More information", "View Certificate") opens one tab per certificate with a "Public Key Info" block that states the curve. Labels move between versions, so name the field and say so, and give the host's written answer as the other way to know. One curve goes by three names depending on the viewer: P-256, prime256v1 and secp256r1 are the same, as are P-384 and secp384r1. A host with no page of its own (an API or a backend address) is checked the same way: open any address on it, and an error page shows the same certificate.
- **The key exchange, in a Chromium browser.** Open developer tools (F12), then the "Privacy and security" or "Security" panel, and reload: the connection line names the key exchange, for example X25519MLKEM768.
- **A message to send.** When the fix belongs to a host, write the question for them to paste: which chain will this site's next renewal use, and by when. An owner who cannot read a chain can still ask, and a written answer is evidence.

Say what each possible answer means and what to do in each case, including what the check shows today, so the reader knows they are looking at the right line. A check with a wrong rule of thumb ("fine if the issuer's name changed") is worse than no check. Run a command before handing it over, on a setup like the reader's when you can, and if you could not confirm the exact wording of a screen, say so and give a second route.

With nothing to reach, a throwaway chain gives the commands something to read. This one has an authority key of the kind a rule might name:

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout root.key -out root.pem -subj "/CN=Test Root P-384" -days 30 -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout int.key -out int.csr -subj "/CN=Test Intermediate P-256"
printf "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n" > ca.ext
openssl x509 -req -in int.csr -CA root.pem -CAkey root.key -CAcreateserial -out int.pem -days 30 -extfile ca.ext
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout leaf.key -out leaf.csr -subj "/CN=test.example"
printf "subjectAltName=DNS:test.example\nextendedKeyUsage=serverAuth\n" > leaf.ext
openssl x509 -req -in leaf.csr -CA int.pem -CAkey int.key -CAcreateserial -out leaf.pem -days 30 -extfile leaf.ext
cat leaf.pem int.pem > fullchain.pem
openssl s_server -accept 44399 -cert leaf.pem -key leaf.key -cert_chain int.pem -www &   # a local server, if a live check is needed: stop it afterwards
```

Needs OpenSSL 3. `tls_probe.py --chain-file fullchain.pem`, or the probe against `localhost:44399 --servername test.example`, then shows what the owner will see. A stand-in proves that the command works and what its output looks like. It proves nothing about the owner's server.
