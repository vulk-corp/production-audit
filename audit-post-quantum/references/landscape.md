# Landscape snapshot

**As of 6 December 2026.** This file goes stale fast. Treat every line as "true on that date". Before a finding leans on a dated item, confirm it at the linked source, whatever the age of this file, and look for what has changed since. Put the date you checked in the report. If you cannot check, give this snapshot's date.

Each item is marked with how certain it is:

- **[decision]** a published decision or standard, with a date
- **[guidance]** a recommendation from an authority or a vendor
- **[inference]** informed reading by practitioners, not confirmed
- **[fact]** a technical property that does not depend on the news

## Contents

1. What happened in late 2026
2. Standards and algorithm names
3. Published dates
4. What supports hybrid key establishment
5. What does not exist yet
6. Interim choices where no post-quantum option exists
7. Sizes
8. Finding a platform's or vendor's position

## 1. What happened in late 2026

- **[decision]** 2 Dec 2026: joint statement from the US Office of the National Cyber Director, NSA and CISA. Its words: "American SI companies have disclosed discoveries that impact the security of some cryptography currently in use". Their assessment: this does "not present an immediate and widespread threat". They ask industry and government to upgrade "expeditiously". Sources: [statement (PDF)](https://www.whitehouse.gov/wp-content/uploads/2026/12/Encryption-Statement.pdf), [CISA](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities).
- **[guidance]** 2 Dec 2026: NSA press release and advisory "Immediate Actions to Push Toward Post-Quantum", addressed to owners, operators and vendors of US national security systems, not to every business. It names both the new discoveries and the existing quantum concern, and notes that adversaries already record encrypted traffic to decrypt later. Asks: inventory cryptographic dependencies, ensure cryptographic agility, verify vendor readiness, move to post-quantum algorithms. Source: [NSA press release](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/). That page refuses automated requests: the joint statement above carries the assessment, and anything else you quote from the advisory comes from a secondary source, to be named as one.
- **[inference]** The weakness itself is unpublished. Cryptographers reading the advisory's wording, and the moves by browsers below, infer that 256-bit elliptic curves (P-256, and possibly the Curve25519 family: X25519, Ed25519) are affected, and that larger classical keys (P-384, RSA 3072 and up) are treated as an acceptable stopgap. Mozilla described its understanding as a substantial advance in classical cryptanalysis of at least one widely used public-key system, a narrow threat to high-value targets for now. None of this is confirmed. Do not tell an owner that a named curve "is broken". A practitioner's reading: [Filippo Valsorda](https://words.filippo.io/nsa-advisory/).
- **[inference]** A separate theoretical result (30 Nov 2026) concerns the lattice mathematics underneath the new post-quantum standards. Reported assessments call it far from a break. It is one more reason to prefer hybrids and to value agility over any single algorithm.
- **[fact]** The driver is therefore not only quantum computers. "Post-quantum readiness" in practice means readiness for public-key algorithms to be withdrawn, for whatever reason.

## 2. Standards and algorithm names

- **[decision]** NIST post-quantum standards (August 2024): FIPS 203 **ML-KEM** (key establishment; formerly Kyber), FIPS 204 **ML-DSA** (signatures; formerly Dilithium), FIPS 205 **SLH-DSA** (hash-based signatures; formerly SPHINCS+).
- **[decision]** NIST IR 8547, final version of 27 October 2026: quantum-vulnerable public-key algorithms (RSA, ECDSA, EdDSA, Diffie-Hellman and its elliptic-curve forms) are deprecated after 2030 and disallowed after 2035 for US federal use, at every approved key size (tables 2 and 4 of the final text). The 2024 draft limited the 2030 step to the weakest sizes, and older summaries still say so. It binds US federal systems. Everyone else meets it as the reference their customers quote. Source: [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final). The landing page gives the status and the date, and the tables are in the PDF it links.
- **[guidance]** European Union, coordinated roadmap of 23 June 2025: member states "should start transitioning to post-quantum cryptography by the end of 2026", and critical infrastructures should move "no later than by the end of 2030". Source: [European Commission](https://digital-strategy.ec.europa.eu/en/news/eu-reinforces-its-cybersecurity-post-quantum-cryptography). National agencies publish their own timetables: an owner outside the US is asked about those, so look up the one that applies.
- **[guidance]** France, ANSSI: the agency aims to require post-quantum cryptography for products entering its qualification scheme from 2027, and says that buying products without it will not be reasonable after 2030. Source: [ANSSI, cryptographie post-quantique](https://cyber.gouv.fr/enjeux-technologiques/cryptographie-post-quantique/), in French. The site sometimes answers a scripted request with an empty page.
- **[decision]** US national security systems follow CNSA 2.0 (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384 or SHA-512). The earlier CNSA 1.0 suite is the classical level often cited as an interim floor: P-384 and RSA of at least 3072 bits.
- **[fact]** Hybrid key establishment for TLS 1.3 combines a classical and a post-quantum group. The widely deployed one is **X25519MLKEM768**. Others exist (SecP256r1MLKEM768, SecP384r1MLKEM1024), and a server that accepts only the first is behaving normally. Hybrids are defined for TLS 1.3 only, so a server limited to TLS 1.2 cannot offer one.
- **[fact]** Symmetric algorithms and hashes are not what is in question: AES (256-bit keys where a long horizon matters), SHA-2 and SHA-3, HMAC, and password hashing (argon2, scrypt, bcrypt) stand.

## 3. Published dates

Several unrelated changes to public certificates share the date **15 March 2027**. When someone says "the certificate change in March", establish which they mean and test for the first in any case, since it is the one that takes a site down.

- **[decision]** Chrome, authority keys: "As of March 15, 2027, Chrome intends to stop trusting Certification Authority (CA) keys using ECDSA P-256." A site whose chain contains such a CA key, root or intermediate, gets a full-page warning. This is about the issuer's keys in the chain, not the site's own key. Chrome also encourages moving the site's own key off P-256 and enabling X25519MLKEM768, without a date. Source: [Keeping HTTPS connections safe in Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/), 3 Dec 2026. The date is in that post only: the root programme's policy page, last revised in February 2026, does not mention it.
- **[decision]** Certificate lifetimes: a public certificate may be valid for at most 200 days if issued from 15 March 2026, 100 days from 15 March 2027, 47 days from 15 March 2029. A "one-year" public certificate can no longer exist, and manual renewal becomes a twice-yearly, then monthly, job. Sources: the steps are in the "Relevant Dates" table and section 6.3.2 of the [Baseline Requirements](https://github.com/cabforum/servercert/blob/main/docs/BR.md) (a script reads the [raw file](https://raw.githubusercontent.com/cabforum/servercert/main/docs/BR.md), not that page). The page of [ballot SC-081v3](https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/), which decided them, shows only the end points.
- **[decision]** Chrome Root Program policy, section 1.3.2: subscriber certificates "issued on or after March 15, 2027, MUST include the extendedKeyUsage extension" and assert server authentication only. It affects code that presents a public certificate as a client certificate. To test from outside, read the usage of the leaf (the probe prints it). Source: [Chrome Root Program policy](https://googlechrome.github.io/chromerootprogram/crp/policy), version 1.8.
- **[decision]** The same policy requires, from the same day, that certificate authorities support automated issuance. That is an obligation on the authority, with nothing to test on a site. It is one more reason a certificate issued by hand is a liability.

What follows from the first one:

- **[fact]** The outcome on the day depends on the certificate in service that day. A certificate issued for N days is still in service on a cut-off only if it was issued less than N days before it: with lifetimes of 90 days or less, anything issued before mid-December 2026 has expired by 15 March 2027, so what matters is which chain a later renewal gets. A renewal made before the issuer changes anything can still carry the old chain: read the new certificate's expiry against the cut-off before calling a host settled. A certificate issued by hand for 200 days may still be in service: its chain has to be read now.
- **[fact]** Automated issuers renew well before expiry, often with a third of the lifetime left, and not on a day anyone announces. Cloudflare, which fronts many app platforms, says that certificates on its customers' hostnames "have a 90-day validity period and are available for renewal 30 days before their expiration" ([Cloudflare for SaaS, renewing certificates](https://developers.cloudflare.com/cloudflare-for-platforms/cloudflare-for-saas/security/certificate-management/issue-and-validate/renew-certificates/)). The first date on which a replacement is certain to be the one served is the day after the current certificate expires.
- **[decision]** Google Trust Services, 3 Dec 2026, in two places that say different things, and one of them has changed since. Its update: it "will temporarily stop ECDSA issuance until new ECDSA intermediates with NIST P-384 or higher keys have been deployed", and, in the version last updated on 5 Dec 2026, it "will revoke all P-256 intermediates within the next 90 days" ([issuing CA defaults](https://developers.google.com/public-key-infrastructure/updates/december2026-issuing-ca-defaults)). Ninety days from those dates is the first days of March 2027, before Chrome's date, and a revoked intermediate fails in every client that checks it, not in Chrome alone. The page gives no day: read it again. Its status page: it "will be changing the default issuance profile to issue certificates chaining up to GTS R1 until further notice", its RSA root, and is "limiting issuance from these chains with a goal of preventing further issuance by the end of next week" ([incident](https://status.pki.goog/incidents/VSQyEJ7pzBoGYGBAkbUG)). So issuance from the P-256 intermediates had not necessarily stopped on that day. Sites on those intermediates (common behind Cloudflare, and so behind many app platforms) are expected to change chain at a renewal after the stop. Read a specific host after its renewal instead of assuming.
- **[fact]** An edge can hold two certificates for one name, usually one RSA and one elliptic-curve, and pick by what the client offers. A current browser normally gets the elliptic-curve one. Seeing that an RSA chain exists does not clear the host: read the chain a browser is served.
- **[fact]** A browser's distrust is enforced by that browser only. curl, server-side runtimes and uptime monitors use other trust rules and will keep succeeding.
- **[fact]** A site that sends a Strict-Transport-Security header gets no "proceed anyway" button on a certificate error. For such a site the warning is a hard stop.
- **[inference]** The rule is described for page visits. Requests a page makes in the background to an affected host (sign-in, API, scripts) are expected to fail too, without a visible warning, which would look like a broken login and not like a certificate problem.

Other positions, without a fixed date:

- **[guidance]** Mozilla (3 Dec 2026): no fixed date. Firefox prefers X25519MLKEM768, and P-384 where a hybrid is unavailable.
- **[guidance]** Let's Encrypt (3 Dec 2026): recommends that ACME clients request P-384 or RSA 3072 keys by default, and aims to issue post-quantum certificates (Merkle Tree Certificates signed with ML-DSA) from early 2027, no firm date. Sources: [cryptographic algorithms](https://letsencrypt.org/2026/12/03/crypto-algorithms), [post-quantum certificates](https://letsencrypt.org/2026/06/03/pq-certs.html).
- **[guidance]** Cloudflare (3 Dec 2026): fully post-quantum during 2027, including tokens and SSH by mid-year, and it will require the same of its critical vendors. Expect customers and partners to start asking suppliers for their post-quantum position. Source: [Project Quantum Leap](https://blog.cloudflare.com/project-quantum-leap/).

## 4. What supports hybrid key establishment

Check the release notes of the exact version before asserting anything.

- **[fact]** OpenSSL 3.5 and later, where a default client offers X25519MLKEM768 without any setting; Go 1.24 and later; Node.js 22.20 and later on the 22 line and 24.5 and later (the [Node release index](https://nodejs.org/dist/index.json) gives the OpenSSL bundled with every release: 3.5 from those versions). Current major browsers offer a hybrid by default, and Chrome has offered X25519MLKEM768 since version 131. A browser bundled by an automation library is the Chromium of that library's release date, not today's: read its version.
- **[fact]** A runtime that links the operating system's TLS library inherits that library's version, whatever the language version. Python, Ruby and PHP on Linux normally use the system OpenSSL. Debian 12 ships OpenSSL 3.0, Debian 13 ships 3.5; the same split exists across releases of other distributions. A current language runtime on an old base image is therefore classical-only on its outbound connections. OpenSSL 3.0 itself left upstream support in September 2026: distributions keep patching their own builds, which fixes flaws and adds no algorithm.
- **[fact]** Not everything in a container uses the system library. Runtimes that bundle their own TLS stack (Go, Node.js, Java, .NET on some systems, Rust with rustls, anything on BoringSSL) depend on the runtime's version. So do standalone Python builds, and binary packages that carry their own copy: a database driver installed as a binary wheel brings its own libpq and OpenSSL, and cryptography packages bring theirs. Upgrading the base image changes only what links to it.
- **[fact]** Floating image tags move between distribution releases at different times for different images. Read which release a tag points to today instead of assuming, and prefer tags that name the release.
- **[fact]** macOS ships LibreSSL as `/usr/bin/openssl`, with no hybrid support. A probe run with it cannot test hybrids.
- **[fact]** Databases: PostgreSQL up to 17 accepts a single curve (`ssl_ecdh_curve`, P-256 by default). PostgreSQL 18 accepts a list (`ssl_groups`, default `X25519:prime256v1`), so a hybrid has to be added on purpose even on OpenSSL 3.5. Managed databases and their connection poolers were mostly classical-only when measured in December 2026.
- **[fact]** SSH: OpenSSH has offered a post-quantum hybrid key exchange by default since 9.0 (sntrup761x25519) and uses mlkem768x25519 by default since 10.0. Host and user keys are still classical in most deployments. SSH libraries embedded in applications keep their own algorithm lists and lag behind OpenSSH: read the changelog from the pinned version to the latest, for what was added and for what was removed.
- **[fact]** File and backup encryption: GnuPG 2.5 can encrypt to ML-KEM ("Kyber") subkeys and has no post-quantum signatures yet; recent releases of age have a hybrid post-quantum recipient type. Older versions of both are classical only.

## 5. What does not exist yet

Do not fault an owner for the absence of something they cannot obtain.

- **[fact]** Publicly trusted post-quantum certificates are not generally available. They are expected during 2027. Until then every public site authenticates with a classical certificate, and hybrid key establishment protects the traffic.
- **[fact]** Post-quantum signatures for login tokens are not offered by mainstream identity platforms yet. Several say they are evaluating larger classical curves as an interim step and ML-DSA after that.
- **[fact]** Passkeys and hardware authenticators still sign with classical algorithms chosen by the device.

## 6. Interim choices where no post-quantum option exists

- **[guidance]** Key establishment: enable a hybrid wherever both ends support it. This is available today and is the single most useful step.
- **[guidance]** Signatures and certificates: where a post-quantum algorithm cannot be used yet, current guidance treats P-384 or RSA of 3072 bits and more as the interim level, ahead of 256-bit curves and RSA 2048. This is a stopgap, to weigh against the cost of the change, not a destination.
- **[guidance]** Platform vendors advise against rotating keys in a hurry, against switching asymmetric token signing to a shared secret, and against adding a "quantum-safe" layer in front of an app.

## 7. Sizes

**[fact]** Approximate sizes in bytes, for judging what a migration will not fit into. Text encodings add to them: base64 turns every 3 bytes into 4 characters, hexadecimal doubles the length.

| Algorithm | Public key | Signature or ciphertext |
|---|---|---|
| ECDSA P-256 / Ed25519 | 32 to 65 | 64 |
| ECDSA P-384 | 49 to 97 | 96 |
| RSA 2048 | 256 | 256 |
| RSA 3072 | 384 | 384 |
| RSA 4096 | 512 | 512 |
| ML-KEM-768 | 1,184 | 1,088 (ciphertext) |
| ML-KEM-1024 | 1,568 | 1,568 (ciphertext) |
| ML-DSA-44 | 1,312 | 2,420 |
| ML-DSA-65 | 1,952 | 3,309 |
| ML-DSA-87 | 2,592 | 4,627 |

A signed token carrying an ML-DSA signature grows by several kilobytes after encoding, which matters for cookies (about 4 KB), request headers, URLs and QR codes. A hybrid TLS handshake is roughly a kilobyte larger than a classical one, which a few old network devices mishandle.

## 8. Finding a platform's or vendor's position

Many hosting, database, identity and API providers published a statement in the first days of December 2026 (search "<provider> post-quantum"), and many had published nothing. Read the provider's own page, note its date, and then measure what it actually serves: statements describe the default path, and an app on a custom domain, a direct database connection or an older plan may not be on it. A third-party test on 3 Dec 2026 found most developer platforms negotiating a hybrid, with notable exceptions among code hosts, package registries and payment and mail APIs. Such lists age in weeks: measure, do not quote.
