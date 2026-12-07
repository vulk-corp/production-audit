# Where public-key cryptography hides

A memory aid, grouped by primitive. It is not a checklist and not complete: every stack has places of its own. Use it after you have drawn the connection and trust map, to ask "what have I not looked at?".

For each place, the same four questions apply: what does it protect and for how long, who controls each end, how is the algorithm chosen, and what would it take to change.

## Key establishment (fails retroactively: recorded traffic)

- Public web traffic: the edge or server that terminates TLS, per hostname, including custom and preview domains
- The leg behind the edge: CDN or proxy to origin, ingress to service, service mesh
- Calls a page makes from the browser to other hosts: API, sign-in, storage, scripts loaded from a CDN
- Outbound calls made by the server: third-party APIs, model providers, payment, mail, storage, webhooks it sends. The client's TLS library decides half of this
- Data stores and infrastructure: database, pooler, cache, queue, search, object storage, including "internal" links that cross a network you do not own
- Operator and automation access: SSH, VPN, bastions, remote desktop, CI runners reaching servers and databases, a laptop pulling a dump
- SSH and SFTP opened by the application itself through a library, which has its own algorithm lists
- Mobile, desktop, device and embedded clients talking to the backend
- Messaging and real-time protocols: WebRTC, MQTT, custom sockets, end-to-end encrypted chat
- Server and client TLS configuration files: protocol versions, group or curve lists, cipher lists
- The same settings expressed in code: options passed to an HTTP client, agent or socket
- A standby or failover path, which may sit on a different platform with different behaviour

## Public-key encryption (fails retroactively: stored ciphertext)

- Envelope encryption where a data key is wrapped by an asymmetric key, in the app or in a key management service
- Backups, exports and archives encrypted to a recipient's public key with a file-encryption tool, how long they are kept, and whether a restore has been tried
- Files or fields encrypted in the browser or client for another party
- Encrypted tokens and encrypted assertions
- End-to-end encryption between users, and key escrow or recovery schemes
- Secrets encrypted to a public key in repositories and deployment tooling
- Encrypted mail and document exchange with partners
- Old copies: a re-encryption does not reach the backups taken before it

## Signatures (fail going forward: slow to replace)

- Certificates: the public chain, private or internal certificate authorities, client certificates, device identities
- Login and API tokens: who signs, every place that verifies, how the verifier obtains the key
- Single sign-on: assertions and metadata exchanged with identity providers and customers' directories
- Passkeys and hardware authenticators
- Requests signed with a key pair: cloud APIs, partner and banking APIs, webhooks received or sent with asymmetric signatures
- Signed URLs and cookies issued with a private key
- Software supply chain: release and update signatures, package and container signatures, commit signing, build attestations
- Licence keys, activation files, vouchers, tickets
- Documents and records that must be believed for years: e-signatures, invoices, audit logs, timestamps
- Mail signing and DNS signing
- Blockchain and wallet keys, where the public key is exposed for good

## Where the choice is made

- A literal in code, repeated or central
- A library default, which changes with the library version
- A configuration value or environment variable
- A platform or vendor setting outside the repository
- A partner's requirement, a certification, a regulation or a hardware limit (security modules, smart cards, authenticators)
- The other end: a client or device that only speaks what it was built with

## Where a check silently does not happen

- An HTTP or socket client with certificate verification switched off, sometimes only in one environment
- A headless browser or a scraping library told to ignore certificate errors, by an option, a launch flag, or the library's own default. The option and the flag can disagree: read both
- A database driver left on its default: several default to "encrypt if offered" or "encrypt without checking the certificate", and a "require" mode often checks neither the authority nor the name unless a CA file is supplied
- A server certificate issued by a provider's private authority, with no copy of that authority anywhere in the app: nothing could verify it
- Token verification that accepts the algorithm announced by the token, or skips expiry or audience
- Single sign-on that verifies the signature of an assertion but not who it was issued for, or whether it was asked for
- A signature computed and stored but never verified on the way back
- One connection string read by two libraries that spell the TLS option differently: a fix written into the address reaches one and breaks the other
- A feature of the app that itself judges someone else's certificate or signature (a monitor, a link checker, a compliance check): its verdict follows its own library's rules, not a browser's
- An SSH client that accepts any host key, or pins one with an obsolete signature algorithm forced on

## What makes a change slow

- Algorithm or key names scattered through code and tests
- Stored data and tokens that carry no identifier of the algorithm and key that produced them
- Verification keys pasted into configuration instead of fetched by identifier, and the number of places holding a copy
- Pinned certificates, keys, fingerprints and CA bundles, including inside shipped apps and inside packages that carry their own trust store
- Fixed sizes: columns, buffers, headers, cookies, URLs, QR codes, radio and packet payloads
- One key shared by many services, or a rotation that has never been rehearsed
- Runtimes, base images and libraries that are out of support or pinned far back, and nothing that proposes their updates
- Several TLS libraries in one deployable unit, of which an upgrade moves only one
- An upgrade that brings the new algorithm and removes an old one the other end still requires
- An image tag that nobody rebuilds, or a floating tag that moved without anyone deciding it
- No lockfile, or one without hashes: the trust store and the cryptography packages are whatever was newest on build day
- Renewal notes that no longer match the configuration, so that a service keeps serving an old certificate
- Clients, devices or firmware that cannot be updated, or only slowly
- Certificates and keys issued by hand, and nobody watching what the served chain looks like
- Dependence on a partner's timetable

## Not the subject, but worth clearing

Recognise these so they can be listed as fine rather than raised as findings: symmetric encryption of data at rest, password hashing, keyed hashes for webhooks and cookies, checksums, random identifiers. Flag only clearly broken or undersized choices, as ordinary hygiene.
