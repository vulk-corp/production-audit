---
name: audit-post-quantum
description: Audit an app for post-quantum readiness, from its live endpoints, its code and config, or both. Finds where the app depends on public-key cryptography (key exchange, certificates, signatures, tokens, data encrypted to a key pair), what each use protects and for how long, who can change it, and how fast it could change. Use this whenever someone asks about post-quantum or quantum-safe cryptography, a PQC migration, "harvest now, decrypt later", ML-KEM, ML-DSA or hybrid key exchange, a cryptography inventory or CBOM, crypto-agility, a browser or certificate authority distrusting a key type or setting a deadline for certificates, an advisory saying an algorithm is weakened, a customer or security questionnaire about encryption, or simply "is my app's encryption still safe?", even when they never say "post-quantum".
---

# Post-quantum readiness audit

Find out how exposed this app is to its public-key cryptography failing, and how quickly it could move if it had to. Tell the owner what is theirs to do now, what to plan, what to watch, and what is fine.

This is an audit: read, measure, report. Change nothing. No code edits, no key rotation, no config changes, no dependency upgrades. A hurried cryptography change locks people out of their accounts and their data, which is worse than the risk being audited. Offer fixes at the end and apply one only when asked, one at a time.

## Start from the question

Someone asked something, in their own words: "is my app at risk?", "are these three sites ready for the change in March?", "what do I answer to this questionnaire?", "audit our monorepo". That question decides what the first lines of your answer say, how long the report is and which words it uses. Settle two things before measuring anything, and come back to them before writing.

- **Who will read the answer.** A founder who says they are not technical needs a verdict and a few things to do. An engineer wants evidence, file and line. A customer's security team wants a statement they can file. The same findings make three different reports.
- **What they named loosely.** People quote the news, not the standard: "the Chrome thing in March", "the NSA warning". Several changes can share a date or a headline. Work out which ones could be meant, test the app against each, and say which you tested. A precise answer about the wrong change is the most damaging mistake this audit can make, because it sounds finished.

## What "ready" means

Do not audit for "uses algorithm X". Named algorithms rise and fall: curves once considered safe get distrusted, and the post-quantum replacements are young and still being studied. An app that hard-codes this year's recommended algorithm is no more ready than one that hard-coded last year's.

An app is ready to the extent that four things are true:

1. **It knows where its public-key cryptography is.** Every place where something is agreed, signed, verified or encrypted with a key pair.
2. **Little of lasting value depends on it.** What each use protects, and for how long that protection has to hold.
3. **Every use has an owner who can change it.** The app's own code and config, the platform it runs on, a vendor it calls, or a client it cannot update.
4. **It can change quickly.** Swapping an algorithm or a key is a configuration change and a routine rotation, not a rewrite or a coordinated outage.

The audit measures those four things. The algorithm names of the day only help you judge the second.

## The primitives

Everything you find is one of these. Classify each use, because they fail in different ways and on different clocks.

| Primitive | What it does | Where it shows up | How it fails |
|---|---|---|---|
| Key establishment | Two parties agree a secret over an open channel | Handshakes of TLS, SSH, VPNs and messaging protocols | Retroactively. Traffic recorded today can be opened later, so the exposure exists now, before any attack is practical. |
| Public-key encryption | Encrypt to someone's public key | Wrapped data keys, encrypted backups and files, encrypted tokens, end-to-end encryption | Retroactively, and the ciphertext often sits in storage for years. |
| Digital signature | Prove who made something and that it is unchanged | Certificates, tokens, signed requests and URLs, software updates, signed documents, licences | Going forward only: a forgery needs a working attack at that moment. The danger is slowness. Roots of trust, clients already in the field and long-lived signed records take years to replace. |
| Symmetric encryption, hashes, MACs, password hashing | Protection from a shared secret, fingerprints | Data at rest, session cookies, webhook signatures, stored passwords | Not what this audit is about. Modern choices at sensible sizes hold. Record them as fine so nobody is left wondering. A genuinely broken or undersized one is worth a line, labelled as ordinary hygiene. |

## How to work

Use your judgment on order and depth: the questions matter more than the sequence. Scale the effort to the app and to the question. A static site on a managed host takes minutes. A system with its own protocols, devices in the field or regulated data deserves a real investigation.

### 1. Establish what you can see

You may have source code, config and infrastructure files, a live URL, access to a platform, a person to ask, or only some of these. Each view shows what the others cannot:

- **Code and config** show intent: which algorithms are asked for, what is hard-coded, what is pinned, how keys are handled.
- **The live app** shows the truth: what is actually negotiated and served. It often differs from what the code suggests, because a platform, a proxy or a library default decides.
- **The owner** knows what the data is, how long it must stay private, which clients are out in the field, and which contracts or regulations apply.

Use every view you have and say plainly which ones you did not have. When something essential cannot be known from what you were given (usually how sensitive the data is and for how long), ask once and early if someone is there to answer. Otherwise state your assumption and carry on.

What you may measure follows from who would be on the receiving end:

- **What serves this app**: the owner's domains, and the addresses a platform created for this project (its API host, its database host, its storage). Measure these fully.
- **Services the app merely uses**, shared with everyone else (a payment API, a model provider, a code host): one ordinary handshake, and a second to confirm a surprising result. That is what any client does.
- Port scans, fuzzing, login attempts and load are not part of this audit.

With no address at all, what a platform's generic hostname does is a hint about its defaults, not a measurement of this app. Label it so if you use it.

### 2. Refresh the landscape

This field moves month to month: which algorithms are trusted, which runtime and library versions support what, and the dates on which browsers, certificate authorities and regulators stop accepting something. `references/landscape.md` is a dated snapshot that marks how certain each item is and links its sources. If you can reach the web, confirm at the primary source every dated decision your findings will lean on, however recent the snapshot, and look for what has changed since: standards bodies, browser and certificate programmes, a vendor's own documentation. If you cannot, use the snapshot and give its date in the report.

Keep three levels of certainty apart, in your reasoning and in the report:

- a published, dated decision (a browser stops trusting something on a given day);
- a recommendation from an authority or a vendor;
- inference or speculation about what has been weakened.

Never present the third as the first. Much of what circulates after an advisory is the third.

### 3. Map connections and trust

Draw the map before hunting for algorithms. The map tells you where to look, and it is what stops an audit from covering only the front door.

- **Every connection**: who talks to whom, including the legs nobody thinks about. Browser to edge, edge or proxy to origin, the calls a page makes from the browser to other hosts (sign-in, API, scripts), service to service, app to database, cache, queue and storage, app to third-party APIs, operators and CI to servers, backups leaving the system.
- **Every trust decision**: who vouches for whom. Certificates, token issuers and their verifiers, signed webhooks and requests, signed artefacts and updates, single sign-on, device and client identities, pinned keys and fingerprints.
- **Every stored secret that a key pair protects**: wrapped keys, encrypted files and backups, vault entries, end-to-end encrypted content.

For each, note who controls each end. "Can this side be changed, and by whom?" decides most findings.

### 4. Read the code and config

Find where the edges of the map are implemented, and look for what only the source can show:

- **Direct use of key pairs**: generating, importing, signing, verifying, encrypting, deriving. Follow each one to its purpose.
- **Algorithms chosen by name**: literals, defaults, option lists. Is the choice made in one configurable place or scattered through the code? Does stored or transmitted data carry an identifier of the algorithm and key that produced it, so that old and new can coexist during a change?
- **Lists that freeze the past**: an explicit list of allowed curves, groups, ciphers, signature algorithms or protocol versions silently excludes everything invented after it was written. A current default usually beats an old allow-list.
- **Pinned trust**: certificates, public keys, fingerprints, host keys or CA bundles copied into code, config or environment. Each one breaks, or blocks a migration, the day the other side rotates.
- **Verification switched off or weakened**: disabled certificate checks, unverified signatures, tokens accepted with whatever algorithm they announce. No algorithm matters when the check does not happen, so these come first in the report.
- **Defaults nobody chose**: a client that sets no option gets whatever its library does at the pinned version, and for some database drivers and older clients that is "encrypt, but do not check who answered". Read the default in that version's documentation or source instead of assuming it.
- **Long-lived keys**: where private keys live, how old they are, whether a rotation has ever been carried out, and whether one would force every verifier to be redeployed together. Code alone rarely shows a key's age or history: that is normal, and it becomes a question for the owner.
- **Assumptions about size**: post-quantum keys and signatures are tens of times larger than today's. Fixed-width columns, cookie and header limits, URLs and QR codes, packet budgets, and tests asserting exact lengths are where a migration snags.
- **What actually runs**: each process negotiates with the TLS library it loaded, and one container can hold several: the operating system's, one bundled with the runtime, one inside a binary package (database drivers and cryptography packages often carry their own). The base image, the runtime build and the package versions decide, not the language version on a developer's machine, and two services in the same repository often differ. Establish it per service from the deployment artefacts, and prefer a measurement from inside the running service when someone can make one.
- **Ability to update**: runtimes past end of life, vendored or abandoned cryptography libraries, dependencies pinned years back, clients that cannot be made to update. Being able to ship an update is the most valuable readiness property there is.

Search broadly, then read what you find: a pattern match is a lead, not a finding. Tests, examples and dead code deserve a line at most. `references/where-to-look.md` lists the places public-key cryptography tends to hide. It is there to jog your memory, not to bound the search.

### 5. Measure the live app

Wherever you can reach a running endpoint, measure instead of inferring:

- which key establishment is negotiated when a modern client offers a post-quantum hybrid, and what an older client that offers only classical ones gets;
- which protocol versions are accepted;
- the certificate chain as served: for every certificate, the key type and size, the signature algorithm, the issuer and the lifetime; whether the server holds a second certificate for other clients; and when today's certificate expires compared with any date that matters, because the one in service on that date may not have been issued yet;
- published keys and metadata: key sets used to verify tokens, identity-provider metadata, SSH host keys and key exchange, mail-signing keys in DNS;
- every hostname the app serves or calls, not just the main one: API, auth, storage, database, custom domains, and the hosts its pages call from the browser.

`scripts/tls_probe.py <host[:port]> ...` does the TLS part in one read-only pass: `--on DATE` compares each certificate with a date, `--quick` makes a single handshake for a service that is not the owner's, `--chain-file` reads a certificate file when there is no server to reach, `--starttls` handles databases and mail. `references/probing.md` covers manual equivalents, how to find the hostnames, the client's half of a connection, other protocols, and what to do without a shell.

Three rules keep live results honest:

- **A tool cannot detect what it cannot speak.** Before reporting that a server lacks an algorithm, confirm that your own client supports it. System-default tools are often years behind, and "the server does not support it" is then a false finding. The bundled probe checks its own capability first and says so.
- **The outside view stops at the first hop.** Behind a CDN, load balancer or platform edge there is a second connection you cannot observe from outside. Find it in config or ask. Failing that, list it as unverified.
- **Each client applies its own rules.** A browser's decision to distrust something is enforced by that browser alone. Command-line tools, server runtimes and uptime monitors keep connecting happily, so a green check from them says nothing about what a visitor will see. Judge browser-facing hosts by reading the chain against the browser's rule.

If you cannot run commands at all, do not guess what a server does. Hand the owner the two or three commands or browser checks that would settle it, and mark those items unverified.

### 6. Judge

For each use of public-key cryptography, weigh:

- **What it protects and for how long.** Traffic about nothing matters little. Health, identity, financial, legal or credential data that must stay private for years matters now, because recording is cheap. For a signature, how long the signed thing must be believed.
- **Who can change it.** The owner (code or config under their control), their platform (inherited: it will move, and the owner checks that it did), a vendor or partner (the owner can only ask and track), or a client in the field.
- **How hard the change is.** A setting, an upgrade, a redeploy of everything at once, a hardware or client replacement, a negotiation with a partner.
- **Whether a date is attached.** A published cut-off turns a theoretical item into an outage on a known day.

Then sort by what the owner has to do. Whose change it is comes second and is stated in the finding: a deadline on a certificate that the host issues is not the owner's to fix, and it still gives the owner something to do this month.

| Section | What belongs there |
|---|---|
| Do now | Waiting has a cost. A published date will break something. A check is not happening at all. Or data that must stay private for years keeps accumulating behind a classical exchange or key that the owner could change. When the change is someone else's, the owner's action is to ask them and to check again on a named date. When exposure to a dated rule cannot be seen from what you have, the action is the check itself. |
| Plan | The owner's to change, and nothing is lost by scheduling it: whatever would make a later change slow (scattered names, pinned keys, frozen lists, fixed sizes, stale runtimes), and classical uses for which nothing better exists yet. |
| Watch | Someone else's to change, with no date. Name who, what to watch for, and what the owner will have to do when they move. |
| Fine | Checked and not a concern, with one line saying why. |
| Could not verify | With what it would take to check. |

Keep "Do now" short enough to be believed. Put a cause under the effect it blocks instead of beside it: the frozen list and the old image that together prevent a hybrid on one link are one finding, not three. If more than a handful remain, rank them and say which to start with. For stored data and keys, "now" means start now: name the first safe step, because the rushed version of that change is the greater danger.

Calibrate honestly in both directions. Most apps on managed platforms inherit most of their cryptography, and the truthful verdict is often "little here is yours: one thing to ask, a handful to watch". Say so plainly, including when something will most likely be fixed by a platform without the owner lifting a finger, and what would show that it was not. An inflated report teaches people to ignore the next one. Equally, never let "the platform handles it" stand unchecked: measure what the platform really serves, and look for the places where the app has taken a decision away from it.

Do not prescribe a cure worse than the disease:

- Prefer hybrids, which combine a classical and a post-quantum algorithm so that breaking either one is not enough, and prefer the maintained implementation of the platform or runtime. Never suggest hand-written post-quantum cryptography, an unreviewed library, or a "quantum-safe" product placed in front of the app.
- Do not suggest replacing a signature that others verify with a shared secret to make the question go away. That swaps a future risk for a present one. Where a single service both encrypts and decrypts, wrapping with a symmetric key held in a key service is a sound replacement for encrypting to a key pair.
- Do not suggest an emergency key rotation when the other end cannot yet accept anything better. Recommend rehearsing a rotation instead.
- Where no post-quantum option exists yet for a use, the right advice is to remove obstacles (pins, hard-coded names, frozen lists, stale runtimes) and track, not to invent something.

## The report

Write for the person who asked. Put the report in the conversation unless a file was asked for.

**Answer first.** The opening lines answer the question as it was asked, in the asker's words: yes, no or partly, for each site when several were named, and the first thing to do. No section labels and no audit vocabulary there. Someone who reads only that paragraph should leave with the right picture, including how serious it is.

**Then as much as this reader will use.**

- *An owner who is not technical, or anyone who asked for a short answer*: the answer; what to do, rarely more than three things, each with who does it, by when, and a way to check that needs nothing they do not have (a browser, a message to send to their host); what was checked and is fine; what could not be checked. Explain a term the first time it appears or leave it out, starting with the terms in their own question. Stop there and offer the evidence, the map and the inventory.
- *Engineers, or a request for an audit*: the full structure below.
- *A questionnaire or a customer's request*: the text they can send comes right after the answer. It states only what was verified, says what is still classical, makes no "quantum-safe" claim, and marks what must be confirmed before sending. The rest of the report supports it.

**Make it stand alone.** The reader does not have this skill. Do not mention it, its files or its snapshot: cite each source by name, link and the date you read it. Give commands that run with standard tools, or steps in a browser, and say what each answer would mean.

```markdown
# Post-quantum readiness: <app>

<The answer: what was asked, answered in a few lines, and the first thing to do.>

**Audited:** <date>. Seen: <code / config / live / owner's answers>. Not seen: <what was missing>.
**Assumed about the data:** <what it is and how long it must stay private, unless the owner said>.
**Dated facts checked on:** <date, at the source or not>.

## Do now
## Plan
## Watch (not yours to change)
## Fine
## Could not verify
## Noticed on the way

## Appendix: connection and trust map
| Link | Protocol | Key establishment | Authentication | Controlled by | Evidence |

## Appendix: cryptography inventory
| Use | Primitive | Algorithm and size | Where | Protects, for how long | Owner | How hard to change |

## Method and limits
```

Number the findings across the first three sections, most urgent first. Give each one:

- **A title in plain words.**
- **Where**: file and line, or host and port, with the evidence itself (the line of code, the probe output) and whether it was measured live or read in the source.
- **What is wrong**: one or two sentences a non-specialist can follow.
- **Why it matters**: what could happen and when, at the right level of certainty (dated decision, recommendation, or inference).
- **Whose change it is**, and what the owner does if it is not theirs.
- **The fix**: what to change, what could break, and how to confirm it worked.

Keep "Fine" short but present. Naming what was checked and cleared (password hashing, symmetric encryption, HMAC webhooks) is what lets the owner stop worrying about it. "Noticed on the way" holds, in a few lines, real problems outside the subject that you came across, such as an endpoint without a login or a secret with a known default: say they are outside the audit, do not let them lead, do not leave them out. In "Method and limits", say what you did not look at and what you assumed, so nobody mistakes the edge of the audit for the edge of the risk.

When several sites or apps were named, the answer includes one line or one table row per site before anything else. When a machine-readable inventory is wanted, the inventory table maps directly onto a CycloneDX cryptography bill of materials (CBOM).
