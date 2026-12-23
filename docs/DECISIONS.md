# Decision log — ownkey-backup

How the work is run: Vitaliy Maliborskiy (project lead) sets direction and
makes the decisions. Implementation, research and drafting are done with AI
assistance (Claude, Anthropic), as disclosed in the NLnet proposal
(2027-01-203). The lead's instructions are given in Ukrainian; they are
recorded here in English translation, close to his words, so the reasoning
behind the work stays visible.

Each entry: the instruction or question, what was decided, and where it
shows in the repository.

---

## D1 · 2026-12-17 · Start with the format and the core

**Lead:** "The format specification and the core — I think this is where we
should start."

**Done:** milestone 1 started on the day of submission. Studied Archy's
`ARCHYBK1` code and listed its gaps; wrote spec draft 0.1, a Dart core, test
vectors and an independent Python verifier.
Evidence: commits `a103f06`, `ac7155d`; `docs/WORKLOG.md`.

## D2 · 2026-12-17 · Maximum security margin, now and in the future

**Lead:** "Before we go on with the core, take into account as fully as
possible all the changes in cryptography happening now, and the forecasts —
estimate them yourself, roughly — and leave the largest possible margin, so
that we cover every threat we can foresee now and in the future."

**Done:** a review of the current state (NIST IR 8547 final, October 2026;
FIPS 203; CNSA 2.0; RFC 9106; quantum resource estimates and expert surveys;
key-commitment attacks on AEADs) and a written threat model with forecasts:
`docs/THREAT-MODEL.md`. Resulting changes in spec draft 0.2:

| Change | Reason |
|---|---|
| SHA-512 / HKDF-SHA-512 instead of SHA-256 | margin against quantum search; matches CNSA 2.0 |
| Recovery key 256 bits instead of 160 | Grover search stays at ~2^128 |
| Key commitment in the header | AES-GCM and ChaCha20-Poly1305 do not commit to the key |
| Argon2id default 64 MiB / 3 / 4 (RFC 9106) instead of 19 MiB / 2 / 1 | stronger against GPU guessing; measured fast enough |
| Format bounds separate from reader limits, new `ExceedsLimits` | parameters can grow over the years without breaking old readers |
| Public-key slots must be hybrid post-quantum, classical-only banned | harvest-now-decrypt-later; NIST deprecates RSA/ECC after 2030 |
| 64-bit chunk counter | no practical size limit |

**Lead, on the Argon2id default:** "2–3 seconds is good, of course." —
confirmed.

**Lead, on the 256-bit recovery key:** "We are still in development: no
users and no clients yet, so now is the time to do it properly and as we
think right. No economising here." — confirmed. Reason recorded with it:
a key can be lengthened later for new files, but copies of old backups
already stored elsewhere keep their old key for ever.

## D3 · 2026-12-17 · Replaceable crypto libraries

**Lead:** "Make the module modular: the libraries we use for encryption must
be easy to replace without breaking the module. We must expect that a library
turns out not to suit us and we want to move to another one — and that move
must not break the service at all."

**Done:**
- Algorithms are named in the file (suite ids, `kdf.alg`, slot `kind`), with
  a status registry (recommended → allowed → deprecated → forbidden).
- All crypto goes through one interface, `CryptoProvider`; two providers on
  unrelated code bases: `package:cryptography` and `package:pointycastle`.
- A conformance gate every provider must pass: `vectors/primitives.json`
  (RFC/NIST vectors plus values from OpenSSL and the reference Argon2 code)
  and all format vectors. Files written by one provider are read by the other
  in the tests.
- Key slots live outside the authenticated header, so a password can be
  changed (`rewrap`) without re-encrypting the content.
- The gate caught a real security defect in a third-party library on its
  first run. It has been reported privately; the details are withheld until
  the maintainers respond (see `docs/LIBRARIES.md`).

## D4 · 2026-12-17 · Document the process fully for the grant

**Lead:** "Describe the work fully: that we analysed the current state of
cryptography and the threat estimates, which details we provided for, and
that we analysed the libraries available today. We are working on the grant
now, so the process must be described as completely as possible. Use my
instructions as the voice of the person working on the task."

**Done:** this log, `docs/THREAT-MODEL.md`, `docs/LIBRARIES.md`, the README
section "How the work is done", and the work log.

## D5 · 2026-12-17 · Tell the library maintainers about the defect

**Lead:** "Reporting the bug to the pointycastle developers makes sense."

**Done:** the defect is a security issue, and the Bouncy Castle disclosure
policy asks for a private report by e-mail. A private report was therefore
sent to feedback-crypto@bouncycastle.org on 2026-12-17 (approved by the
lead) instead of a public GitHub issue.

## D6 · 2026-12-17 · Where the code lives and when it is published

**Lead:** "We push to my own git all the time. For the report, GitHub gets a
push once a week. We keep the data in our own git, and GitHub gets it only
once a week."

**Done:** the working repository is mirrored to the lead's Forgejo
(git.life-on.com.ua) with a daily safety push; every Friday the week's
commits, already tested, are published to GitHub as a fast-forward. Commit
dates are kept, so the history shows the daily work.

*Addendum 2026-12-18 (lead):* "Friday, 16:00 — and we have power cuts, so
that has to be taken into account." The safety push to Forgejo now runs in
the evening, in the morning and after a reboot; if a power cut prevents the
Friday publication, Saturday or Sunday is used.

## D7 · 2026-12-17 · No technical details before the maintainers respond

**Lead:** "Why the hurry? Fix it." — on finding that the weekly publication
had carried the technical description of the reported defect into the public
repository before the maintainers had answered.

**Done:** the technical details were removed from the current documents and
code comments (`docs/LIBRARIES.md`, this log, the work log, the provider
source); they will be published after the maintainers respond or on an
agreed disclosure date. Rule from now on: anything about an unfixed
vulnerability stays out of the repository until it is fixed or disclosed in
coordination with the maintainers, and the weekly publication is checked for
it before the push.

## D8 · 2026-12-18 · Keep to the seven-month schedule

**Lead:** "Don't hurry — we stretch it out and work in a measured but
competent way. We could do it fast, even the whole grant by the New Year,
but it is planned for seven months, so we do it carefully over seven months:
neatly and responsibly." And on 2026-12-18: "We should more or less keep to
the schedule: we could do the whole grant in a week, but we are paid for
seven months — take that into account."

**Done:** a week-by-week plan for milestone 1 and dated milestones for the
whole project, approved by the lead: `docs/PLAN.md`. Each milestone gets its
budgeted time for analysis, review and testing; the specification is frozen
only after that review.

---

## D9 · 2026-12-18 · Full pace from now, both grants

**Lead:** "It is right to run both at full pace now; there is no point in
waiting for the NLnet decision. We are working on our own product anyway, we
are not putting anything off — and if there is a chance to get some extra
money for it, that is great. So we start now at full pace, in the mode the
grant provides for; the hours are worked from now on."

**Done:** both NLnet projects (licence-evidence, CodeSupply 2027-01-202, and
ownkey-backup, Restack 2027-01-203) follow their approved plans at the
planned rate of about 25 hours a week each from 2026-12-18, without waiting
for the selection results. The plans and dates stay as approved; the work
log records the real hours.

## D10 · 2026-12-18 · Curve25519 only in a hybrid, never alone

**Lead:** after the 2026-12-16/17 results on elliptic-curve discrete
logarithms (a lower constant in the L[1/2] algorithm for arbitrary curves,
and an unpublished, stronger attack announced by the Ethereum Foundation),
he chose: "mark Ed25519 and X25519 red — only paired with a post-quantum
algorithm, never alone."

**Done:** no change to the format is needed: OKB1 has no elliptic-curve
keys today, and section 7.3 of the specification already requires every
future `recipient-*` slot to combine ML-KEM with a classical KEM and forbids
classical-only public-key slots. The rule is now explicit for every later
milestone: X25519 or Ed25519 may appear only next to ML-KEM or ML-DSA, so
that breaking the curve alone never exposes or forges anything. Which
classical half to pair with ML-KEM is decided in the milestone that adds
recipients.

## D11 · 2026-12-18 · Constant security watch, stated openly

**Lead:** "We constantly monitor cryptography, protection and security, and
we try to keep that horizon under control: where we get the data, and how we
respond with the protection we are building and planning. That should be
part of this grant's work."

**Done:** `docs/SECURITY-WATCH.md` describes what is watched (standards,
research, quantum progress, vulnerabilities in our dependencies, platforms),
how each finding is assessed and turned into a decision, and keeps a dated
record of what the watch has changed so far (D2, D3, D5/D7, D10). Each
milestone report will include a summary of the watch for that milestone.

Asked whether to add an automatic check of our dependencies for known
vulnerabilities, he answered: "Add it." OSV-Scanner now runs in CI on every
push and daily on a schedule, and daily on the development server.

## D12 · 2026-12-20 · Public history rewritten so it no longer carries the withheld details

**Lead:** after checking the library's repository and finding that its
maintainers appear to have left the project, so no fix is coming soon: "Yes,
rewrite it. Even after the fact — we can do it, so we do it."

**Done:** the history was rewritten with `git filter-repo`. Every historical
version of the affected files now carries the same withheld wording as the
current ones; the final tree is byte-for-byte unchanged (same tree hash
`32d99236`). Commits from spec draft 0.2 onward have new hashes; the two
first commits (`a103f06`, `ac7155d`) are unchanged. A backup of the old
history is kept privately, outside any public place. Copies made by others before the rewrite
cannot be recalled; the repository had no forks.

| Old | New | Commit |
|---|---|---|
| `4404e86` | `8aff755` | Spec draft 0.2, threat model, library survey, providers |
| `ad77655` | `77ca64f` | Join the GitHub history |
| `1af1ac4` | `7bc3a28` | Add LICENSE |
| `153ef64` | `b313100` | Decision log: recovery key, defect report, publication |
| `13acdf6` | `e80b8d8` | Withhold details (D7) |
| `9d16e05` | `2218394` | Seven-month plan (D8) |
| `6e8e0cb` | `c929ea2` | D6 addendum |
| `00a30e4` | `fe16b5d` | D9 |
| `ddd635e` | `e553e39` | D10 |
| `990bd7c` | `7d481b4` | Security watch (D11) |
| `788eaac` | `f884069` | OSV check in CI |

## D13 · 2026-12-20 · Check that a library is maintained, not only that it works

**Lead:** "We should have dug in straight away and seen that they do not
maintain it. For the future: analyse in more detail how well a library is
supported." And: a library that is not developed any more keeps its
vulnerabilities, even if they only show under certain conditions, so it has
to go. Replace it with something current that has been developed for a long
time, not something that has only just appeared.

**Done:** the library survey now checks maintenance as well as features:
last release and commit, who maintains it and whether they answer issues and
pull requests, notices in the repository, how long the project has existed,
and whether other reported defects are fixed. The second provider will be
replaced; candidates are listed in `docs/LIBRARIES.md`. Our own report, sent
privately on 2026-12-17, has had no reply, and the hosting organisation's
notice of 2026-11-21 explains why.

## D14 · 2026-12-21 · Second provider: Castellum, our own library

**Lead:** "If we write the library ourselves, we also test and check it, so we
can trust it. We will publish it openly; people will use it, test it and find
bugs, and we will fix them. We do this and give others access so that the
library is safe."

**Done:** the second provider will be built on a cryptographic library we
maintain ourselves (tested on Wycheproof vectors and on all platforms),
instead of libsodium/webcrypto
as considered in D13. It is admitted through the same gate as every provider
(published vectors, forged-tag and modified-ciphertext cases, cross-reading
with provider 1). The Python verifier (OpenSSL, reference Argon2) stays the
outside, independent check. The week-2 streaming work does not depend on the
provider and goes ahead as planned.

**Update 2026-12-23.** The library is Castellum
(https://github.com/vmaliborskyi/castellum, https://pub.dev/packages/castellum,
MIT), published on 2026-12-23. **Lead:** "This library is written from
scratch. It is entirely ours, one hundred per cent. Use this library."

## D15 · 2026-12-21 · Streaming: decisions S1–S8

**Lead:** "All recommended. This is not ambulance work: we set these frames
now, and in the process we will test, analyse and change them to whatever
turns out more correct, more adaptable and more practical. For now these
frames are fine — go ahead."

**Done:** the recommendations of `docs/STREAMING.md` are adopted as the
working frame: S1 bounded memory (about two chunks, independent of backup
size); S2 default chunk size 1 MiB, measured in week 3; S3 restore into a
staging directory, two-pass verification when there is no space for staging;
S4 stop with `SourceChanged` when a source file changes, snapshot as an
option; S5 `.partial` file, flush and fsync, atomic rename, cleanup of
leftovers; S6 full read-back check before replacing the old copy; S7 work in
a background isolate with progress and cancel; S8 the in-memory API stays as
a wrapper over the streaming code. Each is revisited with the measurements
and tests of weeks 3–4.

## Earlier decisions (proposal stage, 2026-12-17)

- Selective backups and separately encrypted packages added as a milestone
  (+80 h), for example documents meant for different people, such as
  inheritance in Archy.
- Licences: code Apache-2.0, specification CC-BY-4.0, test vectors CC0-1.0.
- British spelling in English texts.

## D16 · 2026-12-21 · Weekly publication to GitHub runs on its own, from the server

**Lead:** "Why should I run it? It should go to GitHub on its own every Friday,
from my server." Both NLnet repositories (licence-evidence and ownkey-backup)
are published the same way.

**Done:** the home server publishes every Friday at 16:00 Kyiv time; if it was
off because of a power cut, it catches up on Saturday or Sunday or after the
next start. Only commits made in Forgejo up to Friday 16:00 are published, as
a fast-forward, never a force push. Before pushing it checks that GitHub has no
commits Forgejo lacks, and that no phrase from the embargo list (undisclosed
vulnerabilities, kept on the server outside the repository) appears in the
files or the commit messages being published. The Friday check at 15:03 runs
the tests and a dry run and can block the publication with a stop file. Each
repository has its own deploy key with write access to that repository only.
This replaces the manual push of D6; the schedule of D6 stays.

## D17 · 2026-12-23 · Castellum is the provider; the old library is removed

**Lead:** "Let's move everything to our library and try to minimise the holes
we may have going forward."

**Done:** `CastellumProvider` is the package's provider and default
(`OkbCodec()`); the package now depends only on `castellum` and `unorm_dart`.
`PointyCastleProvider` and the `pointycastle` dependency are removed (D13: an
unmaintained library is replaced). `CryptographyProvider` moves to the tests
(`dart/test/support/`, `cryptography` is a dev dependency): every test runs on
both providers and each reads the other's files, so two unrelated code bases
still have to agree. The Python verifier (OpenSSL, reference Argon2) stays the
outside check. Minimum Dart SDK 3.13, as Castellum's.

**Checked:** 156 Dart tests on both providers (cross-reading included);
`vectors/primitives.json` and `vectors/okb1.json` pass on Castellum;
regenerating the vectors gives the same file byte for byte (SHA-256
deed64fd…ac0a); Python verifier 29/29; OSV on `dart/pubspec.lock`: no issues.

