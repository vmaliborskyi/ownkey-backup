# Work log — NLnet Restack, ownkey-backup

Proposal 2027-01-203, submitted 2026-12-17. Time counts from submission.

| Date | Milestone | Hours | Work | Evidence |
|---|---|---|---|---|
| 2026-12-17 | 1 | | Studied ARCHYBK1 (archy_core BackupCodec, container, recovery key); spec draft 0.1 (spec/SPEC.md) | commit |
| 2026-12-17 | 1 | | Dart core: header parsing with duplicate-key and bounds checks, Argon2id/HKDF key slots, chunked AES-GCM with header-hash AAD, files-v1 payload with path rules and NFC; 15 unit tests | commit |
| 2026-12-17 | 1 | | 16 deterministic test vectors (5 valid, 11 must-fail); independent Python verifier written from the spec agrees on all 17 checks; CI workflow | commit |
| 2026-12-17 | 1 | | Review of the state of cryptography and threat forecasts (NIST IR 8547 final, FIPS 203, CNSA 2.0, RFC 9106, quantum estimates, key-commitment attacks); threat model | docs/THREAT-MODEL.md |
| 2026-12-17 | 1 | | Survey of Dart/Flutter crypto and post-quantum libraries with Argon2id timings | docs/LIBRARIES.md |
| 2026-12-17 | 1 | | Spec draft 0.2: suites, key commitment, slots outside the header, SHA-512, 256-bit recovery key, reader limits, two new errors | spec/SPEC.md |
| 2026-12-17 | 1 | | Provider interface; providers on package:cryptography and package:pointycastle; primitive KATs (RFC/NIST, OpenSSL, reference Argon2); rewrap; cross-provider tests found a security defect in a third-party library (reported privately; details withheld until the maintainers respond) | dart/, vectors/primitives.json |
| 2026-12-17 | 1 | | 26 format vectors regenerated (both suites, rewrap, forged slot, limits); Python verifier updated: 29/29 agree; 122 Dart tests pass | vectors/okb1.json, logs |
| 2026-12-17 | 1 | | Decision log with the lead's instructions; README "How the work is done"; private defect report to Bouncy Castle sent | docs/DECISIONS.md, README.md |
| 2026-12-17 | 1 | | Publication incident: the weekly push had carried the technical details of the privately reported defect to GitHub; details withheld from the current documents and code (D7); apology and explanation sent to the maintainers | docs/DECISIONS.md D7, commit e80b8d8 (was 13acdf6 before D12) |
| 2026-12-17 | 1 | | Publication script hardened: embargo list kept outside the repository stops a push that contains undisclosed vulnerability details; confirmation needed on any day other than Friday; line-ending-only differences in the publishing mirror reset automatically | step-069 (lead's PC) |
| 2026-12-18 | 1 | | Seven-month work plan with milestone 1 by week; lead approved the dates (D8) | docs/PLAN.md |
| 2026-12-18 | 1 | | Lead's decision: both NLnet projects at full planned pace from now, without waiting for the selection results (D9) | docs/DECISIONS.md |
| 2026-12-18 | 1 | | Review of the new elliptic-curve discrete-log results (Kiltz L[1/2, 2]; Ethereum Foundation announcement); lead's decision: Curve25519 only in a hybrid with a post-quantum algorithm (D10) | docs/DECISIONS.md |
| 2026-12-18 | 1 | | Security watch written up: sources, method, link to the threat model and milestone reports, dated record of what it changed (D11) | docs/SECURITY-WATCH.md |
| 2026-12-18 | 1 | | Automatic dependency check: OSV-Scanner v2.8.0 (pinned, SHA-256 checked) in CI on push and daily, plus a daily scan on the development server; first run clean (52 Dart, 5 Python packages); negative test confirms it fails on a vulnerable version | .github/workflows/ci.yml, docs/SECURITY-WATCH.md |
| 2026-12-20 | 1 | | Checked the second library's repository after the private report: no reply, no commits, release or advisory since; the hosting organisation announced on 2026-11-21 that the maintainers appear to have left. Lead's decisions: replace the library (D13) and rewrite the public history so it no longer carries the withheld details (D12); history rewritten with git filter-repo, final tree unchanged | docs/DECISIONS.md, docs/LIBRARIES.md |
| 2026-12-21 | 1 | | Lead's decision: a cryptographic library we maintain ourselves becomes the second provider; Python verifier stays the independent outside check (D14) | docs/DECISIONS.md |
| 2026-12-21 | 1 | | Streaming design note: memory bound, chunk size, restore staging, source changes, interrupted writes, check after writing, background isolate, API; eight decisions for the lead (S1–S8) | docs/STREAMING.md |
| 2026-12-21 | 1 | | Lead's decisions on streaming: all recommendations S1–S8 adopted as the working frame (D15) | docs/DECISIONS.md, docs/STREAMING.md |
| 2026-12-21 | 1 | | Streaming core implemented: encryptTo / open / decryptTo / rewrapTo with bounded memory, incremental files-v1 parser, SourceChanged and Cancelled, progress; in-memory API kept as a wrapper; vectors regenerate byte for byte; 15 new tests (137 total), Python verifier 29/29 | dart/lib/src/stream.dart, payload_stream.dart, codec.dart, test/stream_test.dart |
| 2026-12-21 | 1 | | Files and background work: safe write through .partial with fsync, read-back check of every chunk and atomic rename; rewrap through a file; cleanup of leftovers; restore into a staging directory or in two passes; restore directory guard; background isolate with progress and cancel; SPEC draft 0.3 (streaming clarifications); 19 new tests incl. 40 runs of a writer killed at random moments (156 tests total) | dart/lib/io.dart, test/io_test.dart, spec/SPEC.md, docs/STREAMING.md |
