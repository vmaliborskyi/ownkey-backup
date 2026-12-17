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
| 2026-12-17 | 1 | | Decision log with the lead's instructions; README "How the work is done"; private defect report to Bouncy Castle prepared | docs/DECISIONS.md, README.md |
