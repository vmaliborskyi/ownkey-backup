# Work log — NLnet Restack, ownkey-backup

Proposal 2027-01-203, submitted 2026-12-17. Time counts from submission.

| Date | Milestone | Hours | Work | Evidence |
|---|---|---|---|---|
| 2026-12-17 | 1 | | Studied ARCHYBK1 (archy_core BackupCodec, container, recovery key); spec draft 0.1 (spec/SPEC.md) | commit |
| 2026-12-17 | 1 | | Dart core: header parsing with duplicate-key and bounds checks, Argon2id/HKDF key slots, chunked AES-GCM with header-hash AAD, files-v1 payload with path rules and NFC; 15 unit tests | commit |
| 2026-12-17 | 1 | | 16 deterministic test vectors (5 valid, 11 must-fail); independent Python verifier written from the spec agrees on all 17 checks; CI workflow | commit |
