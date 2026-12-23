# Threat model and crypto-agility — ownkey-backup

Status: 2026-12-17 · goes with [spec draft 0.2](../spec/SPEC.md) · reviewed
whenever a trigger in section 6 fires.

## 1. What we protect and for how long

Backups of personal data: purchase receipts and warranties (Archy), medical
records (med.lab), household finances. They are copied to clouds, USB drives
and other people's devices, and they are expected to stay readable — and
secret — for **20–30 years** (warranties, inheritance, medical history).
That lifetime is the starting point for every choice below.

## 2. Who attacks

| Attacker | Can do | Example |
|---|---|---|
| Storage or transport | read, copy, keep the file forever; modify, delete, roll back | cloud provider, leaked account, stolen USB drive |
| Harvest-now, decrypt-later | store the file today, attack with future computers, including quantum | state actor, data broker |
| Offline password guesser | unlimited guesses with GPUs/ASICs | anyone holding the file |
| Malicious file author | craft a file and get the user to open it | shared "backup", phishing |
| Weak or replaced library | a bug or a dead dependency in the crypto code | supply chain, abandoned package |

Out of scope: a compromised phone (malware sees data before encryption),
coercion of the user, a user who loses both password and recovery key.

## 3. Threats and answers

| Threat | Answer in OKB1 |
|---|---|
| Quantum attack on content | Only symmetric crypto protects content: AES-256 / ChaCha20 with 256-bit keys and the SHA-512 family. Grover's algorithm at best halves the exponent: 256 → 128 bits, still out of reach. CNSA 2.0 likewise keeps AES-256 and SHA-384/512. |
| Quantum attack on keys | No public-key crypto in v1 slots. The recovery key is 256 bits, not 160, so even a Grover search costs about 2^128. Future recipient slots MUST be hybrid with ML-KEM (spec §7.3); classical-only public keys are banned in the format itself. |
| Offline password guessing | Argon2id, default at least 64 MiB / 3 passes / 4 lanes (RFC 9106). The recovery key is the strong secret; apps should push users to keep it. A weak password remains a weak password — no format can fix that. |
| Tampering, truncation, reordering, appending | Per-chunk AEAD binding header hash, chunk index and a "last" flag. |
| One file, two contents (non-committing AEAD) | Key commitment derived from the content key (spec §6); checked before use. |
| Hostile parameters (memory bombs) | Format bounds plus separate reader limits checked before Argon2 runs (`ExceedsLimits`). |
| Path traversal on restore | Name rules in the payload, checked before anything is written. |
| Downgrade to a weak algorithm | The suite id is inside the authenticated header; readers never fall back. |
| Nonce reuse | A fresh 256-bit content key per file; nonces are a counter under that key. |
| Algorithm broken in future | Named suites with a status (recommended → deprecated → forbidden) and a re-encryption path. Password changes rewrite only key slots. |
| Library broken or abandoned | Provider interface (section 5): the format never depends on one library. |
| Metadata leaks | Header is public by design; the spec forbids personal data in it. Exact sizes leak; padding is reserved for later. |

## 4. Forecast (as of December 2026)

- **Quantum computers.** Gidney (May 2025) estimated RSA-2048 could be
  factored in under a week with fewer than a million noisy qubits, a 20-fold
  drop from the 2019 estimate. The Global Risk Institute's expert survey
  (published 2026) puts a cryptographically relevant quantum computer at
  28–49% likely within 10 years and 51–70% within 15. Our backups must outlive
  that window, so anything public-key must be post-quantum from the first day
  it exists.
- **Standards.** NIST IR 8547 (final, 27 October 2026) deprecates all
  quantum-vulnerable public-key algorithms after 2030 and disallows them after
  2035, at every key size. ML-KEM (FIPS 203) is the key-establishment
  standard; NIST explicitly allows hybrid combinations with classical
  algorithms. HQC is being standardised as a second, differently-built KEM.
- **Symmetric crypto.** No sign of AES-256, ChaCha20 or SHA-512 weakening.
  Risks there are implementation bugs, not mathematics.
- **Password hashing.** GPU/ASIC throughput grows every year; Argon2id
  parameters must be raised over time. The format stores parameters per slot,
  so new backups get stronger settings without breaking old ones.
- **Dart ecosystem.** Several pure-Dart ML-KEM packages and liboqs bindings
  appeared in 2025–2026; none is yet a de-facto standard. This is a reason to
  hide every library behind an interface now.

## 5. Crypto-agility: how a library or an algorithm is replaced

Three layers, each replaceable on its own:

1. **Format** — names algorithms (suite ids, `kdf.alg`, slot `kind`) instead
   of hard-coding them. New algorithms are new ids, not a new file structure.
2. **Suite registry** (`dart/lib/src/suite.dart`) — maps an id to primitives
   and a status. Deprecating or adding a suite is a table change.
3. **Crypto provider** (`dart/lib/src/crypto/provider.dart`) — the only code
   that touches a crypto library. It offers AEAD seal/open, hash, HKDF,
   Argon2id. Providers today (D17):
   - `CastellumProvider` — Castellum, our own library, used by the package;
   - `CryptographyProvider` — `package:cryptography`, an unrelated code base,
     in the tests only, to cross-read everything Castellum writes.

   A native provider (libsodium, OpenSSL, platform APIs) can be added the same
   way for speed.

The safety net: **every provider must pass the whole test suite and every
vector in `vectors/okb1.json`**. The tests run against both providers; the
independent Python verifier (pyca/cryptography + libargon2) checks the same
vectors. A library is swapped by adding a provider and passing that gate;
nothing else in the code or in users' files changes.

## 6. When to revisit

The triggers below are checked continuously by the security watch
([SECURITY-WATCH.md](SECURITY-WATCH.md)), not only at fixed dates.

- A suite primitive shows a practical weakness, or its library is abandoned.
- New guidance from NIST, BSI, ANSSI or the IETF CFRG on hybrid KEMs or
  password hashing.
- A credible public demonstration of quantum factoring beyond toy sizes.
- Before adding `recipient-*` slots (choose the ML-KEM level and combiner).
- At least once a year: re-check default Argon2id parameters against current
  phone performance.

## Sources

- C. Gidney, *How to factor 2048 bit RSA integers with less than a million
  noisy qubits*, arXiv:2505.15917 (2025).
- Global Risk Institute / evolutionQ, *Quantum Threat Timeline Report 2025*.
- NIST IR 8547, *Transition to Post-Quantum Cryptography Standards*, final,
  October 2026. FIPS 203 (ML-KEM).
- NSA CNSA 2.0 (AES-256, SHA-384/512, ML-KEM-1024).
- RFC 9106 (Argon2), RFC 5869 (HKDF), RFC 8439 (ChaCha20-Poly1305).
- Albertini et al., *How to Abuse and Fix Authenticated Encryption Without Key
  Commitment*, ePrint 2020/1456.
- age v1.3 (`mlkem768x25519` hybrid recipients) and IETF draft
  `draft-connolly-cfrg-xwing-kem` as references for hybrid recipients.
