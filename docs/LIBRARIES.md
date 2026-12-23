# Crypto libraries for Dart/Flutter — survey and choice

Date: 2026-12-17. Figures from the pub.dev API on that day (version, date of
the latest release, publisher, downloads in the last 30 days). Purpose: decide
which libraries OKB1 uses now, which can replace them, and what is missing.

## What OKB1 needs

AES-256-GCM, ChaCha20-Poly1305, SHA-512, HMAC/HKDF-SHA-512, Argon2id, a
secure random source, Unicode NFC normalisation; later ML-KEM (+ X25519) for
hybrid recipient slots.

## Symmetric primitives and password hashing

| Package | Version (date) | Publisher | Downloads/30 d | Kind | Covers | Our assessment |
|---|---|---|---|---|---|---|
| `castellum` | 1.0.0-dev.0 (2026-12-23) | quietapps.app | new | pure Dart, no dependencies | AES-GCM, ChaCha20-Poly1305, SHA-512, HMAC, HKDF, Argon2id (and the post-quantum algorithms) | **The library's provider (D14, D17).** Our own code, constant time, NIST/RFC/Wycheproof vectors on VM, dart2js and wasm. |
| `cryptography` | 2.9.0 (2025-11-21) | dint.dev | 1 694 416 | pure Dart | AES-GCM, ChaCha20-Poly1305, SHA-512, HMAC, HKDF, Argon2id | **Test-only cross-check (D17)** (was provider 1). Independent code base. |
| `cryptography_flutter` | 2.3.4 (2025-11-21) | dint.dev | 110 243 | platform APIs | hardware-backed AES-GCM/ChaCha on Android/iOS/macOS | Later speed-up for provider 1. |
| `pointycastle` | 4.0.0 (2025-02-19) | bouncycastle.org | 5 043 976 | pure Dart | AES-GCM, ChaCha20-Poly1305, SHA-512, HMAC, Argon2 | **Removed (D17)** (was provider 2, replaced as D13 required). Independent code base; used to cross-check provider 1. Security defect found and reported privately (below). Not maintained: on 2026-11-21 Bouncy Castle, which hosts the repository, announced that the maintainers appear to have abandoned the project; no release since 4.0.0. |
| `webcrypto` | 0.6.4 (2026-12-10) | google.dev | 67 957 | BoringSSL (native) / WebCrypto (web) | AES-GCM, SHA-512, HMAC, HKDF | Candidate for a native provider; no Argon2id and no ChaCha20-Poly1305, so it would be combined with another source for those. |
| `sodium` / `sodium_libs` | 4.1.5+1 (2026-11-24) / 4.0.1 (2026-07-11) | skycoder42.de | 25 354 / 6 405 | libsodium (FFI) | ChaCha20-Poly1305, Argon2id, SHA-512; AES-GCM only with hardware AES | Candidate native provider for fast Argon2id. |
| `hashlib` | 4.2.3 (2026-12-15) | bitanon.dev | 70 559 | pure Dart | hashes, HMAC, Argon2 | No AEAD; possible alternative source of Argon2id. |
| `dargon2` | 3.2.1 (2022-07-08) | tmthecoder.dev | 612 | FFI | Argon2 | Rejected: no release since 2022. |
| `argon2_ffi_base` | 1.1.1 (2022-06-06) | codeux.design | 3 506 | FFI | Argon2 | Rejected: no release since 2022. |
| `flutter_sodium` | 0.2.0 (2021-03-11) | firstfloorsoftware.com | 1 343 | FFI | libsodium | Rejected: abandoned since 2021. |
| `unorm_dart` | 0.3.4 (2026-11-27) | codingfeline.com | 660 689 | pure Dart | Unicode NFC | Used for password and file-name normalisation. |

## Post-quantum (for future `recipient-*` slots)

| Package | Version (date) | Publisher | Downloads/30 d | Kind | Covers | Our assessment |
|---|---|---|---|---|---|---|
| `pqcrypto` | 0.5.0 (2026-12-14) | yardenah.com | 46 609 | pure Dart | ML-KEM, ML-DSA, SLH-DSA, with NIST vector evidence | Leading pure-Dart candidate; still 0.x. |
| `liboqs` | 2.1.0 (2026-08-01) | unverified | 254 | FFI to liboqs (Open Quantum Safe) | ML-KEM, ML-DSA, HQC and others | Candidate second, independent ML-KEM for cross-checking. |
| `post_quantum_crypto` | 2.3.1 (2026-11-27) | unverified | 510 | pure Dart | ML-KEM, X-Wing, ML-DSA, SLH-DSA | Little adoption; watch. |
| `flutter_pqc` | 0.0.3 (2026-09-29) | unverified | 91 | FFI to liboqs | ML-KEM, ML-DSA | Too early. |
| `sk_pqc` | 0.1.0 (2026-06-27) | unverified | 28 | wiring over liboqs / noble | hybrid X25519 + ML-KEM-768 | Too early; useful as a design reference only. |

Conclusion: no Dart post-quantum package is mature enough to be trusted
alone. When recipient slots are built (milestone 4), the provider interface
gets KEM operations and the same rule applies as now: two independent
implementations must agree with each other and with NIST test vectors.

## Measurements (Argon2id, 32-byte output)

Server xmapa (x86-64, 28 threads), compiled Dart (AOT). Phones are roughly
3–5× slower; to be measured on real devices in milestone 7.

| Implementation | 19 MiB, t=2, p=1 | 64 MiB, t=3, p=4 | 256 MiB, t=3, p=4 |
|---|---|---|---|
| Argon2 reference C (argon2-cffi) | 0.05 s | 0.08 s | 0.32 s |
| `cryptography` (pure Dart) | 0.25 s | 0.52 s | — |
| `pointycastle` (pure Dart) | 0.25 s | 1.38 s | — |

Pure Dart is fast enough for the RFC 9106 setting (64 MiB, t=3, p=4) that
OKB1 now uses by default. A native provider would allow stronger settings at
the same waiting time.

## Defect found by cross-checking (security)

On the first run of the cross-provider tests (every provider must pass the
same published vectors, and files written by one provider are read by the
other), one of the surveyed libraries showed a security defect in an AEAD
code path. Our module is not affected: its providers are admitted only
after passing the vectors, including forged-tag and modified-ciphertext
cases that must fail.

Following the maintainers' disclosure policy, the defect was reported
privately on 2026-12-17. The technical details are withheld here until the
maintainers have responded or a coordinated disclosure date is agreed; this
section will then be completed.

This is the practical case for the provider design: a library that looks
fine in isolation can be wrong, and only an independent second implementation
plus published vectors shows it.

## Decision

- Now: `cryptography` as the default provider, `pointycastle` as the
  independent second provider; both must pass `vectors/primitives.json` and
  `vectors/okb1.json`. The Python verifier (OpenSSL, reference Argon2) is the
  third, outside opinion.
- 2026-12-20 (D13): `pointycastle` is no longer maintained, so it will be
  replaced as the second provider. Direction set by the lead: libsodium
  (through `sodium`/`sodium_libs`; libsodium itself has existed since 2013)
  and `webcrypto` (Google, BoringSSL, since 2020). Neither is new, both are
  under active development, and neither shares code with `cryptography`.
  `pointycastle` stays only until its replacement passes the same gate.
- 2026-12-23 (D17): the package uses Castellum, our own library, as its only
  provider; `pointycastle` is removed; `cryptography` stays in the tests only,
  as an unrelated code base that cross-reads every file. The Python verifier
  stays the outside check.

## How maintenance is checked (D13)

For every library we depend on, or consider: date of the last release and the
last commit; who maintains it and whether issues and pull requests get
answers; notices in the README or repository; how long the project has
existed; whether reported defects, especially security ones, get fixed; and
the dependency advisories from the OSV check. A library that works but is not
maintained is treated as a risk, because its defects stay.
- Later: a native provider (libsodium or BoringSSL-based) for speed, admitted
  through the same tests; ML-KEM from two independent sources for recipient
  slots.
