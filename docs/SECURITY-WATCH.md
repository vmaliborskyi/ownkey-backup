# Security watch — ownkey-backup

Backups made today must stay secret for 20–30 years, so the design cannot be
fixed once and left alone. We watch cryptography and security continuously,
read every relevant change for what it means for this module, and react
before it becomes a problem: in the specification, the code, the plan or the
threat model. This file describes how that is done and keeps a dated record
of what the watch has changed in this project.

## What we watch

| Area | Sources |
|---|---|
| Standards and government guidance | NIST (FIPS 203/204/205, IR 8547, SP 800 series), NSA (CNSA 2.0 and advisories), BSI, ANSSI, UK NCSC, IETF CFRG and the CFRG/LAMPS drafts for hybrid KEMs |
| Research | IACR ePrint and preprint servers, conference papers, statements by cryptographers' groups; public results on lattices, elliptic-curve discrete logarithms, password hashing and AEAD misuse |
| Quantum progress | resource estimates, hardware announcements, expert surveys |
| Vulnerabilities | CVE/NVD, GitHub Security Advisories and OSV for every library the module and its verifier depend on (`castellum` and `unorm_dart` for the Dart package, `cryptography` in its tests; `cryptography` and `argon2-cffi` for Python), and for the wider family of crypto libraries we may switch to |
| Platforms | Dart and Flutter releases, Android and iOS key storage, browser and OS decisions that change which algorithms are trusted |

## How it works

1. **Daily.** A scheduled review collects the news in these areas. Every item
   is recorded with its primary source and in three steps: the fact → what it
   means → the conclusion for our products. Rumours and unconfirmed claims are
   marked as such and do not change anything on their own. The full record is
   kept in the project lead's private knowledge base; whatever concerns this
   module is summarised below.
2. **Assessment against the module.** Each item is checked against the
   threat model ([THREAT-MODEL.md](THREAT-MODEL.md)): which primitive, which
   library, which part of the format, which users' files would be affected.
3. **Decision.** If a change is needed — a new margin, a different default, a
   rule for later milestones, a library replacement — it is proposed to the
   project lead with options, and his decision is recorded in
   [DECISIONS.md](DECISIONS.md). The format is built for this: algorithms are
   named, not hard-coded, and every crypto library sits behind one interface
   with a shared test gate (THREAT-MODEL, section 5).
4. **Automatic dependency check.** Every resolved package of the Dart core
   and the Python verifier is checked against the OSV database (GitHub
   Security Advisories, PyPI, Pub and others) with
   [OSV-Scanner](https://github.com/google/osv-scanner): in CI on every push
   and once a day on a schedule, so a new advisory is caught even when no
   code changes, and daily on the development server with a log. A known
   vulnerability fails the CI run. The scanner binary is pinned to a version
   and its SHA-256 is checked before use.
5. **Our own findings.** Cross-checking two independent crypto libraries
   against the same published vectors is part of the watch. A security
   defect found this way is reported privately to the maintainers first;
   nothing about an unfixed or undisclosed vulnerability is published in this
   repository until it is fixed or disclosure is agreed (decision D7). The
   weekly publication step refuses to publish if such details slip in.
6. **Reporting.** Each milestone report (`docs/MILESTONE-N.md`) includes a
   short summary of what the watch found during the milestone and what it
   changed.

## Record

| Date | What we learned | What it means for the module | Result |
|---|---|---|---|
| 2026-12-17 | NIST IR 8547 final (quantum-vulnerable public-key algorithms deprecated after 2030, disallowed after 2035); ML-KEM FIPS 203; CNSA 2.0; RFC 9106; recent quantum resource estimates and expert surveys; known attacks on non-committing encryption | Backups outlive the likely arrival of quantum computers; symmetric margins and key commitment matter | Spec draft 0.2: SHA-512 family, 256-bit recovery key, key commitment, stronger Argon2id, public-key slots only as post-quantum hybrids (D2) |
| 2026-12-17 | Survey of Dart/Flutter crypto and post-quantum packages | No single package is a safe long-term choice yet | Two unrelated providers behind one interface, both gated by the same vectors (D3) |
| 2026-12-17 | Cross-provider testing found a security defect in a third-party library | Users of that library could be affected | Reported privately to the maintainers (D5); details withheld until they respond (D7) |
| 2026-12-16 – 12-18 | New classical results on elliptic-curve discrete logarithms in L[1/2] time for arbitrary curves (Zhang, 2026-12-16; Kiltz, lower constant L[1/2, 2], Hexagon 2612.03048, 2026-12-16 — no practical effect claimed by the authors, not yet peer-reviewed); an unpublished, stronger attack announced by the Ethereum Foundation (no details, unconfirmed); NSA advisory PP-26-4956 (2026-12-02) asks to inventory EdDSA | The safety margin of 256-bit curves, including Curve25519, is shrinking faster than expected, although no practical break is shown | Ed25519 and X25519 may be used only paired with a post-quantum algorithm, never alone (D10). No format change: OKB1 has no curve keys, and spec section 7.3 already requires hybrid `recipient-*` slots |
| 2026-12-18 | The daily review depends on people reading the news; an advisory for one of our dependencies should not wait for that | Known vulnerabilities in dependencies must be caught automatically | OSV-Scanner v2.8.0 in CI (push + daily) and a daily server scan; first run: no known vulnerabilities in 52 Dart and 5 Python packages; checked that it does fail on a vulnerable version (D11) |
| 2026-12-20 | No reply to our private report; checking the library's repository showed no activity since, and a notice from the hosting organisation (2026-11-21) that the maintainers appear to have left; other reported defects also open | The defect is unlikely to be fixed by its maintainers; an unmaintained library keeps its defects | Library to be replaced (D13); maintenance is now part of every library check; public history rewritten to remove the withheld details (D12) |

New entries are added as the watch finds them.
