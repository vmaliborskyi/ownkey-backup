# ownkey-backup

**Own-key encrypted backups for mobile apps: many places, chosen parts, any storage**

Phones break, get replaced or stolen. People should not lose their data, and they should not have to hand it to someone else to keep it safe.

`ownkey-backup` is an open backup module for Flutter/Dart apps:

- **Encrypted with the user's own key**: a password plus a recovery key. Nobody else, including the app's developer, can read the backup.
- **Several places at once**: Google Drive, iCloud, the user's own WebDAV/Nextcloud server, a local file, a USB drive, each with its own rotation.
- **Selective**: the user chooses which parts to back up and can split them into separately encrypted packages, for example documents meant for different people.
- **Restorable anywhere**: on a new phone, or with a small command-line decryptor that works without the app.
- **Open format**: a written specification with test vectors, so anyone can write a compatible implementation.
- **Built for decades**: 256-bit symmetric cryptography, key commitment, post-quantum-only public keys, and crypto libraries that can be replaced without touching users' files.

## Status

Milestone 1 (format specification, test vectors, Dart core) in progress since
2026-12-17. Not reviewed yet — do not use for real data.

| Part | Where | State |
|---|---|---|
| Format specification, draft 0.3 | [spec/SPEC.md](spec/SPEC.md) | written |
| Threat model and forecast | [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) | written |
| Crypto library survey | [docs/LIBRARIES.md](docs/LIBRARIES.md) | written |
| Security watch and its record | [docs/SECURITY-WATCH.md](docs/SECURITY-WATCH.md) | ongoing |
| Streaming design (decided, D15) | [docs/STREAMING.md](docs/STREAMING.md) | week 2 done |
| Dart core with two crypto providers, streaming, safe files | [dart/](dart/) | 156 tests pass |
| Format test vectors (26 files) | [vectors/okb1.json](vectors/okb1.json) | generated, reproducible |
| Primitive known-answer tests | [vectors/primitives.json](vectors/primitives.json) | RFC/NIST + OpenSSL + reference Argon2 |
| Independent verifier (Python) | [python/](python/) | agrees on all 29 checks |

## How the work is done

The project is run in the open, and the reasoning is written down as it
happens:

1. **State of cryptography and threats.** Before writing the core we reviewed
   the current standards and forecasts — NIST's final post-quantum transition
   plan (IR 8547, October 2026), ML-KEM (FIPS 203), CNSA 2.0, RFC 9106 for
   Argon2, recent quantum resource estimates and expert surveys, and known
   attacks on non-committing encryption — and wrote a threat model for data
   that must stay secret for 20–30 years: [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).
2. **Design for the largest margin.** The format was revised accordingly
   (spec draft 0.2): SHA-512 family, 256-bit recovery key, key commitment,
   stronger Argon2id defaults, limits that protect phones from hostile files,
   and a rule that any future public-key slot must be hybrid post-quantum.
3. **Library survey.** We compared the crypto packages available for Dart and
   Flutter today — maturity, maintenance, coverage, speed — including the
   post-quantum ones: [docs/LIBRARIES.md](docs/LIBRARIES.md).
4. **Replaceable libraries.** All cryptography goes through one interface. The
   library uses Castellum, our own cryptography library for Dart; in the tests
   an unrelated second library (`package:cryptography`) implements the same
   interface and cross-reads every file, and every implementation must pass the
   same published test vectors before it is used. On its first run this check
   found a security defect in one of the libraries, which is being reported
   privately to its maintainers.
5. **Independent verification.** A second reader in Python, written only from
   the specification and using different crypto libraries, must agree with the
   Dart code on every test file.
6. **Constant security watch.** Standards, research, quantum progress and
   advisories for every library we depend on are reviewed daily; each finding
   is assessed against the threat model and, where needed, turned into a
   decision. What the watch has changed so far:
   [docs/SECURITY-WATCH.md](docs/SECURITY-WATCH.md).
7. **Decisions and hours.** The project lead's instructions and decisions:
   [docs/DECISIONS.md](docs/DECISIONS.md). Time and evidence per task:
   [docs/WORKLOG.md](docs/WORKLOG.md). The seven-month plan with dated
   milestones: [docs/PLAN.md](docs/PLAN.md). AI assistance is used for drafting
   code, research and translation, and is disclosed to the funder.

## Milestones

1. Format specification, test vectors and Dart core.
2. Automatic backups: schedule, background work, retries, several destinations, rotation per destination.
3. Open storage API: Google Drive, iCloud, WebDAV/Nextcloud, local file, USB drive.
4. Selective backups and separately encrypted packages.
5. Moving Archy, Skarbnyk and Life:)on med.lab to the module, with old backups still readable.
6. Command-line decryptor and documentation.
7. Testing on real devices (restore on a different phone) and release.

The module grows out of the backup format already used in [Archy](https://quietapps.app/archy/).

## Licences

- Code: Apache-2.0
- Specification and documentation: CC-BY-4.0
- Test vectors: CC0-1.0

## Contact

Vitaliy Maliborskiy · Quiet Apps · vitaliy@quietapps.app
