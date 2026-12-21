# Work plan — NLnet Restack, ownkey-backup

Proposal 2027-01-203, submitted 2026-12-17. Seven milestones, 730 hours,
about 25 hours a week over seven months. Dates approved by the project lead
on 2026-12-18 (decision D8). The plan keeps an even pace on purpose: each
milestone gets the time it was budgeted for, so analysis, review and testing
are not squeezed.

| # | Milestone | Hours | Weeks | Planned dates |
|---|---|---|---|---|
| 1 | Format specification, test vectors, Dart core | 120 | 5 | 2026-12-17 – 2027-01-24 |
| 2 | Automatic backups, several destinations, per-destination rotation | 110 | 5 | 2027-01-25 – 2027-02-28 |
| 3 | Open storage API and storage back-ends | 170 | 7 | 2027-03-01 – 2027-04-18 |
| 4 | Choosing what to back up; separately encrypted packages | 80 | 3 | 2027-04-19 – 2027-05-09 |
| 5 | Moving Archy, Life:)on med.lab and Skarbnyk to the module | 120 | 5 | 2027-05-10 – 2027-06-13 |
| 6 | Command-line decryptor and documentation | 70 | 3 | 2027-06-14 – 2027-07-04 |
| 7 | Testing on devices, release | 60 | 2 | 2027-07-05 – 2027-07-17 |
| | **Total** | **730** | **30** | |

## Milestone 1 by week

| Week | Dates | Work |
|---|---|---|
| 1 | 2026-12-17 – 12-21 | Spec drafts 0.1–0.2, threat model, library survey, Dart core with two crypto providers, test vectors, independent Python verifier, CI. Done. |
| 2 | 2026-12-22 – 12-28 | Design note for streaming (memory bounds, chunk size, interrupted writes, atomic replacement) — decisions by the lead first, then code and tests. Done 2026-12-21 (D15, `docs/STREAMING.md` §7). |
| 3 | 2026-12-29 – 2027-01-04 | Vectors for large multi-chunk backups; streaming reader in the Python verifier; memory and speed measurements. |
| 4 | 2027-01-05 – 01-11 | Fuzz testing of the header, slot and payload parsers; comparison with related formats (age, Tink, restic, ARCHYBK1). |
| 5 | 2027-01-12 – 01-18 | API documentation, example, CHANGELOG, `dart pub publish --dry-run`; Argon2id timing on a real phone; decision on spec 1.0-rc; `docs/MILESTONE-1.md`. |
| — | 2027-01-19 – 01-24 | Reserve: maintainers' response on the reported defect, review fixes. |

Later milestones get the same week-by-week breakdown when they start.

## How progress is shown

- `docs/WORKLOG.md` — what was done each day and where the evidence is;
  hours are entered by the project lead.
- `docs/DECISIONS.md` — the lead's instructions and decisions.
- Weekly publication to GitHub on Fridays; every commit is in the history
  with its real date.
- Each milestone ends with a short report (`docs/MILESTONE-N.md`): what was
  delivered, how to check it, the evidence, and a summary of the security
  watch for the milestone (`docs/SECURITY-WATCH.md`).
