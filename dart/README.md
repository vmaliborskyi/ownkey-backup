# ownkey_backup (Dart)

Reference implementation of OKB1 ([spec](../spec/SPEC.md)), draft 0.1.

```dart
final file = await OkbCodec.encrypt(
  files: {'data.json': bytes},
  app: 'app.example.notes',
  password: password,
  recoveryKey: RecoveryKey.generate(),
);
final files = await OkbCodec.decryptWithPassword(file, password);
```

Errors are `OkbException` subclasses: `NotABackup`, `TooNew`, `BadParameters`,
`WrongSecret`, `Corrupted`.

- `dart test` — unit tests and the shared test vectors.
- `dart run tool/gen_vectors.dart` — regenerates `../vectors/okb1.json`.

Status: milestone 1 work in progress. Whole-file API only; streaming comes in a
later milestone. Not yet reviewed, do not use for real data.
