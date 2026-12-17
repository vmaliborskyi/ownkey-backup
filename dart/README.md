# ownkey_backup (Dart)

Reference implementation of OKB1 ([spec draft 0.2](../spec/SPEC.md)).

```dart
const codec = OkbCodec(); // default provider: package:cryptography
final key = RecoveryKey.generate();          // show key.format() to the user once
final file = await codec.encrypt(
  files: {'data.json': bytes},
  app: 'app.example.notes',
  password: password,
  recoveryKey: key,
);
final files = await codec.decryptWithPassword(file, password);
final changed = await codec.rewrap(file, recoveryKey: key, newPassword: 'new');
```

Another crypto library: `OkbCodec(provider: const PointyCastleProvider())`,
or any class implementing `CryptoProvider` that passes the tests below.

Errors are `OkbException` subclasses: `NotABackup`, `TooNew`,
`UnsupportedAlgorithm`, `BadParameters`, `ExceedsLimits`, `WrongSecret`,
`Corrupted`.

- `dart test` — unit tests, cross-provider tests, provider conformance
  (`../vectors/primitives.json`) and format vectors (`../vectors/okb1.json`),
  for every provider.
- `dart run tool/gen_vectors.dart` — regenerates `../vectors/okb1.json`
  byte for byte.

Whole-file API only; streaming comes in a later milestone.
