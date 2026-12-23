# ownkey_backup (Dart)

Reference implementation of OKB1 ([spec draft 0.3](../spec/SPEC.md)).

```dart
const codec = OkbCodec(); // provider: Castellum (pub.dev/packages/castellum)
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

Another crypto library: any class implementing `CryptoProvider` that passes the
tests below. The tests run every case on Castellum and on `package:cryptography`
(an independent code base, test only), and each reads the other's files.

Errors are `OkbException` subclasses: `NotABackup`, `TooNew`,
`UnsupportedAlgorithm`, `BadParameters`, `ExceedsLimits`, `WrongSecret`,
`Corrupted`; on the writer side also `SourceChanged` (a file changed during
the backup) and `Cancelled`.

## Large backups, files and background work

The in-memory calls above are wrappers over the streaming code, which keeps
memory at about two chunks whatever the backup size
([design](../docs/STREAMING.md)). With files (`package:ownkey_backup/io.dart`):

```dart
import 'package:ownkey_backup/io.dart';

// Writes backup.okb.partial, flushes it, reads it back and checks every
// chunk, then renames it over backup.okb. The old copy stays until then.
await writeBackupFile('/path/backup.okb', codec,
    entries: [OkbEntry('docs/receipt.pdf', length, () => file.openRead())],
    app: 'app.example.notes', password: password, recoveryKey: key,
    onProgress: (done, total) {}, cancel: token);

// Restore into a new staging directory (deleted again on any error); swap
// it in when this returns. Without space for staging: OkbRestoreMode.twoPass.
await restoreBackupFile('/path/backup.okb', '/path/staging', codec,
    password: password);

await cleanupPartials('/path');              // leftovers of interrupted writes
final n = await runInBackground((progress, cancel) => ..., onProgress: ...);
```

- `dart test` — unit tests, cross-provider tests, provider conformance
  (`../vectors/primitives.json`) and format vectors (`../vectors/okb1.json`),
  for every provider.
- `dart run tool/gen_vectors.dart` — regenerates `../vectors/okb1.json`
  byte for byte.

