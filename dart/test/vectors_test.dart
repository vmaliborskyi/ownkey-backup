import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:ownkey_backup/ownkey_backup.dart';
import 'package:test/test.dart';

import 'helpers.dart';

/// The provider conformance gate: every provider must pass every vector.
void main() {
  final doc = jsonDecode(File('../vectors/okb1.json').readAsStringSync())
      as Map<String, Object?>;
  final vectors = (doc['vectors'] as List).cast<Map<String, Object?>>();
  for (final p in providers) {
    final codec = OkbCodec(provider: p);
    group('vectors with ${p.name}', () {
      for (final v in vectors) {
        test('${v['name']}', () async {
          final file = base64.decode(v['file'] as String);
          final exp = v['expect'] as Map<String, Object?>;
          final runs = <Future<Map<String, Uint8List>> Function()>[
            if (v['password'] != null)
              () => codec.decryptWithPassword(file, v['password'] as String),
            if (v['recoveryKey'] != null)
              () => codec.decryptWithRecoveryKey(
                  file, RecoveryKey.parse(v['recoveryKey'] as String)),
          ];
          expect(runs, isNotEmpty);
          for (final run in runs) {
            if (exp['error'] != null) {
              await expectLater(run(), throwsA(isA<OkbException>()
                  .having((e) => e.code, 'code', exp['error'])));
            } else {
              final got = await run();
              final want = (exp['files'] as Map).cast<String, String>();
              expect(got.keys.toList(), want.keys.toList());
              for (final k in want.keys) {
                expect(got[k], base64.decode(want[k]!), reason: k);
              }
            }
          }
        });
      }
    });
  }
}
