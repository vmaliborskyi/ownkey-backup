// Generates ../vectors/okb1.json: deterministic OKB1 files plus the result
// every conforming reader must produce. Run: dart run tool/gen_vectors.dart
// Each vector is checked with every provider before it is written.
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:ownkey_backup/ownkey_backup.dart';

import '../test/helpers.dart';
import '../test/support/cryptography_provider.dart';

class FixedRandom implements OkbRandom {
  FixedRandom(this.seed);
  final int seed;
  int _n = 0;
  @override
  Uint8List bytes(int n) =>
      Uint8List.fromList(List.generate(n, (_) => (seed * 31 + _n++ * 7) & 0xff));
}

const kdf = KdfParams(memoryKiB: 256, iterations: 2, parallelism: 1);
final rk = RecoveryKey.fromBytes(List.generate(32, (i) => i));
final created = DateTime.utc(2026, 12, 17, 12);
const pw = 'correct horse battery staple';
const codec = OkbCodec();

Future<Uint8List> make(int seed, Map<String, List<int>> files,
        {String? password = pw,
        bool recovery = true,
        int chunkSize = 4096,
        OkbSuite suite = OkbSuite.aes256gcmSha512}) =>
    codec.encrypt(
      files: files,
      app: 'app.quietapps.example',
      kind: 'backup',
      appVersion: '1.0.0',
      createdAt: created,
      password: password,
      recoveryKey: recovery ? rk : null,
      kdf: kdf,
      suite: suite,
      chunkSize: chunkSize,
      random: FixedRandom(seed),
    );

Uint8List data(int n, int salt) =>
    Uint8List.fromList(List.generate(n, (i) => (i * 13 + salt) % 256));

/// Names in UTF-8 byte order, data in base64.
Map<String, String> sorted(Map<String, List<int>> m) {
  int cmp(List<int> a, List<int> b) {
    for (var i = 0; i < a.length && i < b.length; i++) {
      if (a[i] != b[i]) return a[i] - b[i];
    }
    return a.length - b.length;
  }
  final keys = m.keys.toList()..sort((a, b) => cmp(utf8.encode(a), utf8.encode(b)));
  return {for (final k in keys) k: base64.encode(m[k]!)};
}

final vectors = <Map<String, Object?>>[];

Future<void> add(String name, String desc, Uint8List file,
    {String? password, bool recovery = false,
    Map<String, List<int>>? files, String? error}) async {
  for (final p in providers) {
    final c = OkbCodec(provider: p);
    for (final via in [if (password != null) false, if (recovery) true]) {
      try {
        final got = await (via
            ? c.decryptWithRecoveryKey(file, rk)
            : c.decryptWithPassword(file, password!));
        if (error != null) throw StateError('$name: expected $error, got files');
        if (jsonEncode(sorted(got)) != jsonEncode(sorted(files!))) {
          throw StateError('$name: content mismatch (${p.name})');
        }
      } on OkbException catch (e) {
        if (e.code != error) {
          throw StateError('$name: expected $error, got ${e.code} (${p.name}): $e');
        }
      }
    }
  }
  vectors.add({
    'name': name,
    'description': desc,
    'password': ?password,
    if (recovery) 'recoveryKey': rk.format(),
    'file': base64.encode(file),
    'expect': error != null ? {'error': error} : {'files': sorted(files!)},
  });
}

Future<void> main() async {
  final f1 = {'notes/a.txt': utf8.encode('hello, archive'), 'photo.bin': data(9000, 1)};
  final v1 = await make(1, f1);
  await add('aes-two-slots-three-chunks',
      'Suite aes256gcm-sha512; password and recovery slots; 3 chunks of 4096.', v1,
      password: pw, recovery: true, files: f1);

  final fc = {'x.json': utf8.encode('{"chacha":true}'), 'y.bin': data(5000, 2)};
  await add('chacha-two-slots', 'Suite chacha20poly1305-sha512; 2 chunks.',
      await make(6, fc, suite: OkbSuite.chacha20poly1305Sha512),
      password: pw, recovery: true, files: fc);

  await add('empty-recovery-only', 'No files, recovery key only; one empty chunk.',
      await make(2, {}, password: null), recovery: true, files: {});

  final fNfc = {'x': utf8.encode('nfc')};
  await add('password-nfc',
      'Written with "caf\\u00e9", opened with the decomposed form "cafe\\u0301".',
      await make(3, fNfc, password: 'caf\u00e9', recovery: false),
      password: 'cafe\u0301', files: fNfc);

  final fEdge = {'x': data(8192 - 11, 4)};
  await add('payload-on-chunk-boundary',
      'Payload is exactly two chunks; no empty trailing chunk.',
      await make(4, fEdge, recovery: false), password: pw, files: fEdge);

  final fUni = {'документи/чек.pdf': data(10, 5), 'a/b/c.json': utf8.encode('{}')};
  await add('unicode-names-sorted', 'Non-ASCII names; entries sorted by UTF-8 bytes.',
      await make(5, fUni, recovery: false), password: pw, files: fUni);

  final rewrapped = await codec.rewrap(v1,
      recoveryKey: rk, newPassword: 'new password', kdf: kdf, random: FixedRandom(9));
  await add('rewrapped-new-password',
      'Password slot replaced with the recovery key; chunks byte-identical to v1.',
      rewrapped, password: 'new password', recovery: true, files: f1);
  await add('rewrapped-old-password', 'The old password no longer opens it.',
      rewrapped, password: pw, error: 'WrongSecret');

  await add('unknown-slot-skipped', 'A slot of an unknown kind comes first and is skipped.',
      withKeys(v1, [{'kind': 'recipient-future', 'data': 'AAAA'}, ...keysOf(v1)]),
      password: pw, files: f1);

  // ---- must fail ----
  await add('wrong-password', 'Correct file, wrong password.', v1,
      password: 'wrong', error: 'WrongSecret');

  final flip = Uint8List.fromList(v1);
  flip[chunkOffsets(v1)[1] + 20] ^= 0x01;
  await add('flipped-byte', 'One bit flipped in chunk 1.', flip,
      password: pw, error: 'Corrupted');

  await add('truncated', 'Last chunk removed.',
      Uint8List.sublistView(v1, 0, chunkOffsets(v1).last), password: pw, error: 'Corrupted');

  final o = chunkOffsets(v1);
  await add('chunks-swapped', 'Chunks 0 and 1 swapped.',
      Uint8List.fromList([...v1.sublist(0, o[0]), ...v1.sublist(o[1], o[2]),
        ...v1.sublist(o[0], o[1]), ...v1.sublist(o[2])]),
      password: pw, error: 'Corrupted');

  final h = headerOf(v1);
  final keys = jsonEncode(keysOf(v1));
  await add('header-edited', 'appVersion changed; header hash no longer matches.',
      withHeader(v1, h.replaceFirst('"1.0.0"', '"1.0.1"')), password: pw, error: 'Corrupted');

  final hj = jsonDecode(h) as Map<String, Object?>;
  final c = base64.decode(hj['commitment'] as String)..[0] ^= 1;
  await add('commitment-edited', 'Commitment in the header changed by one bit.',
      withHeader(v1, h.replaceFirst(hj['commitment'] as String, base64.encode(c))),
      password: pw, error: 'Corrupted');

  final forged = await forgedPasswordSlot(
      const CryptographyProvider(), v1, 'evil', List.filled(32, 7), kdf);
  await add('forged-slot-other-key',
      'Extra password slot that unwraps to a different content key; key commitment rejects it.',
      withKeys(v1, [forged, ...keysOf(v1)]), password: 'evil', error: 'Corrupted');

  await add('bad-magic', 'First byte of the magic changed.', Uint8List.fromList(v1)..[0] = 0x58,
      password: pw, error: 'NotABackup');
  await add('version-2', 'Header says version 2.',
      withHeader(v1, h.replaceFirst('"version":1', '"version":2')), password: pw, error: 'TooNew');
  await add('unknown-suite', 'Suite id this reader does not know.',
      withHeader(v1, h.replaceFirst('aes256gcm-sha512', 'aes512-future')),
      password: pw, error: 'UnsupportedAlgorithm');
  await add('unknown-kdf', 'Password slot names a KDF other than argon2id.',
      withKeysJson(v1, keys.replaceFirst('"argon2id"', '"scrypt"')),
      password: pw, error: 'UnsupportedAlgorithm');
  await add('duplicate-header-key', 'Header repeats "chunkSize".',
      withHeader(v1, h.replaceFirst('"chunkSize":4096', '"chunkSize":4096,"chunkSize":8192')),
      password: pw, error: 'BadParameters');
  await add('duplicate-slot-key', 'A key slot repeats "salt".',
      withKeysJson(v1, keys.replaceFirst('"kind":"password",', '"kind":"password","salt":"AAAA",')),
      password: pw, error: 'BadParameters');
  await add('chunk-size-too-small', 'chunkSize 1024 is below the format minimum.',
      withHeader(v1, h.replaceFirst('"chunkSize":4096', '"chunkSize":1024')),
      password: pw, error: 'BadParameters');
  await add('argon2-beyond-format', 'memoryKiB 8388608 (8 GiB) is outside the format bounds.',
      withKeysJson(v1, keys.replaceFirst('"memoryKiB":256', '"memoryKiB":8388608')),
      password: pw, error: 'BadParameters');
  await add('argon2-beyond-reader-limit',
      'memoryKiB 524288 (512 MiB) is valid but above the default phone limit (256 MiB).',
      withKeysJson(v1, keys.replaceFirst('"memoryKiB":256', '"memoryKiB":524288')),
      password: pw, error: 'ExceedsLimits');
  await add('unknown-critical', 'critical lists a field this reader does not know.',
      withHeader(v1, h.replaceFirst('{', '{"critical":["future"],')),
      password: pw, error: 'BadParameters');

  final out = const JsonEncoder.withIndent('  ').convert({
    'format': 'okb1-test-vectors',
    'version': 1,
    'spec': 'spec/SPEC.md draft 0.2',
    'readerLimits': 'SPEC.md section 10 defaults',
    'vectors': vectors,
  });
  File('../vectors/okb1.json').writeAsStringSync('$out\n');
  print('wrote ${vectors.length} vectors');
}
