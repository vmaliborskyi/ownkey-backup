// Generates ../vectors/okb1.json: deterministic OKB1 files plus the result
// every conforming reader must produce. Run: dart run tool/gen_vectors.dart
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:ownkey_backup/ownkey_backup.dart';

class FixedRandom implements OkbRandom {
  FixedRandom(this.seed);
  final int seed;
  int _n = 0;
  @override
  Uint8List bytes(int n) =>
      Uint8List.fromList(List.generate(n, (_) => (seed * 31 + _n++ * 7) & 0xff));
}

const kdf = KdfParams(memoryKiB: 256, iterations: 2, parallelism: 1);
final rk = RecoveryKey.fromBytes(List.generate(20, (i) => i));
final created = DateTime.utc(2026, 12, 17, 12);
const pw = 'correct horse battery staple';

Future<Uint8List> make(int seed, Map<String, List<int>> files,
        {String? password = pw, bool recovery = true, int chunkSize = 4096}) =>
    OkbCodec.encrypt(
      files: files,
      app: 'app.quietapps.example',
      kind: 'backup',
      appVersion: '1.0.0',
      createdAt: created,
      password: password,
      recoveryKey: recovery ? rk : null,
      kdf: kdf,
      chunkSize: chunkSize,
      random: FixedRandom(seed),
    );

Uint8List data(int n, int salt) =>
    Uint8List.fromList(List.generate(n, (i) => (i * 13 + salt) % 256));

int headerLen(Uint8List b) => ByteData.sublistView(b).getUint32(8);
String headerOf(Uint8List b) => utf8.decode(b.sublist(12, 12 + headerLen(b)));
Uint8List withHeader(Uint8List b, String h) {
  final hb = utf8.encode(h);
  return Uint8List.fromList([
    ...b.sublist(0, 8),
    ...(ByteData(4)..setUint32(0, hb.length)).buffer.asUint8List(),
    ...hb,
    ...b.sublist(12 + headerLen(b)),
  ]);
}

List<int> chunkOffsets(Uint8List b) {
  final bd = ByteData.sublistView(b);
  var p = 12 + headerLen(b);
  final out = <int>[];
  while (p < b.length) {
    out.add(p);
    p += 4 + bd.getUint32(p);
  }
  return out;
}

final vectors = <Map<String, Object?>>[];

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

Future<void> add(String name, String desc, Uint8List file,
    {String? password, bool recovery = false,
    Map<String, List<int>>? files, String? error}) async {
  // Self-check with the Dart reader before writing the vector.
  Future<Map<String, Uint8List>> run(bool viaRecovery) => viaRecovery
      ? OkbCodec.decryptWithRecoveryKey(file, rk)
      : OkbCodec.decryptWithPassword(file, password!);
  for (final via in [if (password != null) false, if (recovery) true]) {
    try {
      final got = await run(via);
      if (error != null) throw StateError('$name: expected $error, got files');
      if (jsonEncode(sorted(got)) != jsonEncode(sorted(files!))) {
        throw StateError('$name: content mismatch');
      }
    } on OkbException catch (e) {
      if (e.code != error) throw StateError('$name: expected $error, got ${e.code}');
    }
  }
  vectors.add({
    'name': name,
    'description': desc,
    'password': ?password,
    if (recovery) 'recoveryKey': rk.format(),
    'file': base64.encode(file),
    'expect': error != null
        ? {'error': error}
        : {'files': sorted(files!)},
  });
}

Future<void> main() async {
  final f1 = {'notes/a.txt': utf8.encode('hello, archive'), 'photo.bin': data(9000, 1)};
  final v1 = await make(1, f1);
  await add('two-slots-three-chunks',
      'Password and recovery key slots; 3 chunks of 4096.', v1,
      password: pw, recovery: true, files: f1);

  await add('empty-recovery-only', 'No files, recovery key only; one empty chunk.',
      await make(2, {}, password: null), recovery: true, files: {});

  final fNfc = {'x': utf8.encode('nfc')};
  await add('password-nfc',
      'Written with "caf\\u00e9", opened with the decomposed form "cafe\\u0301".',
      await make(3, fNfc, password: 'caf\u00e9', recovery: false),
      password: 'cafe\u0301', files: fNfc);

  // Payload exactly 8192 bytes: 2 full chunks, the second one marked last.
  final fEdge = {'x': data(8192 - 11, 4)};
  await add('payload-on-chunk-boundary',
      'Payload is exactly two chunks; no empty trailing chunk.',
      await make(4, fEdge, recovery: false), password: pw, files: fEdge);

  final fUni = {'документи/чек.pdf': data(10, 5), 'a/b/c.json': utf8.encode('{}')};
  await add('unicode-names-sorted',
      'Non-ASCII names; entries sorted by UTF-8 bytes.',
      await make(5, fUni, recovery: false), password: pw, files: fUni);

  // ---- negative cases, all derived from v1 ----
  await add('wrong-password', 'Correct file, wrong password.', v1,
      password: 'wrong', error: 'WrongSecret');

  final flip = Uint8List.fromList(v1);
  flip[chunkOffsets(v1)[1] + 20] ^= 0x01;
  await add('flipped-byte', 'One bit flipped in chunk 1.', flip,
      password: pw, error: 'Corrupted');

  await add('truncated', 'Last chunk removed.',
      Uint8List.sublistView(v1, 0, chunkOffsets(v1).last),
      password: pw, error: 'Corrupted');

  final o = chunkOffsets(v1);
  await add('chunks-swapped', 'Chunks 0 and 1 swapped.',
      Uint8List.fromList([...v1.sublist(0, o[0]), ...v1.sublist(o[1], o[2]),
        ...v1.sublist(o[0], o[1]), ...v1.sublist(o[2])]),
      password: pw, error: 'Corrupted');

  final h = headerOf(v1);
  await add('header-edited', 'appVersion changed; header hash no longer matches.',
      withHeader(v1, h.replaceFirst('"1.0.0"', '"1.0.1"')),
      password: pw, error: 'Corrupted');

  final bad = Uint8List.fromList(v1)..[0] = 0x58;
  await add('bad-magic', 'First byte of the magic changed.', bad,
      password: pw, error: 'NotABackup');

  await add('version-2', 'Header says version 2.',
      withHeader(v1, h.replaceFirst('"version":1', '"version":2')),
      password: pw, error: 'TooNew');

  await add('duplicate-key', 'Header repeats "chunkSize".',
      withHeader(v1, h.replaceFirst('"chunkSize":4096', '"chunkSize":4096,"chunkSize":8192')),
      password: pw, error: 'BadParameters');

  await add('chunk-size-too-small', 'chunkSize 1024 is below the minimum.',
      withHeader(v1, h.replaceFirst('"chunkSize":4096', '"chunkSize":1024')),
      password: pw, error: 'BadParameters');

  await add('argon2-memory-too-large',
      'memoryKiB 4194304 exceeds the limit; must fail before hashing.',
      withHeader(v1, h.replaceFirst('"memoryKiB":256', '"memoryKiB":4194304')),
      password: pw, error: 'BadParameters');

  await add('unknown-critical', 'critical lists a field this reader does not know.',
      withHeader(v1, h.replaceFirst('{', '{"critical":["future"],')),
      password: pw, error: 'BadParameters');

  final out = const JsonEncoder.withIndent('  ').convert({
    'format': 'okb1-test-vectors',
    'version': 1,
    'spec': 'spec/SPEC.md draft 0.1',
    'vectors': vectors,
  });
  File('../vectors/okb1.json').writeAsStringSync('$out\n');
  print('wrote ${vectors.length} vectors');
}
