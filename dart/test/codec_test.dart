import 'dart:convert';
import 'dart:typed_data';

import 'package:ownkey_backup/ownkey_backup.dart';
import 'package:test/test.dart';

const fast = KdfParams(memoryKiB: 256, iterations: 1, parallelism: 1);
final rk = RecoveryKey.fromBytes(List.generate(20, (i) => i * 7));

Future<Uint8List> make(
  Map<String, List<int>> files, {
  String? password = 'correct horse',
  RecoveryKey? recovery,
  int chunkSize = 4096,
}) =>
    OkbCodec.encrypt(
      files: files,
      app: 'app.quietapps.test',
      password: password,
      recoveryKey: recovery ?? rk,
      kdf: fast,
      chunkSize: chunkSize,
    );

Uint8List big(int n) => Uint8List.fromList(List.generate(n, (i) => i % 251));

/// Offsets of chunk length fields.
List<int> chunkOffsets(Uint8List b) {
  final bd = ByteData.sublistView(b);
  var p = 12 + bd.getUint32(8);
  final out = <int>[];
  while (p < b.length) {
    out.add(p);
    p += 4 + bd.getUint32(p);
  }
  return out;
}

void main() {
  test('password and recovery key both open the backup', () async {
    final files = {'a.json': utf8.encode('{"x":1}'), 'photos/1.jpg': big(10000)};
    final b = await make(files);
    final byPw = await OkbCodec.decryptWithPassword(b, 'correct horse');
    final byRk = await OkbCodec.decryptWithRecoveryKey(b, rk);
    for (final m in [byPw, byRk]) {
      expect(m.keys, ['a.json', 'photos/1.jpg']);
      expect(m['photos/1.jpg'], big(10000));
    }
  });

  test('header is readable without a secret and has no content', () async {
    final b = await make({'secret.txt': utf8.encode('VERY-SECRET-VALUE')});
    final h = OkbCodec.readHeader(b);
    expect(h.app, 'app.quietapps.test');
    expect(h.version, 1);
    expect(latin1.decode(b, allowInvalid: true).contains('VERY-SECRET'), isFalse);
  });

  test('empty backup has one chunk and round-trips', () async {
    final b = await make({});
    expect(chunkOffsets(b).length, 1);
    expect(await OkbCodec.decryptWithPassword(b, 'correct horse'), isEmpty);
  });

  test('wrong password and wrong recovery key give WrongSecret', () async {
    final b = await make({'a': [1]});
    await expectLater(OkbCodec.decryptWithPassword(b, 'wrong'),
        throwsA(isA<WrongSecret>()));
    await expectLater(
        OkbCodec.decryptWithRecoveryKey(
            b, RecoveryKey.fromBytes(List.filled(20, 9))),
        throwsA(isA<WrongSecret>()));
  });

  test('password is normalised to NFC', () async {
    final b = await make({'a': [1]}, password: 'caf\u00e9');
    final m = await OkbCodec.decryptWithPassword(b, 'cafe\u0301');
    expect(m['a'], [1]);
  });

  test('a flipped byte in a chunk gives Corrupted', () async {
    final b = await make({'a': big(9000)});
    final off = chunkOffsets(b)[1];
    b[off + 10] ^= 1;
    await expectLater(OkbCodec.decryptWithPassword(b, 'correct horse'),
        throwsA(isA<Corrupted>()));
  });

  test('truncated file (last chunk removed) gives Corrupted', () async {
    final b = await make({'a': big(9000)});
    final cut = Uint8List.sublistView(b, 0, chunkOffsets(b).last);
    await expectLater(OkbCodec.decryptWithPassword(cut, 'correct horse'),
        throwsA(isA<Corrupted>()));
  });

  test('reordered chunks give Corrupted', () async {
    final b = await make({'a': big(9000)});
    final o = chunkOffsets(b);
    final c0 = b.sublist(o[0], o[1]), c1 = b.sublist(o[1], o[2]);
    final swapped = Uint8List.fromList([...b.sublist(0, o[0]), ...c1, ...c0, ...b.sublist(o[2])]);
    await expectLater(OkbCodec.decryptWithPassword(swapped, 'correct horse'),
        throwsA(isA<Corrupted>()));
  });

  test('appended data gives Corrupted', () async {
    final b = await make({'a': [1, 2, 3]});
    final more = Uint8List.fromList([...b, 0, 0, 0, 16, ...List.filled(16, 0)]);
    await expectLater(OkbCodec.decryptWithPassword(more, 'correct horse'),
        throwsA(isA<Corrupted>()));
  });

  test('modified header breaks every chunk', () async {
    final b = await make({'a': [1]});
    final s = latin1.decode(b);
    final i = s.indexOf('app.quietapps.test');
    b[i] = 'b'.codeUnitAt(0);
    await expectLater(OkbCodec.decryptWithPassword(b, 'correct horse'),
        throwsA(isA<Corrupted>()));
  });

  test('not a backup, newer version, unknown critical field', () async {
    expect(() => OkbCodec.readHeader(Uint8List.fromList(utf8.encode('hello world, not okb'))),
        throwsA(isA<NotABackup>()));
    Uint8List withHeader(String h) {
      final hb = utf8.encode(h);
      return Uint8List.fromList([
        ...ascii.encode('OWNKEYB1'),
        ...(ByteData(4)..setUint32(0, hb.length)).buffer.asUint8List(),
        ...hb,
      ]);
    }
    const base = '"format":"ownkey-backup","app":"x.y","chunkSize":4096,'
        '"noncePrefix":"AAAAAAAAAAA=","payload":"files-v1",'
        '"keys":[{"kind":"password"}]';
    expect(() => OkbCodec.readHeader(withHeader('{"version":2,$base}')),
        throwsA(isA<TooNew>()));
    expect(() => OkbCodec.readHeader(withHeader('{"version":1,"critical":["magic"],$base}')),
        throwsA(isA<BadParameters>()));
    expect(() => OkbCodec.readHeader(withHeader('{"version":1,"version":1,$base}')),
        throwsA(isA<BadParameters>()));
    expect(() => OkbCodec.readHeader(withHeader('{"version":1,$base}'.replaceFirst('4096', '1024'))),
        throwsA(isA<BadParameters>()));
  });

  test('huge Argon2 memory from a forged file is refused before hashing', () async {
    final b = await make({'a': [1]});
    final s = latin1.decode(b);
    final forged = s.replaceFirst('"memoryKiB":256', '"memoryKiB":9999999');
    // header length changes, rebuild the length field
    final bytes = Uint8List.fromList(latin1.encode(forged));
    final oldLen = ByteData.sublistView(b).getUint32(8);
    ByteData.sublistView(bytes).setUint32(8, oldLen + 4);
    final sw = Stopwatch()..start();
    await expectLater(OkbCodec.decryptWithPassword(bytes, 'correct horse'),
        throwsA(isA<BadParameters>()));
    expect(sw.elapsedMilliseconds, lessThan(1000));
  });

  test('unsafe names are refused when writing', () {
    for (final n in ['', '/etc/passwd', '../x', 'a/../b', 'a\\b', 'a//b', './a', 'cafe\u0301']) {
      expect(() => encodeFiles({n: [1]}), throwsArgumentError, reason: n);
    }
  });

  test('recovery key text: format and lenient parse', () {
    final s = rk.format();
    expect(s.length, 39);
    expect(RecoveryKey.parse(s.toLowerCase().replaceAll('-', ' ')).bytes, rk.bytes);
    expect(RecoveryKey.parse(s.replaceAll('0', 'O').replaceAll('1', 'l')).bytes, rk.bytes);
  });

  test('backup without a password, recovery key only', () async {
    final b = await make({'a': [7]}, password: null);
    expect((await OkbCodec.decryptWithRecoveryKey(b, rk))['a'], [7]);
    await expectLater(OkbCodec.decryptWithPassword(b, 'x'), throwsA(isA<WrongSecret>()));
  });
}
