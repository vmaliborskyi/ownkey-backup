import 'dart:convert';
import 'dart:typed_data';

import 'package:ownkey_backup/ownkey_backup.dart';
import 'package:test/test.dart';

import 'helpers.dart';

final rk = RecoveryKey.fromBytes(List.generate(32, (i) => i * 7));
Uint8List big(int n) => Uint8List.fromList(List.generate(n, (i) => i % 251));

void main() {
  for (final p in providers) {
    group('provider ${p.name}', () => codecTests(p));
  }

  group('cross-provider', () {
    for (final suite in OkbSuite.registry.values) {
      for (final w in providers) {
        for (final r in providers) {
          test('${suite.id}: written by ${w.name}, read by ${r.name}', () async {
            final files = {'a': big(9000), 'b/c.txt': utf8.encode('x')};
            final b = await OkbCodec(provider: w).encrypt(
                files: files, app: 'x.y', password: 'pw', recoveryKey: rk,
                kdf: fastKdf, suite: suite, chunkSize: 4096);
            final reader = OkbCodec(provider: r);
            expect((await reader.decryptWithPassword(b, 'pw'))['a'], big(9000));
            expect((await reader.decryptWithRecoveryKey(b, rk))['b/c.txt'],
                utf8.encode('x'));
          });
        }
      }
    }
  });

  group('recovery key text', () {
    test('52 characters, 13 groups, lenient parse', () {
      final s = rk.format();
      expect(s.replaceAll('-', '').length, 52);
      expect(s.split('-').length, 13);
      expect(RecoveryKey.parse(s.toLowerCase().replaceAll('-', ' ')).bytes, rk.bytes);
      expect(RecoveryKey.parse(s.replaceAll('0', 'O').replaceAll('1', 'l')).bytes,
          rk.bytes);
    });
    test('unused bits must be zero, length must match', () {
      final s = rk.format().replaceAll('-', '');
      final last = s[51];
      final bad = s.substring(0, 51) + (last == '1' ? '2' : '1');
      expect(() => RecoveryKey.parse(bad), throwsFormatException);
      expect(() => RecoveryKey.parse(s.substring(0, 51)), throwsFormatException);
    });
  });

  test('unsafe names are refused when writing', () {
    for (final n in ['', '/etc/passwd', '../x', 'a/../b', 'a\\b', 'a//b', './a', 'cafe\u0301']) {
      expect(() => encodeFiles({n: [1]}), throwsArgumentError, reason: n);
    }
  });

  test('deprecated or forbidden suites cannot be written', () {
    const old = OkbSuite('old', AeadAlg.aes256gcm, HashAlg.sha512, SuiteStatus.deprecated);
    expect(old.checkWritable, throwsArgumentError);
  });
}

void codecTests(CryptoProvider p) {
  final codec = OkbCodec(provider: p);
  Future<Uint8List> make(Map<String, List<int>> files,
          {String? password = 'correct horse', bool recovery = true,
          OkbSuite suite = OkbSuite.aes256gcmSha512}) =>
      codec.encrypt(files: files, app: 'app.quietapps.test', password: password,
          recoveryKey: recovery ? rk : null, kdf: fastKdf, suite: suite, chunkSize: 4096);

  for (final suite in OkbSuite.registry.values) {
    test('${suite.id}: password and recovery key both open', () async {
      final b = await make({'a.json': utf8.encode('{}'), 'p/1.jpg': big(10000)}, suite: suite);
      for (final m in [
        await codec.decryptWithPassword(b, 'correct horse'),
        await codec.decryptWithRecoveryKey(b, rk),
      ]) {
        expect(m.keys, ['a.json', 'p/1.jpg']);
        expect(m['p/1.jpg'], big(10000));
      }
    });
  }

  test('header readable without secret, content is not', () async {
    final b = await make({'s.txt': utf8.encode('VERY-SECRET-VALUE')});
    final f = codec.parse(b);
    expect(f.header.app, 'app.quietapps.test');
    expect(f.header.suite, 'aes256gcm-sha512');
    expect(f.hasSlot('password'), isTrue);
    expect(latin1.decode(b).contains('VERY-SECRET'), isFalse);
  });

  test('empty backup round-trips', () async {
    final b = await make({});
    expect(chunkOffsets(b).length, 1);
    expect(await codec.decryptWithPassword(b, 'correct horse'), isEmpty);
  });

  test('wrong secrets give WrongSecret', () async {
    final b = await make({'a': [1]});
    await expectLater(codec.decryptWithPassword(b, 'wrong'), throwsA(isA<WrongSecret>()));
    await expectLater(
        codec.decryptWithRecoveryKey(b, RecoveryKey.fromBytes(List.filled(32, 9))),
        throwsA(isA<WrongSecret>()));
  });

  test('password is normalised to NFC', () async {
    final b = await make({'a': [1]}, password: 'caf\u00e9');
    expect((await codec.decryptWithPassword(b, 'cafe\u0301'))['a'], [1]);
  });

  test('flipped, truncated, reordered, appended: Corrupted', () async {
    final b = await make({'a': big(9000)});
    final o = chunkOffsets(b);
    final flip = Uint8List.fromList(b)..[o[1] + 10] ^= 1;
    final cut = Uint8List.sublistView(b, 0, o.last);
    final swap = Uint8List.fromList([...b.sublist(0, o[0]), ...b.sublist(o[1], o[2]),
      ...b.sublist(o[0], o[1]), ...b.sublist(o[2])]);
    final more = Uint8List.fromList([...b, 0, 0, 0, 16, ...List.filled(16, 0)]);
    for (final x in [flip, cut, swap, more]) {
      await expectLater(codec.decryptWithPassword(x, 'correct horse'),
          throwsA(isA<Corrupted>()));
    }
  });

  test('edited header breaks every chunk', () async {
    final b = await make({'a': [1]});
    final h = headerOf(b).replaceFirst('app.quietapps.test', 'app.quietapps.tesu');
    await expectLater(codec.decryptWithPassword(withHeader(b, h), 'correct horse'),
        throwsA(isA<Corrupted>()));
  });

  test('forged slot with another content key fails the commitment', () async {
    final b = await make({'a': [1]}, recovery: false);
    final forged = await forgedPasswordSlot(p, b, 'evil', List.filled(32, 7), fastKdf);
    final x = withKeys(b, [...keysOf(b), forged]);
    await expectLater(codec.decryptWithPassword(x, 'evil'), throwsA(isA<Corrupted>()));
    // The genuine password still opens the file.
    expect((await codec.decryptWithPassword(x, 'correct horse'))['a'], [1]);
  });

  test('rewrap changes the password without touching the chunks', () async {
    final b = await make({'a': big(5000)});
    final r = await codec.rewrap(b, recoveryKey: rk, newPassword: 'new one', kdf: fastKdf);
    expect(r.sublist(chunksAt(r)), b.sublist(chunksAt(b)));
    expect((await codec.decryptWithPassword(r, 'new one'))['a'], big(5000));
    expect((await codec.decryptWithRecoveryKey(r, rk))['a'], big(5000));
    await expectLater(codec.decryptWithPassword(r, 'correct horse'),
        throwsA(isA<WrongSecret>()));
  });

  test('unknown slot kinds are skipped', () async {
    final b = await make({'a': [1]});
    final x = withKeys(b, [{'kind': 'recipient-future', 'x': 1}, ...keysOf(b)]);
    expect((await codec.decryptWithPassword(x, 'correct horse'))['a'], [1]);
  });

  test('errors for bad, unsupported and over-limit files come before hashing', () async {
    final b = await make({'a': [1]});
    final h = headerOf(b);
    final keys = jsonEncode(keysOf(b));
    Future<void> expectCode(Uint8List x, Matcher m) async {
      final sw = Stopwatch()..start();
      await expectLater(codec.decryptWithPassword(x, 'correct horse'), throwsA(m));
      expect(sw.elapsedMilliseconds, lessThan(1500));
    }
    await expectCode(Uint8List.fromList(utf8.encode('hello world, not a backup')),
        isA<NotABackup>());
    await expectCode(withHeader(b, h.replaceFirst('"version":1', '"version":2')), isA<TooNew>());
    await expectCode(withHeader(b, h.replaceFirst('aes256gcm-sha512', 'rot13-md5')),
        isA<UnsupportedAlgorithm>());
    await expectCode(withHeader(b, h.replaceFirst('{', '{"critical":["x"],')),
        isA<BadParameters>());
    await expectCode(withHeader(b, h.replaceFirst('"version":1', '"version":1,"version":1')),
        isA<BadParameters>());
    await expectCode(withHeader(b, h.replaceFirst('"chunkSize":4096', '"chunkSize":1024')),
        isA<BadParameters>());
    await expectCode(withKeysJson(b, keys.replaceFirst('"memoryKiB":256', '"memoryKiB":8388608')),
        isA<BadParameters>());
    await expectCode(withKeysJson(b, keys.replaceFirst('"memoryKiB":256', '"memoryKiB":524288')),
        isA<ExceedsLimits>());
    await expectCode(withKeysJson(b, keys.replaceFirst('"argon2id"', '"scrypt"')),
        isA<UnsupportedAlgorithm>());
    await expectCode(withKeysJson(b, keys.replaceFirst('"kind":"password"', '"kind":"password","kind":"password"')),
        isA<BadParameters>());
  });

  test('a recovery-only backup', () async {
    final b = await make({'a': [7]}, password: null);
    expect((await codec.decryptWithRecoveryKey(b, rk))['a'], [7]);
    await expectLater(codec.decryptWithPassword(b, 'x'), throwsA(isA<WrongSecret>()));
  });
}
