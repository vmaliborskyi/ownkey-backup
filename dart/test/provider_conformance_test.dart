import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:ownkey_backup/ownkey_backup.dart';
import 'package:test/test.dart';

import 'helpers.dart';

/// Every provider must reproduce every value in vectors/primitives.json
/// (RFC/NIST vectors plus values from OpenSSL and the Argon2 reference code).
void main() {
  final kats = jsonDecode(File('../vectors/primitives.json').readAsStringSync())
      as Map<String, Object?>;
  List<Map<String, Object?>> rows(String k) =>
      (kats[k] as List).cast<Map<String, Object?>>();
  Uint8List h(Object? s) {
    final str = s as String;
    return Uint8List.fromList([
      for (var i = 0; i < str.length; i += 2) int.parse(str.substring(i, i + 2), radix: 16)
    ]);
  }

  for (final p in providers) {
    group('conformance ${p.name}', () {
      for (final r in rows('aead')) {
        test('aead ${r['alg']} ${r['source']} (${(r['plaintext'] as String).length ~/ 2} B)',
            () async {
          final alg = AeadAlg.values.byName(r['alg'] as String);
          final sealed = await p.aeadSeal(alg,
              key: h(r['key']), nonce: h(r['nonce']), plaintext: h(r['plaintext']), aad: h(r['aad']));
          expect(sealed, h(r['sealed']));
          expect(await p.aeadOpen(alg,
              key: h(r['key']), nonce: h(r['nonce']), sealed: sealed, aad: h(r['aad'])),
              h(r['plaintext']));
          final bad = Uint8List.fromList(sealed)..[sealed.length - 1] ^= 1;
          await expectLater(p.aeadOpen(alg, key: h(r['key']), nonce: h(r['nonce']),
              sealed: bad, aad: h(r['aad'])), throwsA(isA<AeadAuthFailed>()));
        });
      }
      for (final r in rows('sha512')) {
        test('sha512 ${r['source']}', () async {
          expect(await p.hash(HashAlg.sha512, h(r['data'])), h(r['digest']));
        });
      }
      for (final r in rows('hkdf')) {
        test('hkdf-sha512 okm ${(r['okm'] as String).length ~/ 2} B', () async {
          final prk = await p.hkdfExtract(HashAlg.sha512, salt: h(r['salt']), ikm: h(r['ikm']));
          expect(prk, h(r['prk']));
          expect(await p.hkdfExpand(HashAlg.sha512,
              prk: prk, info: h(r['info']), length: (r['okm'] as String).length ~/ 2), h(r['okm']));
        });
      }
      for (final r in rows('argon2id')) {
        test('argon2id m=${r['memoryKiB']} t=${r['iterations']} p=${r['parallelism']}', () async {
          expect(await p.argon2id(password: h(r['password']), salt: h(r['salt']),
              memoryKiB: r['memoryKiB'] as int, iterations: r['iterations'] as int,
              parallelism: r['parallelism'] as int, length: r['length'] as int), h(r['output']));
        });
      }
    });
  }
}
