import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';

import 'package:ownkey_backup/ownkey_backup.dart';

/// Test-only provider backed by `package:cryptography` (dint.dev): an
/// independent code base used to cross-read every vector and every file made
/// by [CastellumProvider] (D17). Not part of the library.
class CryptographyProvider implements CryptoProvider {
  const CryptographyProvider();

  @override
  String get name => 'cryptography';

  @override
  bool supportsAead(AeadAlg alg) => true;

  Cipher _aead(AeadAlg alg) => switch (alg) {
        AeadAlg.aes256gcm => AesGcm.with256bits(),
        AeadAlg.chacha20poly1305 => Chacha20.poly1305Aead(),
      };

  @override
  Future<Uint8List> aeadSeal(AeadAlg alg,
      {required List<int> key,
      required List<int> nonce,
      required List<int> plaintext,
      required List<int> aad}) async {
    final box = await _aead(alg)
        .encrypt(plaintext, secretKey: SecretKey(key), nonce: nonce, aad: aad);
    return Uint8List.fromList([...box.cipherText, ...box.mac.bytes]);
  }

  @override
  Future<Uint8List> aeadOpen(AeadAlg alg,
      {required List<int> key,
      required List<int> nonce,
      required List<int> sealed,
      required List<int> aad}) async {
    if (sealed.length < 16) throw const AeadAuthFailed();
    final n = sealed.length - 16;
    try {
      final pt = await _aead(alg).decrypt(
        SecretBox(sealed.sublist(0, n), nonce: nonce, mac: Mac(sealed.sublist(n))),
        secretKey: SecretKey(key),
        aad: aad,
      );
      return Uint8List.fromList(pt);
    } on SecretBoxAuthenticationError {
      throw const AeadAuthFailed();
    }
  }

  @override
  Future<Uint8List> hash(HashAlg alg, List<int> data) async =>
      Uint8List.fromList((await Sha512().hash(data)).bytes);

  Hmac _hmac(HashAlg alg) => Hmac.sha512();

  @override
  Future<Uint8List> hkdfExtract(HashAlg alg,
      {required List<int> salt, required List<int> ikm}) async {
    final mac = await _hmac(alg).calculateMac(ikm, secretKey: SecretKey(salt));
    return Uint8List.fromList(mac.bytes);
  }

  @override
  Future<Uint8List> hkdfExpand(HashAlg alg,
      {required List<int> prk,
      required List<int> info,
      required int length}) async {
    // RFC 5869 expand, written out so extract and expand stay separate steps.
    final hmac = _hmac(alg);
    final out = <int>[];
    var t = <int>[];
    for (var i = 1; out.length < length; i++) {
      t = (await hmac.calculateMac([...t, ...info, i], secretKey: SecretKey(prk)))
          .bytes;
      out.addAll(t);
    }
    return Uint8List.fromList(out.sublist(0, length));
  }

  @override
  Future<Uint8List> argon2id(
      {required List<int> password,
      required List<int> salt,
      required int memoryKiB,
      required int iterations,
      required int parallelism,
      required int length}) async {
    final k = await Argon2id(
      parallelism: parallelism,
      memory: memoryKiB,
      iterations: iterations,
      hashLength: length,
    ).deriveKey(secretKey: SecretKey(password), nonce: salt);
    return Uint8List.fromList(await k.extractBytes());
  }
}
