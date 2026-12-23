import 'dart:typed_data';

import 'package:castellum/core.dart' hide CryptoProvider;

import 'provider.dart';

/// Default provider, backed by Castellum (https://pub.dev/packages/castellum),
/// our own cryptography library for Dart (D14, D17). Pure Dart, constant-time
/// code, checked against NIST, RFC and Wycheproof vectors on the Dart VM,
/// dart2js and dart2wasm.
class CastellumProvider implements CryptoProvider {
  const CastellumProvider();

  static Crypto get _c => Crypto.standard;

  /// Argon2id work limits of the library itself; OKB1 checks its own,
  /// tighter limits (OkbLimits) before any work.
  static const _limits = PasswordKdfLimits(
      maxMemoryKiB: 1 << 20, maxIterations: 16, maxParallelism: 4);

  @override
  String get name => 'castellum';

  @override
  bool supportsAead(AeadAlg alg) => true;

  AeadAlgorithm _aead(AeadAlg alg) => _c.aead(switch (alg) {
        AeadAlg.aes256gcm => 'AES-256-GCM',
        AeadAlg.chacha20poly1305 => 'ChaCha20-Poly1305',
      });

  @override
  Future<Uint8List> aeadSeal(AeadAlg alg,
      {required List<int> key,
      required List<int> nonce,
      required List<int> plaintext,
      required List<int> aad}) {
    final a = _aead(alg);
    return a.seal(SecretKey(a.info, Uint8List.fromList(key)),
        Uint8List.fromList(nonce), Uint8List.fromList(plaintext),
        aad: Uint8List.fromList(aad));
  }

  @override
  Future<Uint8List> aeadOpen(AeadAlg alg,
      {required List<int> key,
      required List<int> nonce,
      required List<int> sealed,
      required List<int> aad}) async {
    final a = _aead(alg);
    try {
      return await a.open(SecretKey(a.info, Uint8List.fromList(key)),
          Uint8List.fromList(nonce), Uint8List.fromList(sealed),
          aad: Uint8List.fromList(aad));
    } on DecryptionFailed {
      throw const AeadAuthFailed();
    }
  }

  @override
  Future<Uint8List> hash(HashAlg alg, List<int> data) =>
      _c.hash('SHA-512').digest(Uint8List.fromList(data));

  @override
  Future<Uint8List> hkdfExtract(HashAlg alg,
          {required List<int> salt, required List<int> ikm}) =>
      _c.hkdf('HKDF-SHA-512')
          .extract(Uint8List.fromList(salt), Uint8List.fromList(ikm));

  @override
  Future<Uint8List> hkdfExpand(HashAlg alg,
          {required List<int> prk,
          required List<int> info,
          required int length}) =>
      _c.hkdf('HKDF-SHA-512')
          .expand(Uint8List.fromList(prk), Uint8List.fromList(info), length);

  @override
  Future<Uint8List> argon2id({
    required List<int> password,
    required List<int> salt,
    required int memoryKiB,
    required int iterations,
    required int parallelism,
    required int length,
  }) =>
      _c.passwordKdf('Argon2id').derive(
            Uint8List.fromList(password),
            Uint8List.fromList(salt),
            PasswordKdfParameters(
                memoryKiB: memoryKiB,
                iterations: iterations,
                parallelism: parallelism),
            length: length,
            limits: _limits,
          );
}
