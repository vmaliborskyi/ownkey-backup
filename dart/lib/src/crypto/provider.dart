import 'dart:typed_data';

/// AEAD algorithms a provider may offer. Key 32 bytes, nonce 12, tag 16.
enum AeadAlg { aes256gcm, chacha20poly1305 }

/// Hash functions a provider may offer (also used for HMAC/HKDF).
enum HashAlg { sha512 }

/// Thrown by [CryptoProvider.aeadOpen] when the tag does not verify.
class AeadAuthFailed implements Exception {
  const AeadAuthFailed();
}

/// The only boundary between OKB1 and a crypto library.
///
/// Everything above this interface (format, key schedule, chunking, errors)
/// is library-independent. To move to another library, implement this
/// interface and pass the provider conformance tests and the vectors in
/// `vectors/okb1.json` (see docs/THREAT-MODEL.md §5).
abstract interface class CryptoProvider {
  /// Short id for logs and test names, e.g. `cryptography`.
  String get name;

  bool supportsAead(AeadAlg alg);

  /// Returns ciphertext || 16-byte tag.
  Future<Uint8List> aeadSeal(
    AeadAlg alg, {
    required List<int> key,
    required List<int> nonce,
    required List<int> plaintext,
    required List<int> aad,
  });

  /// Input is ciphertext || 16-byte tag. Throws [AeadAuthFailed].
  Future<Uint8List> aeadOpen(
    AeadAlg alg, {
    required List<int> key,
    required List<int> nonce,
    required List<int> sealed,
    required List<int> aad,
  });

  Future<Uint8List> hash(HashAlg alg, List<int> data);

  Future<Uint8List> hkdfExtract(HashAlg alg,
      {required List<int> salt, required List<int> ikm});

  Future<Uint8List> hkdfExpand(HashAlg alg,
      {required List<int> prk, required List<int> info, required int length});

  /// Argon2id, version 0x13, no secret and no associated data.
  Future<Uint8List> argon2id({
    required List<int> password,
    required List<int> salt,
    required int memoryKiB,
    required int iterations,
    required int parallelism,
    required int length,
  });
}
