import 'dart:typed_data';

import 'package:pointycastle/export.dart' as pc;

import 'provider.dart';

/// Provider backed by `package:pointycastle` (Bouncy Castle for Dart), an
/// independent code base from `package:cryptography`.
class PointyCastleProvider implements CryptoProvider {
  const PointyCastleProvider();

  @override
  String get name => 'pointycastle';

  @override
  bool supportsAead(AeadAlg alg) => true;

  Uint8List _run(AeadAlg alg, bool encrypt, List<int> key, List<int> nonce,
      List<int> input, List<int> aad) {
    final params = pc.AEADParameters(pc.KeyParameter(Uint8List.fromList(key)),
        128, Uint8List.fromList(nonce), Uint8List.fromList(aad));
    final data = Uint8List.fromList(input);
    switch (alg) {
      case AeadAlg.aes256gcm:
        return (pc.GCMBlockCipher(pc.AESEngine())..init(encrypt, params))
            .process(data);
      case AeadAlg.chacha20poly1305:
        // pointycastle 4.0.0: ChaCha20Poly1305.process() drops the tag
        // (found by the cross-provider tests), so call the streaming API.
        final c = pc.ChaCha20Poly1305(pc.ChaCha7539Engine(), pc.Poly1305())
          ..init(encrypt, params);
        final out = Uint8List(c.getOutputSize(data.length));
        var n = c.processBytes(data, 0, data.length, out, 0);
        n += c.doFinal(out, n);
        return Uint8List.sublistView(out, 0, n);
    }
  }

  @override
  Future<Uint8List> aeadSeal(AeadAlg alg,
          {required List<int> key,
          required List<int> nonce,
          required List<int> plaintext,
          required List<int> aad}) async =>
      _run(alg, true, key, nonce, plaintext, aad);

  @override
  Future<Uint8List> aeadOpen(AeadAlg alg,
      {required List<int> key,
      required List<int> nonce,
      required List<int> sealed,
      required List<int> aad}) async {
    if (sealed.length < 16) throw const AeadAuthFailed();
    try {
      return _run(alg, false, key, nonce, sealed, aad);
    } on pc.InvalidCipherTextException {
      throw const AeadAuthFailed();
    } on ArgumentError {
      throw const AeadAuthFailed();
    }
  }

  @override
  Future<Uint8List> hash(HashAlg alg, List<int> data) async =>
      pc.SHA512Digest().process(Uint8List.fromList(data));

  pc.HMac _hmac(List<int> key) =>
      pc.HMac(pc.SHA512Digest(), 128)..init(pc.KeyParameter(Uint8List.fromList(key)));

  @override
  Future<Uint8List> hkdfExtract(HashAlg alg,
          {required List<int> salt, required List<int> ikm}) async =>
      _hmac(salt).process(Uint8List.fromList(ikm));

  @override
  Future<Uint8List> hkdfExpand(HashAlg alg,
      {required List<int> prk,
      required List<int> info,
      required int length}) async {
    final out = <int>[];
    var t = <int>[];
    for (var i = 1; out.length < length; i++) {
      t = _hmac(prk).process(Uint8List.fromList([...t, ...info, i]));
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
    final g = pc.Argon2BytesGenerator()
      ..init(pc.Argon2Parameters(
        pc.Argon2Parameters.ARGON2_id,
        Uint8List.fromList(salt),
        desiredKeyLength: length,
        iterations: iterations,
        memoryPowerOf2: null,
        memory: memoryKiB,
        lanes: parallelism,
        version: pc.Argon2Parameters.ARGON2_VERSION_13,
      ));
    final out = Uint8List(length);
    g.deriveKey(Uint8List.fromList(password), 0, out, 0);
    return out;
  }
}
