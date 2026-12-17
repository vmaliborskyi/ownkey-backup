import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:unorm_dart/unorm_dart.dart' as unorm;

import 'errors.dart';
import 'header.dart';
import 'kdf.dart';
import 'payload.dart';
import 'recovery_key.dart';

/// Source of random bytes. Tests and test vectors inject a fixed one;
/// apps use [OkbRandom.secure].
abstract class OkbRandom {
  Uint8List bytes(int n);

  static OkbRandom secure() => _SecureRandom();
}

class _SecureRandom implements OkbRandom {
  final _r = Random.secure();
  @override
  Uint8List bytes(int n) =>
      Uint8List.fromList(List.generate(n, (_) => _r.nextInt(256)));
}

/// OKB1 writer and reader (SPEC.md §3–§7).
///
/// Random bytes are drawn in this order, which the test vectors rely on:
/// CEK (32), noncePrefix (8), then for each key slot in order
/// (password first, then recovery): salt (16), wrap nonce (12).
abstract final class OkbCodec {
  static final magic = ascii.encode('OWNKEYB1');
  static final _aes = AesGcm.with256bits();

  static Future<Uint8List> encrypt({
    required Map<String, List<int>> files,
    required String app,
    String? password,
    RecoveryKey? recoveryKey,
    KdfParams kdf = KdfParams.standard,
    String? kind,
    String? appVersion,
    DateTime? createdAt,
    int chunkSize = 1 << 20,
    OkbRandom? random,
  }) async {
    if (password == null && recoveryKey == null) {
      throw ArgumentError('need a password or a recovery key');
    }
    if (password != null && password.isEmpty) {
      throw ArgumentError('empty password');
    }
    if (chunkSize < OkbHeader.minChunkSize ||
        chunkSize > OkbHeader.maxChunkSize) {
      throw ArgumentError('chunkSize out of bounds');
    }
    final rnd = random ?? OkbRandom.secure();
    final cekBytes = rnd.bytes(32);
    final noncePrefix = rnd.bytes(8);

    final slots = <Map<String, Object?>>[];
    if (password != null) {
      final salt = rnd.bytes(16);
      final kek = await _passwordKek(password, salt, kdf);
      slots.add(await _wrap('password', cekBytes, kek, salt, rnd.bytes(12),
          extra: {'kdf': kdf.toJson()}));
    }
    if (recoveryKey != null) {
      final salt = rnd.bytes(16);
      final kek = await _recoveryKek(recoveryKey, salt);
      slots.add(await _wrap('recovery', cekBytes, kek, salt, rnd.bytes(12)));
    }

    final header = <String, Object?>{
      'format': 'ownkey-backup',
      'version': OkbHeader.supportedVersion,
      'app': app,
      'kind': ?kind,
      if (createdAt != null)
        'createdAt': '${createdAt.toUtc().toIso8601String().split('.').first}Z',
      'appVersion': ?appVersion,
      'chunkSize': chunkSize,
      'noncePrefix': base64.encode(noncePrefix),
      'payload': 'files-v1',
      'keys': slots,
    };
    final headerBytes = utf8.encode(jsonEncode(header));
    // Validate what we wrote with the same rules a reader applies.
    OkbHeader.parse(headerBytes);
    final headerHash = (await Sha256().hash(headerBytes)).bytes;

    final payload = encodeFiles(files);
    final cek = SecretKey(cekBytes);
    final out = BytesBuilder(copy: false)
      ..add(magic)
      ..add(_u32(headerBytes.length))
      ..add(headerBytes);
    var index = 0, offset = 0;
    do {
      final end = min(offset + chunkSize, payload.length);
      final last = end == payload.length;
      final box = await _aes.encrypt(
        Uint8List.sublistView(payload, offset, end),
        secretKey: cek,
        nonce: [...noncePrefix, ..._u32(index)],
        aad: _aad(headerHash, index, last),
      );
      out
        ..add(_u32(box.cipherText.length + 16))
        ..add(box.cipherText)
        ..add(box.mac.bytes);
      offset = end;
      index++;
    } while (offset < payload.length);
    return out.takeBytes();
  }

  /// Reads and validates the header without any secret.
  static OkbHeader readHeader(Uint8List bytes) {
    if (bytes.length < 12) throw const NotABackup();
    for (var i = 0; i < 8; i++) {
      if (bytes[i] != magic[i]) throw const NotABackup();
    }
    final len = ByteData.sublistView(bytes).getUint32(8);
    if (len < 1 || len > OkbHeader.maxHeaderLength) {
      throw const BadParameters('header length out of bounds');
    }
    if (12 + len > bytes.length) throw const Corrupted('truncated header');
    return OkbHeader.parse(Uint8List.sublistView(bytes, 12, 12 + len));
  }

  static Future<Map<String, Uint8List>> decryptWithPassword(
    Uint8List bytes,
    String password,
  ) async {
    final h = readHeader(bytes);
    final slot = _slot(h, 'password');
    final kdf = KdfParams.fromJson(slot['kdf']);
    final salt = _b64(slot['salt'], 16);
    final kek = await _passwordKek(password, salt, kdf);
    return _decrypt(bytes, h, await _unwrap('password', slot, kek));
  }

  static Future<Map<String, Uint8List>> decryptWithRecoveryKey(
    Uint8List bytes,
    RecoveryKey key,
  ) async {
    final h = readHeader(bytes);
    final slot = _slot(h, 'recovery');
    final kek = await _recoveryKek(key, _b64(slot['salt'], 16));
    return _decrypt(bytes, h, await _unwrap('recovery', slot, kek));
  }

  // ---- internals ----

  static Map<String, Object?> _slot(OkbHeader h, String kind) {
    for (final k in h.keys) {
      if (k['kind'] == kind) return k;
    }
    throw WrongSecret('this backup has no "$kind" key');
  }

  static Uint8List _b64(Object? v, int len) {
    if (v is String) {
      try {
        final b = base64.decode(v);
        if (b.length == len) return b;
      } on FormatException {
        // fall through
      }
    }
    throw const BadParameters('bad key slot field');
  }

  static Future<Map<String, Uint8List>> _decrypt(
    Uint8List bytes,
    OkbHeader h,
    SecretKey cek,
  ) async {
    final headerHash = (await Sha256().hash(h.raw)).bytes;
    final prefix = h.noncePrefix;
    final bd = ByteData.sublistView(bytes);
    var p = 12 + h.raw.length;
    var index = 0;
    var sawLast = false;
    final payload = BytesBuilder(copy: false);
    while (p < bytes.length) {
      if (p + 4 > bytes.length) throw const Corrupted('truncated chunk');
      final len = bd.getUint32(p);
      p += 4;
      if (len < 16 || len > h.chunkSize + 16 || p + len > bytes.length) {
        throw const Corrupted('bad chunk length');
      }
      final last = p + len == bytes.length;
      if (!last && len != h.chunkSize + 16) {
        throw const Corrupted('short chunk before the end');
      }
      final cipher = Uint8List.sublistView(bytes, p, p + len - 16);
      final mac = Mac(Uint8List.sublistView(bytes, p + len - 16, p + len));
      p += len;
      try {
        payload.add(await _aes.decrypt(
          SecretBox(cipher, nonce: [...prefix, ..._u32(index)], mac: mac),
          secretKey: cek,
          aad: _aad(headerHash, index, last),
        ));
      } on SecretBoxAuthenticationError {
        throw Corrupted('chunk $index failed authentication');
      }
      sawLast = last;
      index++;
    }
    if (!sawLast) throw const Corrupted('no chunks');
    return decodeFiles(payload.takeBytes());
  }

  static Future<SecretKey> _passwordKek(
    String password,
    List<int> salt,
    KdfParams kdf,
  ) {
    if (password.isEmpty) throw const WrongSecret('empty password');
    return Argon2id(
      parallelism: kdf.parallelism,
      memory: kdf.memoryKiB,
      iterations: kdf.iterations,
      hashLength: 32,
    ).deriveKey(
      secretKey: SecretKey(utf8.encode(unorm.nfc(password))),
      nonce: salt,
    );
  }

  static Future<SecretKey> _recoveryKek(RecoveryKey key, List<int> salt) =>
      Hkdf(hmac: Hmac.sha256(), outputLength: 32).deriveKey(
        secretKey: SecretKey(key.bytes),
        nonce: salt,
        info: utf8.encode('okb1-recovery'),
      );

  static Future<Map<String, Object?>> _wrap(
    String kind,
    List<int> cek,
    SecretKey kek,
    List<int> salt,
    List<int> nonce, {
    Map<String, Object?> extra = const {},
  }) async {
    final box = await _aes.encrypt(
      cek,
      secretKey: kek,
      nonce: nonce,
      aad: utf8.encode('okb1-cek:$kind'),
    );
    return {
      'kind': kind,
      'salt': base64.encode(salt),
      ...extra,
      'nonce': base64.encode(nonce),
      'wrapped': base64.encode([...box.cipherText, ...box.mac.bytes]),
    };
  }

  static Future<SecretKey> _unwrap(
    String kind,
    Map<String, Object?> slot,
    SecretKey kek,
  ) async {
    final nonce = _b64(slot['nonce'], 12);
    final data = _b64(slot['wrapped'], 48);
    try {
      final cek = await _aes.decrypt(
        SecretBox(data.sublist(0, 32), nonce: nonce, mac: Mac(data.sublist(32))),
        secretKey: kek,
        aad: utf8.encode('okb1-cek:$kind'),
      );
      return SecretKey(cek);
    } on SecretBoxAuthenticationError {
      throw const WrongSecret();
    }
  }

  static List<int> _aad(List<int> headerHash, int index, bool last) =>
      [...headerHash, ..._u32(index), last ? 1 : 0];
}

Uint8List _u32(int v) => (ByteData(4)..setUint32(0, v)).buffer.asUint8List();
