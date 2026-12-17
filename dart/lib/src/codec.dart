import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:unorm_dart/unorm_dart.dart' as unorm;

import 'crypto/cryptography_provider.dart';
import 'crypto/provider.dart';
import 'errors.dart';
import 'header.dart';
import 'kdf.dart';
import 'payload.dart';
import 'recovery_key.dart';
import 'strict_json.dart';
import 'suite.dart';

/// Source of random bytes. Tests and vectors inject a fixed one.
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

/// A parsed file: header, key slots and where the chunks start. No secret.
class OkbFile {
  OkbFile._(this.bytes, this.header, this.suite, this.slots, this.chunksAt);

  final Uint8List bytes;
  final OkbHeader header;
  final OkbSuite suite;
  final List<Map<String, Object?>> slots;
  final int chunksAt;

  bool hasSlot(String kind) => slots.any((s) => s['kind'] == kind);
}

/// OKB1 writer and reader (SPEC.md). All crypto goes through [provider].
///
/// Random bytes are drawn in this order (the test vectors rely on it):
/// CEK (32), header salt (32), then per slot in order (password first,
/// then recovery): salt (16 or 32), nonce (12).
class OkbCodec {
  const OkbCodec({
    this.provider = const CryptographyProvider(),
    this.limits = OkbLimits.phone,
  });

  final CryptoProvider provider;
  final OkbLimits limits;

  static final magic = ascii.encode('OWNKEYB1');
  static const maxKeysLength = 1 << 20;
  static const maxSlots = 64;

  // ---------------------------------------------------------------- write

  Future<Uint8List> encrypt({
    required Map<String, List<int>> files,
    required String app,
    String? password,
    RecoveryKey? recoveryKey,
    KdfParams kdf = KdfParams.standard,
    OkbSuite suite = OkbSuite.aes256gcmSha512,
    String? kind,
    String? appVersion,
    DateTime? createdAt,
    int chunkSize = 1 << 20,
    OkbRandom? random,
  }) async {
    suite.checkWritable();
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
    final cek = rnd.bytes(32);
    final salt = rnd.bytes(32);
    final keys = await _schedule(suite, cek, salt);

    final header = <String, Object?>{
      'format': 'ownkey-backup',
      'version': OkbHeader.supportedVersion,
      'suite': suite.id,
      'app': app,
      'kind': ?kind,
      if (createdAt != null)
        'createdAt': '${createdAt.toUtc().toIso8601String().split('.').first}Z',
      'appVersion': ?appVersion,
      'chunkSize': chunkSize,
      'salt': base64.encode(salt),
      'commitment': base64.encode(keys.commitment),
      'payload': 'files-v1',
    };
    final headerBytes = utf8.encode(jsonEncode(header));
    OkbHeader.parse(headerBytes); // same rules a reader applies

    final slots = await _makeSlots(suite, cek, salt, rnd,
        password: password, recoveryKey: recoveryKey, kdf: kdf);
    final headerHash = await provider.hash(suite.hash, headerBytes);
    final payload = encodeFiles(files);

    final out = BytesBuilder(copy: false)
      ..add(magic)
      ..add(_u32(headerBytes.length))
      ..add(headerBytes);
    _addKeys(out, slots);
    var index = 0, offset = 0;
    do {
      final end = min(offset + chunkSize, payload.length);
      final last = end == payload.length;
      final sealed = await provider.aeadSeal(
        suite.aead,
        key: keys.payloadKey,
        nonce: _nonce(index),
        plaintext: Uint8List.sublistView(payload, offset, end),
        aad: _aad(headerHash, index, last),
      );
      out
        ..add(_u32(sealed.length))
        ..add(sealed);
      offset = end;
      index++;
    } while (offset < payload.length);
    return out.takeBytes();
  }

  /// Changes secrets without re-encrypting the content (SPEC.md §12).
  /// Opens with [password] or [recoveryKey]; replaces all password slots if
  /// [newPassword] is given and all recovery slots if [newRecoveryKey] is.
  Future<Uint8List> rewrap(
    Uint8List bytes, {
    String? password,
    RecoveryKey? recoveryKey,
    String? newPassword,
    RecoveryKey? newRecoveryKey,
    KdfParams kdf = KdfParams.standard,
    OkbRandom? random,
  }) async {
    final f = parse(bytes);
    final cek = password != null
        ? await _openPassword(f, password)
        : await _openRecovery(f, recoveryKey!);
    final rnd = random ?? OkbRandom.secure();
    final kept = [
      for (final s in f.slots)
        if (!(newPassword != null && s['kind'] == 'password') &&
            !(newRecoveryKey != null && s['kind'] == 'recovery'))
          s,
    ];
    final added = await _makeSlots(f.suite, cek, f.header.salt, rnd,
        password: newPassword, recoveryKey: newRecoveryKey, kdf: kdf);
    final out = BytesBuilder(copy: false)
      ..add(Uint8List.sublistView(bytes, 0, 12 + f.header.raw.length));
    _addKeys(out, [...added, ...kept]);
    out.add(Uint8List.sublistView(bytes, f.chunksAt));
    return out.takeBytes();
  }

  // ----------------------------------------------------------------- read

  /// Parses header and key slots; checks bounds and limits. No secret.
  OkbFile parse(Uint8List bytes) {
    if (bytes.length < 12) throw const NotABackup();
    for (var i = 0; i < 8; i++) {
      if (bytes[i] != magic[i]) throw const NotABackup();
    }
    final bd = ByteData.sublistView(bytes);
    final hlen = bd.getUint32(8);
    if (hlen < 1 || hlen > OkbHeader.maxHeaderLength) {
      throw const BadParameters('header length out of bounds');
    }
    if (12 + hlen + 4 > bytes.length) throw const Corrupted('truncated header');
    final header = OkbHeader.parse(Uint8List.sublistView(bytes, 12, 12 + hlen));
    final suite = OkbSuite.forReading(header.suite, provider);
    limits.checkChunkSize(header.chunkSize);

    var p = 12 + hlen;
    final klen = bd.getUint32(p);
    p += 4;
    if (klen < 1 || klen > maxKeysLength) {
      throw const BadParameters('key block length out of bounds');
    }
    if (p + klen > bytes.length) throw const Corrupted('truncated key block');
    final Object? keys;
    try {
      keys = strictJsonDecode(utf8.decode(Uint8List.sublistView(bytes, p, p + klen)));
    } on FormatException {
      throw const Corrupted('key block is not valid JSON');
    }
    if (keys is! List || keys.isEmpty || keys.length > maxSlots) {
      throw const BadParameters('bad key slot list');
    }
    final slots = <Map<String, Object?>>[];
    for (final k in keys) {
      if (k is! Map || k['kind'] is! String) {
        throw const BadParameters('bad key slot');
      }
      slots.add(k.cast<String, Object?>());
    }
    return OkbFile._(bytes, header, suite, slots, p + klen);
  }

  Future<Map<String, Uint8List>> decryptWithPassword(
          Uint8List bytes, String password) async {
    final f = parse(bytes);
    return _decrypt(f, await _openPassword(f, password));
  }

  Future<Map<String, Uint8List>> decryptWithRecoveryKey(
          Uint8List bytes, RecoveryKey key) async {
    final f = parse(bytes);
    return _decrypt(f, await _openRecovery(f, key));
  }

  // ------------------------------------------------------------ internals

  Future<({Uint8List payloadKey, Uint8List commitment})> _schedule(
      OkbSuite suite, List<int> cek, List<int> salt) async {
    final prk = await provider.hkdfExtract(suite.hash, salt: salt, ikm: cek);
    Future<Uint8List> expand(String label) => provider.hkdfExpand(suite.hash,
        prk: prk, info: utf8.encode('$label|${suite.id}'), length: 32);
    return (
      payloadKey: await expand('okb1 payload key'),
      commitment: await expand('okb1 key commitment'),
    );
  }

  Future<List<Map<String, Object?>>> _makeSlots(
    OkbSuite suite,
    List<int> cek,
    List<int> fileSalt,
    OkbRandom rnd, {
    String? password,
    RecoveryKey? recoveryKey,
    required KdfParams kdf,
  }) async {
    final slots = <Map<String, Object?>>[];
    if (password != null) {
      if (password.isEmpty) throw ArgumentError('empty password');
      final salt = rnd.bytes(16);
      final kek = await _passwordKek(password, salt, kdf);
      slots.add(await _wrap(suite, 'password', cek, kek, fileSalt, rnd.bytes(12),
          {'salt': base64.encode(salt), 'kdf': kdf.toJson()}));
    }
    if (recoveryKey != null) {
      final salt = rnd.bytes(32);
      final kek = await _recoveryKek(suite, recoveryKey, salt);
      slots.add(await _wrap(suite, 'recovery', cek, kek, fileSalt, rnd.bytes(12),
          {'salt': base64.encode(salt)}));
    }
    return slots;
  }

  Future<Uint8List> _openPassword(OkbFile f, String password) async {
    final candidates = f.slots.where((s) => s['kind'] == 'password').toList();
    if (candidates.isEmpty) {
      throw const WrongSecret('this backup has no password');
    }
    // Validate every slot before running any Argon2id.
    final params = [
      for (final s in candidates)
        (s, KdfParams.fromJson(s['kdf']), _b64(s['salt'], 16)),
    ];
    for (final (_, k, _) in params) {
      limits.checkKdf(k);
    }
    if (password.isEmpty) throw const WrongSecret('empty password');
    for (final (s, k, salt) in params) {
      final cek = await _unwrap(f, 'password', s, await _passwordKek(password, salt, k));
      if (cek != null) return cek;
    }
    throw const WrongSecret();
  }

  Future<Uint8List> _openRecovery(OkbFile f, RecoveryKey key) async {
    final candidates = f.slots.where((s) => s['kind'] == 'recovery').toList();
    if (candidates.isEmpty) {
      throw const WrongSecret('this backup has no recovery key');
    }
    for (final s in candidates) {
      final kek = await _recoveryKek(f.suite, key, _b64(s['salt'], 32));
      final cek = await _unwrap(f, 'recovery', s, kek);
      if (cek != null) return cek;
    }
    throw const WrongSecret();
  }

  Future<Map<String, Object?>> _wrap(OkbSuite suite, String kind, List<int> cek,
      List<int> kek, List<int> fileSalt, List<int> nonce, Map<String, Object?> fields) async {
    final wrapped = await provider.aeadSeal(suite.aead,
        key: kek, nonce: nonce, plaintext: cek, aad: _slotAad(kind, fileSalt));
    return {
      'kind': kind,
      ...fields,
      'nonce': base64.encode(nonce),
      'wrapped': base64.encode(wrapped),
    };
  }

  /// Returns the CEK, or null if this slot does not open with [kek].
  /// A CEK that opens but fails the commitment is [Corrupted].
  Future<Uint8List?> _unwrap(
      OkbFile f, String kind, Map<String, Object?> slot, List<int> kek) async {
    final Uint8List cek;
    try {
      cek = await provider.aeadOpen(f.suite.aead,
          key: kek,
          nonce: _b64(slot['nonce'], 12),
          sealed: _b64(slot['wrapped'], 48),
          aad: _slotAad(kind, f.header.salt));
    } on AeadAuthFailed {
      return null;
    }
    final keys = await _schedule(f.suite, cek, f.header.salt);
    if (!_constantTimeEquals(keys.commitment, f.header.commitment)) {
      throw const Corrupted('key commitment does not match');
    }
    return cek;
  }

  Future<Map<String, Uint8List>> _decrypt(OkbFile f, Uint8List cek) async {
    final keys = await _schedule(f.suite, cek, f.header.salt);
    final headerHash = await provider.hash(f.suite.hash, f.header.raw);
    final bytes = f.bytes;
    final bd = ByteData.sublistView(bytes);
    final cs = f.header.chunkSize;
    var p = f.chunksAt, index = 0;
    var sawLast = false;
    final payload = BytesBuilder(copy: false);
    while (p < bytes.length) {
      if (p + 4 > bytes.length) throw const Corrupted('truncated chunk');
      final len = bd.getUint32(p);
      p += 4;
      if (len < 16 || len > cs + 16 || p + len > bytes.length) {
        throw const Corrupted('bad chunk length');
      }
      final last = p + len == bytes.length;
      if (!last && len != cs + 16) {
        throw const Corrupted('short chunk before the end');
      }
      try {
        payload.add(await provider.aeadOpen(f.suite.aead,
            key: keys.payloadKey,
            nonce: _nonce(index),
            sealed: Uint8List.sublistView(bytes, p, p + len),
            aad: _aad(headerHash, index, last)));
      } on AeadAuthFailed {
        throw Corrupted('chunk $index failed authentication');
      }
      p += len;
      sawLast = last;
      index++;
    }
    if (!sawLast) throw const Corrupted('no chunks');
    return decodeFiles(payload.takeBytes());
  }

  Future<Uint8List> _passwordKek(String password, List<int> salt, KdfParams k) =>
      provider.argon2id(
        password: utf8.encode(unorm.nfc(password)),
        salt: salt,
        memoryKiB: k.memoryKiB,
        iterations: k.iterations,
        parallelism: k.parallelism,
        length: 32,
      );

  Future<Uint8List> _recoveryKek(
      OkbSuite suite, RecoveryKey key, List<int> salt) async {
    final prk = await provider.hkdfExtract(suite.hash, salt: salt, ikm: key.bytes);
    return provider.hkdfExpand(suite.hash,
        prk: prk, info: utf8.encode('okb1 recovery kek'), length: 32);
  }

  static void _addKeys(BytesBuilder out, List<Map<String, Object?>> slots) {
    final kb = utf8.encode(jsonEncode(slots));
    out
      ..add(_u32(kb.length))
      ..add(kb);
  }

  static List<int> _slotAad(String kind, List<int> fileSalt) =>
      [...utf8.encode('okb1 cek|$kind'), ...fileSalt];

  static List<int> _nonce(int i) => [0, 0, 0, 0, ..._u64(i)];

  static List<int> _aad(List<int> headerHash, int index, bool last) =>
      [...headerHash, ..._u64(index), last ? 1 : 0];

  static Uint8List _b64(Object? v, int len) {
    if (OkbHeader.b64Length(v) != len) {
      throw const BadParameters('bad key slot field');
    }
    return base64.decode(v as String);
  }

  static bool _constantTimeEquals(List<int> a, List<int> b) {
    if (a.length != b.length) return false;
    var d = 0;
    for (var i = 0; i < a.length; i++) {
      d |= a[i] ^ b[i];
    }
    return d == 0;
  }
}

Uint8List _u32(int v) => (ByteData(4)..setUint32(0, v)).buffer.asUint8List();
Uint8List _u64(int v) => (ByteData(8)
      ..setUint32(0, v ~/ 0x100000000)
      ..setUint32(4, v % 0x100000000))
    .buffer
    .asUint8List();
