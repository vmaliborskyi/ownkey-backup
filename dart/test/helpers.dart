import 'dart:convert';
import 'dart:typed_data';

import 'package:ownkey_backup/ownkey_backup.dart';

import 'support/cryptography_provider.dart';

/// Castellum (the library's provider) and package:cryptography (an independent
/// code base, test only): every test runs on both and they cross-read each
/// other's files (D17).
const providers = <CryptoProvider>[CastellumProvider(), CryptographyProvider()];

const fastKdf = KdfParams(memoryKiB: 256, iterations: 1, parallelism: 1);

int headerLen(Uint8List b) => ByteData.sublistView(b).getUint32(8);
int keysAt(Uint8List b) => 12 + headerLen(b);
int keysLen(Uint8List b) => ByteData.sublistView(b).getUint32(keysAt(b));
int chunksAt(Uint8List b) => keysAt(b) + 4 + keysLen(b);

String headerOf(Uint8List b) => utf8.decode(b.sublist(12, 12 + headerLen(b)));
List<Object?> keysOf(Uint8List b) => jsonDecode(
    utf8.decode(b.sublist(keysAt(b) + 4, chunksAt(b)))) as List<Object?>;

Uint8List u32(int v) => (ByteData(4)..setUint32(0, v)).buffer.asUint8List();

/// Same file with another header (keys and chunks unchanged).
Uint8List withHeader(Uint8List b, String h) {
  final hb = utf8.encode(h);
  return Uint8List.fromList(
      [...b.sublist(0, 8), ...u32(hb.length), ...hb, ...b.sublist(keysAt(b))]);
}

/// Same file with another key block.
Uint8List withKeysJson(Uint8List b, String keys) {
  final kb = utf8.encode(keys);
  return Uint8List.fromList(
      [...b.sublist(0, keysAt(b)), ...u32(kb.length), ...kb, ...b.sublist(chunksAt(b))]);
}

Uint8List withKeys(Uint8List b, List<Object?> keys) =>
    withKeysJson(b, jsonEncode(keys));

List<int> chunkOffsets(Uint8List b) {
  final bd = ByteData.sublistView(b);
  var p = chunksAt(b);
  final out = <int>[];
  while (p < b.length) {
    out.add(p);
    p += 4 + bd.getUint32(p);
  }
  return out;
}

/// A password slot that unwraps to a different content key [otherCek] —
/// a hostile file. The key commitment must reject it.
Future<Map<String, Object?>> forgedPasswordSlot(CryptoProvider p, Uint8List file,
    String password, List<int> otherCek, KdfParams kdf) async {
  final h = jsonDecode(headerOf(file)) as Map<String, Object?>;
  final fileSalt = base64.decode(h['salt'] as String);
  final aead = OkbSuite.registry[h['suite']]!.aead;
  final salt = List.generate(16, (i) => 200 + i);
  final nonce = List.generate(12, (i) => 100 + i);
  final kek = await p.argon2id(
      password: utf8.encode(password),
      salt: salt,
      memoryKiB: kdf.memoryKiB,
      iterations: kdf.iterations,
      parallelism: kdf.parallelism,
      length: 32);
  final wrapped = await p.aeadSeal(aead,
      key: kek,
      nonce: nonce,
      plaintext: otherCek,
      aad: [...utf8.encode('okb1 cek|password'), ...fileSalt]);
  return {
    'kind': 'password',
    'salt': base64.encode(salt),
    'kdf': kdf.toJson(),
    'nonce': base64.encode(nonce),
    'wrapped': base64.encode(wrapped),
  };
}
