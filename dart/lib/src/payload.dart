import 'dart:convert';
import 'dart:typed_data';

import 'package:unorm_dart/unorm_dart.dart' as unorm;

import 'errors.dart';

/// `files-v1` payload (SPEC.md §7): entries sorted by UTF-8 name,
/// `u16 name_len || name || u64 data_len || data`.
Uint8List encodeFiles(Map<String, List<int>> files) {
  final entries = <(List<int>, List<int>)>[];
  for (final e in files.entries) {
    checkName(e.key);
    entries.add((utf8.encode(e.key), e.value));
  }
  entries.sort((a, b) => _cmp(a.$1, b.$1));
  for (var i = 1; i < entries.length; i++) {
    if (_cmp(entries[i - 1].$1, entries[i].$1) == 0) {
      throw ArgumentError('duplicate name');
    }
  }
  final out = BytesBuilder(copy: false);
  for (final (name, data) in entries) {
    out
      ..add(_u16(name.length))
      ..add(name)
      ..add(_u64(data.length))
      ..add(data);
  }
  return out.takeBytes();
}

Map<String, Uint8List> decodeFiles(Uint8List bytes) {
  final out = <String, Uint8List>{};
  final bd = ByteData.sublistView(bytes);
  var p = 0;
  List<int>? prev;
  while (p < bytes.length) {
    if (p + 2 > bytes.length) throw const Corrupted('truncated payload');
    final nl = bd.getUint16(p);
    p += 2;
    if (nl == 0 || p + nl + 8 > bytes.length) {
      throw const Corrupted('truncated payload');
    }
    final nameBytes = Uint8List.sublistView(bytes, p, p + nl);
    p += nl;
    final String name;
    try {
      name = utf8.decode(nameBytes);
    } on FormatException {
      throw const Corrupted('entry name is not UTF-8');
    }
    try {
      checkName(name);
    } on ArgumentError catch (e) {
      throw Corrupted('unsafe entry name: ${e.message}');
    }
    if (prev != null && _cmp(prev, nameBytes) >= 0) {
      throw const Corrupted('entries not sorted or duplicated');
    }
    prev = nameBytes;
    final hi = bd.getUint32(p), lo = bd.getUint32(p + 4);
    p += 8;
    if (hi != 0) throw const Corrupted('entry too large for this reader');
    if (p + lo > bytes.length) throw const Corrupted('truncated payload');
    out[name] = Uint8List.sublistView(bytes, p, p + lo);
    p += lo;
  }
  return out;
}

/// Path rules of SPEC.md §7. Throws [ArgumentError].
void checkName(String name) {
  if (name.isEmpty) throw ArgumentError('empty name');
  if (utf8.encode(name).length > 0xffff) throw ArgumentError('name too long');
  if (unorm.nfc(name) != name) throw ArgumentError('name not in NFC');
  if (name.startsWith('/') || name.contains('\\') || name.contains('\u0000')) {
    throw ArgumentError('unsafe name');
  }
  for (final seg in name.split('/')) {
    if (seg.isEmpty || seg == '.' || seg == '..') {
      throw ArgumentError('unsafe path segment');
    }
  }
}

int _cmp(List<int> a, List<int> b) {
  final n = a.length < b.length ? a.length : b.length;
  for (var i = 0; i < n; i++) {
    if (a[i] != b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

Uint8List _u16(int v) => (ByteData(2)..setUint16(0, v)).buffer.asUint8List();
Uint8List _u64(int v) => (ByteData(8)
      ..setUint32(0, v ~/ 0x100000000)
      ..setUint32(4, v % 0x100000000))
    .buffer
    .asUint8List();
