import 'dart:convert';
import 'dart:typed_data';

import 'errors.dart';
import 'payload.dart';
import 'stream.dart';

/// Entries of a `files-v1` payload in the order they are written (sorted by
/// the bytes of the UTF-8 name), with their encoded names. Checks names and
/// duplicates; throws [ArgumentError].
List<(OkbEntry, Uint8List)> sortedEntries(Iterable<OkbEntry> entries) {
  final out = <(OkbEntry, Uint8List)>[];
  for (final e in entries) {
    checkName(e.name);
    out.add((e, Uint8List.fromList(utf8.encode(e.name))));
  }
  out.sort((a, b) => compareBytes(a.$2, b.$2));
  for (var i = 1; i < out.length; i++) {
    if (compareBytes(out[i - 1].$2, out[i].$2) == 0) {
      throw ArgumentError('duplicate name');
    }
  }
  return out;
}

/// Total payload length: `u16 name_len || name || u64 data_len || data` per
/// entry.
int payloadLength(List<(OkbEntry, Uint8List)> entries) {
  var n = 0;
  for (final (e, name) in entries) {
    n += 2 + name.length + 8 + e.length;
  }
  return n;
}

Uint8List entryPrefix(Uint8List name, int length) {
  final out = Uint8List(2 + name.length + 8);
  final bd = ByteData.sublistView(out);
  bd.setUint16(0, name.length);
  out.setRange(2, 2 + name.length, name);
  bd.setUint32(2 + name.length, length ~/ 0x100000000);
  bd.setUint32(2 + name.length + 4, length % 0x100000000);
  return out;
}

int compareBytes(List<int> a, List<int> b) {
  final n = a.length < b.length ? a.length : b.length;
  for (var i = 0; i < n; i++) {
    if (a[i] != b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

/// Incremental `files-v1` reader: takes verified plaintext in pieces of any
/// size and passes entries to [sink] with bounded memory (one name at most).
class FilesV1Parser {
  FilesV1Parser(this.sink);

  final OkbEntrySink sink;

  // States: 0 name length, 1 name, 2 data length, 3 data.
  int _state = 0;
  final _buf = BytesBuilder(copy: true);
  int _need = 2;
  Uint8List? _prevName;
  int _left = 0;

  /// Largest entry this reader accepts (2^53 − 1, the safe integer range).
  static const maxEntryLength = 0x1fffffffffffff;

  Future<void> add(Uint8List data) async {
    var p = 0;
    while (p < data.length) {
      if (_state == 3) {
        final n = (data.length - p) < _left ? data.length - p : _left;
        await sink.addData(Uint8List.sublistView(data, p, p + n));
        p += n;
        _left -= n;
        if (_left == 0) {
          await sink.endEntry();
          _toState(0, 2);
        }
        continue;
      }
      final take = (data.length - p) < (_need - _buf.length)
          ? data.length - p
          : _need - _buf.length;
      _buf.add(Uint8List.sublistView(data, p, p + take));
      p += take;
      if (_buf.length == _need) await _field(_buf.takeBytes());
    }
  }

  Future<void> _field(Uint8List f) async {
    final bd = ByteData.sublistView(f);
    switch (_state) {
      case 0:
        final nl = bd.getUint16(0);
        if (nl == 0) throw const Corrupted('empty entry name');
        _toState(1, nl);
      case 1:
        final String name;
        try {
          name = utf8.decode(f);
        } on FormatException {
          throw const Corrupted('entry name is not UTF-8');
        }
        try {
          checkName(name);
        } on ArgumentError catch (e) {
          throw Corrupted('unsafe entry name: ${e.message}');
        }
        final prev = _prevName;
        if (prev != null && compareBytes(prev, f) >= 0) {
          throw const Corrupted('entries not sorted or duplicated');
        }
        _prevName = f;
        _toState(2, 8);
      case 2:
        final hi = bd.getUint32(0), lo = bd.getUint32(4);
        if (hi > 0x1fffff) throw const Corrupted('entry too large');
        final len = hi * 0x100000000 + lo;
        await sink.beginEntry(utf8.decode(_prevName!), len);
        if (len == 0) {
          await sink.endEntry();
          _toState(0, 2);
        } else {
          _left = len;
          _state = 3;
        }
    }
  }

  void _toState(int s, int need) {
    _state = s;
    _need = need;
  }

  /// The payload ended: it must end between entries.
  void close() {
    if (_state != 0 || _buf.length != 0) {
      throw const Corrupted('truncated payload');
    }
  }
}
