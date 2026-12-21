import 'dart:async';
import 'dart:typed_data';

import 'errors.dart';

/// Random-access bytes of a backup file (SPEC.md §3). The reader needs the
/// total length: a chunk is the last one when it ends exactly at the end.
abstract class OkbSource {
  /// Total length in bytes.
  Future<int> length();

  /// Exactly [count] bytes from [offset]; [Corrupted] if the source ends
  /// earlier.
  Future<Uint8List> read(int offset, int count);

  Future<void> close() async {}

  /// A source over bytes already in memory.
  factory OkbSource.bytes(Uint8List bytes) = _BytesSource;
}

class _BytesSource implements OkbSource {
  _BytesSource(this._b);
  final Uint8List _b;

  @override
  Future<int> length() async => _b.length;

  @override
  Future<Uint8List> read(int offset, int count) async {
    if (offset < 0 || count < 0 || offset + count > _b.length) {
      throw const Corrupted('truncated file');
    }
    return Uint8List.sublistView(_b, offset, offset + count);
  }

  @override
  Future<void> close() async {}
}

/// Where an encrypted backup is written, in order.
abstract class OkbSink {
  Future<void> add(List<int> data);
  Future<void> close();
}

/// Collects the backup in memory (the convenience API and tests).
class OkbBytesSink implements OkbSink {
  final _b = BytesBuilder(copy: false);

  @override
  Future<void> add(List<int> data) async => _b.add(data);

  @override
  Future<void> close() async {}

  Uint8List takeBytes() => _b.takeBytes();
}

/// One file to back up. [length] is read from the file system before the
/// backup starts; [open] is called once and must yield exactly [length]
/// bytes, otherwise the backup stops with [SourceChanged] (decision D15, S4).
class OkbEntry {
  OkbEntry(this.name, this.length, this.open) {
    if (length < 0) throw ArgumentError('negative length');
  }

  /// An entry whose data is already in memory.
  factory OkbEntry.bytes(String name, List<int> data) =>
      OkbEntry(name, data.length, () => Stream.value(data));

  final String name;
  final int length;
  final Stream<List<int>> Function() open;
}

/// Receives the restored entries in order. Data of a chunk is passed on only
/// after its tag is verified; [finish] is called only after the chunk with
/// `last = 1` is verified (SPEC.md §8). Until then nothing is final.
abstract class OkbEntrySink {
  Future<void> beginEntry(String name, int length);
  Future<void> addData(Uint8List data);
  Future<void> endEntry();
  Future<void> finish();
}

/// Collects entries in memory (the convenience API and tests).
class OkbMemoryEntrySink implements OkbEntrySink {
  final files = <String, Uint8List>{};
  String? _name;
  BytesBuilder? _data;
  bool finished = false;

  @override
  Future<void> beginEntry(String name, int length) async {
    _name = name;
    _data = BytesBuilder(copy: true);
  }

  @override
  Future<void> addData(Uint8List data) async => _data!.add(data);

  @override
  Future<void> endEntry() async {
    files[_name!] = _data!.takeBytes();
    _name = null;
    _data = null;
  }

  @override
  Future<void> finish() async => finished = true;
}

/// Progress in plaintext payload bytes: [done] of [total].
typedef OkbProgress = void Function(int done, int total);

/// Lets the app stop a running backup or restore (decision D15, S7).
class OkbCancelToken {
  bool _cancelled = false;
  final _listeners = <void Function()>[];
  bool get isCancelled => _cancelled;

  void cancel() {
    if (_cancelled) return;
    _cancelled = true;
    for (final f in List.of(_listeners)) {
      f();
    }
  }

  /// Called once when [cancel] is called (used to reach a background
  /// isolate).
  void onCancel(void Function() listener) {
    if (_cancelled) {
      listener();
    } else {
      _listeners.add(listener);
    }
  }

  void check() {
    if (_cancelled) throw const Cancelled();
  }
}
