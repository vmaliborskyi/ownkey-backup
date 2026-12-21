/// Files, staging and background work for ownkey-backup (decision D15:
/// S3 restore staging and two-pass mode, S5 safe writes, S6 check after
/// writing, S7 background isolate). Uses `dart:io` and `dart:isolate`, so it
/// is a separate library from the platform-neutral core.
library;

import 'dart:async';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

import 'ownkey_backup.dart';

/// Suffix of a backup being written (S5). Only files ending in
/// `.okb.partial` are ever deleted by [cleanupPartials].
const partialSuffix = '.partial';

/// A backup file read with random access.
class OkbFileSource implements OkbSource {
  OkbFileSource._(this._raf, this._length);

  final RandomAccessFile _raf;
  final int _length;

  static Future<OkbFileSource> open(String path) async {
    final raf = await File(path).open();
    return OkbFileSource._(raf, await raf.length());
  }

  @override
  Future<int> length() async => _length;

  @override
  Future<Uint8List> read(int offset, int count) async {
    if (offset < 0 || count < 0 || offset + count > _length) {
      throw const Corrupted('truncated file');
    }
    await _raf.setPosition(offset);
    final out = Uint8List(count);
    var got = 0;
    while (got < count) {
      final n = await _raf.readInto(out, got, count);
      if (n == 0) throw const Corrupted('truncated file');
      got += n;
    }
    return out;
  }

  @override
  Future<void> close() => _raf.close();
}

class _FileSink implements OkbSink {
  _FileSink(this._raf);
  final RandomAccessFile _raf;
  bool closed = false;

  @override
  Future<void> add(List<int> data) async => _raf.writeFrom(data);

  /// Flushes to the storage device (fsync) and closes.
  @override
  Future<void> close() async {
    if (closed) return;
    closed = true;
    await _raf.flush();
    await _raf.close();
  }

  Future<void> abort() async {
    if (closed) return;
    closed = true;
    try {
      await _raf.close();
    } on FileSystemException {
      // already unusable; the partial file is deleted next
    }
  }
}

void _checkBackupPath(String path) {
  if (!path.endsWith('.okb')) {
    throw ArgumentError('backup files must end in .okb: $path');
  }
}

/// Writes [path] through `path.partial` (decision D15, S5 and S6):
///
/// 1. [write] produces the backup into the partial file;
/// 2. the file is flushed to the device (fsync) and closed;
/// 3. [check] reads it back and must not throw;
/// 4. the partial file is renamed over [path] in one step.
///
/// Any error or cancellation deletes the partial file; an existing [path] is
/// never touched until step 4, so it always holds a complete backup.
///
/// Dart cannot flush a directory, so after a power cut right after step 4
/// some file systems may still show the old file: it is complete, never a
/// mix (the new data was already on the device before the rename).
Future<T> writeFileSafely<T>(
  String path,
  Future<T> Function(OkbSink sink) write,
  Future<void> Function(OkbSource written, T result) check, {
  OkbSink Function(OkbSink)? debugWrapSink,
}) async {
  _checkBackupPath(path);
  final partial = File('$path$partialSuffix');
  final sink = _FileSink(await partial.open(mode: FileMode.write));
  try {
    final result = await write(debugWrapSink?.call(sink) ?? sink);
    await sink.close();
    final src = await OkbFileSource.open(partial.path);
    try {
      await check(src, result);
    } finally {
      await src.close();
    }
    await partial.rename(path);
    return result;
  } catch (_) {
    await sink.abort();
    if (await partial.exists()) await partial.delete();
    rethrow;
  }
}

/// Backs up [entries] to [path] (see [OkbCodec.encryptTo] for the
/// parameters) with the safe write and the full read-back check.
Future<OkbWritten> writeBackupFile(
  String path,
  OkbCodec codec, {
  required List<OkbEntry> entries,
  required String app,
  String? password,
  RecoveryKey? recoveryKey,
  KdfParams kdf = KdfParams.standard,
  OkbSuite suite = OkbSuite.aes256gcmSha512,
  String? kind,
  String? appVersion,
  DateTime? createdAt,
  int chunkSize = 1 << 20,
  OkbProgress? onProgress,
  OkbCancelToken? cancel,
  OkbSink Function(OkbSink)? debugWrapSink,
}) => writeFileSafely<OkbWritten>(
  path,
  (sink) => codec.encryptTo(
    sink,
    entries: entries,
    app: app,
    password: password,
    recoveryKey: recoveryKey,
    kdf: kdf,
    suite: suite,
    kind: kind,
    appVersion: appVersion,
    createdAt: createdAt,
    chunkSize: chunkSize,
    onProgress: onProgress,
    cancel: cancel,
  ),
  (written, result) => result.verify(written, cancel: cancel),
  debugWrapSink: debugWrapSink,
);

/// Changes the secrets of the backup at [path] (see [OkbCodec.rewrapTo]).
/// The new file is checked against the old one: same header, and the chunk
/// area copied byte for byte.
Future<void> rewrapBackupFile(
  String path,
  OkbCodec codec, {
  String? password,
  RecoveryKey? recoveryKey,
  String? newPassword,
  RecoveryKey? newRecoveryKey,
  KdfParams kdf = KdfParams.standard,
  OkbCancelToken? cancel,
}) async {
  final old = await OkbFileSource.open(path);
  try {
    final before = await codec.open(old);
    await writeFileSafely<void>(
      path,
      (sink) => codec.rewrapTo(
        old,
        sink,
        password: password,
        recoveryKey: recoveryKey,
        newPassword: newPassword,
        newRecoveryKey: newRecoveryKey,
        kdf: kdf,
        cancel: cancel,
      ),
      (written, _) async {
        final after = await codec.open(written);
        final n = before.length - before.chunksAt;
        if (after.length - after.chunksAt != n) {
          throw const Corrupted('rewrapped chunk area differs');
        }
        const piece = 1 << 20;
        for (var i = 0; i < n; i += piece) {
          cancel?.check();
          final len = n - i < piece ? n - i : piece;
          final a = await old.read(before.chunksAt + i, len);
          final b = await written.read(after.chunksAt + i, len);
          for (var k = 0; k < len; k++) {
            if (a[k] != b[k]) {
              throw const Corrupted('rewrapped chunk area differs');
            }
          }
        }
      },
    );
  } finally {
    await old.close();
  }
}

/// Deletes leftovers of interrupted writes in [directory]: only files
/// ending in `.okb.partial` (S5). Returns the deleted paths.
Future<List<String>> cleanupPartials(String directory) async {
  final deleted = <String>[];
  final dir = Directory(directory);
  if (!await dir.exists()) return deleted;
  await for (final e in dir.list(followLinks: false)) {
    if (e is File && e.path.endsWith('.okb$partialSuffix')) {
      await e.delete();
      deleted.add(e.path);
    }
  }
  return deleted;
}

/// Writes restored entries as files under [root]. Names were already checked
/// by the reader (SPEC.md §9); the resolved path is checked again so that
/// nothing can be written outside [root].
class OkbDirectorySink implements OkbEntrySink {
  OkbDirectorySink(String root) : root = Directory(root).absolute.path;

  final String root;
  RandomAccessFile? _file;

  String _resolve(String name) {
    checkName(name);
    final sep = Platform.pathSeparator;
    final path = '$root$sep${name.replaceAll('/', sep)}';
    final norm = File(path).absolute.path;
    if (!norm.startsWith('$root$sep')) {
      throw ArgumentError('entry outside the restore directory: $name');
    }
    return norm;
  }

  @override
  Future<void> beginEntry(String name, int length) async {
    final path = _resolve(name);
    await File(path).parent.create(recursive: true);
    _file = await File(path).open(mode: FileMode.write);
  }

  @override
  Future<void> addData(Uint8List data) async => _file!.writeFrom(data);

  @override
  Future<void> endEntry() async {
    final f = _file!;
    _file = null;
    await f.flush();
    await f.close();
  }

  @override
  Future<void> finish() async {}

  Future<void> abort() async {
    final f = _file;
    _file = null;
    if (f != null) {
      try {
        await f.close();
      } on FileSystemException {
        // nothing more to do
      }
    }
  }
}

/// How a restore reaches the app's data (decision D15, S3).
enum OkbRestoreMode {
  /// Into a private staging directory; the app swaps it in after success.
  staging,

  /// Every chunk verified first, then written straight to the destination;
  /// for when there is no space for staging.
  twoPass,
}

/// Staging needs room for the restored data plus a margin; without it, or
/// when the app cannot tell ([freeBytes] null means "unknown"), staging is
/// still preferred and a full disk surfaces as an error that deletes the
/// staging directory.
OkbRestoreMode restoreModeFor(
  int backupLength,
  int? freeBytes, {
  int margin = 64 << 20,
}) {
  if (freeBytes == null || freeBytes >= backupLength + margin) {
    return OkbRestoreMode.staging;
  }
  return OkbRestoreMode.twoPass;
}

/// Restores [backupPath] into [directory].
///
/// [OkbRestoreMode.staging]: [directory] must not exist; it is created, and
/// on any error or cancellation it is deleted again, so the app either gets
/// a complete, verified copy to swap in or nothing.
///
/// [OkbRestoreMode.twoPass]: [directory] is the destination; nothing is
/// written until every chunk has been verified in a first pass.
Future<void> restoreBackupFile(
  String backupPath,
  String directory,
  OkbCodec codec, {
  OkbRestoreMode mode = OkbRestoreMode.staging,
  String? password,
  RecoveryKey? recoveryKey,
  OkbProgress? onProgress,
  OkbCancelToken? cancel,
}) async {
  if ((password == null) == (recoveryKey == null)) {
    throw ArgumentError('give exactly one of password and recoveryKey');
  }
  final dir = Directory(directory);
  if (mode == OkbRestoreMode.staging) {
    if (await dir.exists()) {
      throw ArgumentError('staging directory already exists: $directory');
    }
    await dir.create(recursive: true);
  }
  final src = await OkbFileSource.open(backupPath);
  final sink = OkbDirectorySink(directory);
  final twoPass = mode == OkbRestoreMode.twoPass;
  try {
    if (password != null) {
      await codec.decryptToWithPassword(
        src,
        password,
        sink,
        onProgress: onProgress,
        cancel: cancel,
        verifyFirst: twoPass,
      );
    } else {
      await codec.decryptToWithRecoveryKey(
        src,
        recoveryKey!,
        sink,
        onProgress: onProgress,
        cancel: cancel,
        verifyFirst: twoPass,
      );
    }
  } catch (_) {
    await sink.abort();
    if (!twoPass && await dir.exists()) await dir.delete(recursive: true);
    rethrow;
  } finally {
    await src.close();
  }
}

/// Runs [task] in a background isolate (decision D15, S7) so the app's UI
/// stays responsive. Progress comes back to [onProgress]; cancelling
/// [cancel] cancels the task inside the isolate. [task] must only capture
/// values that can be sent to another isolate (paths, settings, the codec),
/// and its result must be sendable too.
Future<T> runInBackground<T>(
  Future<T> Function(OkbProgress progress, OkbCancelToken cancel) task, {
  OkbProgress? onProgress,
  OkbCancelToken? cancel,
}) async {
  final port = ReceivePort();
  final done = Completer<T>();
  SendPort? toIsolate;
  var cancelled = false;
  cancel?.onCancel(() {
    cancelled = true;
    toIsolate?.send('cancel');
  });
  final isolate = await Isolate.spawn(
    _backgroundMain<T>,
    (port.sendPort, task),
    onError: port.sendPort,
    onExit: port.sendPort,
  );
  port.listen((m) {
    if (m is SendPort) {
      toIsolate = m;
      if (cancelled) m.send('cancel');
    } else if (m is (int, int)) {
      onProgress?.call(m.$1, m.$2);
    } else if (m is (bool, Object?, String?)) {
      if (!done.isCompleted) {
        if (m.$1) {
          done.complete(m.$2 as T);
        } else {
          done.completeError(m.$2!, StackTrace.fromString(m.$3 ?? ''));
        }
      }
    } else if (m is List && m.length == 2) {
      // Uncaught error reported by the isolate.
      if (!done.isCompleted) {
        done.completeError(
          StateError('background isolate failed: ${m[0]}'),
          StackTrace.fromString('${m[1]}'),
        );
      }
    } else if (m == null) {
      // Isolate exited.
      if (!done.isCompleted) {
        done.completeError(StateError('background isolate exited'));
      }
    }
  });
  try {
    return await done.future;
  } finally {
    port.close();
    isolate.kill(priority: Isolate.immediate);
  }
}

Future<void> _backgroundMain<T>(
  (SendPort, Future<T> Function(OkbProgress, OkbCancelToken)) args,
) async {
  final (main, task) = args;
  final inbox = ReceivePort();
  final token = OkbCancelToken();
  inbox.listen((m) {
    if (m == 'cancel') token.cancel();
  });
  main.send(inbox.sendPort);
  try {
    final r = await task((d, t) => main.send((d, t)), token);
    main.send((true, r, null));
  } catch (e, st) {
    main.send((false, e is OkbException ? e : StateError('$e'), '$st'));
  } finally {
    inbox.close();
  }
}
