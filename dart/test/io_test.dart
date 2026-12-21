@TestOn('vm')
library;

import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:ownkey_backup/io.dart';
import 'package:ownkey_backup/ownkey_backup.dart';
import 'package:test/test.dart';

import 'helpers.dart';

/// Files, staging and background work (decision D15: S3, S5, S6, S7).
Uint8List data(int n, int seed) =>
    Uint8List.fromList(List.generate(n, (i) => (i * 31 + seed) & 0xff));

/// Flips one byte at [at] of everything written through it: storage that
/// silently corrupts data.
class FlippingSink implements OkbSink {
  FlippingSink(this._inner, this.at);
  final OkbSink _inner;
  final int at;
  int _pos = 0;
  @override
  Future<void> add(List<int> d) async {
    final copy = Uint8List.fromList(d);
    if (at >= _pos && at < _pos + copy.length) copy[at - _pos] ^= 0x01;
    _pos += copy.length;
    await _inner.add(copy);
  }

  @override
  Future<void> close() => _inner.close();
}

/// A slow backup for the cancel test; top-level so the isolate gets only
/// the path (closures capture their whole scope).
Future<void> Function(OkbProgress, OkbCancelToken) slowBackupTask(
  String path,
) => (prog, c) async {
  Stream<List<int>> slow() async* {
    for (var i = 0; i < 1000; i++) {
      await Future<void>.delayed(const Duration(milliseconds: 5));
      yield Uint8List(4096);
    }
  }

  await writeBackupFile(
    path,
    const OkbCodec(),
    entries: [OkbEntry('x', 4096 * 1000, slow)],
    app: 'test.io',
    password: 'pw',
    kdf: const KdfParams(memoryKiB: 256, iterations: 1, parallelism: 1),
    chunkSize: 4096,
    onProgress: prog,
    cancel: c,
  );
};

void main() {
  const codec = OkbCodec();
  const cs = 4096;
  late Directory tmp;

  setUp(() async => tmp = await Directory.systemTemp.createTemp('okb-io-'));
  tearDown(() async => tmp.delete(recursive: true));

  String p(String name) => '${tmp.path}${Platform.pathSeparator}$name';

  Future<OkbWritten> backup(
    String path,
    Map<String, List<int>> files, {
    OkbCancelToken? cancel,
    OkbSink Function(OkbSink)? wrap,
    List<OkbEntry>? entries,
  }) => writeBackupFile(
    path,
    codec,
    entries:
        entries ??
        [for (final e in files.entries) OkbEntry.bytes(e.key, e.value)],
    app: 'test.io',
    password: 'pw',
    kdf: fastKdf,
    chunkSize: cs,
    cancel: cancel,
    debugWrapSink: wrap,
  );

  Future<Map<String, Uint8List>> readAll(String path) async =>
      codec.decryptWithPassword(await File(path).readAsBytes(), 'pw');

  bool noPartials() =>
      tmp.listSync().every((e) => !e.path.endsWith('.partial'));

  test('safe write: file appears complete, no partial left', () async {
    final w = await backup(p('a.okb'), {'x': data(3 * cs + 5, 1)});
    expect(w.payloadLength, 2 + 1 + 8 + 3 * cs + 5);
    expect((await readAll(p('a.okb')))['x'], data(3 * cs + 5, 1));
    expect(noPartials(), isTrue);
  });

  test('backup files must end in .okb', () async {
    await expectLater(
      backup(p('a.bak'), {
        'x': [1],
      }),
      throwsArgumentError,
    );
  });

  test('failure mid-way keeps the old copy and removes the partial', () async {
    await backup(p('a.okb'), {'x': data(10, 1)});
    final before = await File(p('a.okb')).readAsBytes();
    await expectLater(
      backup(
        p('a.okb'),
        {},
        entries: [OkbEntry('x', 5 * cs, () => Stream.value(data(2 * cs, 2)))],
      ),
      throwsA(isA<SourceChanged>()),
    );
    expect(await File(p('a.okb')).readAsBytes(), before);
    expect(noPartials(), isTrue);
  });

  test('cancel keeps the old copy and removes the partial', () async {
    await backup(p('a.okb'), {'x': data(10, 1)});
    final before = await File(p('a.okb')).readAsBytes();
    final t = OkbCancelToken()..cancel();
    await expectLater(
      backup(p('a.okb'), {'x': data(5 * cs, 3)}, cancel: t),
      throwsA(isA<Cancelled>()),
    );
    expect(await File(p('a.okb')).readAsBytes(), before);
    expect(noPartials(), isTrue);
  });

  test(
    'storage corrupting one byte: caught by the read-back check (S6)',
    () async {
      await backup(p('a.okb'), {'x': data(10, 1)});
      final before = await File(p('a.okb')).readAsBytes();
      final ref = await codec.encrypt(
        files: {'x': data(5 * cs, 3)},
        app: 'test.io',
        password: 'pw',
        kdf: fastKdf,
        chunkSize: cs,
      );
      // A byte inside the third chunk, and a byte of the header.
      for (final at in [chunkOffsets(ref)[2] + 100, 20]) {
        await expectLater(
          backup(p('a.okb'), {
            'x': data(5 * cs, 3),
          }, wrap: (s) => FlippingSink(s, at)),
          throwsA(isA<Corrupted>()),
          reason: 'flip at $at',
        );
        expect(await File(p('a.okb')).readAsBytes(), before);
        expect(noPartials(), isTrue);
      }
    },
  );

  test('cleanupPartials deletes only *.okb.partial', () async {
    await File(p('x.okb.partial')).writeAsString('junk');
    await File(p('y.partial')).writeAsString('not ours');
    await File(p('z.okb')).writeAsString('keep');
    final deleted = await cleanupPartials(tmp.path);
    expect(deleted, [p('x.okb.partial')]);
    expect(File(p('y.partial')).existsSync(), isTrue);
    expect(File(p('z.okb')).existsSync(), isTrue);
  });

  test('rewrap via file: new password works, chunks unchanged', () async {
    await backup(p('a.okb'), {'x': data(3 * cs, 4)});
    final before = await File(p('a.okb')).readAsBytes();
    await rewrapBackupFile(
      p('a.okb'),
      codec,
      password: 'pw',
      newPassword: 'new',
      kdf: fastKdf,
    );
    final after = await File(p('a.okb')).readAsBytes();
    expect(after.sublist(chunksAt(after)), before.sublist(chunksAt(before)));
    expect(
      (await codec.decryptWithPassword(after, 'new'))['x'],
      data(3 * cs, 4),
    );
    await expectLater(
      codec.decryptWithPassword(after, 'pw'),
      throwsA(isA<WrongSecret>()),
    );
    expect(noPartials(), isTrue);
  });

  group('restore', () {
    late Map<String, List<int>> files;
    setUp(() async {
      files = {
        'docs/a.pdf': data(3 * cs + 7, 1),
        'docs/sub/b.jpg': data(cs, 2),
        'empty': <int>[],
      };
      await backup(p('a.okb'), files);
    });

    Future<void> expectFiles(String dir) async {
      for (final e in files.entries) {
        final f = File('$dir/${e.key}');
        expect(await f.readAsBytes(), e.value, reason: e.key);
      }
    }

    test('staging: complete copy', () async {
      await restoreBackupFile(p('a.okb'), p('stage'), codec, password: 'pw');
      await expectFiles(p('stage'));
    });

    test('staging must not exist yet', () async {
      await Directory(p('stage')).create();
      await expectLater(
        restoreBackupFile(p('a.okb'), p('stage'), codec, password: 'pw'),
        throwsArgumentError,
      );
    });

    test('staging: damaged backup leaves nothing behind', () async {
      final b = await File(p('a.okb')).readAsBytes();
      b[b.length - 1] ^= 1;
      await File(p('bad.okb')).writeAsBytes(b);
      await expectLater(
        restoreBackupFile(p('bad.okb'), p('stage'), codec, password: 'pw'),
        throwsA(isA<Corrupted>()),
      );
      expect(Directory(p('stage')).existsSync(), isFalse);
    });

    test('staging: cancel leaves nothing behind', () async {
      final t = OkbCancelToken();
      await expectLater(
        restoreBackupFile(
          p('a.okb'),
          p('stage'),
          codec,
          password: 'pw',
          onProgress: (d, total) => t.cancel(),
          cancel: t,
        ),
        throwsA(isA<Cancelled>()),
      );
      expect(Directory(p('stage')).existsSync(), isFalse);
    });

    test('two-pass: damaged last chunk, nothing written at all', () async {
      final b = await File(p('a.okb')).readAsBytes();
      b[b.length - 1] ^= 1;
      await File(p('bad.okb')).writeAsBytes(b);
      final target = await Directory(p('target')).create();
      await expectLater(
        restoreBackupFile(
          p('bad.okb'),
          target.path,
          codec,
          mode: OkbRestoreMode.twoPass,
          password: 'pw',
        ),
        throwsA(isA<Corrupted>()),
      );
      expect(target.listSync(), isEmpty);
    });

    test('two-pass: good backup restored, progress over both passes', () async {
      final target = await Directory(p('target')).create();
      final seen = <(int, int)>[];
      await restoreBackupFile(
        p('a.okb'),
        target.path,
        codec,
        mode: OkbRestoreMode.twoPass,
        password: 'pw',
        onProgress: (d, t) => seen.add((d, t)),
      );
      await expectFiles(target.path);
      expect(seen.last.$1, seen.last.$2);
      final size =
          File(p('a.okb')).lengthSync() -
          chunksAt(File(p('a.okb')).readAsBytesSync());
      expect(seen.last.$2, 2 * size);
    });

    test('recovery key path', () async {
      final rk = RecoveryKey.fromBytes(List.generate(32, (i) => i));
      await writeBackupFile(
        p('r.okb'),
        codec,
        entries: [OkbEntry.bytes('x', data(100, 9))],
        app: 'test.io',
        recoveryKey: rk,
        chunkSize: cs,
      );
      await restoreBackupFile(p('r.okb'), p('stage'), codec, recoveryKey: rk);
      expect(await File(p('stage/x')).readAsBytes(), data(100, 9));
    });
  });

  test('restore mode choice', () {
    expect(restoreModeFor(100 << 20, null), OkbRestoreMode.staging);
    expect(restoreModeFor(100 << 20, 1 << 30), OkbRestoreMode.staging);
    expect(restoreModeFor(100 << 20, 120 << 20), OkbRestoreMode.twoPass);
  });

  test('directory sink never writes outside its root', () async {
    final s = OkbDirectorySink(p('root'));
    for (final bad in ['../x', '/etc/x', 'a/../../x', 'a\\b']) {
      await expectLater(s.beginEntry(bad, 0), throwsArgumentError, reason: bad);
    }
  });

  group('background isolate (S7)', () {
    test('backup and restore with progress', () async {
      final path = p('bg.okb'), stage = p('bgstage');
      final progress = <int>[];
      final len = await runInBackground((prog, c) async {
        final w = await writeBackupFile(
          path,
          const OkbCodec(),
          entries: [OkbEntry.bytes('x', data(6 * cs, 5))],
          app: 'test.io',
          password: 'pw',
          kdf: const KdfParams(memoryKiB: 256, iterations: 1, parallelism: 1),
          chunkSize: cs,
          onProgress: prog,
          cancel: c,
        );
        return w.payloadLength;
      }, onProgress: (d, t) => progress.add(d));
      expect(len, 2 + 1 + 8 + 6 * cs);
      expect(progress, isNotEmpty);
      await runInBackground<void>(
        (prog, c) => restoreBackupFile(
          path,
          stage,
          const OkbCodec(),
          password: 'pw',
          onProgress: prog,
          cancel: c,
        ),
      );
      expect(await File('$stage/x').readAsBytes(), data(6 * cs, 5));
    });

    test('cancel from the app reaches the isolate', () async {
      final path = p('bg.okb');
      final t = OkbCancelToken();
      await expectLater(
        runInBackground<void>(
          slowBackupTask(path),
          onProgress: (d, total) {
            if (d > 20 * 4096) t.cancel();
          },
          cancel: t,
        ),
        throwsA(isA<Cancelled>()),
      );
      expect(File(path).existsSync(), isFalse);
      expect(noPartials(), isTrue);
    });
  });

  test(
    'killed writer: the destination is the old or the new complete copy',
    () async {
      final path = p('k.okb');
      final dill = p('kill_writer.dill');
      final comp = await Process.run(Platform.resolvedExecutable, [
        'compile',
        'kernel',
        'test/fixtures/kill_writer.dart',
        '-o',
        dill,
      ]);
      expect(comp.exitCode, 0, reason: '${comp.stderr}');
      final rnd = Random(20261221);
      final res = await Process.run(Platform.resolvedExecutable, [
        dill,
        path,
        'v0',
      ]);
      expect(res.exitCode, 0, reason: '${res.stderr}');
      var current = 'v0';
      var midWrite = 0, completed = 0;
      for (var run = 1; run <= 40; run++) {
        final marker = 'v$run';
        final proc = await Process.start(Platform.resolvedExecutable, [
          dill,
          path,
          marker,
        ]);
        final delay = 200 + rnd.nextInt(2600); // a full run takes ~1.7 s
        final exited = await proc.exitCode.timeout(
          Duration(milliseconds: delay),
          onTimeout: () => -1,
        );
        if (exited == -1) {
          final partialThere = File('$path.partial').existsSync();
          proc.kill(ProcessSignal.sigkill);
          await proc.exitCode;
          if (partialThere) midWrite++;
        } else {
          expect(exited, 0);
          completed++;
        }
        // Whatever happened: the file decrypts completely, and is either the
        // previous complete copy or the new one.
        final files = await codec.decryptWithPassword(
          await File(path).readAsBytes(),
          'pw',
        );
        final got = String.fromCharCodes(files['marker']!);
        expect([current, marker], contains(got), reason: 'run $run');
        expect(files['data']!.length, 16 * 1024 * 160);
        current = got;
        await cleanupPartials(tmp.path);
        expect(noPartials(), isTrue);
      }
      // Both outcomes must have happened for the test to mean something.
      expect(midWrite, greaterThan(0), reason: 'no kill landed mid-write');
      expect(completed, greaterThan(0), reason: 'no run completed');
      print('killed mid-write $midWrite, completed $completed of 40');
    },
    timeout: const Timeout(Duration(minutes: 5)),
  );
}
