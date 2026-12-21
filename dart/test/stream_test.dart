import 'dart:async';
import 'dart:typed_data';

import 'package:ownkey_backup/ownkey_backup.dart';
import 'package:test/test.dart';

import 'helpers.dart';

/// Streaming code (decision D15): the same bytes as the in-memory API,
/// bounded reads, verified-before-final delivery, SourceChanged, Cancelled.
class FixedRandom implements OkbRandom {
  int _n = 0;
  @override
  Uint8List bytes(int n) =>
      Uint8List.fromList(List.generate(n, (_) => (_n++ * 13 + 5) & 0xff));
}

/// Yields [data] in pieces of [piece] bytes.
Stream<List<int>> pieces(List<int> data, int piece) async* {
  for (var i = 0; i < data.length; i += piece) {
    yield data.sublist(i, i + piece > data.length ? data.length : i + piece);
  }
}

/// Records every read; fails the test if one read is larger than [maxRead].
class CountingSource implements OkbSource {
  CountingSource(this._inner, {this.maxRead});
  final OkbSource _inner;
  final int? maxRead;
  int largest = 0, total = 0;
  final reads = <int>[];
  @override
  Future<int> length() => _inner.length();
  @override
  Future<Uint8List> read(int offset, int count) {
    reads.add(count);
    if (count > largest) largest = count;
    total += count;
    if (maxRead != null && count > maxRead!) {
      throw StateError('read of $count bytes');
    }
    return _inner.read(offset, count);
  }

  @override
  Future<void> close() => _inner.close();
}

/// Records the order of calls.
class LogSink extends OkbMemoryEntrySink {
  final log = <String>[];
  @override
  Future<void> beginEntry(String name, int length) {
    log.add('begin $name $length');
    return super.beginEntry(name, length);
  }

  @override
  Future<void> finish() {
    log.add('finish');
    return super.finish();
  }
}

Uint8List data(int n, int seed) =>
    Uint8List.fromList(List.generate(n, (i) => (i * 31 + seed) & 0xff));

void main() {
  const cs = 4096;
  const codec = OkbCodec();

  Future<Uint8List> inMemory(Map<String, List<int>> files) => codec.encrypt(
    files: files,
    app: 'test.app',
    password: 'pw',
    kdf: fastKdf,
    chunkSize: cs,
    createdAt: DateTime.utc(2026, 12, 21),
    random: FixedRandom(),
  );

  Future<Uint8List> streamed(Map<String, List<int>> files, int piece) async {
    final sink = OkbBytesSink();
    await codec.encryptTo(
      sink,
      entries: [
        for (final e in files.entries)
          OkbEntry(e.key, e.value.length, () => pieces(e.value, piece)),
      ],
      app: 'test.app',
      password: 'pw',
      kdf: fastKdf,
      chunkSize: cs,
      createdAt: DateTime.utc(2026, 12, 21),
      random: FixedRandom(),
    );
    return sink.takeBytes();
  }

  // Payload sizes around chunk boundaries: entry overhead is 2 + 1 + 8.
  final cases = <String, Map<String, List<int>>>{
    'empty payload': {},
    'one empty file': {'a': <int>[]},
    'payload exactly 1 chunk': {'a': data(cs - 11, 1)},
    'payload exactly 3 chunks': {'a': data(3 * cs - 11, 2)},
    'payload 3 chunks + 1': {'a': data(3 * cs - 10, 3)},
    'entries across boundaries': {
      for (var i = 0; i < 9; i++) 'dir/f$i': data(1500 * i + 7, i),
    },
  };

  for (final c in cases.entries) {
    test('${c.key}: streamed = in-memory, any piece size', () async {
      final want = await inMemory(c.value);
      for (final piece in [1, 7, 4096, 100000]) {
        expect(await streamed(c.value, piece), want, reason: 'piece $piece');
      }
      final got = await codec.decryptWithPassword(want, 'pw');
      expect(got.keys.toSet(), c.value.keys.toSet());
      for (final k in c.value.keys) {
        expect(got[k], c.value[k]);
      }
    });
  }

  test(
    'exact multiple of chunkSize: last chunk is full, no empty extra',
    () async {
      final b = await inMemory({'a': data(3 * cs - 11, 2)});
      final offs = chunkOffsets(b);
      expect(offs.length, 3);
      expect(ByteData.sublistView(b).getUint32(offs.last), cs + 16);
    },
  );

  test('reads are bounded: prefix once, then one chunk at a time', () async {
    final b = await inMemory({
      for (var i = 0; i < 9; i++) 'dir/f$i': data(1500 * i + 7, i),
    });
    const prefix = 12 + 65536 + 4 + (1 << 20);
    final src = CountingSource(OkbSource.bytes(b));
    await codec.decryptToWithPassword(src, 'pw', OkbMemoryEntrySink());
    // open(): one read of the prefix (here the whole small file) ...
    expect(src.reads.first, b.length < prefix ? b.length : prefix);
    // ... then only chunk lengths and single chunks.
    for (final r in src.reads.skip(1)) {
      expect(r, lessThanOrEqualTo(cs + 16));
    }
    expect(src.reads.skip(1).length, 2 * chunkOffsets(b).length);
  });

  test('entries arrive in order; finish only after the last chunk', () async {
    final b = await inMemory({'b': data(5000, 1), 'a': data(10, 2), 'c': []});
    final sink = LogSink();
    await codec.decryptToWithPassword(OkbSource.bytes(b), 'pw', sink);
    expect(sink.log, ['begin a 10', 'begin b 5000', 'begin c 0', 'finish']);
  });

  test(
    'damaged last chunk: earlier entries may arrive, finish never',
    () async {
      final b = await inMemory({'a': data(cs, 1), 'b': data(cs, 2)});
      final bad = Uint8List.fromList(b)..[b.length - 1] ^= 1;
      final sink = LogSink();
      await expectLater(
        codec.decryptToWithPassword(OkbSource.bytes(bad), 'pw', sink),
        throwsA(isA<Corrupted>()),
      );
      expect(sink.log, isNot(contains('finish')));
      expect(sink.finished, isFalse);
    },
  );

  test('cut file: Corrupted, finish never', () async {
    final b = await inMemory({'a': data(3 * cs, 1)});
    final cut = Uint8List.sublistView(b, 0, chunkOffsets(b).last);
    final sink = LogSink();
    await expectLater(
      codec.decryptToWithPassword(OkbSource.bytes(cut), 'pw', sink),
      throwsA(isA<Corrupted>()),
    );
    expect(sink.finished, isFalse);
  });

  test('a source that grows or shrinks: SourceChanged', () async {
    Future<void> run(int declared, int actual) => codec.encryptTo(
      OkbBytesSink(),
      entries: [OkbEntry('a', declared, () => pieces(data(actual, 1), 100))],
      app: 'test.app',
      password: 'pw',
      kdf: fastKdf,
      chunkSize: cs,
    );
    await expectLater(run(100, 101), throwsA(isA<SourceChanged>()));
    await expectLater(run(100, 99), throwsA(isA<SourceChanged>()));
    await run(100, 100);
  });

  test('cancel: Cancelled on write and on read', () async {
    final token = OkbCancelToken();
    final big = data(5 * cs, 3);
    await expectLater(
      codec.encryptTo(
        OkbBytesSink(),
        entries: [OkbEntry.bytes('a', big)],
        app: 'test.app',
        password: 'pw',
        kdf: fastKdf,
        chunkSize: cs,
        onProgress: (done, total) {
          if (done >= 2 * cs) token.cancel();
        },
        cancel: token,
      ),
      throwsA(isA<Cancelled>()),
    );
    final b = await inMemory({'a': big});
    final t2 = OkbCancelToken();
    final sink = LogSink();
    await expectLater(
      codec.decryptToWithPassword(
        OkbSource.bytes(b),
        'pw',
        sink,
        onProgress: (done, total) => t2.cancel(),
        cancel: t2,
      ),
      throwsA(isA<Cancelled>()),
    );
    expect(sink.finished, isFalse);
  });

  test('progress is monotonic and reaches the total', () async {
    final files = {'a': data(3 * cs + 5, 1), 'b': data(17, 2)};
    final seen = <(int, int)>[];
    final sink = OkbBytesSink();
    await codec.encryptTo(
      sink,
      entries: [for (final e in files.entries) OkbEntry.bytes(e.key, e.value)],
      app: 'test.app',
      password: 'pw',
      kdf: fastKdf,
      chunkSize: cs,
      onProgress: (d, t) => seen.add((d, t)),
    );
    expect(seen.last.$1, seen.last.$2);
    for (var i = 1; i < seen.length; i++) {
      expect(seen[i].$1, greaterThanOrEqualTo(seen[i - 1].$1));
    }
    final read = <(int, int)>[];
    await codec.decryptToWithPassword(
      OkbSource.bytes(sink.takeBytes()),
      'pw',
      OkbMemoryEntrySink(),
      onProgress: (d, t) => read.add((d, t)),
    );
    expect(read.last.$1, read.last.$2);
  });

  test('rewrapTo = rewrap', () async {
    final b = await inMemory({'a': data(3 * cs, 1)});
    final r1 = await codec.rewrap(
      b,
      password: 'pw',
      newPassword: 'new',
      kdf: fastKdf,
      random: FixedRandom(),
    );
    final sink = OkbBytesSink();
    await codec.rewrapTo(
      OkbSource.bytes(b),
      sink,
      password: 'pw',
      newPassword: 'new',
      kdf: fastKdf,
      random: FixedRandom(),
    );
    expect(sink.takeBytes(), r1);
    expect((await codec.decryptWithPassword(r1, 'new'))['a'], data(3 * cs, 1));
  });
}
