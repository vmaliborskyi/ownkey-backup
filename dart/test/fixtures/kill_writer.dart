// Used by io_test.dart: writes a backup slowly so the test can kill this
// process at a random moment. Args: <path.okb> <marker>
import 'dart:io';
import 'dart:typed_data';

import 'package:ownkey_backup/io.dart';
import 'package:ownkey_backup/ownkey_backup.dart';

Future<void> main(List<String> args) async {
  final path = args[0], marker = args[1];
  const piece = 16 * 1024, pieces = 160; // 2.5 MiB, ~1 ms per piece
  Stream<List<int>> slow() async* {
    for (var i = 0; i < pieces; i++) {
      await Future<void>.delayed(const Duration(milliseconds: 1));
      yield Uint8List(piece)..fillRange(0, piece, i & 0xff);
    }
  }

  await writeBackupFile(
    path,
    const OkbCodec(),
    entries: [
      OkbEntry.bytes('marker', marker.codeUnits),
      OkbEntry('data', piece * pieces, slow),
    ],
    app: 'test.kill',
    password: 'pw',
    kdf: const KdfParams(memoryKiB: 256, iterations: 1, parallelism: 1),
    chunkSize: 64 * 1024,
  );
  stdout.writeln('done');
  exit(0);
}
