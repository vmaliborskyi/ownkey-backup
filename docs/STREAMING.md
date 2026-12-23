# Streaming design note — ownkey-backup (milestone 1, week 2)

Status: **decided 2026-12-21 (D15)**, week-2 implementation done the same
day (section 7). Measurements, large vectors and fuzzing: weeks 3–4 (plan).

## 1. Why

The core today works on whole files in memory: `encrypt` builds the payload,
seals it and returns one `Uint8List`; `decrypt` reads the whole file and
returns every entry as bytes. That is fine for tests and small backups, but
not for the apps it is meant for: an Archy archive with receipts, photos and
documents can be hundreds of megabytes, and a phone may have far less free
memory than that. Phones also lose power, get killed by the system in the
background and run out of space half-way through a write. The format already
allows streaming (fixed-size chunks, each with its own tag, index and "last"
flag bound into the AAD — SPEC §3, §8); this note decides how the code uses it.

## 2. What the format already guarantees

- Every chunk except the last carries exactly `chunkSize` plaintext bytes; the
  last carries 0..`chunkSize` and ends exactly at the end of the file.
- `aad_i = header_hash || u64(i) || u8(last)`: reordering, removing,
  appending chunks and truncating the file are all detected.
- A streaming reader MUST NOT treat plaintext as final before that chunk's tag
  is verified, and MUST treat the backup as incomplete until it has verified
  the chunk with `last = 1` (SPEC §8).
- `files-v1` entries carry their length up front and are sorted by name, so
  the writer knows the total payload length before it starts (sizes come from
  the file system, names are sorted without reading data). The writer
  therefore knows which chunk is the last one without look-ahead.
- The reader decides "last" by "this chunk ends exactly at the end of the
  file", so it needs the file length: easy for a local file
  (`RandomAccessFile`), and for a download it is the declared content length,
  or a one-chunk look-ahead when the length is unknown.

## 3. Decisions needed

Each item: the question, the options, and what we recommend. The lead
decides; decisions go to `docs/DECISIONS.md`.

### S1. Memory bound

How much memory may a backup or restore use, independent of its size?

- **a)** Bounded: about two chunks of buffers plus one entry name
  (≈ 2–3 MiB at the default chunk size), whatever the backup size. Argon2id
  (64 MiB) is separate and short-lived.
- **b)** Bounded but generous: keep a whole entry in memory (simpler code,
  but one large video breaks it).

Recommendation: **a**. It is the only option that holds for any backup on any
phone.

### S2. Default chunk size

The format allows 4 KiB .. 16 MiB; the reader limit defaults to 16 MiB.

| Size | Overhead (4-byte length + 16-byte tag) | Memory (2 buffers) | Notes |
|---|---|---|---|
| 64 KiB | 0.03 % | 128 KiB | many small operations; slower on platform crypto |
| **1 MiB** | 0.002 % | 2 MiB | current default; good balance |
| 4 MiB | 0.0005 % | 8 MiB | marginally faster; more memory |

Recommendation: **keep 1 MiB** as the default; apps may choose another value
within the bounds. Measured in week 3 (speed and memory on the server and a
real phone) before the spec reaches 1.0-rc.

### S3. Restore: when does plaintext reach the destination?

A chunk is trustworthy once its tag is verified, but the backup as a whole is
trustworthy only after the last chunk.

- **a) Staging:** restore into a private staging directory; only after the
  last chunk is verified does the module report success, and the app swaps
  the staged data in (rename / move). A damaged or cut file leaves the app's
  current data untouched.
- **b) Two passes:** first read and verify every chunk without writing
  anything, then read again and write. No extra disk space, but twice the
  time and battery, and the file may change between passes (cloud).
- **c) Direct:** write straight into place. Fastest, but a damaged backup can
  leave half-restored data. Not acceptable.

Recommendation: **a**, with **b** as the fallback when there is not enough
free space for staging (the module checks free space against the payload
length first and says which mode it uses).

### S4. A file changes while it is being backed up

`files-v1` writes each entry's length before its data. If the app's file
grows or shrinks during the backup:

- **a)** Stop with a clear error (`SourceChanged`, a new writer-side error)
  and let the app retry later; nothing incomplete is kept.
- **b)** Copy every source file to a private snapshot first, then back up the
  snapshot (needs free space equal to the data).
- **c)** Pad or cut to the declared length (silently stores wrong data). Not
  acceptable.

Recommendation: **a** by default, **b** as an option for apps whose files
change often. For our apps (Archy, Skarbnyk, med.lab) the data is mostly a
database plus attachments; the database is exported to a consistent copy
first (milestone 5), so **a** is enough.

### S5. Interrupted writes (power cuts, the app killed, the disk full)

- Write to `<name>.okb.partial` in the same directory, `flush` and `fsync`
  the file, then rename to `<name>.okb` and `fsync` the directory (on the
  platforms that allow it). A rename within one directory is atomic, so the
  destination always holds either the old complete backup or the new
  complete one, never a half-written file.
- On the next start the module deletes leftover `*.okb.partial` files it
  created (they are encrypted, so they leak nothing, but they waste space).
- The same pattern for `rewrap` (changing a password rewrites the key-slot
  block, which shifts every chunk, so it is a new file copied chunk by
  chunk without decrypting) and for the restore staging directory.
- Cloud destinations (milestone 3) get the equivalent: upload under a
  temporary name, check, then rename or commit — per back-end.

Recommendation: **as described** (this is the standard safe-write pattern;
the alternative — writing in place — can destroy the only good copy).

### S6. Check after writing, before the old copy is replaced

- **a) Full check:** after writing `.partial`, read it back and verify every
  chunk tag and the commitment (no plaintext is kept), then rename. Costs one
  extra read and decryption; catches storage that silently corrupts data.
- **b) Structural check:** lengths, header, slots and the last chunk only.
- **c) No check.**

Recommendation: **a**. A backup that was never read back is a hope, not a
backup; the cost is a second pass over data that is usually still in the OS
cache.

### S7. Where the work runs

Encryption, decryption and Argon2id take seconds on a phone. They should run
outside the UI thread.

- **a)** The module runs them in a background isolate by default; the app
  gets progress (bytes done / total) and can cancel. Cancelling deletes the
  `.partial` file or the staging directory.
- **b)** The app decides where to run the module.

Recommendation: **a**, with an option to run in the caller's isolate for
tests and command-line tools. Providers must therefore be usable from any
isolate (both current providers are; Castellum, the D14 provider, will be checked).

### S8. The in-memory API

- **a)** Keep `encrypt` / `decrypt*` returning bytes as convenience wrappers
  over the streaming code (one implementation underneath).
- **b)** Remove them.

Recommendation: **a**. They keep the test vectors and small uses simple, and
since they call the streaming code, they test it too.

## 4. Proposed API (after the decisions)

```dart
// Writing
final writer = OkbWriter(codec, app: 'app.quietapps.archy', password: pw, ...);
writer.addFile('docs/receipt.pdf', length: n, read: () => file.openRead());
await writer.writeTo(OkbSink.file('/path/backup.okb'),
    onProgress: (done, total) {...}, cancel: token);   // .partial → check → rename

// Reading
final reader = await OkbReader.open(OkbSource.file('/path/backup.okb'));
await reader.unlockWithPassword(pw);                    // or recovery key
await reader.restoreTo(stagingDir, onProgress: ..., cancel: token);
// staging complete and verified → the app swaps it in
```

`OkbSink` / `OkbSource` are the seams for milestone 3 (Google Drive, iCloud,
WebDAV, USB): a back-end only has to read or write bytes in order and offer a
safe commit.

## 5. Tests that come with it (weeks 3–4)

- Vectors for large multi-chunk backups: payload of exactly `k·chunkSize`
  bytes (the last chunk is full, no empty extra chunk), `k·chunkSize + 1`,
  empty payload, many tiny files, one file larger than RAM limits of the test.
- The streaming reader in the Python verifier agrees with Dart on all of them.
- Memory: peak resident memory during backup and restore of a 2 GiB backup
  stays within the S1 bound (measured on the server and a phone).
- Interruption: the writer is killed at random points (thousands of runs);
  afterwards the destination holds the old or the new complete backup, never
  anything else, and leftovers are cleaned on the next start.
- Damage: a flipped bit, a cut file, a swapped chunk, an appended chunk —
  each rejected with `Corrupted`, the app's data untouched (S3).
- Fuzzing of the header, slot and payload parsers (week 4).

## 6. Effect on the specification

No change to the file format. Two clarifications for SPEC (draft 0.3):
how a writer knows the last chunk (payload length known in advance), and
that a reader of a stream without a known length needs one chunk of
look-ahead. A new writer-side error `SourceChanged` (S4) belongs to the API,
not to the file format.

## 7. Implementation status

| Date | Done | Where |
|---|---|---|
| 2026-12-21 | Streaming core: `encryptTo` (entries read as streams, one chunk buffer, `SourceChanged`, progress, cancel), `open` (reads only header and key slots), `decryptToWith…` (one chunk at a time, incremental `files-v1` parser, `finish` only after the last chunk), `rewrapTo` (chunks copied without decrypting). The in-memory API is now a wrapper over it (S8). The 26 published vectors regenerate byte for byte; 137 Dart tests pass, the Python verifier agrees 29/29. | `dart/lib/src/stream.dart`, `payload_stream.dart`, `codec.dart`, `test/stream_test.dart` |
| 2026-12-21 | Files and background work in `package:ownkey_backup/io.dart`: `writeBackupFile` / `rewrapBackupFile` write `name.okb.partial`, flush it to the device (fsync), read it back and verify every chunk with the content key (`OkbWritten.verify`; for a rewrap, header and chunk area compared byte for byte), then rename over `name.okb`; any error or cancel deletes the partial file (S5, S6). `cleanupPartials` removes only `*.okb.partial`. `restoreBackupFile` in staging mode (directory created, deleted again on any error or cancel) or two-pass mode (`verifyFirst`: nothing is written before every chunk is verified); `restoreModeFor` chooses by free space (S3). `OkbDirectorySink` re-checks every path stays inside its root. `runInBackground` runs a task in an isolate with progress and cancel across isolates (S7). SPEC draft 0.3: the two clarifications of §6 above. | `dart/lib/io.dart`, `test/io_test.dart`, `test/fixtures/kill_writer.dart`, `spec/SPEC.md` |
| 2026-12-21 | Tests: 156 pass (19 new for files): a storage fault that flips one byte of a chunk or of the header is caught by the read-back check and the old copy stays; a source that shrinks mid-way and a cancel keep the old copy; a damaged backup leaves no staging directory, and in two-pass mode writes nothing at all; paths that try to leave the restore directory are refused; backup and restore in a background isolate with progress, and a cancel from the app stops the isolate and removes the partial file. Kill test: 40 runs of a separate writer process killed with SIGKILL at random moments (27 killed mid-write, 13 completed): after every run the destination decrypted completely and was either the previous copy or the new one. | — |

Known limit (S5): Dart cannot flush a directory, so after a power cut right
after the rename some file systems may still show the previous file. It is
complete, never a mix, because the new data was flushed before the rename.
