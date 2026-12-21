# ownkey-backup format, version 1 (OKB1)

Status: **draft 0.3** · 2026-12-21 · Licence of this document: CC-BY-4.0

This document describes an encrypted backup file for mobile apps. The user's
data is encrypted with a random content key; the content key is wrapped by one
or more user secrets (a password, a recovery key, later a recipient's public
key). Anyone can implement this format; the test vectors in `vectors/` are the
contract between implementations. Threats, forecasts and the reasons behind
the choices below are in [docs/THREAT-MODEL.md](../docs/THREAT-MODEL.md).

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

Changes from draft 0.1: named algorithm suites; key commitment; key slots moved
out of the authenticated header so a password can be changed without
re-encrypting the content; SHA-512 family instead of SHA-256; 256-bit recovery
key; 64-bit chunk counter; format bounds separated from reader limits; two new
error classes.

Changes from draft 0.2 (no change to the file format): how a streaming
writer knows the last chunk and how a streaming reader of a source without a
known length finds it (§8).

## 1. Goals and non-goals

Goals:

- Only the holder of a secret can read the content. The app developer, the
  storage provider and the transport cannot.
- Data stays confidential for decades, including against an attacker who
  stores the file today and owns a large quantum computer later.
- Any change to the file is detected: modified, reordered, removed or appended
  blocks, a modified header, a truncated file. A file opens to one content
  only, whichever valid secret is used (key commitment).
- A file from an untrusted source cannot exhaust memory or time on the device.
- Algorithms can be replaced without changing the file structure, and the
  crypto library can be replaced without changing the format.
- A backup can be restored without the app that made it, with an independent
  implementation.

Non-goals (version 1):

- Hiding metadata in the header (creation time, app id, sizes). The header is
  readable without a secret and MUST NOT contain personal data.
- Proving who made a file. Anyone who can open a file can also make one.
  Sender signatures are reserved for a later version (section 13).

## 2. Notation

- `u32(x)`, `u64(x)`: unsigned big-endian integers of 4 and 8 bytes.
- `b64`: standard Base64 with padding (RFC 4648 §4).
- `||`: concatenation. `utf8(s)`: UTF-8 bytes of `s`.
- `H`, `HKDF`: the hash and HKDF (RFC 5869) of the file's suite (section 5).

## 3. File layout

```
magic        8 bytes   "OWNKEYB1" (ASCII)
header_len   u32       1 .. 65536
header       bytes     UTF-8 JSON object (section 4), authenticated
keys_len     u32       1 .. 1048576
keys         bytes     UTF-8 JSON array of key slots (section 7)
chunk*       repeated  u32 chunk_len || sealed chunk
```

- `chunk_len` = length of ciphertext + 16 (tag).
- There MUST be at least one chunk. An empty backup has one chunk with an
  empty plaintext.
- Every chunk except the last MUST carry exactly `chunkSize` plaintext bytes.
  The last chunk carries 0 .. `chunkSize` bytes and ends exactly at the end of
  the file.
- Readers MUST reject the file if a length field is outside its bounds, if
  `chunk_len` < 16 or > `chunkSize` + 16, or if anything extends past the end
  of the file.

The key slots are outside the authenticated header on purpose: adding,
removing or replacing a slot (a new password, a new recipient) rewrites only
the beginning of the file. Slots protect themselves: a slot can only produce
the content key if it was made by someone who knew it, and the key commitment
(section 6) rejects any other key.

## 4. Header

JSON object (RFC 8259), hashed as the exact bytes stored. Duplicate keys MUST
cause rejection (`BadParameters`), in the header and in the key slots.

| Field | Type | Req. | Meaning |
|---|---|---|---|
| `format` | string | yes | `"ownkey-backup"` |
| `version` | integer | yes | `1` |
| `suite` | string | yes | Algorithm suite (section 5) |
| `app` | string | yes | Reverse-DNS id of the writing app, 1 .. 128 printable ASCII |
| `kind` | string | no | App-defined, 1 .. 64 chars, default `"backup"` |
| `createdAt` | string | no | UTC, RFC 3339, e.g. `"2026-12-17T12:00:00Z"` |
| `appVersion` | string | no | Up to 64 chars |
| `chunkSize` | integer | yes | 4096 .. 16777216. Recommended 1048576 |
| `salt` | string | yes | `b64` of 32 random bytes, new for every file |
| `commitment` | string | yes | `b64` of 32 bytes (section 6) |
| `payload` | string | yes | `"files-v1"` (section 9) |
| `critical` | array | no | Names of fields a reader MUST understand |

- A reader MUST reject a `version` it does not support with `TooNew`.
- A reader MUST ignore unknown fields unless `critical` names them; if
  `critical` names a field the reader does not understand, `BadParameters`.

## 5. Algorithm suites

A suite fixes the AEAD and the hash. New suites can be added without a new
format version; a reader that does not know a suite MUST report
`UnsupportedAlgorithm` (so the app can say "update the app", not "file is
damaged").

| Suite id | AEAD | Hash / HKDF | Status |
|---|---|---|---|
| `aes256gcm-sha512` | AES-256-GCM, 12-byte nonce, 16-byte tag | SHA-512 | recommended |
| `chacha20poly1305-sha512` | ChaCha20-Poly1305 (RFC 8439) | SHA-512 | allowed |

Status values and what they mean:

- `recommended`: default for writing.
- `allowed`: may be written (for example on devices without AES hardware).
- `deprecated`: MUST still be readable; MUST NOT be written; apps SHOULD
  re-encrypt such backups with a recommended suite (section 12).
- `forbidden`: readers MUST refuse with `UnsupportedAlgorithm`.

Status changes are published in this document; the registry in each
implementation follows it.

## 6. Key schedule and key commitment

```
CEK          = 32 random bytes, new for every file, never stored in clear
PRK          = HKDF-Extract(salt = header.salt, ikm = CEK)
payload_key  = HKDF-Expand(PRK, utf8("okb1 payload key|"     || suite), 32)
commitment   = HKDF-Expand(PRK, utf8("okb1 key commitment|"  || suite), 32)
```

The writer stores `commitment` in the header. After unwrapping a CEK from any
slot, the reader MUST recompute `commitment` and compare it in constant time
before using the key. A mismatch is `Corrupted`. This makes the file commit to
one content key: a crafted slot cannot make the same file open to different
contents for different secrets, which AES-GCM and ChaCha20-Poly1305 alone do
not guarantee.

## 7. Key slots

`keys` is a JSON array of 1 .. 64 objects, each with at least `kind`. Readers
MUST skip slots whose `kind` they do not know. A file MAY have several slots of
the same kind (for example two passwords); a reader tries them in order.

The CEK is wrapped for each slot with the suite's AEAD:

```
wrapped = AEAD-Seal(key = KEK, nonce = slot.nonce,
                    aad = utf8("okb1 cek|" || kind) || header.salt,
                    plaintext = CEK)
```

- `nonce`: `b64` of 12 random bytes. `wrapped`: `b64` of 48 bytes.
- If unwrapping fails, the reader tries the next slot of that kind. If none
  succeeds: `WrongSecret`, never `Corrupted`.
- A writer MUST include at least one slot a person can use without the app
  (a password or a recovery key).

### 7.1 `password`

| Field | Meaning |
|---|---|
| `salt` | `b64` of 16 random bytes |
| `kdf` | `{"alg": "argon2id", "memoryKiB": m, "iterations": t, "parallelism": p}` |

```
KEK = Argon2id(password = utf8(NFC(password)), salt = salt,
               m, t, p, version 0x13, length = 32)
```

- The password MUST be normalised to Unicode NFC and MUST NOT be empty.
- Format bounds: `parallelism` 1 .. 16, `memoryKiB` 8 × `parallelism` ..
  4194304 (4 GiB), `iterations` 1 .. 64. Outside: `BadParameters`.
- Writers SHOULD use at least `memoryKiB` 65536, `iterations` 3,
  `parallelism` 4 (RFC 9106, second recommended option), and MAY use more on
  strong devices.
- Reader limits are separate from format bounds (section 10).

### 7.2 `recovery`

| Field | Meaning |
|---|---|
| `salt` | `b64` of 32 random bytes |

```
KEK = HKDF(ikm = recovery_key (32 bytes), salt = salt,
           info = utf8("okb1 recovery kek"), length = 32)
```

The recovery key is 32 random bytes (256 bits). It is shown once as 52
characters of Crockford Base32 (the last character carries 1 bit; its 4 unused
bits MUST be zero) in 13 groups of 4. Readers MUST accept upper and lower
case, ignore spaces and hyphens, and read `O` as `0`, `I` and `L` as `1`.

### 7.3 Reserved: `recipient-*`

Kinds starting with `recipient-` are reserved for public keys (sharing and
selective packages for another person). Any such kind MUST be a hybrid of a
post-quantum KEM (ML-KEM, FIPS 203) and a classical one, so that breaking
either alone does not reveal the CEK. Classical-only public-key slots
(RSA, X25519 alone) MUST NOT be defined. The concrete choice (ML-KEM-1024 or
ML-KEM-768 combinations) is made in the milestone that adds selective
packages.

## 8. Content encryption

```
header_hash = H(header bytes as stored)               (64 bytes for SHA-512)
nonce_i     = u32(0) || u64(i)
aad_i       = header_hash || u64(i) || u8(last ? 1 : 0)
chunk_i     = AEAD-Seal(key = payload_key, nonce = nonce_i,
                        aad = aad_i, plaintext = block_i)
```

- `i` starts at 0. Nonces never repeat because `payload_key` is new for
  every file.
- Binding the header hash, the index and the "last" flag into every chunk
  detects a modified header, reordered, removed or appended chunks and a
  truncated file.
- A streaming reader MUST NOT treat plaintext as final before that chunk's tag
  is verified, and MUST treat the backup as incomplete until it has verified a
  chunk with `last = 1` at the end of the file.
- A writer knows the total payload length before it starts (`files-v1`
  declares every entry's length; §9), so it knows which chunk is the last
  one without look-ahead. If the payload length is an exact multiple of
  `chunkSize`, the last chunk is a full one; no empty chunk follows it.
- A reader decides that a chunk is the last one when it ends exactly at the
  end of the file. A reader of a stream whose length is not known in advance
  MUST read ahead far enough to see whether more data follows (at most the
  4-byte length field of a next chunk) before it opens a chunk as `last`.

## 9. Payload `files-v1`

The decrypted chunks, concatenated, are a sequence of entries sorted by the
byte order of the UTF-8 name:

```
entry = u16 name_len || utf8(name) || u64 data_len || data
```

- `name_len` 1 .. 65535; names MUST be valid UTF-8 in NFC.
- Names are relative paths with `/`. A name MUST NOT be empty, start with `/`,
  contain `\` or NUL, or contain an empty, `.` or `..` segment. Readers MUST
  reject such names before writing anything to disk.
- Names MUST be unique.

## 10. Reader limits

Format bounds say what a valid file may contain; reader limits say what this
device is willing to spend. Readers MUST check limits before any expensive
work and report `ExceedsLimits` (not `BadParameters`), so the app can say
"this backup needs a stronger device". Recommended defaults for phones:

| Limit | Default |
|---|---|
| Argon2id `memoryKiB` | 262144 (256 MiB) |
| Argon2id `iterations` | 16 |
| Argon2id `parallelism` | 8 |
| `chunkSize` | 16777216 |

## 11. Errors

| Error | When |
|---|---|
| `NotABackup` | wrong magic or `format` |
| `TooNew` | unsupported `version` |
| `UnsupportedAlgorithm` | unknown or forbidden suite or KDF |
| `BadParameters` | a field outside format bounds, duplicate keys, unknown critical field |
| `ExceedsLimits` | valid file, but above this reader's limits |
| `WrongSecret` | no slot of the given kind unwraps |
| `Corrupted` | commitment mismatch, chunk tag fails, truncated file, trailing data, bad payload entry |

`WrongSecret` means "try again"; `Corrupted` means "this copy is damaged, use
another one".

## 12. Algorithm lifecycle and migration

- Changing a password or adding a recovery key rewrites the key slots only
  (section 3). The content is not re-encrypted.
- When a suite becomes `deprecated`, apps SHOULD re-encrypt existing backups
  (new CEK, new suite) the next time the user opens them, and keep reading the
  old suite until the user's backups are migrated.
- A reader MUST NOT fall back to a weaker suite than the file names; the suite
  id is authenticated as part of the header.

## 13. Reserved for later versions

- `recipient-*` hybrid post-quantum slots (section 7.3).
- Sender signatures (hybrid ML-DSA + classical) for packages sent to another
  person.
- Padding of the payload to hide exact sizes.

## 14. Relation to the Archy format `ARCHYBK1`

OKB1 is derived from the backup format used in Archy since 2026 (`ARCHYBK1`).
Changes: app-neutral magic and labels, a required `app` field, bounds on all
lengths and KDF parameters, Unicode NFC for passwords, u64 sizes and path rules
in the payload, `critical` fields, named suites, key commitment, slots outside
the authenticated header, SHA-512, a 256-bit recovery key and explicit error
classes. Reading `ARCHYBK1`, `LMEDLAB1` and `KOMUNALKA1` belongs to the
migration milestone, not to this format.

## 15. Test vectors

`vectors/okb1.json` lists files with their secrets and the expected result:
the decrypted files, or the error class. An implementation conforms if it
decrypts every positive vector to the listed files and reports the listed
error for every negative vector. The vectors are made with fixed random bytes;
`dart/tool/gen_vectors.dart` regenerates them byte for byte.
