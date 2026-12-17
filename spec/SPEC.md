# ownkey-backup format, version 1 (OKB1)

Status: **draft 0.1** · 2026-12-17 · Licence of this document: CC-BY-4.0

This document describes an encrypted backup file for mobile apps. The user's
data is encrypted with a random content key; the content key is wrapped by one
or more user secrets (a password, a recovery key, later a recipient's public
key). Anyone can implement this format; the test vectors in `vectors/` are the
contract between implementations.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 1. Goals and non-goals

Goals:

- Only the holder of a secret can read the content. The app developer, the
  storage provider and the transport cannot.
- Any change to the file is detected: modified, reordered, removed or appended
  blocks, a modified header, a truncated file.
- A file from an untrusted source cannot exhaust memory or time on the device
  (all parameters read from the file are bounded).
- Large backups can be written and read as a stream, block by block.
- A backup can be restored without the app that made it, with an independent
  implementation (for example the command-line decryptor).

Non-goals (version 1):

- Hiding metadata in the header (creation time, app id, sizes). The header is
  readable without a secret and MUST NOT contain personal data.
- Deduplication, incremental backups, compression (photos and PDFs are
  already compressed).
- Public-key recipients. The key slot list is designed for them (section 5.5),
  they come in a later version together with selective packages.

## 2. Notation

- `u8`, `u16`, `u32`, `u64`: unsigned integers, big-endian.
- `||`: concatenation.
- `b64(x)`: standard Base64 with padding (RFC 4648 §4).
- `SHA256`, `HKDF-SHA256` (RFC 5869), `AES-256-GCM` (NIST SP 800-38D, 96-bit
  nonce, 128-bit tag), `Argon2id` (RFC 9106, version 0x13).
- `utf8(s)`: UTF-8 encoding of string `s`.

## 3. File layout

```
magic        8 bytes   "OWNKEYB1" (ASCII)
header_len   u32       length of header in bytes, 1 .. 65536
header       bytes     UTF-8 JSON object (section 4)
chunk*       repeated  u32 chunk_len || ciphertext || tag(16)
```

- `chunk_len` = length of ciphertext + 16.
- There MUST be at least one chunk. An empty backup has one chunk with an
  empty plaintext (`chunk_len` = 16).
- Every chunk except the last MUST carry exactly `chunkSize` plaintext bytes.
  The last chunk carries 0 .. `chunkSize` bytes.
- The last chunk is the one that ends exactly at the end of the file. Any data
  after an authenticated last chunk is an error.

Implementations reading a file MUST reject it if `header_len` is outside
1 .. 65536, if `chunk_len` < 16 or `chunk_len` > `chunkSize` + 16, or if a
chunk extends past the end of the file.

## 4. Header

The header is a JSON object (RFC 8259). It is hashed as the exact bytes stored
in the file, so no canonical form is needed.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `format` | string | yes | MUST be `"ownkey-backup"` |
| `version` | integer | yes | Format version. This document: `1` |
| `app` | string | yes | Reverse-DNS id of the app that wrote the file, e.g. `"app.quietapps.archy"`. 1 .. 128 ASCII chars |
| `kind` | string | no | App-defined kind of content, e.g. `"backup"` (default) or `"transfer"` |
| `createdAt` | string | no | UTC time, RFC 3339, e.g. `"2026-12-17T12:00:00Z"` |
| `appVersion` | string | no | Version of the writing app, up to 64 chars |
| `chunkSize` | integer | yes | Plaintext bytes per chunk, 4096 .. 16777216 (4 KiB .. 16 MiB). Recommended: 1048576 |
| `noncePrefix` | string | yes | `b64` of 8 random bytes |
| `keys` | array | yes | Key slots, at least one (section 5) |
| `payload` | string | yes | Content encoding: `"files-v1"` (section 7) |

Rules:

- A reader MUST reject a file whose `version` is greater than the highest
  version it supports, with a distinct "newer version" error.
- A reader MUST ignore unknown fields, except fields listed in a top-level
  array `critical` (reserved): if `critical` names a field the reader does not
  understand, the file MUST be rejected.
- Duplicate JSON keys MUST cause rejection.

## 5. Keys

### 5.1 Content key

The content encryption key `CEK` is 32 random bytes from a cryptographically
secure generator, new for every file. It is never stored in clear.

### 5.2 Key slots

Each element of `keys` is an object with at least `kind`. The `CEK` is wrapped
for each slot with AES-256-GCM:

```
wrapped = AES-256-GCM-Encrypt(key = KEK, nonce = slot.nonce,
                              aad = utf8("okb1-cek:" || kind), plaintext = CEK)
```

- `nonce`: `b64` of 12 random bytes.
- `wrapped`: `b64` of ciphertext (32 bytes) || tag (16 bytes), 48 bytes total.
- A writer MUST include a `password` slot or a `recovery` slot (or both).
  Archy writes both.
- A reader MUST skip slots whose `kind` it does not know.
- If unwrapping fails (tag mismatch), the secret is wrong: the reader MUST
  report "wrong secret", not "corrupted file".

### 5.3 Password slot: `kind = "password"`

| Field | Meaning |
|---|---|
| `salt` | `b64` of 16 random bytes |
| `kdf` | `{"alg": "argon2id", "memoryKiB": m, "iterations": t, "parallelism": p}` |

```
KEK = Argon2id(password = utf8(NFC(password)), salt = salt,
               m = memoryKiB, t = iterations, p = parallelism, length = 32)
```

- The password MUST be normalised to Unicode NFC before encoding, so that the
  same password typed on different keyboards and systems gives the same key.
- The password MUST NOT be empty.
- Bounds for values read from a file: `memoryKiB` 8 .. 65536,
  `iterations` 1 .. 10, `parallelism` 1 .. 4, and `memoryKiB` ≥ 8 × `parallelism`
  (an Argon2 requirement). Anything else MUST be rejected
  before running Argon2id.
- Recommended values for writing: `memoryKiB` 19456, `iterations` 2,
  `parallelism` 1 (OWASP minimum; a few seconds on a weak phone).

### 5.4 Recovery-key slot: `kind = "recovery"`

| Field | Meaning |
|---|---|
| `salt` | `b64` of 16 random bytes |

```
KEK = HKDF-SHA256(ikm = recovery_key (20 bytes), salt = salt,
                  info = utf8("okb1-recovery"), length = 32)
```

The recovery key is 20 random bytes (160 bits). It is shown to the user once as
32 characters of Crockford Base32 in 8 groups of 4, e.g.
`7K3D-Q9XA-…`. Readers MUST accept upper and lower case, ignore spaces and
hyphens, and map `O`→`0`, `I`/`L`→`1` as in Crockford Base32.

### 5.5 Reserved kinds

Kinds starting with `recipient-` are reserved for public-key recipients
(planned: hybrid X25519 + ML-KEM-768) and for selective packages addressed to
another person. They are not defined in version 1.

## 6. Content encryption

```
header_hash = SHA256(header bytes as stored)
nonce_i     = b64decode(noncePrefix) (8 bytes) || u32(i)
aad_i       = header_hash (32) || u32(i) || u8(last ? 1 : 0)
chunk_i     = AES-256-GCM-Encrypt(key = CEK, nonce = nonce_i,
                                  aad = aad_i, plaintext = block_i)
```

- `i` is the chunk index, starting at 0. A file MUST NOT have more than 2^32
  chunks.
- Binding the header hash, the index and the "last" flag into every chunk
  detects a modified header, reordered or removed chunks, a truncated file and
  appended chunks.
- A reader that streams MUST NOT release plaintext of a chunk to the app as
  final before it has verified that chunk's tag, and MUST treat the backup as
  incomplete until it has verified a chunk with `last = 1` at the end of the
  file.

## 7. Payload `files-v1`

The decrypted chunks, concatenated, form the payload: a sequence of entries,
sorted by name (byte order of the UTF-8 name):

```
entry = u16 name_len || utf8(name) || u64 data_len || data
```

- `name_len` 1 .. 65535; names MUST be valid UTF-8 in NFC.
- Names are relative paths with `/` as separator. A name MUST NOT be empty,
  start with `/`, contain a `\` or a NUL, or contain a `.` or `..` path
  segment. Readers MUST reject such names before writing anything to disk.
- Names MUST be unique. A duplicate name MUST cause rejection.
- `data_len` is u64 so files above 4 GiB are possible; a reader MAY refuse
  sizes it cannot handle, with a clear error.

## 8. Errors

Implementations SHOULD distinguish at least:

| Error | When |
|---|---|
| `NotABackup` | wrong magic or `format` |
| `TooNew` | `version` higher than supported |
| `BadParameters` | header field outside its bounds, duplicate keys, unknown critical field |
| `WrongSecret` | unwrapping the CEK fails |
| `Corrupted` | chunk tag fails, truncated file, trailing data, bad payload entry |

The difference between `WrongSecret` and `Corrupted` matters for users: one
means "try again", the other "this copy is damaged, use another one".

## 9. Security notes

- Confidentiality and integrity rest on AES-256-GCM with a fresh random CEK per
  file and unique nonces per chunk (random 8-byte prefix plus counter).
- Password strength is the user's limit; Argon2id slows down guessing. Apps
  SHOULD show the recovery key once and explain that neither the app nor its
  developer can recover a lost password.
- AES-256 and Argon2id are considered practically resistant to quantum
  computers; public-key recipients (future) will be hybrid.
- The header is not secret. Apps MUST NOT put names, e-mail addresses or other
  personal data into it.

## 10. Relation to the Archy format `ARCHYBK1`

OKB1 is derived from the backup format used in Archy since 2026 (`ARCHYBK1`).
Changes: an app-neutral magic and domain-separation strings, a required `app`
field, bounds on `header_len` and `chunkSize`, Unicode NFC for passwords,
u64 file sizes and path rules in the payload, a `critical` mechanism for
future extensions, and explicit error classes. Readers of `ARCHYBK1`,
`LMEDLAB1` and `KOMUNALKA1` are part of the migration work (milestone 5), not of
this format.

## 11. Test vectors

`vectors/okb1.json` lists files with their secrets, fixed random values and the
expected bytes (hex), plus negative cases with the expected error class. An
implementation conforms if it produces the exact bytes for every positive
vector when given the same random values, decrypts every positive vector, and
reports the listed error for every negative vector.
