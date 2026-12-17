"""Independent OKB1 reader, written from spec/SPEC.md (draft 0.2) only — no
shared code with the Dart library, different crypto libraries (OpenSSL via
pyca/cryptography, the Argon2 reference C code via argon2-cffi).

    python okb1_verify.py ../vectors/okb1.json
"""
import base64
import hashlib
import hmac
import json
import struct
import sys
import unicodedata

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

MAGIC = b"OWNKEYB1"
CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
SUITES = {"aes256gcm-sha512": AESGCM, "chacha20poly1305-sha512": ChaCha20Poly1305}
# SPEC.md section 10 defaults.
LIMITS = dict(memoryKiB=262144, iterations=16, parallelism=8, chunkSize=16777216)


class OkbError(Exception):
    def __init__(self, code, msg=""):
        super().__init__(f"{code}: {msg}")
        self.code = code


def fail(code, msg=""):
    raise OkbError(code, msg)


def no_dupes(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            fail("BadParameters", f"duplicate key {k}")
        out[k] = v
    return out


def b64(v, n):
    try:
        b = base64.b64decode(v, validate=True)
    except Exception:
        fail("BadParameters", "bad base64")
    if len(b) != n:
        fail("BadParameters", "bad length")
    return b


def hkdf_extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha512).digest()


def hkdf_expand(prk, info, length):
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha512).digest()
        out += t
        i += 1
    return out[:length]


def parse_recovery(text):
    vals = []
    for ch in text.upper():
        if ch in " -":
            continue
        vals.append(CROCKFORD.index({"O": "0", "I": "1", "L": "1"}.get(ch, ch)))
    if len(vals) != 52:
        raise ValueError("recovery key must have 52 characters")
    n = 0
    for v in vals:
        n = (n << 5) | v
    if n & 0xF:
        raise ValueError("unused bits must be zero")
    return (n >> 4).to_bytes(32, "big")


def parse_json(raw, what):
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=no_dupes)
    except OkbError:
        raise
    except Exception:
        fail("Corrupted", f"{what} JSON")


def read(data):
    if len(data) < 12 or data[:8] != MAGIC:
        fail("NotABackup")
    (hlen,) = struct.unpack(">I", data[8:12])
    if not 1 <= hlen <= 65536:
        fail("BadParameters", "header_len")
    if 12 + hlen + 4 > len(data):
        fail("Corrupted", "truncated header")
    raw = data[12 : 12 + hlen]
    h = parse_json(raw, "header")
    if not isinstance(h, dict) or h.get("format") != "ownkey-backup":
        fail("NotABackup")
    v = h.get("version")
    if not isinstance(v, int) or isinstance(v, bool) or v < 1:
        fail("BadParameters", "version")
    if v > 1:
        fail("TooNew")
    for c in h.get("critical") or []:
        fail("BadParameters", f"unknown critical {c}")
    if not isinstance(h.get("suite"), str):
        fail("BadParameters", "suite")
    app = h.get("app")
    if not isinstance(app, str) or not 1 <= len(app) <= 128 or not all(0x21 <= ord(c) <= 0x7E for c in app):
        fail("BadParameters", "app")
    cs = h.get("chunkSize")
    if not isinstance(cs, int) or isinstance(cs, bool) or not 4096 <= cs <= 16 * 1024 * 1024:
        fail("BadParameters", "chunkSize")
    b64(h.get("salt"), 32)
    b64(h.get("commitment"), 32)
    if h.get("payload") != "files-v1":
        fail("BadParameters", "payload")
    if h["suite"] not in SUITES:
        fail("UnsupportedAlgorithm", h["suite"])
    if cs > LIMITS["chunkSize"]:
        fail("ExceedsLimits", "chunkSize")
    pos = 12 + hlen
    (klen,) = struct.unpack(">I", data[pos : pos + 4])
    pos += 4
    if not 1 <= klen <= 1 << 20:
        fail("BadParameters", "keys_len")
    if pos + klen > len(data):
        fail("Corrupted", "truncated keys")
    keys = parse_json(data[pos : pos + klen], "keys")
    if not isinstance(keys, list) or not 1 <= len(keys) <= 64:
        fail("BadParameters", "keys")
    for k in keys:
        if not isinstance(k, dict) or not isinstance(k.get("kind"), str):
            fail("BadParameters", "slot")
    return h, raw, keys, pos + klen


def schedule(suite, cek, salt):
    prk = hkdf_extract(salt, cek)
    return (hkdf_expand(prk, f"okb1 payload key|{suite}".encode(), 32),
            hkdf_expand(prk, f"okb1 key commitment|{suite}".encode(), 32))


def try_unwrap(h, kind, slot, kek):
    aead = SUITES[h["suite"]](kek)
    aad = f"okb1 cek|{kind}".encode() + b64(h["salt"], 32)
    try:
        cek = aead.decrypt(b64(slot.get("nonce"), 12), b64(slot.get("wrapped"), 48), aad)
    except InvalidTag:
        return None
    _, commitment = schedule(h["suite"], cek, b64(h["salt"], 32))
    if not hmac.compare_digest(commitment, b64(h["commitment"], 32)):
        fail("Corrupted", "key commitment")
    return cek


def kdf_params(slot):
    kdf = slot.get("kdf")
    if not isinstance(kdf, dict):
        fail("BadParameters", "kdf")
    if kdf.get("alg") != "argon2id":
        fail("UnsupportedAlgorithm", "kdf")
    m, t, p = kdf.get("memoryKiB"), kdf.get("iterations"), kdf.get("parallelism")
    if not all(isinstance(x, int) and not isinstance(x, bool) for x in (m, t, p)):
        fail("BadParameters", "kdf types")
    if not (1 <= p <= 16 and 8 * p <= m <= 4194304 and 1 <= t <= 64):
        fail("BadParameters", "kdf bounds")
    return m, t, p


def open_password(h, keys, password):
    slots = [s for s in keys if s["kind"] == "password"]
    if not slots:
        fail("WrongSecret", "no password slot")
    params = [(s, kdf_params(s), b64(s.get("salt"), 16)) for s in slots]
    for _, (m, t, p), _ in params:
        if m > LIMITS["memoryKiB"] or t > LIMITS["iterations"] or p > LIMITS["parallelism"]:
            fail("ExceedsLimits", "argon2")
    if not password:
        fail("WrongSecret", "empty password")
    pw = unicodedata.normalize("NFC", password).encode("utf-8")
    for s, (m, t, p), salt in params:
        cek = try_unwrap(h, "password", s, hash_secret_raw(pw, salt, t, m, p, 32, Type.ID))
        if cek is not None:
            return cek
    fail("WrongSecret")


def open_recovery(h, keys, key):
    slots = [s for s in keys if s["kind"] == "recovery"]
    if not slots:
        fail("WrongSecret", "no recovery slot")
    for s in slots:
        kek = hkdf_expand(hkdf_extract(b64(s.get("salt"), 32), key), b"okb1 recovery kek", 32)
        cek = try_unwrap(h, "recovery", s, kek)
        if cek is not None:
            return cek
    fail("WrongSecret")


def check_name(name):
    if not name or name.startswith("/") or "\\" in name or "\0" in name:
        fail("Corrupted", "unsafe name")
    if unicodedata.normalize("NFC", name) != name:
        fail("Corrupted", "name not NFC")
    if any(s in ("", ".", "..") for s in name.split("/")):
        fail("Corrupted", "unsafe segment")


def decode_payload(p):
    out, i, prev = {}, 0, None
    while i < len(p):
        if i + 2 > len(p):
            fail("Corrupted", "truncated payload")
        (nl,) = struct.unpack(">H", p[i : i + 2])
        i += 2
        if nl == 0 or i + nl + 8 > len(p):
            fail("Corrupted", "truncated payload")
        nb = p[i : i + nl]
        i += nl
        try:
            name = nb.decode("utf-8")
        except UnicodeDecodeError:
            fail("Corrupted", "name utf-8")
        check_name(name)
        if prev is not None and prev >= nb:
            fail("Corrupted", "order/duplicate")
        prev = nb
        (dl,) = struct.unpack(">Q", p[i : i + 8])
        i += 8
        if i + dl > len(p):
            fail("Corrupted", "truncated payload")
        out[name] = p[i : i + dl]
        i += dl
    return out


def decrypt(data, password=None, recovery=None):
    h, raw, keys, pos = read(data)
    cek = open_password(h, keys, password) if password is not None else open_recovery(h, keys, recovery)
    payload_key, _ = schedule(h["suite"], cek, b64(h["salt"], 32))
    aead = SUITES[h["suite"]](payload_key)
    hh = hashlib.sha512(raw).digest()
    cs = h["chunkSize"]
    idx, saw_last, payload = 0, False, bytearray()
    while pos < len(data):
        if pos + 4 > len(data):
            fail("Corrupted", "truncated chunk")
        (cl,) = struct.unpack(">I", data[pos : pos + 4])
        pos += 4
        if cl < 16 or cl > cs + 16 or pos + cl > len(data):
            fail("Corrupted", "chunk length")
        last = pos + cl == len(data)
        if not last and cl != cs + 16:
            fail("Corrupted", "short chunk")
        try:
            payload += aead.decrypt(b"\0" * 4 + struct.pack(">Q", idx), data[pos : pos + cl],
                                    hh + struct.pack(">QB", idx, 1 if last else 0))
        except InvalidTag:
            fail("Corrupted", f"chunk {idx}")
        pos += cl
        saw_last, idx = last, idx + 1
    if not saw_last:
        fail("Corrupted", "no chunks")
    return decode_payload(bytes(payload))


def main(path):
    doc = json.load(open(path, encoding="utf-8"))
    assert doc["format"] == "okb1-test-vectors"
    failures = checks = 0
    for v in doc["vectors"]:
        data = base64.b64decode(v["file"])
        ways = []
        if "password" in v:
            ways.append(("password", dict(password=v["password"])))
        if "recoveryKey" in v:
            ways.append(("recovery", dict(recovery=parse_recovery(v["recoveryKey"]))))
        for how, kw in ways:
            exp = v["expect"]
            try:
                got = decrypt(data, **kw)
                want = {k: base64.b64decode(x) for k, x in exp.get("files", {}).items()}
                ok = "files" in exp and got == want and list(got) == list(want)
                res = "files" if ok else f"MISMATCH (got {sorted(got)})"
            except OkbError as e:
                ok = exp.get("error") == e.code
                res = e.code
            checks += 1
            failures += not ok
            print(f"{'PASS' if ok else 'FAIL'}  {v['name']:<28} via {how:<8} -> {res}")
    print(f"\n{checks} checks, {failures} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "../vectors/okb1.json"))
