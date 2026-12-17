"""Independent OKB1 reader, written from spec/SPEC.md only (no shared code
with the Dart library). Checks every case in vectors/okb1.json.

    python okb1_verify.py ../vectors/okb1.json
"""
import base64
import hashlib
import json
import struct
import sys
import unicodedata

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"OWNKEYB1"
CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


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


def parse_recovery(text):
    bits = acc = 0
    out = bytearray()
    for ch in text.upper():
        if ch in " -":
            continue
        ch = {"O": "0", "I": "1", "L": "1"}.get(ch, ch)
        acc = (acc << 5) | CROCKFORD.index(ch)
        bits += 5
        if bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
    if len(out) != 20:
        raise ValueError("recovery key must be 20 bytes")
    return bytes(out)


def read_header(data):
    if len(data) < 12 or data[:8] != MAGIC:
        fail("NotABackup")
    (hlen,) = struct.unpack(">I", data[8:12])
    if not 1 <= hlen <= 65536:
        fail("BadParameters", "header_len")
    if 12 + hlen > len(data):
        fail("Corrupted", "truncated header")
    raw = data[12 : 12 + hlen]
    try:
        h = json.loads(raw.decode("utf-8"), object_pairs_hook=no_dupes)
    except OkbError:
        raise
    except Exception:
        fail("Corrupted", "header JSON")
    if not isinstance(h, dict) or h.get("format") != "ownkey-backup":
        fail("NotABackup")
    v = h.get("version")
    if not isinstance(v, int) or isinstance(v, bool) or v < 1:
        fail("BadParameters", "version")
    if v > 1:
        fail("TooNew")
    for c in h.get("critical", []) or []:
        fail("BadParameters", f"unknown critical {c}")
    cs = h.get("chunkSize")
    if not isinstance(cs, int) or not 4096 <= cs <= 16 * 1024 * 1024:
        fail("BadParameters", "chunkSize")
    app = h.get("app")
    if not isinstance(app, str) or not 1 <= len(app) <= 128 or not all(0x21 <= ord(c) <= 0x7E for c in app):
        fail("BadParameters", "app")
    if h.get("payload") != "files-v1":
        fail("BadParameters", "payload")
    b64(h.get("noncePrefix"), 8)
    keys = h.get("keys")
    if not isinstance(keys, list) or not keys:
        fail("BadParameters", "keys")
    return h, raw


def find_slot(h, kind):
    for k in h["keys"]:
        if isinstance(k, dict) and k.get("kind") == kind:
            return k
    fail("WrongSecret", f"no {kind} slot")


def password_kek(slot, password):
    kdf = slot.get("kdf")
    if not isinstance(kdf, dict) or kdf.get("alg") != "argon2id":
        fail("BadParameters", "kdf")
    m, t, p = kdf.get("memoryKiB"), kdf.get("iterations"), kdf.get("parallelism")
    if not (isinstance(m, int) and isinstance(t, int) and isinstance(p, int)):
        fail("BadParameters", "kdf types")
    if not (8 <= m <= 65536 and 1 <= t <= 10 and 1 <= p <= 4 and m >= 8 * p):
        fail("BadParameters", "kdf bounds")
    if not password:
        fail("WrongSecret", "empty password")
    pw = unicodedata.normalize("NFC", password).encode("utf-8")
    return hash_secret_raw(pw, b64(slot.get("salt"), 16), t, m, p, 32, Type.ID)


def recovery_kek(slot, key):
    return HKDF(hashes.SHA256(), 32, b64(slot.get("salt"), 16), b"okb1-recovery").derive(key)


def unwrap(slot, kind, kek):
    w = b64(slot.get("wrapped"), 48)
    try:
        return AESGCM(kek).decrypt(b64(slot.get("nonce"), 12), w, b"okb1-cek:" + kind.encode())
    except InvalidTag:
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
    h, raw = read_header(data)
    if password is not None:
        slot = find_slot(h, "password")
        cek = unwrap(slot, "password", password_kek(slot, password))
    else:
        slot = find_slot(h, "recovery")
        cek = unwrap(slot, "recovery", recovery_kek(slot, recovery))
    hh = hashlib.sha256(raw).digest()
    prefix = b64(h["noncePrefix"], 8)
    cs = h["chunkSize"]
    aes = AESGCM(cek)
    pos, idx, saw_last, payload = 12 + len(raw), 0, False, bytearray()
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
        aad = hh + struct.pack(">IB", idx, 1 if last else 0)
        try:
            payload += aes.decrypt(prefix + struct.pack(">I", idx), data[pos : pos + cl], aad)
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
    failures = 0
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
            failures += not ok
            print(f"{'PASS' if ok else 'FAIL'}  {v['name']:<28} via {how:<8} -> {res}")
    print(f"\n{failures} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "../vectors/okb1.json"))
