"""Known-answer tests for crypto providers (vectors/primitives.json).

Published vectors (RFC 8439, the GCM specification, FIPS 180) plus values
computed here with independent libraries: OpenSSL via pyca/cryptography and
the reference Argon2 C code via argon2-cffi. Every OKB1 provider must
reproduce all of them before it is allowed in.
"""
import json
import hashlib
from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

h = bytes.fromhex
kats = {"aead": [], "sha512": [], "hkdf": [], "argon2id": []}

# GCM specification (McGrew & Viega), test case 16: AES-256, 60-byte message.
kats["aead"].append(dict(
    source="GCM spec test case 16", alg="aes256gcm",
    key="feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
    nonce="cafebabefacedbaddecaf888",
    aad="feedfacedeadbeeffeedfacedeadbeefabaddad2",
    plaintext="d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
              "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
    sealed="522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
           "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
           "76fc6ece0f4e1768cddf8853bb2d551b"))
# RFC 8439 §2.8.2.
pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
k = bytes(range(0x80, 0xa0)); n = h("070000004041424344454647"); a = h("50515253c0c1c2c3c4c5c6c7")
kats["aead"].append(dict(source="RFC 8439 2.8.2", alg="chacha20poly1305", key=k.hex(),
    nonce=n.hex(), aad=a.hex(), plaintext=pt.hex(),
    sealed=ChaCha20Poly1305(k).encrypt(n, pt, a).hex()))
assert kats["aead"][-1]["sealed"].endswith("1ae10b594f09e26a7e902ecbd0600691")
assert AESGCM(h(kats["aead"][0]["key"])).encrypt(
    h(kats["aead"][0]["nonce"]), h(kats["aead"][0]["plaintext"]),
    h(kats["aead"][0]["aad"])).hex() == kats["aead"][0]["sealed"]
# Empty plaintext and longer messages, computed with OpenSSL.
for alg, cls in [("aes256gcm", AESGCM), ("chacha20poly1305", ChaCha20Poly1305)]:
    for size in (0, 1, 4097):
        key = bytes((i * 3) & 255 for i in range(32)); nonce = bytes(range(12))
        msg = bytes((i * 7) & 255 for i in range(size)); aad = b"okb1"
        kats["aead"].append(dict(source="OpenSSL", alg=alg, key=key.hex(), nonce=nonce.hex(),
            aad=aad.hex(), plaintext=msg.hex(), sealed=cls(key).encrypt(nonce, msg, aad).hex()))

kats["sha512"].append(dict(source="FIPS 180 'abc'", data=b"abc".hex(),
    digest=hashlib.sha512(b"abc").hexdigest()))
assert kats["sha512"][0]["digest"].startswith("ddaf35a193617aba")
kats["sha512"].append(dict(source="hashlib", data=bytes(range(256)).hex() * 9,
    digest=hashlib.sha512(bytes(range(256)) * 9).hexdigest()))

def extract(salt, ikm):
    m = hmac.HMAC(salt, hashes.SHA512()); m.update(ikm); return m.finalize()
def expand(prk, info, length):
    out, t, i = b"", b"", 1
    while len(out) < length:
        m = hmac.HMAC(prk, hashes.SHA512()); m.update(t + info + bytes([i])); t = m.finalize()
        out += t; i += 1
    return out[:length]
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
for ikm, salt, info, length in [(b"\x0b" * 22, bytes(range(13)), bytes(range(0xf0, 0xfa)), 42),
                                (bytes(range(80)), bytes(range(0x60, 0xb0)), b"okb1 recovery kek", 32),
                                (b"\x00" * 32, b"\x01" * 32, b"okb1 payload key|aes256gcm-sha512", 130)]:
    prk = extract(salt, ikm)
    okm = expand(prk, info, length)
    assert okm == HKDF(hashes.SHA512(), length, salt, info).derive(ikm)
    kats["hkdf"].append(dict(source="pyca/cryptography", hash="sha512", ikm=ikm.hex(),
        salt=salt.hex(), info=info.hex(), prk=prk.hex(), okm=okm.hex()))

for pw, salt, m, t, p in [(b"password", b"somesalt" * 2, 256, 2, 1),
                          ("café".encode(), bytes(range(16)), 1024, 3, 4),
                          (b"\x01" * 32, b"\x02" * 16, 65536, 3, 4)]:
    out = hash_secret_raw(pw, salt, t, m, p, 32, Type.ID)
    kats["argon2id"].append(dict(source="argon2 reference C (argon2-cffi)", password=pw.hex(),
        salt=salt.hex(), memoryKiB=m, iterations=t, parallelism=p, length=32, output=out.hex()))

json.dump({"format": "okb1-primitive-kats", "version": 1, **kats},
          open("../vectors/primitives.json", "w"), indent=2)
print({k: len(v) for k, v in kats.items()})
