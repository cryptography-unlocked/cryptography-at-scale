"""Chapter 11 lab: crypto-agility by design.

A legacy service hard-codes RSA-OAEP key transport and AES-CBC with
HMAC in every call site. The agile version routes all encryption
through one small layer: algorithms are chosen by a policy (one
configuration value), every message carries authenticated algorithm
identifiers, and decryption accepts only what the policy still allows.

Part A  switch new messages to hybrid X25519 + ML-KEM-768 with
        AES-256-GCM by changing configuration only.
Part B  old messages still decrypt during the transition.
Part C  an attacker edits the authenticated header: rejected.
Part D  retire the legacy algorithms; old messages must be re-encrypted.
"""

import json
import os
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, hmac, padding
from cryptography.hazmat.primitives.asymmetric import mlkem, rsa, x25519
from cryptography.hazmat.primitives.asymmetric import padding as apad
from cryptography.hazmat.primitives.ciphers import (
    Cipher,
    algorithms,
    modes,
)
from cryptography.hazmat.primitives.ciphers.aead import (
    AESGCM,
    ChaCha20Poly1305,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

POLICY = {  # the ONLY place algorithms are chosen
    "encrypt": {"kem": "rsa-oaep-2048", "aead": "aes-256-cbc-hmac"},
    "decrypt_allowed": {"rsa-oaep-2048", "aes-256-cbc-hmac"},
}


class Recipient:
    """One recipient holding a key pair for every supported KEM."""

    def __init__(self):
        self.rsa = rsa.generate_private_key(
            public_exponent=65537, key_size=2048
        )
        self.x = x25519.X25519PrivateKey.generate()
        self.ml = mlkem.MLKEM768PrivateKey.generate()


OAEP = apad.OAEP(
    mgf=apad.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None
)


def _kdf(secret, info):
    return HKDF(hashes.SHA256(), 32, None, info).derive(secret)


# ---- KEMs: return (key for the AEAD, bytes to send) ------------------
def kem_encap(name, r):
    if name == "rsa-oaep-2048":
        key = os.urandom(32)
        return key, r.rsa.public_key().encrypt(key, OAEP)
    if name == "x25519-mlkem768":
        eph = x25519.X25519PrivateKey.generate()
        ss_x = eph.exchange(r.x.public_key())
        ss_ml, ct = r.ml.public_key().encapsulate()
        eph_pub = eph.public_key().public_bytes_raw()
        return _kdf(ss_ml + ss_x, b"ns-hybrid"), eph_pub + ct
    raise ValueError(f"unknown KEM {name}")


def kem_decap(name, r, blob):
    if name == "rsa-oaep-2048":
        return r.rsa.decrypt(blob, OAEP)
    if name == "x25519-mlkem768":
        eph = x25519.X25519PublicKey.from_public_bytes(blob[:32])
        ss_x = r.x.exchange(eph)
        ss_ml = r.ml.decapsulate(blob[32:])
        return _kdf(ss_ml + ss_x, b"ns-hybrid")
    raise ValueError(f"unknown KEM {name}")


# ---- AEADs (legacy CBC+HMAC kept only to read old data) --------------
def seal(name, key, data, aad):
    nonce = os.urandom(12)
    if name == "aes-256-gcm":
        return nonce + AESGCM(key).encrypt(nonce, data, aad)
    if name == "chacha20-poly1305":
        return nonce + ChaCha20Poly1305(key).encrypt(nonce, data, aad)
    if name == "aes-256-cbc-hmac":
        enc_k, mac_k = _kdf(key, b"enc"), _kdf(key, b"mac")
        iv = os.urandom(16)
        p = padding.PKCS7(128).padder()
        e = Cipher(algorithms.AES(enc_k), modes.CBC(iv)).encryptor()
        ct = e.update(p.update(data) + p.finalize()) + e.finalize()
        h = hmac.HMAC(mac_k, hashes.SHA256())
        h.update(aad + iv + ct)
        return iv + ct + h.finalize()
    raise ValueError(f"unknown AEAD {name}")


def unseal(name, key, blob, aad):
    if name == "aes-256-gcm":
        return AESGCM(key).decrypt(blob[:12], blob[12:], aad)
    if name == "chacha20-poly1305":
        return ChaCha20Poly1305(key).decrypt(blob[:12], blob[12:], aad)
    if name == "aes-256-cbc-hmac":
        enc_k, mac_k = _kdf(key, b"enc"), _kdf(key, b"mac")
        iv, ct, tag = blob[:16], blob[16:-32], blob[-32:]
        h = hmac.HMAC(mac_k, hashes.SHA256())
        h.update(aad + iv + ct)
        h.verify(tag)  # MAC before decrypting (encrypt-then-MAC)
        d = Cipher(algorithms.AES(enc_k), modes.CBC(iv)).decryptor()
        u = padding.PKCS7(128).unpadder()
        return u.update(d.update(ct) + d.finalize()) + u.finalize()
    raise ValueError(f"unknown AEAD {name}")


# ---- the agile envelope ----------------------------------------------
def _frame(*parts):
    """Length-prefix each part so the boundaries are authenticated too."""
    return b"".join(len(p).to_bytes(4, "big") + p for p in parts)


def encrypt(r, data):
    algs = POLICY["encrypt"]
    header = json.dumps({"v": 1, **algs}, sort_keys=True).encode()
    key, kem_blob = kem_encap(algs["kem"], r)
    aad = _frame(header, kem_blob)  # algorithm labels are authenticated
    body = seal(algs["aead"], key, data, aad)
    parts = [header, kem_blob, body]
    return b"".join(len(p).to_bytes(4, "big") + p for p in parts)


def decrypt(r, msg):
    parts, i = [], 0
    while i < len(msg):
        n = int.from_bytes(msg[i : i + 4], "big")
        parts.append(msg[i + 4 : i + 4 + n])
        i += 4 + n
    header, kem_blob, body = parts
    algs = json.loads(header)
    for name in (algs["kem"], algs["aead"]):
        if name not in POLICY["decrypt_allowed"]:
            raise PermissionError(f"{name} is no longer allowed")
    key = kem_decap(algs["kem"], r, kem_blob)
    return unseal(algs["aead"], key, body, _frame(header, kem_blob))


bob = Recipient()
old_msgs = [encrypt(bob, f"invoice {n}".encode()) for n in range(3)]
print("Legacy policy:", POLICY["encrypt"])

# ---------- Part A: change configuration, not code ---------------------
POLICY["encrypt"] = {"kem": "x25519-mlkem768", "aead": "aes-256-gcm"}
POLICY["decrypt_allowed"] |= {"x25519-mlkem768", "aes-256-gcm"}
new_msg = encrypt(bob, b"invoice 3")
print("Part A: new policy:", POLICY["encrypt"])
print("  new message decrypts:", decrypt(bob, new_msg).decode())

# ---------- Part B: old data during the transition ---------------------
print(
    "Part B: old messages decrypt:",
    [decrypt(bob, m).decode() for m in old_msgs],
)

# ---------- Part C: tampering with the algorithm labels ---------------
# An attacker edits the header (here: claims format version 0, which a
# careless parser might treat as "legacy rules apply"). The header is
# authenticated as associated data, so any edit is detected.
n = int.from_bytes(new_msg[:4], "big")
fake = json.dumps({"v": 0, **POLICY["encrypt"]}, sort_keys=True).encode()
relabelled = len(fake).to_bytes(4, "big") + fake + new_msg[4 + n :]
try:
    decrypt(bob, relabelled)
except InvalidTag:
    print("Part C: edited algorithm header rejected (InvalidTag)")

# ---------- Part D: retire the legacy algorithms -----------------------
POLICY["decrypt_allowed"] -= {"rsa-oaep-2048", "aes-256-cbc-hmac"}
try:
    decrypt(bob, old_msgs[0])
except PermissionError as e:
    print("Part D: legacy message refused:", e)
print("  so: re-encrypt old data first, then delete the legacy code")
