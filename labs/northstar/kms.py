"""A key management service (KMS) emulator.

TOY -- keys live in memory. Real services keep key-encryption keys
inside HSMs and never return them.

Features: named keys with versions, envelope encryption (data keys),
rotation, key policies (who may do what), disabling keys and a
hash-chained audit log that detects tampering.
"""

import hashlib
import json
import os
import time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class AccessDenied(Exception):
    pass


class KMS:
    def __init__(self, clock=time.time):
        self._keys = {}  # key_id -> {"versions": [...], "policy": {...}}
        self.audit = []  # list of hash-chained records
        self.clock = clock

    # ------------------------------------------------------- audit log
    def _log(self, principal, action, key_id, allowed, detail=""):
        prev = self.audit[-1]["hash"] if self.audit else "0" * 64
        record = {
            "seq": len(self.audit),
            "time": round(self.clock(), 3),
            "principal": principal,
            "action": action,
            "key_id": key_id,
            "allowed": allowed,
            "detail": detail,
            "prev": prev,
        }
        body = json.dumps(record, sort_keys=True).encode()
        record["hash"] = hashlib.sha256(body).hexdigest()
        self.audit.append(record)

    def verify_audit(self):
        """Return the index of the first tampered record, or None."""
        prev = "0" * 64
        for i, rec in enumerate(self.audit):
            body = {k: v for k, v in rec.items() if k != "hash"}
            digest = hashlib.sha256(
                json.dumps(body, sort_keys=True).encode()
            ).hexdigest()
            if rec["prev"] != prev or digest != rec["hash"]:
                return i
            prev = rec["hash"]
        return None

    # --------------------------------------------------------- policy
    def _check(self, principal, action, key_id):
        key = self._keys.get(key_id)
        if key is None:
            self._log(principal, action, key_id, False, "no such key")
            raise AccessDenied(f"{key_id}: no such key")
        if not key["enabled"]:
            self._log(principal, action, key_id, False, "key disabled")
            raise AccessDenied(f"{key_id} is disabled")
        allowed = action in key["policy"].get(principal, set())
        self._log(principal, action, key_id, allowed)
        if not allowed:
            raise AccessDenied(f"{principal} may not {action}")
        return key

    # ----------------------------------------------------- management
    def create_key(self, key_id, policy, admin="kms-admin"):
        """policy: {principal: {"encrypt", "decrypt", "generate",
        "rotate"}}"""
        self._keys[key_id] = {
            "versions": [AESGCM.generate_key(bit_length=256)],
            "policy": {p: set(a) for p, a in policy.items()},
            "enabled": True,
            "created": self.clock(),
        }
        self._log(admin, "create", key_id, True)

    def rotate(self, key_id, principal="kms-admin"):
        key = self._check(principal, "rotate", key_id)
        key["versions"].append(AESGCM.generate_key(bit_length=256))
        return len(key["versions"])

    def disable(self, key_id, principal="kms-admin"):
        self._check(principal, "disable", key_id)
        self._keys[key_id]["enabled"] = False

    def describe(self, key_id):
        key = self._keys[key_id]
        return {
            "key_id": key_id,
            "versions": len(key["versions"]),
            "enabled": key["enabled"],
            "algorithm": "AES-256-GCM",
        }

    def list_keys(self):
        return [self.describe(k) for k in self._keys]

    # ----------------------------------------------- crypto operations
    def encrypt(self, principal, key_id, plaintext, context=b""):
        """Encrypt a small value (usually a data key) under the newest
        key version. The blob records the version for later."""
        key = self._check(principal, "encrypt", key_id)
        version = len(key["versions"])
        nonce = os.urandom(12)
        aad = key_id.encode() + b"|" + context
        ct = AESGCM(key["versions"][-1]).encrypt(nonce, plaintext, aad)
        return version.to_bytes(2, "big") + nonce + ct

    def decrypt(self, principal, key_id, blob, context=b""):
        key = self._check(principal, "decrypt", key_id)
        version = int.from_bytes(blob[:2], "big")
        nonce, ct = blob[2:14], blob[14:]
        aad = key_id.encode() + b"|" + context
        return AESGCM(key["versions"][version - 1]).decrypt(
            nonce, ct, aad
        )

    def generate_data_key(self, principal, key_id, context=b""):
        """Return (plaintext data key, wrapped data key)."""
        self._check(principal, "generate", key_id)
        dek = AESGCM.generate_key(bit_length=256)
        # wrapping is logged as part of 'generate'; call the inner
        # encryption directly so the audit log shows one action
        key = self._keys[key_id]
        version = len(key["versions"])
        nonce = os.urandom(12)
        aad = key_id.encode() + b"|" + context
        wrapped = AESGCM(key["versions"][-1]).encrypt(nonce, dek, aad)
        return dek, version.to_bytes(2, "big") + nonce + wrapped

    def rewrap(self, principal, key_id, blob, context=b""):
        """Re-encrypt a wrapped value under the newest key version,
        inside the KMS: the caller never sees the plaintext (like
        AWS KMS ReEncrypt). Needs the 'rewrap' permission."""
        key = self._check(principal, "rewrap", key_id)
        version = int.from_bytes(blob[:2], "big")
        aad = key_id.encode() + b"|" + context
        plain = AESGCM(key["versions"][version - 1]).decrypt(
            blob[2:14], blob[14:], aad
        )
        nonce = os.urandom(12)
        ct = AESGCM(key["versions"][-1]).encrypt(nonce, plain, aad)
        return len(key["versions"]).to_bytes(2, "big") + nonce + ct
