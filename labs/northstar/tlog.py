"""An append-only transparency log built on a Merkle tree.

Uses the RFC 6962 / RFC 9162 hashing rules (Certificate Transparency):
leaf hash = SHA-256(0x00 || data), node hash = SHA-256(0x01 || L || R).
The log signs its tree head with Ed25519 so clients can check that
everyone sees the same log.

TOY -- one process, no persistence, no gossip between monitors.
"""

import hashlib
import json
from cryptography.hazmat.primitives.asymmetric import ed25519


def leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _split(n):
    """Largest power of two strictly smaller than n (n > 1)."""
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def merkle_root(leaves):
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return leaves[0]
    k = _split(len(leaves))
    return node_hash(merkle_root(leaves[:k]), merkle_root(leaves[k:]))


def inclusion_proof(index, leaves):
    """Audit path for leaf `index` (RFC 9162 section 2.1.3)."""
    if len(leaves) <= 1:
        return []
    k = _split(len(leaves))
    if index < k:
        return inclusion_proof(index, leaves[:k]) + [
            merkle_root(leaves[k:])
        ]
    return inclusion_proof(index - k, leaves[k:]) + [
        merkle_root(leaves[:k])
    ]


def verify_inclusion(leaf, index, size, proof, root):
    """Recompute the root from a leaf hash and its audit path."""
    if not 0 <= index < size:
        return False
    fn, sn, r = index, size - 1, leaf
    for p in proof:
        if sn == 0:
            return False
        if fn % 2 == 1 or fn == sn:
            r = node_hash(p, r)
            while fn % 2 == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


class TransparencyLog:
    def __init__(self, name="northstar-log"):
        self.name = name
        self.entries = []  # raw entry bytes
        self._leaves = []
        self._key = ed25519.Ed25519PrivateKey.generate()
        self.public_key = self._key.public_key()

    def append(self, entry: dict) -> int:
        data = json.dumps(entry, sort_keys=True).encode()
        self.entries.append(data)
        self._leaves.append(leaf_hash(data))
        return len(self.entries) - 1

    def signed_tree_head(self):
        root = merkle_root(self._leaves)
        body = f"{self.name}|{len(self._leaves)}|{root.hex()}".encode()
        return {
            "size": len(self._leaves),
            "root": root.hex(),
            "signature": self._key.sign(body).hex(),
        }

    def verify_sth(self, sth):
        body = f"{self.name}|{sth['size']}|{sth['root']}".encode()
        self.public_key.verify(bytes.fromhex(sth["signature"]), body)
        return True

    def prove(self, index):
        return [p.hex() for p in inclusion_proof(index, self._leaves)]

    def entry(self, index):
        return json.loads(self.entries[index])

    def search(self, **match):
        """Return (index, entry) for entries whose fields match."""
        found = []
        for i, raw in enumerate(self.entries):
            e = json.loads(raw)
            if all(e.get(k) == v for k, v in match.items()):
                found.append((i, e))
        return found


def check_inclusion(entry: dict, index, sth, proof_hex):
    data = json.dumps(entry, sort_keys=True).encode()
    return verify_inclusion(
        leaf_hash(data),
        index,
        sth["size"],
        [bytes.fromhex(p) for p in proof_hex],
        bytes.fromhex(sth["root"]),
    )
