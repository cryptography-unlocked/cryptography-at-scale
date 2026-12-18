"""Policy as code: a group cryptography standard and its exceptions.

The standard sorts algorithms into three lists:
  approved      use freely
  transitional  allowed until a deadline (quantum-vulnerable public-key
                algorithms until the post-quantum migration date)
  prohibited    must not be used; needs an approved, unexpired exception
An exception names the asset, the reason, an owner and an expiry date.
"""

import datetime

STANDARD = {
    "id": "NS-CRY-001",
    "version": "1.0",
    "approved": [
        "AES-256-GCM",
        "AES-128-GCM",
        "ChaCha20-Poly1305",
        "SHA-256",
        "SHA-384",
        "SHA-3",
        "HMAC-SHA256",
        "Argon2id",
        "ML-KEM-768",
        "ML-KEM-1024",
        "ML-DSA-65",
        "ML-DSA-87",
        "X25519MLKEM768",
        "mlkem768x25519-sha256",
        "TLSv1.3",
    ],
    "transitional": [
        "RSA-2048",
        "RSA-3072",
        "RSA-4096",
        "ECDSA-P256",
        "ECDH-P256",
        "X25519",
        "Ed25519",
        "TLSv1.2",
        "RS256",
    ],
    "prohibited": [
        "MD5",
        "SHA-1",
        "3DES",
        "RSA-1024",
        "AES-CBC",
        "TLSv1.0",
        "TLSv1.1",
        "ssh-rsa",
    ],
    "transition_deadline": "2030-12-31",
    "max_tls_certificate_days": 200,
}


def classify(algorithm, standard=STANDARD):
    if algorithm in standard["prohibited"]:
        return "prohibited"
    if algorithm in standard["approved"]:
        return "approved"
    if algorithm in standard["transitional"]:
        return "transitional"
    return "unknown"


class ExceptionRegister:
    def __init__(self, today=None):
        self.today = today or datetime.date.today()
        self.items = []

    def add(self, exc_id, asset, algorithm, reason, owner, expires):
        self.items.append(
            {
                "id": exc_id,
                "asset": asset,
                "algorithm": algorithm,
                "reason": reason,
                "owner": owner,
                "expires": expires,
            }
        )

    def find(self, asset, algorithm):
        """Return (exception, status) for an asset, status being
        'active', 'expired' or None when there is no exception."""
        for e in self.items:
            if e["asset"] == asset and e["algorithm"] == algorithm:
                expires = datetime.date.fromisoformat(e["expires"])
                return e, (
                    "active" if expires >= self.today else "expired"
                )
        return None, None


def evaluate(asset, algorithm, register, standard=STANDARD):
    """Return (verdict, detail). Verdicts: PASS, PLAN, EXCEPTION, FAIL,
    REVIEW."""
    cls = classify(algorithm, standard)
    if cls == "approved":
        return "PASS", "approved"
    if cls == "transitional":
        return "PLAN", f"migrate by {standard['transition_deadline']}"
    if cls == "prohibited":
        exc, status = register.find(asset, algorithm)
        if status == "active":
            return "EXCEPTION", f"{exc['id']} until {exc['expires']}"
        if status == "expired":
            return "FAIL", f"{exc['id']} expired {exc['expires']}"
        return "FAIL", "prohibited, no exception"
    return "REVIEW", "not in the standard"
