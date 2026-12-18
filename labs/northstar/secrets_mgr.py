"""A secrets manager with dynamic credentials and workload identity.

Two ideas from production systems (HashiCorp Vault / OpenBao, SPIFFE):
* dynamic credentials: each request gets a fresh, short-lived
  username and password with a lease that expires or can be revoked;
* workload identity: a service proves who it is with a short-lived
  signed token naming its SPIFFE ID, audience and scope, instead of a
  long-lived shared secret.

TOY -- in-memory only, and the "database" is a dictionary of valid
logins. Time is injected so the labs can fast-forward the clock.
"""

import base64
import json
import secrets
import time
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class FakeDatabase:
    """Stands in for a database server's user table."""

    def __init__(self):
        self.users = {}

    def login(self, user, password):
        return self.users.get(user) == password


class SecretsManager:
    def __init__(self, db, clock=time.time):
        self.db = db
        self.clock = clock
        self.leases = {}  # lease_id -> (user, expires)

    def dynamic_db_credentials(self, role, ttl=3600):
        user = f"{role}-{secrets.token_hex(3)}"
        password = secrets.token_urlsafe(18)
        self.db.users[user] = password
        lease_id = secrets.token_hex(4)
        self.leases[lease_id] = (user, self.clock() + ttl)
        return {"lease": lease_id, "user": user, "password": password}

    def revoke(self, lease_id):
        user, _ = self.leases.pop(lease_id)
        self.db.users.pop(user, None)

    def expire_leases(self):
        """Run periodically: delete credentials whose lease has ended."""
        now = self.clock()
        for lease_id, (user, expires) in list(self.leases.items()):
            if expires <= now:
                self.revoke(lease_id)


class IdentityIssuer:
    """Issues and verifies short-lived workload identity tokens
    (a simplified JWT signed with Ed25519, 'alg': 'EdDSA')."""

    def __init__(self, trust_domain="northstar.example", clock=time.time):
        self.trust_domain = trust_domain
        self.clock = clock
        self._key = ed25519.Ed25519PrivateKey.generate()
        self.public_key = self._key.public_key()

    def issue(self, workload, audience, scope, ttl=300):
        header = {"alg": "EdDSA", "typ": "JWT"}
        now = int(self.clock())
        claims = {
            "iss": f"spiffe://{self.trust_domain}",
            "sub": f"spiffe://{self.trust_domain}/{workload}",
            "aud": audience,
            "scope": scope,
            "iat": now,
            "exp": now + ttl,
            "jti": secrets.token_hex(6),
        }
        signing_input = (
            _b64(json.dumps(header).encode())
            + "."
            + _b64(json.dumps(claims).encode())
        )
        sig = self._key.sign(signing_input.encode())
        return signing_input + "." + _b64(sig)

    def verify(self, token, audience, needed_scope):
        """Return the claims, or raise ValueError saying why not."""
        try:
            head, body, sig = token.split(".")
            self.public_key.verify(_unb64(sig), f"{head}.{body}".encode())
        except (ValueError, InvalidSignature):
            raise ValueError("bad signature")
        claims = json.loads(_unb64(body))
        if claims.get("iss") != f"spiffe://{self.trust_domain}":
            raise ValueError("unknown issuer")
        if claims["exp"] <= self.clock():
            raise ValueError("token expired")
        if claims["aud"] != audience:
            raise ValueError("wrong audience")
        if needed_scope not in claims["scope"]:
            raise ValueError(f"no {needed_scope} scope")
        return claims
