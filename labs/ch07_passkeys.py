"""Chapter 7 lab: how a passkey sign-in works, and why phishing fails.

A simplified WebAuthn flow with ES256 (ECDSA P-256 with SHA-256), the
default passkey algorithm. The browser puts the real origin into
clientDataJSON; the authenticator signs authenticatorData (which starts
with the SHA-256 of the relying-party ID) together with a hash of
clientDataJSON; the server checks all of it.

TOY -- no attestation, no CBOR encoding, one user. Use a maintained
WebAuthn server library in production.
"""

import hashlib
import json
import os
import struct
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

RP_ID, ORIGIN = "bank-eu.example", "https://online.bank-eu.example"


class Authenticator:
    """A phone or security key: one key pair per relying party."""

    def __init__(self):
        self.creds = {}  # rp_id -> (credential id, private key, count)

    def make_credential(self, rp_id):
        key = ec.generate_private_key(ec.SECP256R1())
        cred_id = os.urandom(16)
        self.creds[rp_id] = [cred_id, key, 0]
        return cred_id, key.public_key()

    def get_assertion(self, rp_id, client_data_hash):
        if rp_id not in self.creds:
            raise LookupError(f"no passkey for {rp_id}")
        entry = self.creds[rp_id]
        entry[2] += 1
        flags = 0x05  # user present (UP) + user verified (UV)
        auth_data = (
            hashlib.sha256(rp_id.encode()).digest()
            + bytes([flags])
            + struct.pack(">I", entry[2])
        )
        sig = entry[1].sign(
            auth_data + client_data_hash, ec.ECDSA(hashes.SHA256())
        )
        return entry[0], auth_data, sig


def browser_sign_in(authenticator, page_origin, challenge):
    """The browser: the RP ID must be the page's own domain or a parent
    of it, and it writes the real origin into clientDataJSON."""
    host = page_origin.split("://")[1]
    rp_id = RP_ID if host == RP_ID or host.endswith("." + RP_ID) else host
    client_data = json.dumps(
        {
            "type": "webauthn.get",
            "challenge": challenge.hex(),
            "origin": page_origin,
        }
    ).encode()
    cred_id, auth_data, sig = authenticator.get_assertion(
        rp_id, hashlib.sha256(client_data).digest()
    )
    return client_data, auth_data, sig


class Server:
    def __init__(self):
        self.public_key, self.counter = None, 0
        self.challenge = None

    def register(self, public_key):
        self.public_key = public_key

    def new_challenge(self):
        self.challenge = os.urandom(32)
        return self.challenge

    def verify(self, client_data, auth_data, sig):
        cd = json.loads(client_data)
        if cd["type"] != "webauthn.get":
            return "wrong type"
        expected, self.challenge = self.challenge, None  # one use only
        if expected is None or bytes.fromhex(cd["challenge"]) != expected:
            return "stale or unknown challenge"
        if cd["origin"] != ORIGIN:
            return f"wrong origin {cd['origin']}"
        if auth_data[:32] != hashlib.sha256(RP_ID.encode()).digest():
            return "wrong RP ID hash"
        if auth_data[32] & 0x05 != 0x05:
            return "user not present and verified"
        try:
            self.public_key.verify(
                sig,
                auth_data + hashlib.sha256(client_data).digest(),
                ec.ECDSA(hashes.SHA256()),
            )
        except InvalidSignature:
            return "bad signature"
        count = struct.unpack(">I", auth_data[33:37])[0]
        # many synced passkeys always report 0: then skip the check
        if (count or self.counter) and count <= self.counter:
            return "signature counter went backwards (cloned key?)"
        self.counter = count
        return "OK"


phone, bank = Authenticator(), Server()
_, pub = phone.make_credential(RP_ID)
bank.register(pub)
print("Registered a passkey for", RP_ID)

# 1. a normal sign-in on the real site
resp = browser_sign_in(phone, ORIGIN, bank.new_challenge())
print("1. Real site sign-in:", bank.verify(*resp))

# 2. the user is lured to a look-alike site
try:
    browser_sign_in(
        phone, "https://bank-eu-secure.example", bank.new_challenge()
    )
except LookupError as e:
    print("2. Look-alike site: the authenticator refuses")
    print("  ", e)

# 3. an attacker's proxy relays the bank's challenge to a buggy or
#    malicious client that skips the RP ID check; the origin written
#    into what gets signed is still the attacker's, so the server's
#    origin check is an independent second defence
challenge = bank.new_challenge()
client_data = json.dumps(
    {
        "type": "webauthn.get",
        "challenge": challenge.hex(),
        "origin": "https://bank-eu-secure.example",
    }
).encode()
_, auth_data, sig = phone.get_assertion(
    RP_ID, hashlib.sha256(client_data).digest()
)
print(
    "3. Relayed through a proxy:",
    bank.verify(client_data, auth_data, sig),
)

# 4. replaying a captured response fails: challenges are single-use
resp = browser_sign_in(phone, ORIGIN, bank.new_challenge())
print(
    "4. First use:", bank.verify(*resp), "| replay:", bank.verify(*resp)
)
