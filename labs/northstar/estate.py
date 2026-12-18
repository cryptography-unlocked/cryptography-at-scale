"""The sample "Northstar estate" used by the discovery labs.

Northstar Group is a fictional conglomerate with three business units:
  bank-eu         a European retail bank
  retail          an online and in-store retail business
  logistics-gulf  a logistics arm headquartered in Muscat, operating in
                  Oman, the UAE and Saudi Arabia

build_estate() writes source files, configuration, certificates and a
description of live TLS/SSH endpoints into a folder, so the Chapter 3
scanner has something realistic to find. Every weakness is deliberate.
"""

import datetime
import json
import pathlib
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

SOURCES = {
    "bank-eu/payments-gateway/legacy_link.py": """\
# Link to a card-scheme partner, written in 2014
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import algorithms, modes

PARTNER_KEY_BITS = 1024
key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
cipher = algorithms.TripleDES  # agreed with the partner in 2014
mode = modes.CBC
""",
    "bank-eu/payments-gateway/tokens.py": """\
import hashlib
def card_fingerprint(pan):
    return hashlib.sha1(pan.encode()).hexdigest()
""",
    "bank-eu/online-banking/session.py": """\
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import ec
SESSION_KEY = AESGCM.generate_key(bit_length=256)
signer = ec.generate_private_key(ec.SECP256R1())
""",
    "retail/web-shop/checkout.py": """\
from cryptography.hazmat.primitives.asymmetric import rsa, padding
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OAEP = padding.OAEP
""",
    "retail/loyalty/passwords.py": """\
import hashlib
def store(password, salt):
    return hashlib.md5(salt + password.encode()).hexdigest()
""",
    "logistics-gulf/fleet-tracker/telemetry.py": """\
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
device_key = ed25519.Ed25519PrivateKey.generate()
""",
    "logistics-gulf/customs-portal/api.py": """\
import jwt  # PyJWT
def sign(claims, private_key):
    return jwt.encode(claims, private_key, algorithm="RS256")
""",
}

CONFIGS = {
    "bank-eu/online-banking/nginx.conf": """\
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256;
ssl_ecdh_curve X25519MLKEM768:X25519;
""",
    "retail/web-shop/haproxy.cfg": """\
ssl-default-bind-options ssl-min-ver TLSv1.0
ssl-default-bind-ciphers ECDHE-RSA-AES128-SHA:AES128-SHA:DES-CBC3-SHA
""",
    "logistics-gulf/customs-portal/sshd_config": """\
KexAlgorithms mlkem768x25519-sha256,curve25519-sha256
HostKeyAlgorithms ssh-ed25519,ssh-rsa
""",
}

# What a network scan of the estate would report (simulated)
ENDPOINTS = [
    {
        "host": "online.bank-eu.example",
        "unit": "bank-eu",
        "port": 443,
        "protocol": "TLSv1.3",
        "kex": "X25519MLKEM768",
        "cipher": "TLS_AES_256_GCM_SHA384",
        "cert": "online",
        "days": 47,
    },
    {
        "host": "partner.bank-eu.example",
        "unit": "bank-eu",
        "port": 443,
        "protocol": "TLSv1.2",
        "kex": "ECDHE-P256",
        "cipher": "ECDHE-RSA-AES128-GCM-SHA256",
        "cert": "partner",
        "days": 730,
    },
    {
        "host": "shop.retail.example",
        "unit": "retail",
        "port": 443,
        "protocol": "TLSv1.0",
        "kex": "ECDHE-P256",
        "cipher": "ECDHE-RSA-AES128-SHA",
        "cert": "shop",
        "days": 365,
    },
    {
        "host": "track.logistics-gulf.example",
        "unit": "logistics-gulf",
        "port": 443,
        "protocol": "TLSv1.3",
        "kex": "X25519",
        "cipher": "TLS_CHACHA20_POLY1305_SHA256",
        "cert": "track",
        "days": 90,
    },
    {
        "host": "sftp.logistics-gulf.example",
        "unit": "logistics-gulf",
        "port": 22,
        "protocol": "SSH-2.0",
        "kex": "mlkem768x25519-sha256",
        "cipher": "chacha20-poly1305@openssh.com",
        "cert": None,
        "days": None,
    },
]

CERT_KEYS = {
    "online": ("ec", 256),
    "partner": ("rsa", 1024),
    "shop": ("rsa", 2048),
    "track": ("ec", 256),
}

# Data shelf life (years the data must stay confidential) per unit
SHELF_LIFE = {"bank-eu": 10, "retail": 3, "logistics-gulf": 7}


def _cert(name, kind, bits, days, now):
    key = (
        ec.generate_private_key(ec.SECP256R1())
        if kind == "ec"
        else rsa.generate_private_key(
            public_exponent=65537, key_size=bits
        )
    )
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=days))
        .sign(key, hashes.SHA256())
    )


def build_estate(root="estate"):
    root = pathlib.Path(root)
    for rel, text in {**SOURCES, **CONFIGS}.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    now = datetime.datetime.now(datetime.timezone.utc)
    (root / "certs").mkdir(exist_ok=True)
    for ep in ENDPOINTS:
        if ep["cert"]:
            kind, bits = CERT_KEYS[ep["cert"]]
            cert = _cert(ep["host"], kind, bits, ep["days"], now)
            (root / "certs" / f"{ep['cert']}.pem").write_bytes(
                cert.public_bytes(serialization.Encoding.PEM)
            )
    (root / "endpoints.json").write_text(
        json.dumps(ENDPOINTS, indent=1), encoding="utf-8"
    )
    (root / "shelf_life.json").write_text(
        json.dumps(SHELF_LIFE), encoding="utf-8"
    )
    return root
