"""Chapter 3 lab: discover the cryptography in the Northstar estate from
four sources (source code, configuration, certificates, a network scan
and the KMS), merge it into one CycloneDX CBOM and rank the findings.

Writes estate/ (the sample estate) and estate_cbom.json.
"""

import json
import pathlib
import re
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from northstar.cbom import add_asset, check_cbom, new_cbom, prop
from northstar.estate import build_estate
from northstar.kms import KMS
from northstar.policy import classify

root = build_estate("estate")

# Regular expressions for source code and configuration files
RULES = [
    (r"key_size\s*=\s*1024|KEY_BITS\s*=\s*1024", "RSA-1024"),
    (r"key_size\s*=\s*2048", "RSA-2048"),
    (r"TripleDES|DES-CBC3", "3DES"),
    (r"hashlib\.sha1", "SHA-1"),
    (r"hashlib\.md5", "MD5"),
    (r"bit_length\s*=\s*256", "AES-256-GCM"),
    (r"SECP256R1", "ECDSA-P256"),
    (r"ed25519", "Ed25519"),
    (r"\bx25519\b", "X25519"),
    (r"ChaCha20Poly1305", "ChaCha20-Poly1305"),
    (r"RS256", "RS256"),
    (r"TLSv1\.0", "TLSv1.0"),
    (r"TLSv1\.3", "TLSv1.3"),
    (r"X25519MLKEM768", "X25519MLKEM768"),
    (r"mlkem768x25519-sha256", "mlkem768x25519-sha256"),
    (r"\bssh-rsa\b", "ssh-rsa"),
]
QUANTUM_VULNERABLE = {
    "RSA-1024",
    "RSA-2048",
    "ECDSA-P256",
    "X25519",
    "Ed25519",
    "RS256",
    "ssh-rsa",
    "ECDH-P256",
}
MIGRATION_YEARS, CRQC_YEARS = 4, 10  # planning assumptions (Mosca)
shelf = json.loads((root / "shelf_life.json").read_text())

bom = new_cbom("Northstar Group")


def record(alg, asset_type, location, unit, props=None):
    cls = classify(alg)
    qv = alg in QUANTUM_VULNERABLE
    mosca = shelf[unit] + MIGRATION_YEARS > CRQC_YEARS
    if cls == "prohibited":
        priority = 1
    elif qv and mosca:
        priority = 2
    elif qv or cls in ("transitional", "unknown"):
        priority = 3
    else:
        priority = 4
    add_asset(
        bom,
        alg,
        asset_type,
        location,
        unit,
        props,
        {
            "policy": cls,
            "quantum-vulnerable": qv,
            "mosca-at-risk": mosca,
            "priority": priority,
        },
    )


# 1. source code and configuration
for path in sorted(root.rglob("*")):
    if path.suffix in (".json", ".pem") or not path.is_file():
        continue
    unit = path.relative_to(root).parts[0]
    for n, line in enumerate(path.read_text().splitlines(), 1):
        for pattern, alg in RULES:
            if re.search(pattern, line):
                rel = f"{path.relative_to(root)}:{n}"
                record(
                    alg,
                    "algorithm",
                    rel,
                    unit,
                    {"executionEnvironment": "software"},
                )

# 2. certificates and 3. the network scan
endpoints = json.loads((root / "endpoints.json").read_text())
for ep in endpoints:
    where = f"{ep['host']}:{ep['port']}"
    record(
        ep["protocol"],
        "protocol",
        where,
        ep["unit"],
        {
            "type": "ssh" if ep["port"] == 22 else "tls",
            "version": ep["protocol"],
        },
    )
    record(
        ep["kex"].replace("ECDHE-P256", "ECDH-P256"),
        "algorithm",
        where,
        ep["unit"],
        {"primitive": "key-agree"},
    )
    if ep["cert"]:
        pem = (root / "certs" / f"{ep['cert']}.pem").read_bytes()
        cert = x509.load_pem_x509_certificate(pem)
        key = cert.public_key()
        alg = (
            f"RSA-{key.key_size}"
            if isinstance(key, rsa.RSAPublicKey)
            else (
                "ECDSA-P256"
                if isinstance(key, ec.EllipticCurvePublicKey)
                else type(key).__name__
            )
        )
        days = (cert.not_valid_after_utc - cert.not_valid_before_utc).days
        record(
            alg,
            "certificate",
            where,
            ep["unit"],
            {"subjectName": ep["host"], "validityDays": days},
        )

# 4. the KMS key inventory
kms = KMS()
for key_id, unit in (
    ("bank-eu-cards", "bank-eu"),
    ("logistics-gulf-manifests", "logistics-gulf"),
):
    kms.create_key(key_id, {"svc": {"encrypt"}})
    record(
        "AES-256-GCM",
        "related-crypto-material",
        f"kms:{key_id}",
        unit,
        {"type": "secret-key", "size": 256},
    )

problems = check_cbom(bom)
pathlib.Path("estate_cbom.json").write_text(json.dumps(bom, indent=1))
comps = bom["components"]
print(
    f"CBOM written: {len(comps)} cryptographic assets, "
    f"format check: {'passed' if not problems else problems}"
)

print("\nFindings by business unit and priority (1 = act now)")
units = sorted({prop(c, "business-unit") for c in comps})
print(
    f"{'unit':<16}" + "".join(f"{'P' + str(p):>6}" for p in range(1, 5))
)
for u in units:
    row = [
        sum(
            1
            for c in comps
            if prop(c, "business-unit") == u
            and prop(c, "priority") == str(p)
        )
        for p in range(1, 5)
    ]
    print(f"{u:<16}" + "".join(f"{n:>6}" for n in row))

print("\nPriority 1 and 2 findings")
for c in sorted(comps, key=lambda c: prop(c, "priority")):
    if prop(c, "priority") in ("1", "2"):
        loc = c["evidence"]["occurrences"][0]["location"]
        print(f"  P{prop(c, 'priority')} {c['name']:<12} {loc}")
long_certs = [
    c
    for c in comps
    if c["cryptoProperties"]["assetType"] == "certificate"
    and c["cryptoProperties"]["certificateProperties"]["validityDays"]
    > 200
]
print(f"\nCertificates valid for more than 200 days: {len(long_certs)}")
