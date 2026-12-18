"""Chapter 4 lab: envelope encryption with a KMS, key policies, rotation
and a tamper-evident audit log.

Part A  encrypt customer records with data keys wrapped by a KEK.
Part B  the key policy stops a principal that has no decrypt right.
Part C  rotate the KEK; old data still decrypts; re-wrap data keys.
Part D  an insider edits the audit log; the hash chain exposes it.
"""

import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from northstar.kms import KMS, AccessDenied

kms = KMS()
kms.create_key(
    "bank-eu-customers",
    {
        "svc-onboarding": {"generate", "decrypt"},
        "svc-statements": {"decrypt"},
        "svc-analytics": set(),  # may not touch this key
        "kms-admin": {"rotate", "rewrap", "disable"},
    },
)

# ---------- Part A: envelope encryption --------------------------------
records = {
    "C-1001": b"Amal Al-Harthy, IBAN DE00 0000 0000 0000 0000 01",
    "C-1002": b"Jonas Weber, IBAN DE00 0000 0000 0000 0000 02",
}
store = {}
for cid, plaintext in records.items():
    context = cid.encode()  # binds the wrapped key to this customer
    dek, wrapped = kms.generate_data_key(
        "svc-onboarding", "bank-eu-customers", context
    )
    nonce = os.urandom(12)
    store[cid] = {
        "wrapped_dek": wrapped,
        "nonce": nonce,
        "ciphertext": AESGCM(dek).encrypt(nonce, plaintext, context),
    }
    del dek  # drop our reference; keep plaintext DEKs briefly
print(
    "Part A: stored",
    len(store),
    "records;",
    "wrapped data key is",
    len(store["C-1001"]["wrapped_dek"]),
    "bytes",
)


def read(principal, cid):
    row = store[cid]
    dek = kms.decrypt(
        principal, "bank-eu-customers", row["wrapped_dek"], cid.encode()
    )
    return AESGCM(dek).decrypt(
        row["nonce"], row["ciphertext"], cid.encode()
    )


print(
    "  statements service reads C-1001:",
    read("svc-statements", "C-1001").decode()[:20],
    "...",
)

# ---------- Part B: the key policy ------------------------------------
try:
    read("svc-analytics", "C-1002")
except AccessDenied as e:
    print("Part B: refused --", e)

# ---------- Part C: rotation ------------------------------------------
version = kms.rotate("bank-eu-customers", "kms-admin")
ok = read("svc-statements", "C-1001") == records["C-1001"]
print(
    f"Part C: KEK rotated to version {version}; "
    f"old record still decrypts: {ok}"
)
for cid, row in store.items():
    row["wrapped_dek"] = kms.rewrap(
        "kms-admin", "bank-eu-customers", row["wrapped_dek"], cid.encode()
    )
print(
    "  data keys re-wrapped under version",
    int.from_bytes(store["C-1001"]["wrapped_dek"][:2], "big"),
    "(bulk data untouched)",
)

# ---------- Part D: the audit log --------------------------------------
print(
    f"Part D: audit log has {len(kms.audit)} records; "
    f"first tampered record: {kms.verify_audit()}"
)
denied = [r for r in kms.audit if not r["allowed"]]
print(
    "  denied requests:", [(r["principal"], r["action"]) for r in denied]
)
denied[0]["principal"] = "svc-statements"  # an insider hides the trail
print(
    "  after editing one record, first tampered record:",
    kms.verify_audit(),
)
