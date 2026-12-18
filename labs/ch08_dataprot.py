"""Chapter 8 lab: field-level encryption, tokenisation, format-preserving
encryption and crypto-shredding on a small customer database.

Part A  a backup of a disk-encrypted database is plain to anyone who
        can read the database; field-level encryption is not.
Part B  tokenise card numbers in a separate vault; keep the last four.
Part C  FF1 format-preserving encryption keeps 16 digits as 16 digits.
Part D  crypto-shred one customer by destroying their data key.
"""

import os
import secrets
import sqlite3
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from northstar import ff1
from northstar.kms import KMS

kms = KMS()
kms.create_key("retail-customers", {"svc-crm": {"generate", "decrypt"}})
db = sqlite3.connect(":memory:")
db.execute(
    "CREATE TABLE customers (id TEXT, name TEXT, email BLOB,"
    " card_token TEXT)"
)
dek_store = {}  # customer id -> wrapped data key (kept apart from db)

# ---------- Part A -----------------------------------------------------
CUSTOMERS = [
    ("R-01", "Sara Al-Busaidi", "sara@example.om", "4111111111111111"),
    ("R-02", "Tom Becker", "tom@example.de", "5500005555555559"),
]
vault = {}  # token -> card number (the tokenisation vault)


def tokenise(pan):
    """A random token with the same length and the same last four."""
    token = (
        "".join(secrets.choice("0123456789") for _ in range(len(pan) - 4))
        + pan[-4:]
    )
    vault[token] = pan
    return token


for cid, name, email, pan in CUSTOMERS:
    dek, wrapped = kms.generate_data_key(
        "svc-crm", "retail-customers", cid.encode()
    )
    nonce = os.urandom(12)
    enc_email = nonce + AESGCM(dek).encrypt(
        nonce, email.encode(), cid.encode()
    )
    dek_store[cid] = wrapped
    db.execute(
        "INSERT INTO customers VALUES (?,?,?,?)",
        (cid, name, enc_email, tokenise(pan)),
    )

row = db.execute("SELECT * FROM customers WHERE id='R-01'").fetchone()
print("Part A: what a stolen database backup shows for R-01")
print("  name :", row[1], "(not encrypted -- a deliberate choice)")
print("  email:", row[2][:16].hex(), "... (AES-256-GCM)")
print("  card :", row[3], "(token)")


def read_email(cid):
    blob = db.execute(
        "SELECT email FROM customers WHERE id=?", (cid,)
    ).fetchone()[0]
    dek = kms.decrypt(
        "svc-crm", "retail-customers", dek_store[cid], cid.encode()
    )
    return AESGCM(dek).decrypt(blob[:12], blob[12:], cid.encode())


print(
    "  the CRM service, with KMS rights, reads:",
    read_email("R-01").decode(),
)

# ---------- Part B -----------------------------------------------------
token = row[3]
print("Part B: token", token, "-> vault returns", vault[token])
print(
    "  last four kept for receipts and customer service:",
    token[-4:] == vault[token][-4:],
)

# ---------- Part C -----------------------------------------------------
fpe_key = AESGCM.generate_key(bit_length=128)
tweak = b"retail-test-data"
pan = "4111111111111111"
fpe = ff1.encrypt(fpe_key, tweak, pan)
print(
    "Part C: FF1", pan, "->", fpe, "->", ff1.decrypt(fpe_key, tweak, fpe)
)
print(
    "  same input, same output (deterministic):",
    ff1.encrypt(fpe_key, tweak, pan) == fpe,
)

# ---------- Part D -----------------------------------------------------
del dek_store["R-02"]  # erase request: destroy only the data key
try:
    read_email("R-02")
except KeyError:
    print("Part D: R-02's data key destroyed; the email ciphertext in")
    print(
        "  every backup is now unreadable. R-01 still reads:",
        read_email("R-01").decode(),
    )
# crypto-shredding works only if EVERY copy of the wrapped key is gone
# (including backups of dek_store); a guessed key simply fails:
try:
    blob = db.execute(
        "SELECT email FROM customers WHERE id='R-02'"
    ).fetchone()[0]
    AESGCM(AESGCM.generate_key(bit_length=256)).decrypt(
        blob[:12], blob[12:], b"R-02"
    )
except InvalidTag:
    print("  decrypting with a guessed key: InvalidTag")
