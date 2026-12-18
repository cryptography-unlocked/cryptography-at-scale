"""Chapter 2 lab: the group cryptography standard as code, with an
exception register whose entries expire.

Each business unit declares the algorithms its systems use. The check
runs the declarations against standard NS-CRY-001 and reports PASS,
PLAN (allowed until the transition deadline), EXCEPTION (prohibited
but covered by an unexpired exception) or FAIL.
"""

import datetime
import json
from northstar.policy import STANDARD, ExceptionRegister, evaluate

today = datetime.date.today()
register = ExceptionRegister(today)
register.add(
    "EXC-0014",
    "bank-eu/partner-link",
    "3DES",
    "card-scheme partner cannot upgrade before its 2027 release",
    "Head of Payments",
    (today + datetime.timedelta(days=180)).isoformat(),
)
register.add(
    "EXC-0009",
    "retail/loyalty",
    "MD5",
    "legacy loyalty platform, replacement project funded",
    "Retail CTO",
    (today - datetime.timedelta(days=30)).isoformat(),
)

DECLARED = {
    "bank-eu/partner-link": ["RSA-1024", "3DES", "TLSv1.2"],
    "bank-eu/online-banking": [
        "TLSv1.3",
        "X25519MLKEM768",
        "AES-256-GCM",
        "ECDSA-P256",
    ],
    "retail/web-shop": ["TLSv1.0", "RSA-2048", "SHA-256"],
    "retail/loyalty": ["MD5"],
    "logistics-gulf/fleet-tracker": [
        "Ed25519",
        "ChaCha20-Poly1305",
        "Blowfish",
    ],
}

print(
    f"Standard {STANDARD['id']} v{STANDARD['version']}, "
    f"checked on {today}\n"
)
counts, report = {}, []
for asset, algorithms in DECLARED.items():
    print(asset)
    for alg in algorithms:
        verdict, detail = evaluate(asset, alg, register)
        counts[verdict] = counts.get(verdict, 0) + 1
        report.append(
            {
                "asset": asset,
                "algorithm": alg,
                "verdict": verdict,
                "detail": detail,
            }
        )
        print(f"  {verdict:<10}{alg:<19}{detail}")

print(
    "\nSummary:", ", ".join(f"{k} {v}" for k, v in sorted(counts.items()))
)
blocking = counts.get("FAIL", 0)
print(
    "Release gate:",
    "BLOCKED" if blocking else "PASSED",
    f"({blocking} failing findings)",
)

with open("policy_report.json", "w") as f:  # evidence for Chapter 14
    json.dump(
        {
            "standard": STANDARD["id"],
            "date": str(today),
            "results": report,
            "exceptions": register.items,
        },
        f,
        indent=1,
    )
