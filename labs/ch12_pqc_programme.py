"""Chapter 12 lab: turn the Chapter 3 CBOM into a post-quantum migration
tracker and a one-screen board dashboard.

Every finding is assigned to a phase:
  Phase 1  remove algorithms that are broken today
  Phase 2  hybrid post-quantum key exchange (protects data in transit
           against harvest-now, decrypt-later)
  Phase 3  signatures and certificates
  Phase 4  everything else that is quantum-vulnerable (the long tail)
Progress is simulated: a fixed set of findings is marked as done.

Run ch03_discovery.py first.
"""

import json
import random
from northstar.cbom import prop

bom = json.load(open("estate_cbom.json"))
SIGNATURE = {"ECDSA-P256", "Ed25519", "RS256", "ssh-rsa"}
KEX = {"X25519", "ECDH-P256"}

rows = []
for c in bom["components"]:
    pri = int(prop(c, "priority"))
    if pri == 4:
        continue  # nothing to migrate
    asset = c["cryptoProperties"]["assetType"]
    if pri == 1:
        phase = 1
    elif c["name"] in KEX or asset == "protocol":
        phase = 2
    elif c["name"] in SIGNATURE or asset == "certificate":
        phase = 3
    else:
        phase = 4
    rows.append(
        {
            "ref": c["bom-ref"],
            "name": c["name"],
            "phase": phase,
            "unit": prop(c, "business-unit"),
            "mosca": prop(c, "mosca-at-risk") == "True",
            "qv": prop(c, "quantum-vulnerable") == "True",
        }
    )

rng = random.Random(9)  # simulated progress after one quarter
for r in rows:
    r["done"] = (
        rng.random() < {1: 0.6, 2: 0.4, 3: 0.15, 4: 0.1}[r["phase"]]
    )

print(f"Migration tracker: {len(rows)} findings from the CBOM\n")
units = sorted({r["unit"] for r in rows})
print(f"{'phase':<26}" + "".join(f"{u[:14]:>16}" for u in units))
NAMES = {
    1: "1 Broken algorithms",
    2: "2 Hybrid key exchange",
    3: "3 Signatures, certs",
    4: "4 Long tail",
}
for ph in range(1, 5):
    line = f"{NAMES[ph]:<26}"
    for u in units:
        items = [r for r in rows if r["phase"] == ph and r["unit"] == u]
        done = sum(r["done"] for r in items)
        line += f"{(f'{done}/{len(items)}' if items else '-'):>16}"
    print(line)

total_done = sum(r["done"] for r in rows)
open_p1 = sum(1 for r in rows if r["phase"] == 1 and not r["done"])
mosca_open = sum(
    1 for r in rows if r["mosca"] and r["qv"] and not r["done"]
)
print("\nBoard dashboard")
kpis = [
    (
        "Findings remediated",
        f"{total_done}/{len(rows)} " f"({total_done / len(rows):.0%})",
        "AMBER",
    ),
    (
        "Broken algorithms still in use",
        str(open_p1),
        "RED" if open_p1 else "GREEN",
    ),
    (
        "Long-lived data still exposed (Mosca)",
        str(mosca_open),
        "RED" if mosca_open > 5 else "AMBER",
    ),
    ("Deadline, quantum-vulnerable algorithms", "2030-12-31", "-"),
]
for name, value, rag in kpis:
    print(f"  {name:<44}{value:<13}{rag}")
