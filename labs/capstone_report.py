"""Capstone, Project Northstar: assemble the one-page board report from
the artefacts produced by the earlier labs.

Run ch03_discovery.py and ch05_pki.py first (or run_all.sh).
Writes board_report.md.
"""

import datetime
import json
import pathlib
from northstar.cbom import prop

bom = json.loads(pathlib.Path("estate_cbom.json").read_text())
certs = json.loads(pathlib.Path("cert_export.json").read_text())

comps = bom["components"]
units = sorted({prop(c, "business-unit") for c in comps})
by_unit = {
    u: [c for c in comps if prop(c, "business-unit") == u] for u in units
}
today = datetime.date.today()


def count(items, **match):
    return sum(
        1 for c in items if all(prop(c, k) == v for k, v in match.items())
    )


lines = [
    "# Cryptography programme: board report",
    f"Northstar Group, {today:%B %Y}",
    "",
    "## Headline",
    f"- {len(comps)} cryptographic assets found across "
    f"{len(units)} business units.",
    f"- {count(comps, priority='1')} uses of broken algorithms "
    "to remove now.",
    f"- {count(comps, priority='2')} quantum-vulnerable uses guard "
    "long-lived data.",
    f"- {len(certs)} certificates issued by the private CA, longest "
    f"{max(c['days'] for c in certs)} days.",
    "",
    "## By business unit",
    "| Unit | Assets | Broken (P1) | Quantum, long-lived (P2) |",
    "|---|---|---|---|",
]
for u, items in by_unit.items():
    lines.append(
        f"| {u} | {len(items)} | {count(items, priority='1')}"
        f" | {count(items, priority='2')} |"
    )
lines += [
    "",
    "## Decisions requested",
    f"1. Fund removal of the {count(comps, priority='1')} broken "
    "uses next quarter.",
    "2. Approve hybrid post-quantum TLS on customer-facing services.",
    "3. Confirm 2030-12-31 as the quantum-vulnerable deadline.",
]
pathlib.Path("board_report.md").write_text("\n".join(lines) + "\n")
print("\n".join(lines))
