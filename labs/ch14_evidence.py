"""Chapter 14 lab: build a signed audit evidence pack from three
artefacts the earlier labs produced automatically.

  estate_cbom.json    Chapter 3  the cryptographic inventory
  policy_report.json  Chapter 2  the standard's results and exceptions
  cert_export.json    Chapter 5  every certificate issued, with lifetimes

The pack holds a summary per artefact, the PCI DSS v4.0.1 requirements
it supports, and a manifest of SHA-256 digests signed with Ed25519, so
an assessor can check that nothing changed after it was produced.

Run ch02_policy.py, ch03_discovery.py and ch05_pki.py first.
"""

import datetime
import hashlib
import json
import pathlib
import shutil
from cryptography.hazmat.primitives.asymmetric import ed25519
from northstar.cbom import check_cbom, prop

FILES = ["estate_cbom.json", "policy_report.json", "cert_export.json"]
data = {f: json.loads(pathlib.Path(f).read_text()) for f in FILES}

bom = data["estate_cbom.json"]
prohibited = sum(
    1 for c in bom["components"] if prop(c, "policy") == "prohibited"
)
policy = data["policy_report.json"]
fails = [r for r in policy["results"] if r["verdict"] == "FAIL"]
excs = [r for r in policy["results"] if r["verdict"] == "EXCEPTION"]
certs = data["cert_export.json"]
over = [c for c in certs if c["days"] > 200]

summary = [
    (
        "CBOM",
        "PCI DSS 12.3.3, 4.2.1.1",
        f"{len(bom['components'])} assets, format check "
        f"{'passed' if not check_cbom(bom) else 'FAILED'}, "
        f"{prohibited} prohibited",
    ),
    (
        "Policy report",
        "PCI DSS 12.3.3",
        f"{len(policy['results'])} checks, {len(fails)} FAIL, "
        f"{len(excs)} under exception "
        f"({', '.join(e['detail'].split()[0] for e in excs)})",
    ),
    (
        "Certificate export",
        "PCI DSS 4.2.1",
        f"{len(certs)} certificates, {len(over)} over 200 days, "
        f"longest {max(c['days'] for c in certs)} days",
    ),
]

out = pathlib.Path("evidence_pack")
out.mkdir(exist_ok=True)
manifest = {
    "organisation": "Northstar Group",
    "produced": datetime.datetime.now(datetime.timezone.utc).isoformat(
        timespec="seconds"
    ),
    "files": {},
}
for f in FILES:
    raw = pathlib.Path(f).read_bytes()
    (out / f).write_bytes(raw)
    manifest["files"][f] = hashlib.sha256(raw).hexdigest()
signing_key = ed25519.Ed25519PrivateKey.generate()
body = json.dumps(manifest, sort_keys=True).encode()
(out / "manifest.json").write_bytes(body)
(out / "manifest.sig").write_bytes(signing_key.sign(body))

print("Evidence pack for a PCI DSS v4.0.1 assessment")
for name, req, text in summary:
    print(f"\n{name}  [{req}]\n  {text}")
print("\nManifest (SHA-256)")
for f, digest in manifest["files"].items():
    print(f"  {digest[:16]}...  {f}")


def assessor_check(folder, public_key):
    """What the assessor runs: signature, then every file's digest."""
    m = (folder / "manifest.json").read_bytes()
    public_key.verify((folder / "manifest.sig").read_bytes(), m)
    bad = [
        f
        for f, d in json.loads(m)["files"].items()
        if hashlib.sha256((folder / f).read_bytes()).hexdigest() != d
    ]
    return bad or "all files match"


pub = signing_key.public_key()
print("\nAssessor check:", assessor_check(out, pub))
# work on a copy, so the real pack in evidence_pack/ stays valid
bad_pack = pathlib.Path("evidence_pack_tampered")
shutil.rmtree(bad_pack, ignore_errors=True)
shutil.copytree(out, bad_pack)
report = json.loads((bad_pack / "policy_report.json").read_text())
report["results"][0]["verdict"] = "PASS"  # someone 'tidies' a finding
(bad_pack / "policy_report.json").write_text(json.dumps(report))
print("After editing one finding:", assessor_check(bad_pack, pub))
