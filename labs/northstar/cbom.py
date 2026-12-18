"""Build and check a cryptographic bill of materials (CBOM) in the
CycloneDX 1.6 JSON format.

CycloneDX 1.6 added the component type "cryptographic-asset" with a
"cryptoProperties" object whose "assetType" is one of "algorithm",
"certificate", "protocol" or "related-crypto-material".

TOY -- check_cbom() only checks the fields this book uses. In
production, validate against the official CycloneDX JSON schema.
"""

import datetime
import uuid

PROPERTY_FIELD = {
    "algorithm": "algorithmProperties",
    "certificate": "certificateProperties",
    "protocol": "protocolProperties",
    "related-crypto-material": "relatedCryptoMaterialProperties",
}
ASSET_TYPES = set(PROPERTY_FIELD)


def new_cbom(organisation):
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.datetime.now(
                datetime.timezone.utc
            ).isoformat(timespec="seconds"),
            "component": {"type": "application", "name": organisation},
        },
        "components": [],
    }


def add_asset(
    bom, name, asset_type, location, unit, properties=None, risk=None
):
    """Add one cryptographic asset. `properties` goes under the
    algorithm/certificate/protocol properties object."""
    ref = f"crypto-{len(bom['components']) + 1:03d}"
    crypto = {"assetType": asset_type}
    if properties:
        crypto[PROPERTY_FIELD[asset_type]] = properties
    component = {
        "bom-ref": ref,
        "type": "cryptographic-asset",
        "name": name,
        "cryptoProperties": crypto,
        "evidence": {"occurrences": [{"location": location}]},
        "properties": [
            {"name": "northstar:business-unit", "value": unit}
        ],
    }
    if risk:
        for k, v in risk.items():
            component["properties"].append(
                {"name": f"northstar:{k}", "value": str(v)}
            )
    bom["components"].append(component)
    return ref


def check_cbom(bom):
    """Return a list of problems (an empty list means it passed)."""
    problems = []
    for field in (
        "bomFormat",
        "specVersion",
        "serialNumber",
        "components",
    ):
        if field not in bom:
            problems.append(f"missing top-level field '{field}'")
    if bom.get("bomFormat") != "CycloneDX":
        problems.append("bomFormat must be 'CycloneDX'")
    if bom.get("specVersion", "0") < "1.6":
        problems.append("specVersion must be 1.6 or later for CBOM")
    refs = set()
    for c in bom.get("components", []):
        ref = c.get("bom-ref", "?")
        if ref in refs:
            problems.append(f"{ref}: duplicate bom-ref")
        refs.add(ref)
        if c.get("type") != "cryptographic-asset":
            problems.append(f"{ref}: type is not cryptographic-asset")
        asset = c.get("cryptoProperties", {}).get("assetType")
        if asset not in ASSET_TYPES:
            problems.append(f"{ref}: invalid assetType {asset!r}")
        if not c.get("evidence", {}).get("occurrences"):
            problems.append(f"{ref}: no evidence of where it was found")
    return problems


def prop(component, name):
    for p in component.get("properties", []):
        if p["name"] == f"northstar:{name}":
            return p["value"]
    return None
