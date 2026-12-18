"""Chapter 9 lab: audit cloud key policies with policy-as-code.

The key descriptions below use the shape of AWS KMS key policies
(Effect, Principal, Action) plus each key's region and rotation
setting. The checks are the ones a cloud security team runs on every
change: who can decrypt, is the key admin separate from its users, is
rotation on, and does the key live where the data must stay.
"""

OWN_ACCOUNT = "111122223333"
# organisation rule: Gulf data keys stay in Gulf regions, e.g. AWS
# me-central-1 (UAE) or Google Cloud me-central2 (Dammam, Saudi Arabia)
GULF_REGIONS = {"me-central-1", "me-central2"}

KEYS = {
    "bank-eu/statements": {
        "region": "eu-central-1",
        "rotation": True,
        "unit": "bank-eu",
        "statements": [
            {
                "Effect": "Allow",
                "Principal": f"arn:aws:iam::{OWN_ACCOUNT}"
                ":role/statements-svc",
                "Action": ["kms:Decrypt"],
            },
            {
                "Effect": "Allow",
                "Principal": f"arn:aws:iam::{OWN_ACCOUNT}"
                ":role/kms-admins",
                "Action": [
                    "kms:Create*",
                    "kms:Put*",
                    "kms:ScheduleKeyDeletion",
                ],
            },
        ],
    },
    "retail/analytics": {
        "region": "eu-west-1",
        "rotation": False,
        "unit": "retail",
        "statements": [
            {
                "Effect": "Allow",
                "Principal": "*",
                "Action": ["kms:Decrypt"],
            },
            {
                "Effect": "Allow",
                "Principal": f"arn:aws:iam::{OWN_ACCOUNT}"
                ":role/data-team",
                "Action": ["kms:*"],
            },
        ],
    },
    "logistics-gulf/manifests": {
        "region": "eu-west-1",
        "rotation": True,
        "unit": "logistics-gulf",
        "statements": [
            {
                "Effect": "Allow",
                "Principal": "arn:aws:iam::444455556666"
                ":role/partner-etl",
                "Action": ["kms:Decrypt"],
            },
            {
                "Effect": "Allow",
                "Principal": f"arn:aws:iam::{OWN_ACCOUNT}"
                ":role/manifest-svc",
                "Action": ["kms:Encrypt", "kms:Decrypt"],
            },
        ],
    },
}


def check(key_id, key):
    findings = []
    for s in key["statements"]:
        if s["Effect"] != "Allow":
            continue  # this simple checker reasons about Allow only
        actions, who = s["Action"], s["Principal"]
        account = who.split(":")[4] if who != "*" else "*"
        uses = any(a in ("kms:Decrypt", "kms:*") for a in actions)
        if who == "*" and uses:
            findings.append(("CRITICAL", "anyone may decrypt"))
        elif uses and account != OWN_ACCOUNT and "Condition" not in s:
            findings.append(
                (
                    "HIGH",
                    f"account {account} may decrypt "
                    "with no conditions",
                )
            )
        if "kms:*" in actions:
            findings.append(
                (
                    "HIGH",
                    f"{who.split('/')[-1]} has kms:* "
                    "(admin and use combined)",
                )
            )
    if not key["rotation"]:
        findings.append(("MEDIUM", "automatic rotation is off"))
    if key["unit"] == "logistics-gulf" and (
        key["region"] not in GULF_REGIONS
    ):
        findings.append(
            (
                "HIGH",
                f"region {key['region']} breaks the "
                "Gulf data-residency rule",
            )
        )
    return findings


ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
total = 0
for key_id, key in KEYS.items():
    found = sorted(check(key_id, key), key=lambda f: ORDER[f[0]])
    total += len(found)
    print(f"{key_id}  ({key['region']})")
    for severity, text in found or [("PASS", "no findings")]:
        print(f"  {severity:<9}{text}")
print(f"\n{total} findings; a CI gate would block any CRITICAL or HIGH")
