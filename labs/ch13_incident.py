"""Chapter 13 lab: a code-signing key is reported stolen. Contain it,
measure the blast radius from the transparency log, rotate, re-sign
and prove which deployments are safe.

The deployment policy requires every signature to appear in the log,
so even an attacker's signature leaves a public trace.
"""

import datetime
import hashlib
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519
from northstar.tlog import TransparencyLog

T0 = datetime.datetime(2027, 5, 3, 9, 0, tzinfo=datetime.timezone.utc)
log = TransparencyLog("northstar-signing")
keys = {"release-2024": ed25519.Ed25519PrivateKey.generate()}
public = {k: v.public_key() for k, v in keys.items()}
revoked = {}  # key id -> time from which its signatures are untrusted
timeline = []


def note(when, text):
    timeline.append((when, text))


def sign(key_id, artifact, unit, when, signer="release pipeline"):
    """Sign and record in the log. `when` stands for the log's own
    timestamp, which a signer cannot choose in a real log."""
    digest = hashlib.sha256(artifact).hexdigest()
    sig = keys[key_id].sign(artifact)
    log.append(
        {
            "key": key_id,
            "digest": digest,
            "unit": unit,
            "time": when.isoformat(),
            "signer": signer,
        }
    )
    return sig


def admit(key_id, artifact, sig):
    digest = hashlib.sha256(artifact).hexdigest()
    hits = log.search(key=key_id, digest=digest)
    if not hits:
        return "REJECT: not in the log"
    signed_at = datetime.datetime.fromisoformat(hits[-1][1]["time"])
    if key_id in revoked and signed_at >= revoked[key_id]:
        return "REJECT: key revoked"
    try:
        public[key_id].verify(sig, artifact)
    except InvalidSignature:
        return "REJECT: bad signature"
    return "ADMIT"


# normal operations over the past weeks
releases = {}
for days, name, unit in [
    (30, "core-banking-7.1", "bank-eu"),
    (21, "web-shop-12.4", "retail"),
    (9, "fleet-agent-4.2", "logistics-gulf"),
    (4, "web-shop-12.5", "retail"),
]:
    art = f"{name} build".encode()
    when = T0 - datetime.timedelta(days=days)
    releases[name] = (art, sign("release-2024", art, unit, when))

# the attacker signs a trojan two days before anyone notices
trojan = b"fleet-agent-4.2 build + remote access trojan"
trojan_sig = sign(
    "release-2024",
    trojan,
    "logistics-gulf",
    T0 - datetime.timedelta(days=2),
    signer="unknown",
)
note(T0, "Key theft reported by the build team")

# 1. contain: revoke from the last time the key is known to be safe
last_safe = T0 - datetime.timedelta(days=3)
revoked["release-2024"] = last_safe
note(
    T0 + datetime.timedelta(minutes=25),
    f"Revoked release-2024 for signatures after {last_safe:%d %b}",
)

# 2. blast radius from the log
print("Blast radius: every signature made with release-2024")
hits = log.search(key="release-2024")
suspect = 0
for _, e in hits:
    when = datetime.datetime.fromisoformat(e["time"])
    flag = "SUSPECT" if when >= last_safe else "known good"
    suspect += flag == "SUSPECT"
    print(f"  {when:%d %b}  {e['unit']:<15} {e['signer']:<17} {flag}")
note(
    T0 + datetime.timedelta(hours=1),
    f"Blast radius: {len(hits)} signatures, {suspect} suspect, "
    "from the log",
)

# 3. rotate and re-sign the known-good releases
keys["release-2027a"] = ed25519.Ed25519PrivateKey.generate()
public["release-2027a"] = keys["release-2027a"].public_key()
resigned = {
    n: sign("release-2027a", art, "all", T0 + datetime.timedelta(hours=3))
    for n, (art, _) in releases.items()
}
note(
    T0 + datetime.timedelta(hours=3),
    "New key release-2027a; 4 known-good releases re-signed",
)

# 4. what the deployment gate now decides
print("\nDeployment gate after the response")
print(f"  {'release':<20}{'old signature':<24}new signature")
verdict = admit("release-2024", trojan, trojan_sig)
print(f"  {'trojan':<20}{verdict:<24}-")
for n, (art, sig) in releases.items():
    old = admit("release-2024", art, sig)
    new = admit("release-2027a", art, resigned[n])
    print(f"  {n:<20}{old:<24}{new}")
note(
    T0 + datetime.timedelta(hours=4),
    "Gate verified; regulator and customer notices drafted",
)

print("\nIncident timeline")
for when, text in timeline:
    print(f"  {when:%H:%M}  {text}")
