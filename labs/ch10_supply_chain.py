"""Chapter 10 lab: keyless signing, a transparency log and a deployment
gate, in the style of Sigstore (Fulcio + Rekor + cosign) and SLSA.

1. The CI pipeline builds an artefact and writes provenance (what was
   built, from which commit, by which builder).
2. It gets a 10-minute certificate binding a fresh key to the
   pipeline's identity, signs, and records the signature in a public
   transparency log. The private key is then thrown away.
3. The deployment gate admits an artefact only if every check passes.

TOY -- identities are plain strings; real systems verify an OIDC token
from the CI provider before issuing the certificate.
"""

import datetime
import hashlib
import json
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from northstar.tlog import TransparencyLog, check_inclusion

NOW = datetime.datetime.now(datetime.timezone.utc)
RELEASE_WORKFLOW = (
    "https://github.com/northstar/fleet-tracker/.github/"
    "workflows/release.yml@refs/heads/main"
)
TRUSTED_BUILDER = "https://github.com/actions/runner"

# ---------- a Fulcio-like CA: short-lived identity certificates --------
ca_key = ec.generate_private_key(ec.SECP384R1())
ca_name = x509.Name(
    [x509.NameAttribute(NameOID.COMMON_NAME, "northstar-fulcio")]
)


def identity_cert(public_key, identity):
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([]))
        .issuer_name(ca_name)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW)
        .not_valid_after(NOW + datetime.timedelta(minutes=10))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.UniformResourceIdentifier(identity)]
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )


rekor = TransparencyLog("northstar-rekor")


def sign_release(artifact, identity, builder):
    digest = hashlib.sha256(artifact).hexdigest()
    provenance = {
        "subject": digest,
        "builder": builder,
        "source": "github.com/northstar/fleet-tracker",
        "commit": "9f2c1e7",
    }
    key = ec.generate_private_key(ec.SECP256R1())  # ephemeral
    cert = identity_cert(key.public_key(), identity)
    payload = json.dumps(provenance, sort_keys=True).encode()
    sig = key.sign(payload, ec.ECDSA(hashes.SHA256()))
    entry = {
        "digest": digest,
        "signature": sig.hex(),
        "cert": cert.public_bytes(serialization.Encoding.PEM).decode(),
        "time": NOW.isoformat(),
    }
    index = rekor.append(entry)
    del key  # nothing long-lived to steal
    return {"provenance": provenance, "entry": entry, "index": index}


def admit(artifact, bundle):
    """The deployment gate. Returns 'ADMIT' or the first failure."""
    entry, prov = bundle["entry"], bundle["provenance"]
    if hashlib.sha256(artifact).hexdigest() != prov["subject"]:
        return "digest does not match the provenance"
    cert = x509.load_pem_x509_certificate(entry["cert"].encode())
    try:
        ca_key.public_key().verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            ec.ECDSA(hashes.SHA256()),
        )
        cert.public_key().verify(
            bytes.fromhex(entry["signature"]),
            json.dumps(prov, sort_keys=True).encode(),
            ec.ECDSA(hashes.SHA256()),
        )
    except InvalidSignature:
        return "signature or certificate invalid"
    identity = cert.extensions.get_extension_for_class(
        x509.SubjectAlternativeName
    ).value.get_values_for_type(x509.UniformResourceIdentifier)[0]
    if identity != RELEASE_WORKFLOW:
        return f"untrusted signer {identity}"
    if prov["builder"] != TRUSTED_BUILDER:
        return "built by an untrusted builder"
    sth = rekor.signed_tree_head()
    if not check_inclusion(
        entry, bundle["index"], sth, rekor.prove(bundle["index"])
    ):
        return "not in the transparency log"
    signed_at = datetime.datetime.fromisoformat(entry["time"])
    if not (
        cert.not_valid_before_utc <= signed_at <= cert.not_valid_after_utc
    ):
        return "signed outside the certificate's validity"
    return "ADMIT"


def show(label, artifact, bundle):
    print(label)
    print("     ->", admit(artifact, bundle))


app = b"fleet-tracker v4.2.0 container image bytes"
good = sign_release(app, RELEASE_WORKFLOW, TRUSTED_BUILDER)
show("1. Release from the official pipeline", app, good)
show("2. Artefact changed after signing", app + b" + backdoor", good)
laptop = sign_release(
    app, "mailto:dev@northstar.example", TRUSTED_BUILDER
)
show("3. Signed on a developer laptop", app, laptop)
rogue = sign_release(app, RELEASE_WORKFLOW, "https://ci.attacker.example")
show("4. Provenance from an unknown builder", app, rogue)
hidden = dict(good)
hidden["entry"] = dict(good["entry"], time="2026-01-01T00:00:00+00:00")
show("5. Log entry altered (backdated)", app, hidden)

print(
    f"\nTransparency log: {rekor.signed_tree_head()['size']} entries,"
    " open for anyone to audit"
)
