"""A small private certificate authority with an ACME-style flow.

The flow follows the shape of ACME (RFC 8555): an account creates an
order for a name, the CA issues an HTTP-01 style challenge token, the
client publishes it where only the real server could, the CA checks it
and then signs the client's certificate signing request (CSR).

TOY -- no network, no persistent storage, and the "web server" that
answers challenges is a dictionary. Real deployments use step-ca,
an enterprise CA product or a public CA through an ACME client.
"""

import datetime
import secrets
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


class PolicyError(Exception):
    pass


def _name(cn, org="Northstar Group"):
    return x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
        ]
    )


class MiniCA:
    def __init__(self, max_days=47, clock=None, tlog=None):
        self.max_days = max_days
        self.clock = clock or (
            lambda: datetime.datetime.now(datetime.timezone.utc)
        )
        self.tlog = tlog  # optional transparency log (CT-style)
        self.issued = []  # every certificate issued
        self.revoked = {}  # serial -> reason
        self._orders = {}
        now = self.clock()
        self.root_key = ec.generate_private_key(ec.SECP384R1())
        self.root = (
            x509.CertificateBuilder()
            .subject_name(_name("Northstar Root CA"))
            .issuer_name(_name("Northstar Root CA"))
            .public_key(self.root_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=0),
                critical=True,
            )
            .sign(self.root_key, hashes.SHA384())
        )

    # ------------------------------------------------------ ACME flow
    def new_order(self, domain):
        """Step 1: the client asks for a certificate for `domain`."""
        order_id = secrets.token_hex(4)
        token = secrets.token_urlsafe(16)
        self._orders[order_id] = {
            "domain": domain,
            "token": token,
            "valid": False,
        }
        return order_id, token

    def validate(self, order_id, webroot):
        """Step 2: the CA fetches
        http://<domain>/.well-known/acme-challenge/<token>.
        `webroot` maps a domain to the files that domain serves."""
        order = self._orders[order_id]
        path = f"/.well-known/acme-challenge/{order['token']}"
        served = webroot.get(order["domain"], {}).get(path)
        order["valid"] = served == order["token"]
        return order["valid"]

    def finalize(self, order_id, csr, days=None):
        """Step 3: sign the CSR if the challenge passed."""
        order = self._orders.pop(order_id)
        if not order["valid"]:
            raise PolicyError("challenge not completed")
        names = csr.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value.get_values_for_type(x509.DNSName)
        if names != [order["domain"]]:
            raise PolicyError("CSR names do not match the order")
        return self.sign(csr, order["domain"], days or self.max_days)

    # -------------------------------------------------------- signing
    def sign(self, csr, domain, days):
        if days > self.max_days:
            raise PolicyError(
                f"requested {days} days; policy maximum is "
                f"{self.max_days}"
            )
        if not csr.is_signature_valid:
            raise PolicyError("CSR signature invalid")
        now = self.clock()
        cert = (
            x509.CertificateBuilder()
            .subject_name(_name(domain))
            .issuer_name(self.root.subject)
            .public_key(csr.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=days))
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName(domain)]),
                critical=False,
            )
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                critical=False,
            )
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None),
                critical=True,
            )
            .sign(self.root_key, hashes.SHA256())
        )
        self.issued.append(cert)
        if self.tlog is not None:
            self.tlog.append(
                {
                    "type": "certificate",
                    "domain": domain,
                    "serial": format(cert.serial_number, "x"),
                    "issuer": "Northstar Root CA",
                    "not_after": cert.not_valid_after_utc.isoformat(),
                }
            )
        return cert

    def revoke(self, cert, reason="keyCompromise"):
        self.revoked[cert.serial_number] = reason


def make_csr(domain):
    """Client side: a fresh P-256 key and a CSR for one DNS name."""
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(_name(domain))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(domain)]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return key, csr


def acme_issue(ca, domain, webroot, days=None):
    """Run the whole client flow: order, publish the token, finalize."""
    order_id, token = ca.new_order(domain)
    path = f"/.well-known/acme-challenge/{token}"
    webroot.setdefault(domain, {})[path] = token
    if not ca.validate(order_id, webroot):
        raise PolicyError("validation failed")
    key, csr = make_csr(domain)
    return key, ca.finalize(order_id, csr, days)
