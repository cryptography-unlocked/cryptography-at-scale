"""Chapter 5 lab: automated certificates for 47-day lifetimes.

Part A  issue certificates with an ACME-style flow; the CA refuses a
        398-day request and an order for a domain we do not control.
Part B  simulate 180 days: an automated renewal agent against a team
        that renews by hand from a calendar reminder.
Part C  a Certificate Transparency-style monitor spots a certificate
        for one of our names that nobody requested.
"""

import datetime
import json
from northstar.ca import MiniCA, PolicyError, acme_issue, make_csr
from northstar.tlog import TransparencyLog, check_inclusion

start = datetime.datetime(2027, 3, 15, tzinfo=datetime.timezone.utc)
now = [start]  # a clock we can move forward
log = TransparencyLog("northstar-ct")
ca = MiniCA(max_days=47, clock=lambda: now[0], tlog=log)
webroot = {}  # what each of our web servers serves

# ---------- Part A -----------------------------------------------------
SERVICES = [
    "online.bank-eu.example",
    "shop.retail.example",
    "track.logistics-gulf.example",
]
certs = {}
for host in SERVICES:
    key, cert = acme_issue(ca, host, webroot)
    certs[host] = cert
    life = (cert.not_valid_after_utc - cert.not_valid_before_utc).days
    print(f"Part A: issued {host:<30} {life} days")

try:
    key, csr = make_csr("legacy.bank-eu.example")
    ca.sign(csr, "legacy.bank-eu.example", days=398)
except PolicyError as e:
    print("  398-day request refused:", e)

order_id, token = ca.new_order("www.rival-bank.example")
print(
    "  order for a domain we do not control validated:",
    ca.validate(order_id, webroot),
)


# ---------- Part B -----------------------------------------------------
def remaining(cert):
    return cert.not_valid_after_utc - now[0]


agent_certs = dict(certs)  # renewed by the agent
manual_cert = certs["shop.retail.example"]  # renewed by people
# the person who renews by hand set one calendar reminder, then moved
# to another job: nobody creates the next reminder
reminders = [start + datetime.timedelta(days=40)]
outage_days, renewals = 0, 0
for day in range(180):
    now[0] = start + datetime.timedelta(days=day)
    for host, cert in agent_certs.items():
        lifetime = cert.not_valid_after_utc - cert.not_valid_before_utc
        if remaining(cert) < lifetime / 3:  # renew at two-thirds
            _, agent_certs[host] = acme_issue(ca, host, webroot)
            renewals += 1
    if reminders and now[0] >= reminders[0]:
        reminders.pop(0)
        _, manual_cert = acme_issue(ca, "shop.retail.example", webroot)
    if remaining(manual_cert) <= datetime.timedelta(0):
        outage_days += 1
expired = [
    h
    for h, c in agent_certs.items()
    if remaining(c) <= datetime.timedelta(0)
]
print(f"Part B: over 180 days the agent made {renewals} renewals;")
print(f"  expired certificates under the agent: {len(expired)}")
print(
    f"  manual process: {outage_days} days with an expired "
    f"certificate on the shop"
)

# ---------- Part C -----------------------------------------------------
# Someone with access to the CA issues a certificate outside the process
_, rogue_csr = make_csr("pay.bank-eu.example")
ca.sign(rogue_csr, "pay.bank-eu.example", days=30)

sth = log.signed_tree_head()
log.verify_sth(sth)
inventory = set(SERVICES)
print(
    f"Part C: log has {sth['size']} entries (tree head signature "
    f"valid)"
)
for index, entry in log.search(type="certificate"):
    if entry["domain"].endswith(".example") and (
        entry["domain"] not in inventory
    ):
        proof_ok = check_inclusion(entry, index, sth, log.prove(index))
        print(f"  ALERT unexpected certificate for {entry['domain']}")
        print(
            f"        serial {entry['serial'][:12]}..., "
            f"inclusion proof valid: {proof_ok}"
        )

# evidence for Chapter 14: every certificate the CA issued, with its
# lifetime, checked against the 200-day group limit
export = [
    {
        "serial": format(c.serial_number, "x"),
        "subject": c.subject.rfc4514_string(),
        "days": (c.not_valid_after_utc - c.not_valid_before_utc).days,
    }
    for c in ca.issued
]
with open("cert_export.json", "w") as f:
    json.dump(export, f, indent=1)
