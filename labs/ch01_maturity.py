"""Chapter 1 lab: score Northstar Group's cryptographic maturity from an
evidence pack, and turn two risks into numbers a board understands.

Each domain has four criteria for levels 2 to 5. A level counts only if
every criterion below it is also met (maturity is cumulative).
"""

MODEL = {
    "Inventory": [
        "named owner for cryptography",
        "inventory of certificates",
        "CBOM across code, network and cloud",
        "CBOM updated automatically every week",
    ],
    "Policy": [
        "written cryptography standard",
        "exception register with expiry dates",
        "standard enforced in CI pipelines",
        "standard reviewed yearly against NIST/ETSI",
    ],
    "Keys": [
        "keys stored outside source code",
        "HSM or cloud KMS for key-encryption keys",
        "rotation automated with cryptoperiods",
        "key use monitored and alerted",
    ],
    "PKI": [
        "certificate expiry tracked",
        "issuance through ACME for most servers",
        "renewal fully automated (47-day ready)",
        "CT logs monitored for our domains",
    ],
    "Agility": [
        "algorithms listed per system",
        "central crypto library or service",
        "algorithms set by configuration",
        "algorithm swap tested in CI",
    ],
    "PQC": [
        "quantum risk in the risk register",
        "hybrid key exchange on external TLS",
        "funded migration programme",
        "post-quantum signatures piloted",
    ],
    "Incident response": [
        "key-compromise runbook",
        "runbook rehearsed in the last year",
        "emergency mass rotation tested",
        "blast radius computed from the CBOM",
    ],
    "Assurance": [
        "evidence collected for audits",
        "evidence generated automatically",
        "controls mapped to each regulation",
        "board reporting every quarter",
    ],
}

# Evidence gathered from the business units (True = evidence seen)
EVIDENCE = {
    "Inventory": [True, True, False, False],
    "Policy": [True, False, False, False],
    "Keys": [True, True, False, True],
    "PKI": [True, True, False, False],
    "Agility": [True, False, False, False],
    "PQC": [True, True, False, False],
    "Incident response": [True, False, True, False],
    "Assurance": [True, False, False, False],
}


def level(results):
    lvl = 1
    for ok in results:
        if not ok:
            break
        lvl += 1
    return lvl


print(
    "Cryptographic maturity, Northstar Group (1 = ad hoc, 5 = optimised)"
)
print("-" * 66)
scores = {}
for domain, criteria in MODEL.items():
    lvl = level(EVIDENCE[domain])
    scores[domain] = lvl
    nxt = criteria[lvl - 1] if lvl < 5 else "-"
    print(f"{domain:<18} {'#' * lvl:<5} {lvl}  next: {nxt}")
average = sum(scores.values()) / len(scores)
weakest = min(scores, key=scores.get)
print("-" * 66)
print(
    f"Average level {average:.1f}; weakest domain: {weakest} "
    f"(level {scores[weakest]})"
)

# Two risks in money: annualised loss = likelihood per year x impact
print("\nTwo risks in board language (annualised expected loss)")
revenue_per_hour = 180_000  # online revenue, USD
risks = [
    ("Certificate expiry stops checkout", 0.6, 6 * revenue_per_hour),
    ("Stolen signing key ships malware", 0.05, 25_000_000),
]
for name, likelihood, impact in risks:
    print(
        f"  {name:<34} {likelihood:>4.0%} x ${impact:>10,.0f}"
        f" = ${likelihood * impact:>9,.0f}"
    )
