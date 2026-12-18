"""Chapter 6 lab: from a hard-coded password to dynamic credentials and
short-lived workload identity, including an AI agent.

Part A  a static password leaks and works forever.
Part B  dynamic database credentials expire on their own.
Part C  services prove who they are with short-lived signed tokens.
Part D  an AI agent gets a narrow, five-minute token instead of an API
        key; a stolen copy fails on scope, audience and expiry.
"""

from northstar.secrets_mgr import (
    FakeDatabase,
    IdentityIssuer,
    SecretsManager,
)

t = [1_800_000_000.0]  # a clock we can move forward (seconds)
db = FakeDatabase()

# ---------- Part A -----------------------------------------------------
db.users["app"] = "Winter2019!"  # in config.py since 2019
leaked = ("app", "Winter2019!")  # pushed to a public repository
t[0] += 90 * 86400  # three months later
print(
    "Part A: leaked static password still works after 90 days:",
    db.login(*leaked),
)

# ---------- Part B -----------------------------------------------------
vault = SecretsManager(db, clock=lambda: t[0])
cred = vault.dynamic_db_credentials("orders-svc", ttl=3600)
print(f"Part B: issued {cred['user']} (lease {cred['lease']}, 1 hour)")
print("  works now:", db.login(cred["user"], cred["password"]))
t[0] += 3601
vault.expire_leases()
print(
    "  works after the lease ends:",
    db.login(cred["user"], cred["password"]),
)
cred2 = vault.dynamic_db_credentials("orders-svc", ttl=3600)
vault.revoke(cred2["lease"])  # e.g. the pod was compromised
print(
    "  works after revocation:",
    db.login(cred2["user"], cred2["password"]),
)

# ---------- Part C -----------------------------------------------------
idp = IdentityIssuer(clock=lambda: t[0])
token = idp.issue(
    "bank-eu/statements",
    audience="ledger-api",
    scope=["ledger:read"],
    ttl=300,
)
claims = idp.verify(token, "ledger-api", "ledger:read")
print("Part C: ledger-api accepts")
print("  ", claims["sub"])
print(
    f"  token is {len(token)} characters, valid "
    f"{claims['exp'] - claims['iat']} s"
)

# ---------- Part D -----------------------------------------------------
agent = idp.issue(
    "agents/invoice-assistant",
    audience="erp-mcp-server",
    scope=["invoices:read"],
    ttl=300,
)
print("Part D: AI agent token, scope invoices:read, 5 minutes")


def attempt(label, tok, audience, scope):
    try:
        idp.verify(tok, audience, scope)
        print(f"  {label:<34} ALLOWED")
    except ValueError as e:
        print(f"  {label:<34} DENIED ({e})")


attempt(
    "read invoices (MCP server)", agent, "erp-mcp-server", "invoices:read"
)
attempt(
    "approve payment (prompt injection)",
    agent,
    "erp-mcp-server",
    "payments:approve",
)
attempt("replay at the HR system", agent, "hr-api", "invoices:read")
tampered = agent[:-4] + ("AAAA" if agent[-4:] != "AAAA" else "BBBB")
attempt("forged signature", tampered, "erp-mcp-server", "invoices:read")
t[0] += 301
attempt(
    "stolen copy, 5 minutes later",
    agent,
    "erp-mcp-server",
    "invoices:read",
)
