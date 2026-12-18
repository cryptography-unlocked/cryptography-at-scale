# Cryptography at Scale — Lab Code

Companion code for *Cryptography at Scale: Engineering, Operating and Governing Enterprise Cryptography — From PKI and Key Management to Post-Quantum Migration* (Cryptography Unlocked, Book 2) by Prof Whiz.

The labs follow **Northstar Group**, a fictional conglomerate with a European bank (`bank-eu`), a retail business (`retail`) and a Gulf logistics arm headquartered in Muscat (`logistics-gulf`).

## Setup

Pure Python: no Docker, no cloud account, no network access needed.

```bash
python -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install "cryptography>=46"
```

Tested with Python 3.13 and `cryptography` 51. Python 3.10 or later is required; the Chapter 11 lab needs a `cryptography` release with ML-KEM support.

## What is inside

| Path | Contents |
|---|---|
| `labs/northstar/` | Teaching services: KMS emulator (`kms.py`), Merkle transparency log (`tlog.py`), ACME-style mini CA (`ca.py`), secrets manager and workload identity (`secrets_mgr.py`), sample estate (`estate.py`), CycloneDX 1.6 CBOM (`cbom.py`), policy engine (`policy.py`), FF1 format-preserving encryption (`ff1.py`) |
| `labs/chNN_*.py` | One lab per chapter, 1–14 |
| `labs/capstone_report.py` | Project Northstar board report generator |
| `outputs/` | Reference output of every lab, as printed in the book |
| `run_all.sh` | Runs every lab in order and refreshes `outputs/` |

## Running the labs

Run from inside `labs/`, in chapter order. Some labs use files made by earlier ones:

- `ch12_pqc_programme.py` and `capstone_report.py` read `estate_cbom.json` from `ch03_discovery.py`;
- `ch14_evidence.py` packs `policy_report.json` (Chapter 2), `estate_cbom.json` (Chapter 3) and `cert_export.json` (Chapter 5);
- `capstone_report.py` also reads `cert_export.json`.

```bash
cd labs
python ch01_maturity.py
python ch02_policy.py
python ch03_discovery.py
...
python capstone_report.py
```

On macOS or Linux, `bash run_all.sh` from the top folder runs everything. Random values (keys, tokens, ciphertexts, lease IDs, some hashes) change on every run; counts and verdicts do not.

## Safety

Everything in `northstar/` is a **TOY** teaching implementation. Never use it to protect real data. The labs contain no real secrets, and every attack scenario runs only against the simulated services on your own machine.

## Licence

The code is released under the MIT License (see `LICENSE`). The book's text and figures are not covered by this licence.
