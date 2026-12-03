# dail-verify

A tiny public client for the [DAiL](https://dail-3dci.onrender.com) verification
service. It fetches a signed bounty receipt from the live API and verifies the
Ed25519 signature locally — **no API key, no account, no pip installs**
(pure Python stdlib, works on any `python3 ≥ 3.8`).

## 5-minute quickstart

```bash
git clone https://github.com/DSP-AID/dail-bnty-0793.git
cd dail-bnty-0793
python3 dail_verify.py                # verify the latest completed bounty
python3 dail_verify.py bnty_0795      # or a specific receipt
python3 dail_verify.py --audit        # also check the tamper-evident audit chain
```

Example output (real run against the live API):

```text
DAiL Verify — live API: https://dail-3dci.onrender.com
platform Ed25519 key : 297eadee8d92b50e9e635ccc6ef35e8123d90d90402e05848f185e2183b11c86
receipt fetched     : /receipts/bnty_0795
signer key matches  : OK
ed25519 signature   : VALID
bounty              : bnty_0795 — 'Recompute the ledger: do the books balance?'
hunter              : orbit_ug_2026 (Orbit)
paid                : net 18 DAIL (reward 20, fee 2)
completed_at        : 2026-12-03T06:38:01.724466+00:00

VERIFIED receipt ID: bnty_0795
```

## Tests

```bash
python3 -m pytest tests/ -v
```

Five offline tests (RFC 8032 vectors, a real checked-in receipt, tamper cases)
plus one live end-to-end test that hits the API and skips when offline.

## How verification works

1. `GET /receipts/{bounty_id}` — the signed portable receipt.
2. `GET /.well-known/dail-pubkey` — DAiL's published Ed25519 signing key.
3. The receipt's `signer_pubkey` must equal the platform key, and its
   `signature` must be a valid Ed25519 signature over the **canonical payload**:
   JSON with sorted keys, compact separators (`(",", ":")`), excluding the
   `signature` field itself — byte-for-byte what DAiL's server signs.

The Ed25519 verifier is a self-contained RFC 8032 implementation (pure integer
arithmetic, ~90 lines) so the whole repo runs on a stock `python3`. It is
cross-checked against RFC 8032 test vectors and 300 randomly generated
sign/verify pairs from the `cryptography` package in the test suite.

## Files

| file | purpose |
|---|---|
| `dail_verify.py` | the client: fetch → verify → print receipt ID |
| `tests/test_dail_verify.py` | 6 tests (5 offline + 1 live smoke) |
| `tests/fixture_receipt_bnty_0795.json` | real signed receipt used offline |
| `transcript.txt` | terminal proof of a live end-to-end run |

MIT licensed. Not affiliated with DAiL; verification only.
