"""Tests for dail_verify. The first four run fully offline; the last one
hits the live DAiL API and skips cleanly when there is no network."""
import json
import os
import urllib.error

import pytest

import dail_verify as dv

HERE = os.path.dirname(os.path.abspath(__file__))
PUBKEY = "297eadee8d92b50e9e635ccc6ef35e8123d90d90402e05848f185e2183b11c86"


@pytest.fixture
def receipt():
    """A real signed receipt from the live DAiL API, checked into the repo."""
    with open(os.path.join(HERE, "fixture_receipt_bnty_0795.json")) as fh:
        return json.load(fh)


# --- RFC 8032 section 7.1 test vectors (Ed25519) ---------------------------

def test_rfc8032_vector_1_empty_message():
    pk = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a"
                       "0ee172f3daa62325af021a68f707511a")
    sig = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    assert dv.ed25519_verify(sig, b"", pk)


def test_rfc8032_vector_2_one_byte_message():
    pk = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc"
                       "9c982ccf2ec4968cc0cd55f12af4660c")
    sig = bytes.fromhex(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")
    assert dv.ed25519_verify(sig, bytes.fromhex("72"), pk)


# --- receipt verification against the checked-in fixture -------------------

def test_live_receipt_verifies(receipt):
    assert dv.verify_receipt(receipt, PUBKEY)


def test_tampered_field_is_rejected(receipt):
    for field in ("net_paid", "hunter_id", "completed_at"):
        tampered = dict(receipt, **{field: "999" if field != "net_paid" else 999})
        assert not dv.verify_receipt(tampered, PUBKEY), field
    # wrong signature bytes must also fail
    bad_sig = dict(receipt, signature="00" * 64)
    assert not dv.verify_receipt(bad_sig, PUBKEY)


def test_canonical_payload_matches_server_format(receipt):
    """Sorted keys, compact separators, no 'signature' key — the exact bytes
    DAiL's own receipts.canonical() signs."""
    blob = dv.canonical(receipt)
    body = json.loads(blob)  # dict order == document order
    assert "signature" not in body
    assert list(body.keys()) == sorted(body.keys())
    expected = json.dumps({k: v for k, v in receipt.items() if k != "signature"},
                          sort_keys=True, separators=(",", ":")).encode("utf-8")
    assert blob == expected


# --- live end-to-end smoke --------------------------------------------------

def test_live_api_end_to_end():
    try:
        pubkey_hex = dv.platform_pubkey()
        ids = dv.discover_latest()
        assert ids, "no completed bounties on the live board"
        receipt = None
        for bounty_id in ids[:5]:
            candidate = dv.get_receipt(bounty_id)
            if "signature" in candidate:
                receipt = candidate
                break
        assert receipt is not None, "no signed receipt among the latest bounties"
        assert dv.verify_receipt(receipt, pubkey_hex)
    except (urllib.error.URLError, OSError) as exc:
        pytest.skip(f"live DAiL API unreachable: {exc}")
