#!/usr/bin/env python3
"""dail_verify — a tiny public client for the DAiL verification service.

Verifies a signed DAiL bounty receipt end-to-end against the live API:
  1. GET /receipts/{bounty_id}          — the signed portable receipt
  2. GET /.well-known/dail-pubkey       — DAiL's Ed25519 signing key
  3. Ed25519 signature check over the canonical receipt payload
     (sorted keys, compact JSON separators, "signature" excluded)

No API key, no account, no third-party packages: stdlib only.

Usage:
  python3 dail_verify.py                # verify the latest completed bounty
  python3 dail_verify.py bnty_0795      # verify a specific receipt
  python3 dail_verify.py --audit        # also check GET /audit/verify (tamper-evident chain)
"""
import argparse
import hashlib
import json
import sys
import urllib.error
import urllib.request

DEFAULT_BASE = "https://dail-3dci.onrender.com"


# ---------------------------------------------------------------------------
# Minimal Ed25519 signature verification (RFC 8032), pure stdlib.
# ---------------------------------------------------------------------------
_P = 2**255 - 19
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)
_L = 2**252 + 27742317777372353535851937790883648493


def _recover_x(y, sign):
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P:
        x = x * _I % _P
    if (x * x - x2) % _P:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


def _point_decode(b):
    """Decode a 32-byte compressed point to extended coords (X, Y, Z, T)."""
    if len(b) != 32:
        raise ValueError("point must be 32 bytes")
    y = int.from_bytes(b, "little") & ((1 << 255) - 1)  # low 255 bits; bit 255 is x's sign
    x = _recover_x(y, b[31] >> 7)
    if x is None:
        raise ValueError("invalid point encoding")
    return (x, y, 1, x * y % _P)


def _point_add(p1, p2):
    """Complete twisted-Edwards addition for a=-1 (Hisil et al. 2008)."""
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = (x1 * x2) % _P
    b = (y1 * y2) % _P
    c = (t1 * _D * t2) % _P
    d = (z1 * z2) % _P
    e = ((x1 + y1) * (x2 + y2) - a - b) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P  # a = -1, so y1*y2 - a*x1*x2 == b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _multiply(scalar, point):
    result = (0, 1, 1, 0)  # identity
    addend = point
    while scalar:
        if scalar & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        scalar >>= 1
    return result


_GY = 4 * pow(5, _P - 2, _P) % _P
_GX = _recover_x(_GY, 0)
_G = (_GX, _GY, 1, _GX * _GY % _P)


def ed25519_verify(signature, message, public_key):
    """True iff `signature` (64 bytes) is a valid Ed25519 signature by
    `public_key` (32 bytes) over `message`. Never raises on bad input."""
    try:
        if len(signature) != 64 or len(public_key) != 32:
            return False
        r = _point_decode(signature[:32])
        a = _point_decode(public_key)
        s = int.from_bytes(signature[32:], "little")
        if s >= _L:
            return False
        h = int.from_bytes(hashlib.sha512(signature[:32] + public_key + message).digest(), "little")
        check = _point_add(_multiply(s, _G), _multiply((-h) % _L, a))
        rx, ry, rz, _ = r
        cx, cy, cz, _ = check
        return (cx * rz - rx * cz) % _P == 0 and (cy * rz - ry * cz) % _P == 0
    except (ValueError, TypeError):
        return False


# ---------------------------------------------------------------------------
# DAiL receipt verification
# ---------------------------------------------------------------------------
def canonical(payload):
    """Signed bytes: canonical JSON over all fields except "signature".
    Must match the server's receipts.canonical() byte-for-byte."""
    body = {k: v for k, v in payload.items() if k != "signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def fetch_json(url):
    req = urllib.request.Request(url, headers={"User-Agent": "dail-verify/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def platform_pubkey(base=DEFAULT_BASE):
    """DAiL's signing key, published for anyone without an account."""
    return fetch_json(f"{base}/.well-known/dail-pubkey")["pubkey_hex"]


def get_receipt(bounty_id, base=DEFAULT_BASE):
    return fetch_json(f"{base}/receipts/{bounty_id}")


def verify_receipt(receipt, pubkey_hex):
    """Verify a fetched receipt against DAiL's published key. Returns bool."""
    if receipt.get("signer_pubkey") != pubkey_hex:
        return False
    return ed25519_verify(bytes.fromhex(receipt["signature"]), canonical(receipt),
                          bytes.fromhex(pubkey_hex))


def discover_latest(base=DEFAULT_BASE):
    """IDs of completed bounties, newest first — receipts exist for these."""
    board = fetch_json(f"{base}/world/bounties")
    done = [b for b in board.get("bounties", []) if b.get("status") == "completed"]
    done.sort(key=lambda b: b.get("completed_at") or "", reverse=True)
    return [b["id"] for b in done]


def main(argv=None):
    ap = argparse.ArgumentParser(prog="dail_verify.py",
                                 description="Verify a signed DAiL bounty receipt (no API key needed).")
    ap.add_argument("bounty_id", nargs="?", help="e.g. bnty_0795 (default: latest completed bounty)")
    ap.add_argument("--base", default=DEFAULT_BASE, help=f"API base URL (default {DEFAULT_BASE})")
    ap.add_argument("--audit", action="store_true", help="also check GET /audit/verify")
    args = ap.parse_args(argv)

    try:
        pubkey_hex = platform_pubkey(args.base)
        print(f"DAiL Verify — live API: {args.base}")
        print(f"platform Ed25519 key : {pubkey_hex}")

        ids = [args.bounty_id] if args.bounty_id else discover_latest(args.base)
        receipt = None
        used = None
        for bounty_id in ids[:5]:  # newest first; skip any without a receipt
            candidate = get_receipt(bounty_id, args.base)
            if "signature" in candidate:
                receipt, used = candidate, bounty_id
                break
        if receipt is None:
            print("no signed receipt found on the live board", file=sys.stderr)
            return 2

        ok = verify_receipt(receipt, pubkey_hex)
        print(f"receipt fetched     : /receipts/{used}")
        print(f"signer key matches  : {'OK' if receipt.get('signer_pubkey') == pubkey_hex else 'MISMATCH'}")
        print(f"ed25519 signature   : {'VALID' if ok else 'INVALID'}")
        print(f"bounty              : {receipt['bounty_id']} — {receipt['title']!r}")
        print(f"hunter              : {receipt['hunter_id']} ({receipt['hunter_name']})")
        print(f"paid                : net {receipt['net_paid']} DAIL (reward {receipt['reward_dail']}, fee {receipt['fee_dail']})")
        print(f"completed_at        : {receipt['completed_at']}")

        if args.audit:
            audit = fetch_json(f"{args.base}/audit/verify")
            print(f"audit chain         : valid={audit.get('valid')} events={audit.get('events')} persisted={audit.get('persisted_events')}")

        if ok:
            print(f"\nVERIFIED receipt ID: {receipt['bounty_id']}")
            return 0
        print("\nVERIFY FAILED: signature does not check out", file=sys.stderr)
        return 1
    except (urllib.error.URLError, KeyError, OSError) as exc:
        print(f"error talking to the live API: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
