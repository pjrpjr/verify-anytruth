#!/usr/bin/env python3
"""Zero-Dependency Standalone Offline & Online Verification Receipt Auditor.

Pure Python 3 standard library implementation (NO third-party packages required!)
performing full cryptographic and policy verification of Verify-AnyTruth receipts:
  1. Strict signature metadata check (canonicalization == "RFC-8785", digest_algorithm == "sha256")
  2. Strict RFC 8785 JSON Canonicalization Scheme (JCS) SHA-256 recomputation
  3. Public key SPKI DER SHA-256 key_id verification
  4. Pure-Python NIST P-256 (secp256r1) ECDSA SHA-256 signature verification
     (plus openssl fallback for Ed25519 keys)
  5. Zero-defamation neutral prose audit across summary and contradiction fields
  6. Full Sigstore Rekor offline verification against the pinned official Rekor
     ECDSA P-256 public key (logID = c0d23d6a...):
       - log_id match
       - hashedrekord body binding (hash + signature + publicKey)
       - RFC 6962 Merkle inclusion proof at shard-local inclusionProof.logIndex
       - C2SP Signed Note Checkpoint root match + Rekor ECDSA P-256 signature
       - Signed Entry Timestamp (SET) Rekor ECDSA P-256 signature
  7. Optional live online Rekor log lookup (--online-rekor)

Usage:
  python3 verify_receipt_standalone.py receipt.json [--online-rekor] [--json]
  python3 verify_receipt_standalone.py --dir corpus/receipts [--online-rekor] [--json]
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

# Official live public Sigstore Rekor ECDSA P-256 public key
# (GET https://rekor.sigstore.dev/api/v1/log/publicKey)
SIGSTORE_REKOR_PUBLIC_KEY_PEM = (
    "-----BEGIN PUBLIC KEY-----\n"
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwr\n"
    "kBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw==\n"
    "-----END PUBLIC KEY-----\n"
)

# NIST P-256 (secp256r1) domain parameters (FIPS 186-4)
_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_A = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5

_MAX_SAFE_INT = (1 << 53) - 1
_STRING_ESCAPES: dict[int, str] = {
    0x08: "\\b",
    0x09: "\\t",
    0x0A: "\\n",
    0x0C: "\\f",
    0x0D: "\\r",
    0x22: '\\"',
    0x5C: "\\\\",
}

_BANNED_DEFAMATORY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (term, re.compile(rf"\b{re.escape(term)}\b", re.IGNORECASE))
    for term in (
        "scam", "scammer", "scammers", "scamming",
        "fraud", "fraudster", "fraudsters", "fraudulent",
        "criminal", "criminals", "liar", "liars", "lying",
        "illegal", "illegally", "illegitimate",
        "conman", "con-artist", "ponzi", "crook", "crooked",
        "thief", "thieves", "swindler", "hoax", "hoaxer",
        "malicious actor", "cheat", "cheater", "fake company",
        "corrupt", "felon", "guilty", "deceptive intent",
        "intentional deception", "dishonest", "untrustworthy",
        "shady", "sketchy", "bogus",
    )
)


# ---------------------------------------------------------------------------
# Strict RFC 8785 JSON Canonicalization Scheme (JCS)
# ---------------------------------------------------------------------------

def _jcs_string(value: str) -> str:
    out: list[str] = ['"']
    for ch in value:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise ValueError(f"Lone surrogate U+{code:04X} invalid in RFC 8785 JCS")
        esc = _STRING_ESCAPES.get(code)
        if esc is not None:
            out.append(esc)
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _jcs_float(value: float) -> str:
    if not math.isfinite(value):
        raise ValueError(f"Non-finite number invalid in RFC 8785 JCS: {value!r}")
    if value == 0.0:
        return "0"
    neg = value < 0.0
    abs_val = -value if neg else value
    raw = repr(abs_val)
    if "e" in raw or "E" in raw:
        m_str, e_str = raw.lower().split("e", 1)
        exp = int(e_str)
    else:
        m_str, exp = raw, 0
    if "." in m_str:
        ip, fp = m_str.split(".", 1)
        exp -= len(fp)
        combined = ip + fp
    else:
        combined = m_str
    s_lead = combined.lstrip("0")
    digits = s_lead.rstrip("0")
    exp += len(s_lead) - len(digits)
    k = len(digits)
    n = exp + k
    if k <= n <= 21:
        fmt = digits + ("0" * (n - k))
    elif 0 < n <= 21:
        fmt = f"{digits[:n]}.{digits[n:]}"
    elif -6 < n <= 0:
        fmt = f"0.{'0' * (-n)}{digits}"
    else:
        ev = n - 1
        es = "+" if ev >= 0 else "-"
        fmt = f"{digits}e{es}{abs(ev)}" if k == 1 else f"{digits[0]}.{digits[1:]}e{es}{abs(ev)}"
    return f"-{fmt}" if neg else fmt


def canonicalize(obj: Any) -> str:
    if obj is None:
        return "null"
    if isinstance(obj, bool):
        return "true" if obj else "false"
    if isinstance(obj, int):
        return str(obj) if -_MAX_SAFE_INT <= obj <= _MAX_SAFE_INT else _jcs_float(float(obj))
    if isinstance(obj, float):
        return _jcs_float(obj)
    if isinstance(obj, str):
        return _jcs_string(obj)
    if isinstance(obj, (list, tuple)):
        return "[" + ",".join(canonicalize(x) for x in obj) + "]"
    if isinstance(obj, dict):
        items = sorted(obj.items(), key=lambda kv: kv[0].encode("utf-16-be"))
        return "{" + ",".join(f"{_jcs_string(k)}:{canonicalize(v)}" for k, v in items) + "}"
    raise TypeError(f"Unsupported JCS type: {type(obj).__name__}")


def canonicalize_bytes(obj: Any) -> bytes:
    return canonicalize(obj).encode("utf-8")


# ---------------------------------------------------------------------------
# Pure-Python ASN.1 DER + NIST P-256 ECDSA Verification
# ---------------------------------------------------------------------------

def _pem_to_der(pem: str) -> bytes:
    lines = [
        line.strip()
        for line in pem.strip().splitlines()
        if line.strip() and not line.strip().startswith("-----")
    ]
    return base64.b64decode("".join(lines))


def _der_read_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    if offset >= len(data):
        raise ValueError("Unexpected end of ASN.1 DER data")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise ValueError("Truncated ASN.1 DER length")
    first_len = data[offset]
    offset += 1
    if first_len < 0x80:
        length = first_len
    else:
        num_octets = first_len & 0x7F
        if num_octets == 0 or offset + num_octets > len(data):
            raise ValueError("Invalid ASN.1 DER length encoding")
        length = int.from_bytes(data[offset : offset + num_octets], "big")
        offset += num_octets
    if offset + length > len(data):
        raise ValueError("Truncated ASN.1 DER value")
    return tag, data[offset : offset + length], offset + length


def _parse_p256_spki_point(spki_der: bytes) -> tuple[int, int]:
    """Extract uncompressed EC point (x, y) from X.509 SPKI DER for secp256r1."""
    tag, seq_body, end = _der_read_tlv(spki_der, 0)
    if tag != 0x30 or end != len(spki_der):
        raise ValueError("SPKI must be a single ASN.1 SEQUENCE")
    alg_tag, _, pos = _der_read_tlv(seq_body, 0)
    if alg_tag != 0x30:
        raise ValueError("SPKI missing AlgorithmIdentifier SEQUENCE")
    bs_tag, bs_val, pos2 = _der_read_tlv(seq_body, pos)
    if bs_tag != 0x03 or pos2 != len(seq_body) or len(bs_val) != 66 or bs_val[0] != 0x00 or bs_val[1] != 0x04:
        raise ValueError("Expected uncompressed P-256 BIT STRING public key (65 bytes)")
    x = int.from_bytes(bs_val[2:34], "big")
    y = int.from_bytes(bs_val[34:66], "big")
    if (y * y - (x * x * x + _P256_A * x + _P256_B)) % _P256_P != 0:
        raise ValueError("Public key point is not on NIST P-256 curve")
    return x, y


def _parse_ecdsa_der_sig(der_sig: bytes) -> tuple[int, int]:
    tag, seq_body, end = _der_read_tlv(der_sig, 0)
    if tag != 0x30 or end != len(der_sig):
        raise ValueError("ECDSA signature must be ASN.1 SEQUENCE")
    t1, r_bytes, pos = _der_read_tlv(seq_body, 0)
    t2, s_bytes, pos2 = _der_read_tlv(seq_body, pos)
    if t1 != 0x02 or t2 != 0x02 or pos2 != len(seq_body):
        raise ValueError("ECDSA signature SEQUENCE must contain two INTEGERs")
    r = int.from_bytes(r_bytes, "big")
    s = int.from_bytes(s_bytes, "big")
    return r, s


def _ec_add(
    p1: tuple[int, int] | None,
    p2: tuple[int, int] | None,
) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _P256_P == 0:
            return None
        lam = ((3 * x1 * x1 + _P256_A) * pow(2 * y1, -1, _P256_P)) % _P256_P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, -1, _P256_P)) % _P256_P
    x3 = (lam * lam - x1 - x2) % _P256_P
    y3 = (lam * (x1 - x3) - y1) % _P256_P
    return x3, y3


def _ec_mul(k: int, point: tuple[int, int]) -> tuple[int, int] | None:
    res: tuple[int, int] | None = None
    addend: tuple[int, int] | None = point
    while k > 0:
        if k & 1:
            res = _ec_add(res, addend)
        addend = _ec_add(addend, addend)
        k >>= 1
    return res


def verify_ecdsa_p256_sha256(pub_pem: str, der_sig: bytes, message: bytes) -> bool:
    """Verify ASN.1 DER ECDSA P-256 SHA-256 signature in pure Python stdlib."""
    try:
        spki_der = _pem_to_der(pub_pem)
        qx, qy = _parse_p256_spki_point(spki_der)
        r, s = _parse_ecdsa_der_sig(der_sig)
        if not (1 <= r < _P256_N and 1 <= s < _P256_N):
            return False
        z = int.from_bytes(hashlib.sha256(message).digest(), "big")
        w = pow(s, -1, _P256_N)
        u1 = (z * w) % _P256_N
        u2 = (r * w) % _P256_N
        pt = _ec_add(_ec_mul(u1, (_P256_GX, _P256_GY)), _ec_mul(u2, (qx, qy)))
        if pt is None:
            return False
        return (pt[0] % _P256_N) == r
    except Exception:
        return False


def verify_ed25519_openssl(pub_pem: str, sig_bytes: bytes, message: bytes) -> bool:
    """Verify Ed25519 signature via system openssl CLI (fallback for Ed25519 receipts)."""
    with tempfile.TemporaryDirectory() as td:
        pub_p = Path(td) / "pub.pem"
        sig_p = Path(td) / "sig.bin"
        msg_p = Path(td) / "msg.bin"
        pub_p.write_text(pub_pem, encoding="ascii")
        sig_p.write_bytes(sig_bytes)
        msg_p.write_bytes(message)
        proc = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(pub_p), "-rawin", "-in", str(msg_p), "-sigfile", str(sig_p)],
            capture_output=True,
            check=False,
        )
        return proc.returncode == 0


# ---------------------------------------------------------------------------
# RFC 6962 Merkle Proof + Rekor Checkpoint + SET + Zero-Defamation
# ---------------------------------------------------------------------------

def verify_rfc6962_inclusion_proof(
    leaf_hash: bytes,
    leaf_index: int,
    tree_size: int,
    proof_hashes: list[bytes],
    expected_root: bytes,
) -> bool:
    if leaf_index < 0 or tree_size <= 0 or leaf_index >= tree_size:
        return False
    fn = leaf_index
    sn = tree_size - 1
    current = leaf_hash
    for sibling in proof_hashes:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            current = hashlib.sha256(b"\x01" + sibling + current).digest()
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            current = hashlib.sha256(b"\x01" + current + sibling).digest()
        fn >>= 1
        sn >>= 1
    return sn == 0 and current == expected_root


def audit_zero_defamation(receipt: dict[str, Any]) -> list[str]:
    payload = receipt.get("payload") or {}
    texts: list[tuple[str, str]] = [("payload.summary", str(payload.get("summary", "")))]
    for c in payload.get("contradictions") or []:
        code = str(c.get("code", ""))
        texts.append((f"contradiction[{code}].detail", str(c.get("detail", ""))))
        texts.append((f"contradiction[{code}].observed", str(c.get("observed", ""))))
    violations: list[str] = []
    for field_name, txt in texts:
        for term, pat in _BANNED_DEFAMATORY_PATTERNS:
            if pat.search(txt):
                violations.append(f"{field_name} contains prohibited term {term!r}")
    return violations


def verify_receipt_dict(
    receipt: dict[str, Any],
    *,
    online_rekor: bool = False,
    rekor_public_key_pem: str = SIGSTORE_REKOR_PUBLIC_KEY_PEM,
) -> dict[str, Any]:
    errors: list[str] = []
    payload = receipt.get("payload")
    sig = receipt.get("signature")
    if not isinstance(payload, dict) or not isinstance(sig, dict):
        return {
            "valid": False,
            "errors": ["Receipt missing required 'payload' or 'signature' object"],
        }

    # 1. Strict signature metadata
    metadata_ok = True
    if sig.get("canonicalization") != "RFC-8785":
        metadata_ok = False
        errors.append(f"Invalid signature.canonicalization={sig.get('canonicalization')!r} (expected 'RFC-8785')")
    if sig.get("digest_algorithm") != "sha256":
        metadata_ok = False
        errors.append(f"Invalid signature.digest_algorithm={sig.get('digest_algorithm')!r} (expected 'sha256')")

    # 2. Zero-defamation audit
    defam_errors = audit_zero_defamation(receipt)
    defamation_ok = len(defam_errors) == 0
    errors.extend(defam_errors)

    # 3. RFC-8785 canonical SHA-256
    canon_bytes = canonicalize_bytes(payload)
    computed_sha = hashlib.sha256(canon_bytes).hexdigest()
    canonical_hash_ok = computed_sha == sig.get("canonical_sha256")
    if not canonical_hash_ok:
        errors.append(f"Canonical SHA-256 mismatch: computed={computed_sha} vs declared={sig.get('canonical_sha256')}")

    # 4. Key ID + cryptographic signature
    pub_pem = str(sig.get("public_key_pem", ""))
    key_id_ok = False
    signature_ok = False
    try:
        pub_der = _pem_to_der(pub_pem)
        computed_kid = hashlib.sha256(pub_der).hexdigest()
        key_id_ok = computed_kid == sig.get("key_id")
        if not key_id_ok:
            errors.append(f"key_id mismatch: computed={computed_kid} vs declared={sig.get('key_id')}")
        sig_bytes = base64.b64decode(str(sig.get("signature_b64", "")), validate=True)
        alg = sig.get("signature_algorithm")
        if alg == "ecdsa-p256-sha256":
            signature_ok = verify_ecdsa_p256_sha256(pub_pem, sig_bytes, canon_bytes)
        elif alg == "ed25519":
            signature_ok = verify_ed25519_openssl(pub_pem, sig_bytes, canon_bytes)
        else:
            errors.append(f"Unsupported signature_algorithm={alg!r}")
        if not signature_ok and alg in {"ecdsa-p256-sha256", "ed25519"}:
            errors.append("Cryptographic signature verification failed")
    except Exception as exc:
        errors.append(f"Signature/key parse error: {exc}")

    # 5. Rekor full offline proof (body binding + log_id + RFC-6962 Merkle + checkpoint sig + SET sig)
    rk = receipt.get("rekor")
    rekor_present = rk is not None
    rekor_body_ok: bool | None = None
    rekor_merkle_ok: bool | None = None
    rekor_ckpt_ok: bool | None = None
    rekor_set_ok: bool | None = None
    rekor_online_ok: bool | None = None

    if rekor_present:
        try:
            if not isinstance(rk, dict):
                raise ValueError("rekor block must be an object")
            rk_pub_der = _pem_to_der(rekor_public_key_pem)
            expected_log_id = hashlib.sha256(rk_pub_der).hexdigest()
            expected_hint = bytes.fromhex(expected_log_id)[:4]

            log_id = str(rk.get("log_id", "")).lower()
            log_id_ok = log_id == expected_log_id
            if not log_id_ok:
                errors.append(f"Rekor log_id={log_id!r} != pinned {expected_log_id!r}")

            body_b64 = str(rk.get("body_b64", ""))
            raw_entry = base64.b64decode(body_b64, validate=True)
            entry_obj = json.loads(raw_entry.decode("utf-8"))
            spec = entry_obj.get("spec") or {}
            rk_hash = ((spec.get("data") or {}).get("hash") or {}).get("value")
            rk_sig = (spec.get("signature") or {}).get("content")
            rk_pub_b64 = ((spec.get("signature") or {}).get("publicKey") or {}).get("content")
            rk_pub_decoded = base64.b64decode(rk_pub_b64).decode("ascii") if rk_pub_b64 else ""

            rekor_body_ok = (
                log_id_ok
                and entry_obj.get("kind") == "hashedrekord"
                and rk_hash == sig.get("canonical_sha256")
                and rk_sig == sig.get("signature_b64")
                and rk_pub_decoded.strip() == pub_pem.strip()
            )
            if not rekor_body_ok and log_id_ok:
                errors.append("Rekor hashedrekord body does not match receipt digest/signature/public_key")

            ip = rk.get("inclusion_proof") or {}
            tree_size = int(ip["treeSize"])
            shard_idx = int(ip["logIndex"])
            root_hex = str(ip["rootHash"]).lower()
            proof_hashes = [bytes.fromhex(h) for h in (ip.get("hashes") or [])]
            leaf_hash = hashlib.sha256(b"\x00" + raw_entry).digest()

            merkle_raw_ok = verify_rfc6962_inclusion_proof(
                leaf_hash, shard_idx, tree_size, proof_hashes, bytes.fromhex(root_hex)
            )
            if not merkle_raw_ok:
                errors.append("Rekor RFC 6962 Merkle inclusion proof failed")

            # Signed checkpoint note
            ckpt = str(ip.get("checkpoint", ""))
            rekor_ckpt_ok = False
            if not ckpt.strip() or "\n\n" not in ckpt:
                errors.append("Rekor checkpoint missing or malformed")
            else:
                note_body, sig_sec = ckpt.split("\n\n", 1)
                blines = note_body.splitlines()
                if len(blines) < 3:
                    errors.append("Rekor checkpoint note body too short")
                else:
                    c_size = int(blines[1].strip())
                    c_root = base64.b64decode(blines[2].strip()).hex().lower()
                    if c_size != tree_size or c_root != root_hex:
                        errors.append("Rekor checkpoint treeSize/rootHash mismatch")
                    else:
                        signed_note_bytes = (note_body + "\n").encode("utf-8")
                        for sline in sig_sec.splitlines():
                            sline = sline.strip()
                            if not sline.startswith("\u2014 "):
                                continue
                            toks = sline[2:].strip().split()
                            if len(toks) < 2:
                                continue
                            raw_s = base64.b64decode(toks[-1], validate=True)
                            if len(raw_s) > 4 and raw_s[:4] == expected_hint:
                                if verify_ecdsa_p256_sha256(rekor_public_key_pem, raw_s[4:], signed_note_bytes):
                                    rekor_ckpt_ok = True
                                    break
                        if not rekor_ckpt_ok:
                            errors.append("Rekor checkpoint ECDSA P-256 signature verification failed")

            # Signed Entry Timestamp (SET)
            set_b64 = rk.get("signed_entry_timestamp")
            rekor_set_ok = False
            if not set_b64:
                errors.append("Rekor signedEntryTimestamp (SET) missing")
            else:
                set_sig = base64.b64decode(str(set_b64), validate=True)
                set_payload = canonicalize_bytes(
                    {
                        "body": body_b64,
                        "integratedTime": int(rk["integrated_time"]),
                        "logID": str(rk["log_id"]),
                        "logIndex": int(rk["log_index"]),
                    }
                )
                rekor_set_ok = verify_ecdsa_p256_sha256(rekor_public_key_pem, set_sig, set_payload)
                if not rekor_set_ok:
                    errors.append("Rekor Signed Entry Timestamp (SET) ECDSA P-256 signature verification failed")

            rekor_merkle_ok = merkle_raw_ok and rekor_ckpt_ok and rekor_set_ok and log_id_ok
        except Exception as exc:
            rekor_body_ok = bool(rekor_body_ok)
            rekor_merkle_ok = False
            rekor_ckpt_ok = bool(rekor_ckpt_ok)
            rekor_set_ok = bool(rekor_set_ok)
            errors.append(f"Rekor offline verification error: {exc}")

        # 6. Optional live online Rekor lookup (isolated from offline Merkle verification status)
        if online_rekor:
            try:
                entry_url = str(rk.get("entry_url", ""))
                body_b64_expected = str(rk.get("body_b64", ""))
                live_bytes: bytes | None = None
                last_net_err: Exception | None = None
                for _attempt in range(2):
                    try:
                        req = urllib.request.Request(
                            entry_url,
                            headers={"Accept": "application/json", "User-Agent": "Verify-AnyTruth-Standalone/0.3"},
                        )
                        with urllib.request.urlopen(req, timeout=25) as resp:
                            live_bytes = resp.read()
                            last_net_err = None
                            break
                    except Exception as net_exc:
                        last_net_err = net_exc
                if live_bytes is None and last_net_err is not None:
                    # Fallback to system curl when ancient macOS /usr/bin/python3 LibreSSL rejects TLS 1.3
                    proc_curl = subprocess.run(
                        ["curl", "-fsSL", "--max-time", "25", "-H", "Accept: application/json", entry_url],
                        capture_output=True,
                        check=False,
                    )
                    if proc_curl.returncode == 0 and proc_curl.stdout:
                        live_bytes = proc_curl.stdout
                    else:
                        raise last_net_err
                assert live_bytes is not None
                live_json = json.loads(live_bytes.decode("utf-8"))
                _, live_entry = next(iter(live_json.items()))
                rekor_online_ok = (
                    str(live_entry.get("body")) == body_b64_expected
                    and int(live_entry.get("logIndex", -1)) == int(rk["log_index"])
                    and int(live_entry.get("integratedTime", -1)) == int(rk["integrated_time"])
                )
                if not rekor_online_ok:
                    errors.append("Live Rekor log entry differs from stored receipt proof")
            except Exception as exc:
                rekor_online_ok = False
                errors.append(f"Rekor online verification error: {exc}")

    valid = (
        metadata_ok
        and canonical_hash_ok
        and signature_ok
        and key_id_ok
        and defamation_ok
        and (
            not rekor_present
            or (
                bool(rekor_body_ok)
                and bool(rekor_merkle_ok)
                and bool(rekor_ckpt_ok)
                and bool(rekor_set_ok)
                and (not online_rekor or bool(rekor_online_ok))
            )
        )
    )
    return {
        "valid": valid,
        "receipt_id": payload.get("receipt_id"),
        "verdict_tier": payload.get("verdict_tier"),
        "canonical_hash_ok": canonical_hash_ok,
        "signature_ok": signature_ok,
        "key_id_ok": key_id_ok,
        "defamation_ok": defamation_ok,
        "rekor_present": rekor_present,
        "rekor_body_binding_ok": rekor_body_ok,
        "rekor_merkle_proof_ok": rekor_merkle_ok,
        "rekor_checkpoint_sig_ok": rekor_ckpt_ok,
        "rekor_set_sig_ok": rekor_set_ok,
        "rekor_online_ok": rekor_online_ok,
        "computed_canonical_sha256": computed_sha,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Zero-dependency standalone verifier for Verify-AnyTruth cryptographic Verification Receipts."
    )
    parser.add_argument("receipt_file", nargs="?", type=Path, help="Single receipt JSON file to verify.")
    parser.add_argument("--dir", type=Path, dest="receipt_dir", default=None, help="Verify all *.json receipts in directory.")
    parser.add_argument("--online-rekor", action="store_true", help="Cross-check Rekor proofs against live rekor.sigstore.dev.")
    parser.add_argument("--json", action="store_true", dest="json_output", help="Emit JSON output.")
    args = parser.parse_args(argv)

    if args.receipt_dir is not None:
        files = sorted(
            p for p in args.receipt_dir.glob("*.json")
            if p.name != "corpus_ledger.json"
        )
        if not files:
            print(f"No receipt JSON files found in {args.receipt_dir}", file=sys.stderr)
            return 2
        batch_results: list[dict[str, Any]] = []
        passed = 0
        rekor_verified = 0
        for fp in files:
            data = json.loads(fp.read_text(encoding="utf-8"))
            res = verify_receipt_dict(data, online_rekor=args.online_rekor)
            res["file"] = fp.name
            batch_results.append(res)
            if res["valid"]:
                passed += 1
            if res.get("rekor_present") and res.get("rekor_merkle_proof_ok"):
                rekor_verified += 1
        all_ok = passed == len(files)
        summary = {
            "valid": all_ok,
            "total": len(files),
            "passed": passed,
            "failed": len(files) - passed,
            "rekor_verified": rekor_verified,
            "online_rekor": args.online_rekor,
            "results": batch_results,
        }
        if args.json_output:
            print(json.dumps(summary, indent=2))
        else:
            print(
                f"[STANDALONE VERIFIER] {'PASS' if all_ok else 'FAIL'} | "
                f"verified={passed}/{len(files)} rekor_ok={rekor_verified} online={args.online_rekor}"
            )
            for r in batch_results:
                if not r["valid"]:
                    print(f"  [FAIL] {r['file']}: {r['errors']}")
        return 0 if all_ok else 1

    if args.receipt_file is None:
        parser.error("Provide either a receipt_file or --dir <folder>")

    data = json.loads(args.receipt_file.read_text(encoding="utf-8"))
    res = verify_receipt_dict(data, online_rekor=args.online_rekor)
    if args.json_output:
        print(json.dumps(res, indent=2))
    else:
        print(f"Verification Status : {'VALID' if res['valid'] else 'INVALID'}")
        print(f"RFC-8785 SHA-256    : {'OK' if res['canonical_hash_ok'] else 'FAIL'} ({res['computed_canonical_sha256']})")
        print(f"Crypto Signature    : {'OK' if res['signature_ok'] else 'FAIL'}")
        print(f"Key ID Match        : {'OK' if res['key_id_ok'] else 'FAIL'}")
        print(f"Zero-Defamation     : {'OK' if res['defamation_ok'] else 'FAIL'}")
        if res["rekor_present"]:
            print(f"Rekor Body Binding  : {'OK' if res['rekor_body_binding_ok'] else 'FAIL'}")
            print(f"Rekor Merkle Proof  : {'OK' if res['rekor_merkle_proof_ok'] else 'FAIL'}")
            print(f"Rekor Checkpoint Sig: {'OK' if res['rekor_checkpoint_sig_ok'] else 'FAIL'}")
            print(f"Rekor SET Sig       : {'OK' if res['rekor_set_sig_ok'] else 'FAIL'}")
            if args.online_rekor:
                print(f"Rekor Online Check  : {'OK' if res['rekor_online_ok'] else 'FAIL'}")
        if res["errors"]:
            print("Errors:")
            for err in res["errors"]:
                print(f"  - {err}")
    return 0 if res["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
