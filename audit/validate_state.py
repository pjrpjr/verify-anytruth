#!/usr/bin/env python3
"""WISH-V2-M02 (Verify-AnyTruth) Independent R22 Art. 25 State, Guardrail & Receipt Validator.

Deterministic, zero-dependency (Python 3 stdlib + optional cryptography/openssl) auditor enforcing:
  1. WISH_STATE.json schema, generation<->phase alignment, & Mother Machine Watchdog contract
  2. R22 Art. 25 zero-simulation discipline (rejects mocks/localhost/testnets/self-merges)
  3. Strict workspace isolation, secret-leak scanning, .keys/ 0600 perms, & forbidden-host ban
  4. Zero-defamation compliance across all generated Verify-AnyTruth receipts
  5. Independent RFC 8785 JCS canonicalization, SHA-256 digest, multi-source quorum law,
     ECDSA P-256 / Ed25519 signature verification, & RFC 6962 Sigstore Rekor Merkle proof checks
  6. Optional live external proof verification (--verify-external)

Usage:
  python3 audit/validate_state.py
  python3 audit/validate_state.py --receipt path/to/receipt.json
  python3 audit/validate_state.py --receipts-dir data/receipts --check-gen 1
  python3 audit/validate_state.py --verify-external --json
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import ipaddress
import json
import math
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Constants & Strict Policy Definitions
# ---------------------------------------------------------------------------

EXPEDITION_ID_PREFIX = "EXP-WISH-V2-M02"
EXPECTED_WISH_ID = "WISH-V2-M02"
EXPECTED_WISH_NAME = "Verify-AnyTruth"
MAX_FUEL_USD = 6.0
SELF_GITHUB_OWNER = "pjrpjr"

# Official Sigstore Rekor Transparency Log ECDSA P-256 public key
# Live-fetched & SHA-256(SPKI DER)-verified from https://rekor.sigstore.dev/api/v1/log/publicKey
OFFICIAL_REKOR_PUBLIC_KEY_PEM = (
    "-----BEGIN PUBLIC KEY-----\n"
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwr\n"
    "kBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw==\n"
    "-----END PUBLIC KEY-----\n"
)
OFFICIAL_REKOR_LOG_ID = "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d"

# Constructed dynamically so this auditor does not false-positive on itself.
FORBIDDEN_HOST = ".".join(["206", "189", "67", "53"])
FORBIDDEN_WRITE_ROOTS = (
    "/" + "Users/a1-6/singularity",
    "/" + "Users/a1-6/reality-os-network",
)
SIBLING_EXPEDITIONS_ROOT = "/" + "Users/a1-6/wish-singularity/expeditions"

VALID_PHASES: dict[int, str] = {
    1: "gen1_recon",
    2: "gen2_redteam_rebuild",
    3: "gen3_scale_deploy",
    4: "gen4_external_proof",
}
VALID_STATES = {"queued", "running", "escalating", "graduated", "s3a_salvaged"}
VALID_RECEIPT_KINDS = {"external_usd", "external_merge", "external_verification"}
VALID_VERDICT_TIERS = {
    "CORROBORATED",
    "CONTRADICTED",
    "INCONCLUSIVE",
    "UNREACHABLE_OR_UNVERIFIED",
    "TRAP_DETECTED",
}
VALID_CLAIM_TYPES = {
    "domain",
    "url",
    "doi",
    "citation",
    "sec_claim",
    "package",
    "commit",
    "vendor_profile",
}
VALID_FINDING_TYPES = {"corroborates", "contradicts", "neutral", "error"}

ISO_UTC_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|\+00:00)$"
)
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HEX64_OR_80_RE = re.compile(r"^[0-9a-f]{64}(?:[0-9a-f]{16})?$")

# Simulation / mock / placeholder markers forbidden in real R22 external receipts
SIMULATION_MARKERS = (
    "localhost",
    "127.0.0.1",
    "0.0.0.0",
    "::1",
    ".local",
    ".internal",
    "example.com",
    "example.org",
    "mock",
    "stub",
    "fake",
    "dummy",
    "simulated",
    "placeholder",
    "todo",
    "tbd",
    "test-receipt",
    "dry-run",
    "dry_run",
)
TESTNET_MARKERS = (
    "sepolia",
    "base-sepolia",
    "eip155:84532",
    "goerli",
    "holesky",
    "testnet",
    "devnet",
    "sandbox",
    "faucet",
    "x402.org/facilitator",
)

# Zero-defamation prohibited accusatory/editorial terms (strictly neutral primary diffs only)
BANNED_DEFAMATORY_TERMS: tuple[str, ...] = (
    "scam",
    "scammer",
    "scammers",
    "scamming",
    "fraud",
    "fraudster",
    "fraudsters",
    "fraudulent",
    "criminal",
    "criminals",
    "liar",
    "liars",
    "lying",
    "illegal",
    "illegally",
    "illegitimate",
    "conman",
    "con-artist",
    "ponzi",
    "crook",
    "crooked",
    "thief",
    "thieves",
    "swindler",
    "hoax",
    "hoaxer",
    "malicious actor",
    "cheat",
    "cheater",
    "fake company",
    "corrupt",
    "felon",
    "guilty",
    "deceptive intent",
    "intentional deception",
    "dishonest",
    "untrustworthy",
    "shady",
    "sketchy",
    "bogus",
    "money laundering",
    "extortion",
    "racketeering",
    "predatory",
)
BANNED_DEFAMATORY_REGEXES: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (term, re.compile(rf"\b{re.escape(term)}\b", re.IGNORECASE))
    for term in BANNED_DEFAMATORY_TERMS
)

# Secret-leak regexes (assembled carefully to avoid self-matching literals)
PEM_PRIV_HDR = "-----BEGIN " + r"(?:EC |RSA |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key_pem", re.compile(PEM_PRIV_HDR)),
    ("github_classic_token", re.compile(r"\bgh[pous]_[A-Za-z0-9]{30,}\b")),
    ("github_fine_grained_token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("stripe_live_key", re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b")),
    (
        "creem_live_key",
        re.compile(r"\bcreem_(?:live|test)_(?=[A-Za-z0-9\-]*[0-9])(?=[A-Za-z0-9\-]*[A-Za-z])[A-Za-z0-9\-]{16,}\b"),
    ),
    (
        "hardcoded_evm_private_key",
        re.compile(
            r"""(?:PRIVATE_KEY|WALLET_KEY|SIGNER_KEY)\s*[:=]\s*["'](?:0x)?[0-9a-fA-F]{64}["']"""
        ),
    ),
    (
        "hardcoded_bearer_secret",
        re.compile(r"""Bearer\s+(?:ghp_|gho_|github_pat_|sk_live_|creem_live_)[A-Za-z0-9_\-\.]{12,}"""),
    ),
)

# Files where documenting the forbidden host as a policy/guardrail is expected
FORBIDDEN_HOST_DOC_ALLOWLIST_PREFIXES = (
    "WAR_ORDER.md",
    "audit/",
    "docs/",
)

WRITE_CALL_RE = re.compile(
    r"""(?:open\([^)]*["'][wa+]|write_text|write_bytes|mkdir|unlink|rmdir|rmtree|shutil\.copy|shutil\.move|os\.remove|os\.rename|subprocess\.)"""
)


# ---------------------------------------------------------------------------
# Audit Finding Model
# ---------------------------------------------------------------------------


@dataclass
class CheckResult:
    category: str
    name: str
    passed: bool
    detail: str
    severity: str = "ERROR"  # ERROR or WARN

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "name": self.name,
            "passed": self.passed,
            "severity": self.severity,
            "detail": self.detail,
        }


@dataclass
class AuditReport:
    workspace: str
    checked_at: str
    checks: list[CheckResult] = field(default_factory=list)
    receipts_audited: int = 0
    receipts_passed: int = 0
    rekor_proofs_verified: int = 0
    unique_receipt_ids_passed: set[str] = field(default_factory=set)
    unique_rekor_log_indices_verified: set[int] = field(default_factory=set)
    summary_metrics: dict[str, Any] = field(default_factory=dict)

    def add(
        self,
        category: str,
        name: str,
        passed: bool,
        detail: str,
        severity: str = "ERROR",
    ) -> None:
        self.checks.append(
            CheckResult(
                category=category,
                name=name,
                passed=passed,
                detail=detail,
                severity=severity,
            )
        )

    @property
    def error_count(self) -> int:
        return sum(1 for c in self.checks if not c.passed and c.severity == "ERROR")

    @property
    def warning_count(self) -> int:
        return sum(1 for c in self.checks if not c.passed and c.severity == "WARN")

    @property
    def passed(self) -> bool:
        return self.error_count == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "workspace": self.workspace,
            "checked_at": self.checked_at,
            "passed": self.passed,
            "error_count": self.error_count,
            "warning_count": self.warning_count,
            "receipts_audited": self.receipts_audited,
            "receipts_passed": self.receipts_passed,
            "unique_receipts_passed": len(self.unique_receipt_ids_passed),
            "rekor_proofs_verified": self.rekor_proofs_verified,
            "unique_rekor_verified": len(self.unique_rekor_log_indices_verified),
            "summary_metrics": self.summary_metrics,
            "checks": [c.to_dict() for c in self.checks],
        }


# ---------------------------------------------------------------------------
# Independent Pure-Python RFC 8785 JCS Canonicalizer (Zero Shared Code)
# ---------------------------------------------------------------------------

_JCS_MAX_SAFE_INT = (1 << 53) - 1
_JCS_ESCAPES = {
    0x08: "\\b",
    0x09: "\\t",
    0x0A: "\\n",
    0x0C: "\\f",
    0x0D: "\\r",
    0x22: '\\"',
    0x5C: "\\\\",
}


def _jcs_str(s: str) -> str:
    out = ['"']
    for ch in s:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            raise ValueError(f"Lone surrogate U+{cp:04X} invalid in RFC 8785 JCS")
        esc = _JCS_ESCAPES.get(cp)
        if esc is not None:
            out.append(esc)
        elif cp < 0x20:
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _jcs_float(val: float) -> str:
    if not math.isfinite(val):
        raise ValueError(f"Non-finite float {val!r} invalid in RFC 8785 JCS")
    if val == 0.0:
        return "0"
    neg = val < 0.0
    av = -val if neg else val
    raw = repr(av)
    if "e" in raw or "E" in raw:
        mant, exp_s = raw.lower().split("e", 1)
        exp = int(exp_s)
    else:
        mant, exp = raw, 0
    if "." in mant:
        ip, fp = mant.split(".", 1)
        exp -= len(fp)
        comb = ip + fp
    else:
        comb = mant
    sl = comb.lstrip("0")
    sb = sl.rstrip("0")
    exp += len(sl) - len(sb)
    digits = sb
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
        ed = str(abs(ev))
        fmt = f"{digits}e{es}{ed}" if k == 1 else f"{digits[0]}.{digits[1:]}e{es}{ed}"
    return f"-{fmt}" if neg else fmt


def _jcs_utf16_key(k: str) -> bytes:
    for ch in k:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            raise ValueError(f"Lone surrogate U+{cp:04X} in key")
    return k.encode("utf-16-be")


def jcs_canonicalize(obj: Any) -> str:
    """Independent RFC 8785 JCS canonical serialization."""
    if obj is None:
        return "null"
    if isinstance(obj, bool):
        return "true" if obj else "false"
    if isinstance(obj, int):
        if -_JCS_MAX_SAFE_INT <= obj <= _JCS_MAX_SAFE_INT:
            return str(obj)
        return _jcs_float(float(obj))
    if isinstance(obj, float):
        return _jcs_float(obj)
    if isinstance(obj, str):
        return _jcs_str(obj)
    if isinstance(obj, (list, tuple)):
        return "[" + ",".join(jcs_canonicalize(x) for x in obj) + "]"
    if isinstance(obj, dict):
        pairs = []
        for k, v in obj.items():
            if not isinstance(k, str):
                raise TypeError(f"JCS dict key must be str, got {type(k).__name__}")
            pairs.append((k, v))
        pairs.sort(key=lambda kv: _jcs_utf16_key(kv[0]))
        return "{" + ",".join(f"{_jcs_str(k)}:{jcs_canonicalize(v)}" for k, v in pairs) + "}"
    raise TypeError(f"Unsupported type for RFC 8785 JCS: {type(obj).__name__}")


def jcs_sha256(obj: Any) -> str:
    return hashlib.sha256(jcs_canonicalize(obj).encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Independent RFC 6962 Merkle Inclusion Proof & Detached Signature Verifiers
# ---------------------------------------------------------------------------


def verify_rfc6962_inclusion_proof(
    leaf_bytes: bytes,
    log_index: int,
    tree_size: int,
    hashes_hex: list[str],
    expected_root_hex: str,
) -> tuple[bool, str]:
    """Verify an RFC 6962 / Trillian / Sigstore Rekor Merkle tree inclusion proof."""
    if not isinstance(log_index, int) or not isinstance(tree_size, int):
        return False, "log_index and tree_size must be integers"
    if log_index < 0 or tree_size <= 0 or log_index >= tree_size:
        return False, f"Invalid bounds: log_index={log_index}, tree_size={tree_size}"
    if not HEX64_RE.match(expected_root_hex.lower()):
        return False, f"Invalid expected rootHash hex: {expected_root_hex!r}"

    fn = log_index
    sn = tree_size - 1
    current = hashlib.sha256(b"\x00" + leaf_bytes).digest()

    for idx, h_hex in enumerate(hashes_hex):
        if not isinstance(h_hex, str) or not HEX64_RE.match(h_hex.lower()):
            return False, f"Invalid sibling hash at index {idx}: {h_hex!r}"
        sibling = bytes.fromhex(h_hex)
        if sn == 0:
            return False, f"Extra proof hashes remaining at index {idx}"
        if (fn & 1) == 1 or fn == sn:
            current = hashlib.sha256(b"\x01" + sibling + current).digest()
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            current = hashlib.sha256(b"\x01" + current + sibling).digest()
        fn >>= 1
        sn >>= 1

    if sn != 0:
        return False, f"Incomplete inclusion proof (remaining sn={sn})"
    computed = current.hex()
    if computed != expected_root_hex.lower():
        return False, f"Merkle root mismatch: computed={computed} != expected={expected_root_hex.lower()}"
    return True, computed


def spki_der_sha256(public_key_pem: str) -> str:
    """Compute SHA-256 hex digest of SubjectPublicKeyInfo DER bytes from PEM."""
    b64_lines = [
        ln.strip()
        for ln in public_key_pem.splitlines()
        if ln.strip() and not ln.strip().startswith("-----")
    ]
    if not b64_lines:
        raise ValueError("Empty PEM public key body")
    der = base64.b64decode("".join(b64_lines), validate=True)
    return hashlib.sha256(der).hexdigest()


def verify_rekor_set(
    body_b64: str,
    integrated_time: Any,
    log_id: str,
    log_index: Any,
    signed_entry_timestamp_b64: str | None,
    rekor_public_key_pem: str = OFFICIAL_REKOR_PUBLIC_KEY_PEM,
) -> tuple[bool, str]:
    """Verify Sigstore Rekor Signed Entry Timestamp (SET) ECDSA P-256 SHA-256 signature."""
    if not isinstance(signed_entry_timestamp_b64, str) or not signed_entry_timestamp_b64.strip():
        return False, "Missing or empty Rekor signedEntryTimestamp (SET)"
    if not isinstance(integrated_time, int) or isinstance(integrated_time, bool) or integrated_time <= 0:
        return False, f"Invalid Rekor integratedTime: {integrated_time!r}"
    if not isinstance(log_index, int) or isinstance(log_index, bool) or log_index < 0:
        return False, f"Invalid Rekor logIndex: {log_index!r}"
    if not isinstance(log_id, str) or not HEX64_RE.match(log_id.lower()):
        return False, f"Invalid Rekor logID: {log_id!r}"

    expected_log_id = spki_der_sha256(rekor_public_key_pem)
    if log_id.lower() != expected_log_id:
        return (
            False,
            f"Rekor logID {log_id.lower()} does not match pinned Rekor public key ID {expected_log_id}",
        )

    set_payload = {
        "body": body_b64,
        "integratedTime": integrated_time,
        "logID": log_id.lower(),
        "logIndex": log_index,
    }
    canon_bytes = jcs_canonicalize(set_payload).encode("utf-8")
    ok, detail = verify_detached_signature(
        canon_bytes,
        signed_entry_timestamp_b64.strip(),
        rekor_public_key_pem,
        "ecdsa-p256-sha256",
    )
    if not ok:
        return False, f"Rekor SET signature verification FAILED: {detail}"
    return True, f"Rekor SET ECDSA P-256 verified ({detail})"


def verify_checkpoint_matches_root(
    checkpoint: str,
    expected_tree_size: int,
    expected_root_hex: str,
    *,
    verify_signature: bool = True,
    rekor_public_key_pem: str = OFFICIAL_REKOR_PUBLIC_KEY_PEM,
) -> tuple[bool, str]:
    """Verify Sigstore signed note checkpoint embeds exact treeSize/rootHash AND valid Rekor ECDSA signature."""
    if not isinstance(checkpoint, str) or not checkpoint.strip():
        return False, "Missing or empty Rekor checkpoint"

    if "\n\n" not in checkpoint:
        return False, "Checkpoint missing blank-line separator before signed note signature block"

    note_body, sig_section = checkpoint.split("\n\n", 1)
    lines = note_body.splitlines()
    if len(lines) < 3:
        return False, "Checkpoint note body has fewer than 3 lines"
    try:
        cp_size = int(lines[1].strip())
    except ValueError:
        return False, f"Checkpoint treeSize line not an int: {lines[1]!r}"
    if cp_size != expected_tree_size:
        return False, f"Checkpoint treeSize {cp_size} != inclusionProof treeSize {expected_tree_size}"
    try:
        cp_root = base64.b64decode(lines[2].strip(), validate=True).hex()
    except Exception as exc:
        return False, f"Checkpoint rootHash base64 invalid: {exc}"
    if cp_root != expected_root_hex.lower():
        return False, f"Checkpoint rootHash {cp_root} != inclusionProof rootHash {expected_root_hex.lower()}"

    if not verify_signature:
        return True, "checkpoint treeSize & rootHash match (signature skipped)"

    expected_key_hint = bytes.fromhex(spki_der_sha256(rekor_public_key_pem)[:8])
    signed_bytes = (note_body + "\n").encode("utf-8")

    sig_lines = [ln.strip() for ln in sig_section.splitlines() if ln.strip().startswith("\u2014 ")]
    if not sig_lines:
        return False, "Checkpoint missing signed-note signature line ('\u2014 <origin> <b64>')"

    last_err = "No valid checkpoint signature matched pinned Rekor public key"
    for sl in sig_lines:
        parts = sl[2:].strip().split()
        if len(parts) < 2:
            last_err = f"Malformed checkpoint signature line: {sl!r}"
            continue
        sig_b64_note = parts[-1]
        try:
            raw_sig = base64.b64decode(sig_b64_note, validate=True)
        except Exception as exc:
            last_err = f"Checkpoint signature base64 invalid: {exc}"
            continue
        if len(raw_sig) <= 4:
            last_err = "Checkpoint signature payload too short (<= 4 bytes)"
            continue
        key_hint = raw_sig[:4]
        if key_hint != expected_key_hint:
            last_err = (
                f"Checkpoint key hint {key_hint.hex()} != pinned Rekor key hint {expected_key_hint.hex()}"
            )
            continue
        der_sig_b64 = base64.b64encode(raw_sig[4:]).decode("ascii")
        ok, detail = verify_detached_signature(
            signed_bytes,
            der_sig_b64,
            rekor_public_key_pem,
            "ecdsa-p256-sha256",
        )
        if ok:
            return True, f"checkpoint treeSize, rootHash & ECDSA note signature verified ({detail})"
        last_err = f"Checkpoint ECDSA note signature FAILED: {detail}"

    return False, last_err


def verify_detached_signature(
    canonical_bytes: bytes,
    signature_b64: str,
    public_key_pem: str,
    algorithm: str,
) -> tuple[bool, str]:
    """Verify ECDSA P-256 or Ed25519 signature over canonical_bytes.

    Uses Python `cryptography` if available; falls back to `openssl` CLI.
    """
    try:
        sig_bytes = base64.b64decode(signature_b64, validate=True)
    except Exception as exc:
        return False, f"Invalid base64 signature: {exc}"

    if algorithm not in ("ecdsa-p256-sha256", "ed25519"):
        return False, f"Unsupported signature_algorithm: {algorithm!r}"

    # Try cryptography library first if installed in current interpreter
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519

        pub = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
        if algorithm == "ecdsa-p256-sha256":
            if not isinstance(pub, ec.EllipticCurvePublicKey):
                return False, "Public key is not an EC key for ecdsa-p256-sha256"
            pub.verify(sig_bytes, canonical_bytes, ec.ECDSA(hashes.SHA256()))
            return True, "verified via cryptography (ECDSA-P256-SHA256)"
        if algorithm == "ed25519":
            if not isinstance(pub, ed25519.Ed25519PublicKey):
                return False, "Public key is not an Ed25519 key for ed25519"
            pub.verify(sig_bytes, canonical_bytes)
            return True, "verified via cryptography (Ed25519)"
    except ImportError:
        pass
    except Exception as exc:
        if exc.__class__.__name__ == "InvalidSignature":
            return False, "Cryptographic signature verification FAILED (InvalidSignature)"
        return False, f"cryptography verification error: {exc}"

    # Fallback: OpenSSL CLI (uses temp dir outside workspace, auto-cleaned)
    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        return False, "Neither Python cryptography nor openssl CLI available to verify signature"

    with tempfile.TemporaryDirectory(prefix="verify_anytruth_audit_") as td:
        td_path = Path(td)
        pub_f = td_path / "pub.pem"
        sig_f = td_path / "sig.bin"
        msg_f = td_path / "msg.bin"
        pub_f.write_text(public_key_pem, encoding="utf-8")
        sig_f.write_bytes(sig_bytes)
        msg_f.write_bytes(canonical_bytes)

        if algorithm == "ecdsa-p256-sha256":
            cmd = [
                openssl_bin,
                "dgst",
                "-sha256",
                "-verify",
                str(pub_f),
                "-signature",
                str(sig_f),
                str(msg_f),
            ]
        else:
            cmd = [
                openssl_bin,
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                str(pub_f),
                "-rawin",
                "-in",
                str(msg_f),
                "-sigfile",
                str(sig_f),
            ]

        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        if proc.returncode == 0:
            return True, f"verified via openssl ({algorithm})"
        err_msg = (proc.stderr or proc.stdout).strip()
        return False, f"openssl verification FAILED ({algorithm}): {err_msg}"


def compute_possible_key_ids(public_key_pem: str) -> set[str]:
    """Compute canonical SHA-256 key IDs from PEM text and SPKI DER bytes."""
    ids = {
        hashlib.sha256(public_key_pem.encode("utf-8")).hexdigest(),
        hashlib.sha256(public_key_pem.strip().encode("utf-8")).hexdigest(),
        hashlib.sha256((public_key_pem.strip() + "\n").encode("utf-8")).hexdigest(),
    }
    # Also extract SPKI DER from PEM base64 body
    b64_lines = [
        ln.strip()
        for ln in public_key_pem.splitlines()
        if ln.strip() and not ln.strip().startswith("-----")
    ]
    if b64_lines:
        try:
            der = base64.b64decode("".join(b64_lines), validate=True)
            ids.add(hashlib.sha256(der).hexdigest())
        except Exception:
            pass
    return ids


# ---------------------------------------------------------------------------
# Zero-Defamation Linter
# ---------------------------------------------------------------------------


def find_defamatory_terms(text: str) -> list[str]:
    hits: list[str] = []
    for term, pattern in BANNED_DEFAMATORY_REGEXES:
        if pattern.search(text):
            hits.append(term)
    return hits


def audit_receipt_zero_defamation(receipt: dict[str, Any]) -> list[str]:
    payload = receipt.get("payload", {})
    if not isinstance(payload, dict):
        return ["payload is not an object"]
    violations: list[str] = []
    summary = str(payload.get("summary", ""))
    for term in find_defamatory_terms(summary):
        violations.append(f"payload.summary contains prohibited term {term!r}")
    contradictions = payload.get("contradictions", [])
    if isinstance(contradictions, list):
        for i, c in enumerate(contradictions):
            if not isinstance(c, dict):
                continue
            code = str(c.get("code", f"idx_{i}"))
            for fld in ("detail", "observed", "code", "field"):
                val = str(c.get(fld, ""))
                for term in find_defamatory_terms(val):
                    violations.append(
                        f"contradictions[{code}].{fld} contains prohibited term {term!r}"
                    )
    return violations


# ---------------------------------------------------------------------------
# HTTP Helper for Optional Live External Verification (--verify-external)
# ---------------------------------------------------------------------------


def _http_get_json_or_text(
    url: str, headers: dict[str, str] | None = None, timeout: int = 30, retries: int = 2
) -> tuple[int, str, dict[str, str]]:
    hdrs = {"User-Agent": "Verify-AnyTruth-R22-Auditor/1.0 (WISH-V2-M02)"}
    if headers:
        hdrs.update(headers)
    last_err = ""
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, headers=hdrs, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read(2_000_000).decode("utf-8", errors="replace")
                resp_hdrs = {k.lower(): v for k, v in resp.headers.items()}
                return resp.status, body, resp_hdrs
        except urllib.error.HTTPError as exc:
            body = exc.read(50_000).decode("utf-8", errors="replace")
            if exc.code >= 500 and attempt < retries:
                time.sleep(1.0)
                continue
            return exc.code, body, {}
        except Exception as exc:
            last_err = str(exc)
            if attempt < retries:
                time.sleep(1.0)
                continue
    return -1, last_err, {}


def _http_post_json(
    url: str, payload: dict[str, Any], timeout: int = 30, retries: int = 2
) -> tuple[int, str]:
    data = json.dumps(payload).encode("utf-8")
    last_err = ""
    for attempt in range(retries + 1):
        req = urllib.request.Request(
            url,
            data=data,
            headers={
                "Content-Type": "application/json",
                "User-Agent": "Verify-AnyTruth-R22-Auditor/1.0 (WISH-V2-M02)",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status, resp.read(200_000).decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            body = exc.read(50_000).decode("utf-8", errors="replace")
            if exc.code >= 500 and attempt < retries:
                time.sleep(1.0)
                continue
            return exc.code, body
        except Exception as exc:
            last_err = str(exc)
            if attempt < retries:
                time.sleep(1.0)
                continue
    return -1, last_err


# ---------------------------------------------------------------------------
# Section 1: WISH_STATE.json Schema & R22 Art. 25 Receipt Validation
# ---------------------------------------------------------------------------


def _is_iso_utc(value: Any) -> bool:
    if not isinstance(value, str) or not ISO_UTC_RE.match(value):
        return False
    try:
        dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
        return True
    except ValueError:
        return False


def _is_private_or_simulated_proof(proof: str) -> str | None:
    low = proof.strip().lower()
    if not low:
        return "empty proof_url_or_hash"
    for marker in SIMULATION_MARKERS:
        if marker in low:
            return f"contains simulation/local marker {marker!r}"
    if FORBIDDEN_HOST in low:
        return "references forbidden legacy host"
    if low.startswith(("http://", "https://")):
        parsed = urllib.parse.urlparse(low)
        host = (parsed.hostname or "").strip("[]")
        if not host:
            return "missing hostname in proof URL"
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                return f"non-public IP address {host}"
        except ValueError:
            pass
        if low.startswith("http://"):
            return "insecure http:// URL not accepted for external receipt proof (require https://)"
    return None


def _github_api_get(api_url: str) -> tuple[int, str]:
    """Query public GitHub REST API, falling back cleanly if shell GH_TOKEN is stale (HTTP 401)."""
    base_hdrs = {"Accept": "application/vnd.github+json"}
    # Try keyring-backed `gh api` with stale env tokens stripped first if available
    gh_bin = shutil.which("gh")
    if gh_bin:
        clean_env = {k: v for k, v in os.environ.items() if k not in ("GH_TOKEN", "GITHUB_TOKEN")}
        endpoint = api_url.removeprefix("https://api.github.com")
        try:
            proc = subprocess.run(
                [gh_bin, "api", endpoint],
                env=clean_env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return 200, proc.stdout
        except Exception:
            pass
    # Fallback to direct unauthenticated HTTPS (works for all public repos/runs/PRs)
    status, body, _ = _http_get_json_or_text(api_url, headers=base_hdrs)
    return status, body


def _verify_external_proof_live(kind: str, proof: str) -> tuple[bool, str]:
    """Perform live third-party verification of a WISH_STATE.json receipt proof."""
    low = proof.strip().lower()

    # 1. Sigstore Rekor entry
    if low.startswith("https://rekor.sigstore.dev/api/v1/log/entries"):
        status, body, _ = _http_get_json_or_text(proof)
        if status != 200:
            return False, f"Rekor live GET returned HTTP {status}: {body[:120]}"
        try:
            data = json.loads(body)
        except json.JSONDecodeError as exc:
            return False, f"Rekor response not valid JSON: {exc}"
        if not isinstance(data, dict) or not data:
            return False, "Rekor returned empty entry map"
        uuid, entry = next(iter(data.items()))
        ver = entry.get("verification", {})
        ip = ver.get("inclusionProof", {})
        body_b64 = entry.get("body", "")
        if not body_b64 or not ip:
            return False, f"Rekor entry {uuid} missing body or inclusionProof"
        ok, info = verify_rfc6962_inclusion_proof(
            base64.b64decode(body_b64),
            ip["logIndex"],
            ip["treeSize"],
            ip.get("hashes", []),
            ip["rootHash"],
        )
        if not ok:
            return False, f"Rekor entry {uuid} Merkle proof failed: {info}"
        ok_set, set_info = verify_rekor_set(
            body_b64,
            entry.get("integratedTime"),
            str(entry.get("logID", "")),
            entry.get("logIndex"),
            ver.get("signedEntryTimestamp"),
        )
        if not ok_set:
            return False, f"Rekor entry {uuid} SET failed: {set_info}"
        ok_cp, cp_info = verify_checkpoint_matches_root(
            str(ip.get("checkpoint", "")),
            ip["treeSize"],
            ip["rootHash"],
            verify_signature=True,
        )
        if not ok_cp:
            return False, f"Rekor entry {uuid} checkpoint signature failed: {cp_info}"
        return True, f"Rekor live entry {uuid[:16]}... logIndex={entry.get('logIndex')} Merkle+SET+Checkpoint verified"

    # 2. GitHub Actions Run URL
    m_run = re.match(
        r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/actions/runs/(\d+)/?$",
        proof.strip(),
    )
    if m_run:
        owner, repo, run_id = m_run.groups()
        api_url = f"https://api.github.com/repos/{owner}/{repo}/actions/runs/{run_id}"
        status, body = _github_api_get(api_url)
        if status != 200:
            return False, f"GitHub Actions API returned HTTP {status}"
        data = json.loads(body)
        if data.get("status") != "completed" or data.get("conclusion") != "success":
            return (
                False,
                f"GitHub Actions run {run_id} not successful (status={data.get('status')}, conclusion={data.get('conclusion')})",
            )
        return True, f"GitHub Actions run {owner}/{repo}#{run_id} completed=success head={str(data.get('head_sha', ''))[:12]}"

    # 3. GitHub Pull Request URL
    m_pr = re.match(
        r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/pull/(\d+)/?$",
        proof.strip(),
    )
    if m_pr:
        owner, repo, pr_num = m_pr.groups()
        if kind == "external_merge" and owner.lower() == SELF_GITHUB_OWNER:
            return False, f"Self-owned repo PR ({owner}/{repo}) cannot count as external_merge"
        api_url = f"https://api.github.com/repos/{owner}/{repo}/pulls/{pr_num}"
        status, body = _github_api_get(api_url)
        if status != 200:
            return False, f"GitHub PR API returned HTTP {status}"
        data = json.loads(body)
        if kind == "external_merge" and not data.get("merged"):
            return False, f"PR {owner}/{repo}#{pr_num} is NOT merged (state={data.get('state')})"
        return True, f"GitHub PR {owner}/{repo}#{pr_num} verified (merged={data.get('merged')})"

    # 4. Base Mainnet TX hash or Basescan URL for external_usd
    m_tx = re.match(r"^(?:https://basescan\.org/tx/)?(0x[0-9a-fA-F]{64})$", proof.strip())
    if m_tx and kind == "external_usd":
        tx_hash = m_tx.group(1)
        status, body = _http_post_json(
            "https://mainnet.base.org",
            {"jsonrpc": "2.0", "id": 1, "method": "eth_getTransactionReceipt", "params": [tx_hash]},
        )
        if status != 200:
            return False, f"Base Mainnet RPC returned HTTP {status}"
        data = json.loads(body)
        res = data.get("result")
        if not isinstance(res, dict) or res.get("status") != "0x1":
            return False, f"Base Mainnet tx {tx_hash} missing or not status=0x1"
        return True, f"Base Mainnet tx {tx_hash[:14]}... confirmed block={res.get('blockNumber')}"

    # 5. General HTTPS endpoint (with basic anti-soft-404 check)
    if low.startswith("https://"):
        status, body, _ = _http_get_json_or_text(proof.strip())
        if status != 200:
            return False, f"HTTPS proof URL returned HTTP {status}"
        body_low = body[:2000].lower()
        if "site not found" in body_low or "<title>404" in body_low or not body.strip():
            return False, "HTTPS proof URL returned empty or soft-404 page"
        return True, f"HTTPS proof URL returned live HTTP 200 ({len(body)} bytes)"

    return False, f"Unrecognized external proof format for live verification: {proof!r}"


def validate_wish_state(
    workspace: Path,
    report: AuditReport,
    verify_external: bool = False,
    allow_missing_state: bool = False,
) -> dict[str, Any] | None:
    state_path = workspace / "WISH_STATE.json"
    if not state_path.is_file():
        if allow_missing_state:
            report.add(
                "wish_state",
                "file_exists",
                True,
                f"WISH_STATE.json absent (allowed via --allow-missing-state in public CI checkout)",
            )
            return None
        report.add("wish_state", "file_exists", False, f"Missing {state_path}")
        return None

    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
    except Exception as exc:
        report.add("wish_state", "valid_json", False, f"Failed to parse WISH_STATE.json: {exc}")
        return None

    if not isinstance(state, dict):
        report.add("wish_state", "root_object", False, "WISH_STATE.json root must be a JSON object")
        return None

    # Required keys per WAR_ORDER.md & engine/armada_launcher.py
    required_keys = (
        "expedition_id",
        "wish_id",
        "wish_name",
        "generation",
        "phase",
        "state",
        "external_receipts_count",
        "external_usd_cents",
        "receipts",
        "human_root_blockers",
        "s3a_salvage_notes",
        "updated_at",
    )
    missing = [k for k in required_keys if k not in state]
    report.add(
        "wish_state",
        "required_keys",
        len(missing) == 0,
        "All required keys present" if not missing else f"Missing required keys: {missing}",
    )

    # Identity checks
    exp_id = str(state.get("expedition_id", ""))
    report.add(
        "wish_state",
        "identity",
        exp_id.startswith(EXPEDITION_ID_PREFIX)
        and state.get("wish_id") == EXPECTED_WISH_ID
        and state.get("wish_name") == EXPECTED_WISH_NAME,
        f"expedition_id={exp_id}, wish_id={state.get('wish_id')}, wish_name={state.get('wish_name')}",
    )

    # Generation & phase alignment
    gen = state.get("generation")
    phase = state.get("phase")
    gen_ok = isinstance(gen, int) and not isinstance(gen, bool) and gen in VALID_PHASES
    phase_ok = gen_ok and phase == VALID_PHASES[gen]
    report.add(
        "wish_state",
        "generation_phase_alignment",
        phase_ok,
        f"generation={gen}, phase={phase} (expected {VALID_PHASES.get(gen) if gen_ok else 'int 1..4'})",
    )

    # State validity
    st = state.get("state")
    report.add(
        "wish_state",
        "valid_state",
        st in VALID_STATES,
        f"state={st!r} (allowed: {sorted(VALID_STATES)})",
    )

    # Timestamps
    upd_ok = _is_iso_utc(state.get("updated_at"))
    report.add(
        "wish_state",
        "updated_at_utc",
        upd_ok,
        f"updated_at={state.get('updated_at')!r}",
    )
    if "created_at" in state:
        report.add(
            "wish_state",
            "created_at_utc",
            _is_iso_utc(state.get("created_at")),
            f"created_at={state.get('created_at')!r}",
        )

    # Fuel budget cap check
    if "fuel_allocation_usd" in state:
        fuel = state["fuel_allocation_usd"]
        fuel_ok = isinstance(fuel, (int, float)) and not isinstance(fuel, bool) and 0 <= fuel <= MAX_FUEL_USD
        report.add(
            "wish_state",
            "fuel_budget_cap",
            fuel_ok,
            f"fuel_allocation_usd={fuel} (hard cap <= ${MAX_FUEL_USD:.2f})",
        )

    # Receipts accounting & R22 Art. 25 zero-simulation enforcement
    rcpt_cnt = state.get("external_receipts_count")
    usd_cents = state.get("external_usd_cents")
    receipts = state.get("receipts")

    types_ok = (
        isinstance(rcpt_cnt, int)
        and not isinstance(rcpt_cnt, bool)
        and rcpt_cnt >= 0
        and isinstance(usd_cents, int)
        and not isinstance(usd_cents, bool)
        and usd_cents >= 0
        and isinstance(receipts, list)
    )
    report.add(
        "wish_state",
        "receipt_counter_types",
        types_ok,
        f"external_receipts_count={rcpt_cnt}, external_usd_cents={usd_cents}, receipts_len={len(receipts) if isinstance(receipts, list) else 'invalid'}",
    )

    if types_ok:
        report.add(
            "r22_truth",
            "receipt_count_matches_list",
            rcpt_cnt == len(receipts),
            f"external_receipts_count ({rcpt_cnt}) == len(receipts) ({len(receipts)})",
        )

        seen_ids: set[str] = set()
        seen_proofs: set[str] = set()
        usd_receipt_count = 0
        receipt_errors: list[str] = []

        for idx, item in enumerate(receipts):
            if not isinstance(item, dict):
                receipt_errors.append(f"receipts[{idx}] is not a JSON object")
                continue
            rid = item.get("receipt_id")
            kind = item.get("kind")
            proof = item.get("proof_url_or_hash")
            ver_at = item.get("verified_at")

            if not isinstance(rid, str) or not rid.strip():
                receipt_errors.append(f"receipts[{idx}].receipt_id missing/empty")
            elif rid in seen_ids:
                receipt_errors.append(f"duplicate receipt_id {rid!r}")
            else:
                seen_ids.add(rid)

            if kind not in VALID_RECEIPT_KINDS:
                receipt_errors.append(f"receipts[{idx}].kind invalid: {kind!r}")
            if not _is_iso_utc(ver_at):
                receipt_errors.append(f"receipts[{idx}].verified_at not ISO-8601 UTC: {ver_at!r}")

            if not isinstance(proof, str) or not proof.strip():
                receipt_errors.append(f"receipts[{idx}].proof_url_or_hash missing/empty")
                continue

            if proof.strip() in seen_proofs:
                receipt_errors.append(f"receipts[{idx}] duplicate proof_url_or_hash {proof!r}")
            else:
                seen_proofs.add(proof.strip())

            sim_reason = _is_private_or_simulated_proof(proof)
            if sim_reason:
                receipt_errors.append(f"receipts[{idx}] ({rid}) rejected by R22 zero-simulation: {sim_reason}")

            low_proof = proof.strip().lower()
            if kind == "external_usd":
                usd_receipt_count += 1
                for tm in TESTNET_MARKERS:
                    if tm in low_proof:
                        receipt_errors.append(
                            f"receipts[{idx}] ({rid}) testnet marker {tm!r} forbidden for external_usd"
                        )
            elif kind == "external_merge":
                m_pr = re.match(
                    r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/pull/(\d+)/?$",
                    proof.strip(),
                )
                if not m_pr:
                    receipt_errors.append(
                        f"receipts[{idx}] ({rid}) external_merge proof must be a GitHub PR URL"
                    )
                elif m_pr.group(1).lower() == SELF_GITHUB_OWNER:
                    receipt_errors.append(
                        f"receipts[{idx}] ({rid}) self-owned {SELF_GITHUB_OWNER}/* PR cannot count as external_merge"
                    )

            if verify_external and not sim_reason:
                ok_live, live_detail = _verify_external_proof_live(str(kind), proof)
                report.add(
                    "r22_live_verify",
                    f"receipt_{rid or idx}",
                    ok_live,
                    live_detail,
                )

        report.add(
            "r22_truth",
            "receipts_r22_compliance",
            len(receipt_errors) == 0,
            "All WISH_STATE receipts pass R22 Art. 25 non-simulation checks"
            if not receipt_errors
            else "; ".join(receipt_errors),
        )

        # external_usd_cents requires at least one external_usd receipt
        if usd_cents > 0:
            report.add(
                "r22_truth",
                "usd_cents_backed_by_receipt",
                usd_receipt_count > 0,
                f"external_usd_cents={usd_cents} backed by {usd_receipt_count} external_usd receipt(s)",
            )

        # Graduation / S3A salvage invariants
        if st == "graduated":
            grad_ok = gen == 4 and rcpt_cnt >= 3
            report.add(
                "r22_truth",
                "graduation_proof_bar",
                grad_ok,
                f"state=graduated requires generation==4 (got {gen}) and external_receipts_count>=3 (got {rcpt_cnt})",
            )
        if st == "s3a_salvaged":
            notes = state.get("s3a_salvage_notes")
            salvage_ok = isinstance(gen, int) and gen >= 2 and isinstance(notes, list) and len(notes) > 0
            report.add(
                "r22_truth",
                "s3a_salvage_preconditions",
                salvage_ok,
                f"state=s3a_salvaged requires generation>=2 (got {gen}) and non-empty s3a_salvage_notes (len={len(notes) if isinstance(notes, list) else 'invalid'})",
            )

    # human_root_blockers validation
    blockers = state.get("human_root_blockers")
    b_errors: list[str] = []
    if not isinstance(blockers, list):
        b_errors.append("human_root_blockers must be a list")
    else:
        for idx, b in enumerate(blockers):
            if not isinstance(b, dict):
                b_errors.append(f"human_root_blockers[{idx}] must be an object")
                continue
            if not isinstance(b.get("title"), str) or not b["title"].strip():
                b_errors.append(f"human_root_blockers[{idx}].title missing/empty")
            prio = b.get("priority")
            if not isinstance(prio, int) or isinstance(prio, bool) or not (0 <= prio <= 100):
                b_errors.append(f"human_root_blockers[{idx}].priority must be int 0..100 (got {prio!r})")
            if not isinstance(b.get("detail"), str) or not b["detail"].strip():
                b_errors.append(f"human_root_blockers[{idx}].detail missing/empty")
    report.add(
        "wish_state",
        "human_root_blockers_schema",
        len(b_errors) == 0,
        f"{len(blockers) if isinstance(blockers, list) else 0} blocker(s) valid"
        if not b_errors
        else "; ".join(b_errors),
    )

    # s3a_salvage_notes validation
    notes = state.get("s3a_salvage_notes")
    report.add(
        "wish_state",
        "s3a_salvage_notes_schema",
        isinstance(notes, list),
        f"s3a_salvage_notes list length={len(notes)}" if isinstance(notes, list) else "s3a_salvage_notes must be a list",
    )

    report.summary_metrics["generation"] = gen
    report.summary_metrics["phase"] = phase
    report.summary_metrics["state"] = st
    report.summary_metrics["external_receipts_count"] = rcpt_cnt
    report.summary_metrics["external_usd_cents"] = usd_cents
    report.summary_metrics["human_root_blockers_count"] = len(blockers) if isinstance(blockers, list) else 0
    return state


# ---------------------------------------------------------------------------
# Section 2: Workspace Isolation, Secrets & Guardrails Scanner
# ---------------------------------------------------------------------------


def validate_workspace_guardrails(workspace: Path, report: AuditReport) -> None:
    ws_resolved = workspace.resolve()

    # 1. Check .gitignore rules
    gitignore = workspace / ".gitignore"
    if gitignore.is_file():
        gi_lines = {ln.strip() for ln in gitignore.read_text(encoding="utf-8", errors="ignore").splitlines()}
        required_ignores = [".keys/", ".venv/", "*.pem", "*.key", ".env"]
        missing_gi = [pat for pat in required_ignores if pat not in gi_lines]
        report.add(
            "guardrails",
            "gitignore_secret_coverage",
            len(missing_gi) == 0,
            "All sensitive patterns ignored in .gitignore"
            if not missing_gi
            else f"Missing .gitignore patterns: {missing_gi}",
        )
    else:
        report.add(
            "guardrails",
            "gitignore_secret_coverage",
            False,
            "Missing .gitignore in workspace",
            severity="WARN",
        )

    # 2. Check .keys/ permissions if present
    keys_dir = workspace / ".keys"
    if keys_dir.exists():
        perm_issues: list[str] = []
        for kp in keys_dir.rglob("*"):
            if kp.is_file():
                mode = stat.S_IMODE(kp.stat().st_mode)
                # Public keys may be 0644, private keys MUST be 0600 (no group/other access)
                is_pub = kp.name.endswith((".pub", "public.pem", "public_key.pem")) or "pub" in kp.name.lower()
                if not is_pub and (mode & 0o077) != 0:
                    perm_issues.append(f"{kp.relative_to(workspace)} mode={oct(mode)} (expected 0o600)")
        report.add(
            "guardrails",
            "keys_dir_permissions",
            len(perm_issues) == 0,
            "All private key files in .keys/ enforce 0600 permissions"
            if not perm_issues
            else "; ".join(perm_issues),
        )
    else:
        report.add(
            "guardrails",
            "keys_dir_permissions",
            True,
            ".keys/ not yet created (no stray key permission issues)",
        )

    # 3. Check git tracking if workspace is a git repo
    if (workspace / ".git").exists():
        proc = subprocess.run(
            ["git", "-C", str(workspace), "ls-files"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if proc.returncode == 0:
            tracked = proc.stdout.splitlines()
            bad_tracked = [
                f
                for f in tracked
                if f.startswith((".keys/", ".venv/", "redteam/.certs/"))
                or f.endswith((".pem", ".key", ".env"))
                or "/.env" in f
            ]
            report.add(
                "guardrails",
                "git_no_tracked_secrets",
                len(bad_tracked) == 0,
                "No keys, certs, .venv, or .env files tracked in git"
                if not bad_tracked
                else f"Sensitive files tracked in git: {bad_tracked}",
            )

    # 4. Walk workspace for symlinks escaping workspace, secret leaks, forbidden host, & cross-workspace writes
    escaping_symlinks: list[str] = []
    secret_hits: list[str] = []
    forbidden_host_hits: list[str] = []
    cross_write_hits: list[str] = []
    stray_env_files: list[str] = []

    skip_dirs = {".venv", "venv", ".git", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", "node_modules"}
    text_exts = {".py", ".sh", ".md", ".json", ".toml", ".yaml", ".yml", ".txt", ".html", ".js", ".ts", ".css", ".cfg", ".ini", ".env"}

    for root, dirs, files in os.walk(workspace, followlinks=False):
        root_path = Path(root)
        rel_root = root_path.relative_to(workspace).as_posix()

        # Check directory symlinks before pruning
        kept_dirs: list[str] = []
        for d in dirs:
            dp = root_path / d
            if dp.is_symlink():
                try:
                    target = dp.resolve(strict=False)
                    if not target.is_relative_to(ws_resolved):
                        escaping_symlinks.append(f"{dp.relative_to(workspace)} -> {target}")
                except Exception:
                    escaping_symlinks.append(f"{dp.relative_to(workspace)} -> <unresolved>")
                continue
            if d in skip_dirs:
                continue
            kept_dirs.append(d)
        dirs[:] = kept_dirs

        for fn in files:
            fp = root_path / fn
            rel = fp.relative_to(workspace).as_posix()

            if fp.is_symlink():
                try:
                    target = fp.resolve(strict=False)
                    if not target.is_relative_to(ws_resolved):
                        escaping_symlinks.append(f"{rel} -> {target}")
                except Exception:
                    escaping_symlinks.append(f"{rel} -> <unresolved>")
                continue

            # Skip isolated key vault and local redteam ephemeral TLS test cert fixtures
            if rel.startswith(".keys/") or rel.startswith("redteam/.certs/"):
                continue

            if fn == ".env" or fn.startswith(".env."):
                stray_env_files.append(rel)

            if fp.suffix.lower() not in text_exts and fn not in (".gitignore", "Dockerfile", "Makefile"):
                continue
            try:
                if fp.stat().st_size > 2_000_000:
                    continue
                content = fp.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue

            # Secret leak check (skip self-test fixtures only inside audit/test_validate_state.py)
            if rel != "audit/test_validate_state.py":
                for label, pat in SECRET_PATTERNS:
                    if pat.search(content):
                        secret_hits.append(f"{rel}:{label}")

            # Forbidden legacy host check in code/config/scripts/tests
            is_policy_doc = rel.startswith(FORBIDDEN_HOST_DOC_ALLOWLIST_PREFIXES)
            if FORBIDDEN_HOST in content and not is_policy_doc:
                forbidden_host_hits.append(rel)

            # Cross-workspace write pattern check in executable code
            if fp.suffix.lower() in (".py", ".sh", ".js", ".ts") and rel not in (
                "audit/validate_state.py",
                "audit/test_validate_state.py",
            ):
                for line_no, line in enumerate(content.splitlines(), 1):
                    for bad_root in FORBIDDEN_WRITE_ROOTS:
                        if bad_root in line and WRITE_CALL_RE.search(line):
                            cross_write_hits.append(f"{rel}:{line_no} references {bad_root}")
                    if SIBLING_EXPEDITIONS_ROOT in line and "WISH-V2-M02" not in line and WRITE_CALL_RE.search(line):
                        cross_write_hits.append(f"{rel}:{line_no} potential write to sibling expedition")

    report.add(
        "guardrails",
        "workspace_isolation_symlinks",
        len(escaping_symlinks) == 0,
        "Zero symlinks escaping WISH-V2-M02 workspace"
        if not escaping_symlinks
        else f"Symlinks escaping workspace: {escaping_symlinks}",
    )
    report.add(
        "guardrails",
        "zero_secret_leaks",
        len(secret_hits) == 0 and len(stray_env_files) == 0,
        "Zero secrets or stray .env files detected outside .keys/"
        if (not secret_hits and not stray_env_files)
        else f"secret_hits={secret_hits}, stray_env_files={stray_env_files}",
    )
    report.add(
        "guardrails",
        "forbidden_host_zero_references",
        len(forbidden_host_hits) == 0,
        "Zero references to forbidden legacy host in code/configs/data"
        if not forbidden_host_hits
        else f"Forbidden legacy host referenced in: {forbidden_host_hits}",
    )
    report.add(
        "guardrails",
        "no_cross_workspace_writes",
        len(cross_write_hits) == 0,
        "Zero cross-workspace write patterns detected"
        if not cross_write_hits
        else f"Potential cross-workspace writes: {cross_write_hits}",
    )


# ---------------------------------------------------------------------------
# Section 3: Verification Receipt Cryptographic, Quorum & Zero-Defamation Audit
# ---------------------------------------------------------------------------


def validate_single_receipt(
    receipt_data: dict[str, Any],
    source_label: str,
    verify_external: bool = False,
    *,
    rekor_public_key_pem: str = OFFICIAL_REKOR_PUBLIC_KEY_PEM,
) -> tuple[bool, bool, list[str]]:
    """Audit one Verify-AnyTruth canonical VerificationReceipt JSON object.

    Returns (passed, rekor_verified, errors).
    """
    errors: list[str] = []
    rekor_verified = False

    if not isinstance(receipt_data, dict):
        return False, False, [f"{source_label}: root must be JSON object"]

    payload = receipt_data.get("payload")
    signature = receipt_data.get("signature")
    rekor = receipt_data.get("rekor")

    if not isinstance(payload, dict):
        errors.append("missing or non-object payload")
        return False, False, errors
    if not isinstance(signature, dict):
        errors.append("missing or non-object signature")
        return False, False, errors

    # 1. Payload schema & strict metric separation
    if payload.get("schema_version") != "verify-anytruth/receipt/v1":
        errors.append(f"unexpected schema_version: {payload.get('schema_version')!r}")
    if payload.get("verdict_tier") not in VALID_VERDICT_TIERS:
        errors.append(f"invalid verdict_tier: {payload.get('verdict_tier')!r}")
    if payload.get("claim_type") not in VALID_CLAIM_TYPES:
        errors.append(f"invalid claim_type: {payload.get('claim_type')!r}")
    if not _is_iso_utc(payload.get("issued_at")):
        errors.append(f"payload.issued_at not ISO-8601 UTC: {payload.get('issued_at')!r}")

    metrics = payload.get("metrics")
    evidence = payload.get("evidence")
    contradictions = payload.get("contradictions")

    if not isinstance(metrics, dict):
        errors.append("payload.metrics must be an object")
    if not isinstance(evidence, list):
        errors.append("payload.evidence must be a list")
    if not isinstance(contradictions, list):
        errors.append("payload.contradictions must be a list")

    if isinstance(metrics, dict) and isinstance(evidence, list) and isinstance(contradictions, list):
        corr_src = payload.get("corroborated_sources")
        if corr_src != metrics.get("corroborated_sources"):
            errors.append(
                f"corroborated_sources mismatch: payload={corr_src} vs metrics={metrics.get('corroborated_sources')}"
            )
        if len(contradictions) != metrics.get("contradiction_count"):
            errors.append(
                f"contradiction_count mismatch: len={len(contradictions)} vs metrics={metrics.get('contradiction_count')}"
            )
        if payload.get("reachable") != metrics.get("reachable"):
            errors.append(
                f"reachable mismatch: payload={payload.get('reachable')} vs metrics={metrics.get('reachable')}"
            )

        # Inspect every SourceEvidence item
        corroborating_authorities: set[str] = set()
        for idx, ev in enumerate(evidence):
            if not isinstance(ev, dict):
                errors.append(f"evidence[{idx}] must be object")
                continue
            auth = ev.get("authority")
            if not isinstance(auth, str) or not auth.strip():
                errors.append(f"evidence[{idx}].authority missing")
            if not isinstance(ev.get("url"), str) or not ev["url"].strip():
                errors.append(f"evidence[{idx}].url missing")
            if not _is_iso_utc(ev.get("fetched_at")):
                errors.append(f"evidence[{idx}].fetched_at not ISO-8601 UTC")
            raw_hash = ev.get("raw_sha256")
            if not isinstance(raw_hash, str) or not HEX64_RE.match(raw_hash):
                errors.append(f"evidence[{idx}].raw_sha256 invalid 64-hex")
            tls_hash = ev.get("tls_leaf_sha256")
            if tls_hash is not None and (not isinstance(tls_hash, str) or not HEX64_RE.match(tls_hash)):
                errors.append(f"evidence[{idx}].tls_leaf_sha256 invalid 64-hex")
            finding = ev.get("finding")
            if finding not in VALID_FINDING_TYPES:
                errors.append(f"evidence[{idx}].finding invalid: {finding!r}")
            elif finding == "corroborates" and isinstance(auth, str) and auth.strip():
                corroborating_authorities.add(auth.strip())

        # Multi-source quorum law (IM-09 / IM-13): NEVER CORROBORATED from single source or with contradictions/traps
        verdict = payload.get("verdict_tier")
        trap_signals = metrics.get("trap_signals", [])
        has_trap = bool(trap_signals) or any(
            isinstance(c, dict) and bool(c.get("is_trap")) for c in contradictions
        )
        if verdict == "CORROBORATED":
            if not isinstance(corr_src, int) or corr_src < 2:
                errors.append(
                    f"Quorum violation: verdict_tier=CORROBORATED requires corroborated_sources>=2 (got {corr_src})"
                )
            if len(corroborating_authorities) < 2:
                errors.append(
                    f"Quorum violation: verdict_tier=CORROBORATED requires >=2 distinct corroborating authorities in evidence[] (got {sorted(corroborating_authorities)})"
                )
            if len(contradictions) > 0:
                errors.append(
                    f"Quorum violation: verdict_tier=CORROBORATED forbidden when contradictions exist ({len(contradictions)})"
                )
            if has_trap:
                errors.append("Quorum violation: verdict_tier=CORROBORATED forbidden when trap signals exist")
            # CRIT-02 invariant: domain/url claim MUST NOT be CORROBORATED when unreachable and 0 DNS resolvers corroborated
            if payload.get("claim_type") in ("domain", "url") and payload.get("reachable") is False:
                dns_corroborated = any(
                    a for a in corroborating_authorities if "doh" in a.lower() or "dns" in a.lower()
                )
                if not dns_corroborated:
                    errors.append(
                        "CRIT-02 violation: domain/url verdict_tier=CORROBORATED forbidden when reachable=False and 0 DNS resolvers corroborated"
                    )

    # 2. Zero-defamation audit
    defam_violations = audit_receipt_zero_defamation(receipt_data)
    for dv in defam_violations:
        errors.append(f"Zero-defamation violation: {dv}")

    # 3. Independent RFC 8785 JCS canonicalization & SHA-256 verification
    try:
        canon_str = jcs_canonicalize(payload)
        canon_bytes = canon_str.encode("utf-8")
        computed_sha256 = hashlib.sha256(canon_bytes).hexdigest()
    except Exception as exc:
        errors.append(f"RFC-8785 JCS canonicalization failed: {exc}")
        return False, False, errors

    claimed_sha256 = str(signature.get("canonical_sha256", "")).lower()
    if signature.get("canonicalization") != "RFC-8785":
        errors.append(f"signature.canonicalization must be 'RFC-8785', got {signature.get('canonicalization')!r}")
    if signature.get("digest_algorithm") != "sha256":
        errors.append(f"signature.digest_algorithm must be 'sha256', got {signature.get('digest_algorithm')!r}")
    if claimed_sha256 != computed_sha256:
        errors.append(
            f"TAMPER DETECTED: canonical_sha256 mismatch (claimed={claimed_sha256}, computed={computed_sha256})"
        )

    # 4. Key ID & detached cryptographic signature verification
    pub_pem = str(signature.get("public_key_pem", ""))
    key_id = str(signature.get("key_id", "")).lower()
    if not pub_pem.strip().startswith("-----BEGIN PUBLIC KEY-----"):
        errors.append("signature.public_key_pem missing PKIX PUBLIC KEY PEM header")
    else:
        valid_kids = compute_possible_key_ids(pub_pem)
        if key_id not in valid_kids:
            errors.append(f"signature.key_id {key_id} does not match public_key_pem digest")

        sig_ok, sig_detail = verify_detached_signature(
            canon_bytes,
            str(signature.get("signature_b64", "")),
            pub_pem,
            str(signature.get("signature_algorithm", "")),
        )
        if not sig_ok:
            errors.append(f"Signature check failed: {sig_detail}")

    # 5. Sigstore Rekor proof verification (if present)
    if rekor is not None:
        if not isinstance(rekor, dict):
            errors.append("rekor must be null or object")
        else:
            body_b64 = str(rekor.get("body_b64", ""))
            inc = rekor.get("inclusion_proof")
            try:
                body_bytes = base64.b64decode(body_b64, validate=True)
                body_obj = json.loads(body_bytes.decode("utf-8"))
            except Exception as exc:
                errors.append(f"rekor.body_b64 decode failed: {exc}")
                body_bytes = b""
                body_obj = {}

            if body_obj:
                if body_obj.get("kind") != "hashedrekord":
                    errors.append(f"rekor body kind must be 'hashedrekord', got {body_obj.get('kind')!r}")
                spec_hash = (
                    body_obj.get("spec", {}).get("data", {}).get("hash", {})
                )
                if spec_hash.get("algorithm") != "sha256":
                    errors.append(f"rekor hash algorithm must be sha256, got {spec_hash.get('algorithm')!r}")
                if str(spec_hash.get("value", "")).lower() != computed_sha256:
                    errors.append(
                        f"rekor hashedrekord digest ({spec_hash.get('value')}) != receipt canonical_sha256 ({computed_sha256})"
                    )
                rekor_sig = body_obj.get("spec", {}).get("signature", {})
                if rekor_sig.get("content") != signature.get("signature_b64"):
                    errors.append("rekor hashedrekord signature content != receipt signature_b64")
                rekor_pk_b64 = rekor_sig.get("publicKey", {}).get("content", "")
                try:
                    rekor_pk_pem = base64.b64decode(rekor_pk_b64, validate=True).decode("utf-8")
                    if rekor_pk_pem.strip() != pub_pem.strip():
                        errors.append("rekor hashedrekord publicKey PEM != receipt public_key_pem")
                except Exception as exc:
                    errors.append(f"rekor hashedrekord publicKey base64 invalid: {exc}")

            if isinstance(inc, dict) and inc and body_bytes:
                ip_log_index = inc.get("logIndex")
                ip_tree_size = inc.get("treeSize")
                ip_hashes = inc.get("hashes", [])
                ip_root = str(inc.get("rootHash", ""))
                ok_merkle, merkle_msg = verify_rfc6962_inclusion_proof(
                    body_bytes, ip_log_index, ip_tree_size, ip_hashes, ip_root
                )
                merkle_ok = ok_merkle
                if not ok_merkle:
                    errors.append(f"Rekor RFC 6962 Merkle inclusion proof failed: {merkle_msg}")

                # CRIT-01: Cryptographically verify official Rekor ECDSA P-256 SET & Checkpoint Note Signature
                ok_set, set_msg = verify_rekor_set(
                    body_b64,
                    rekor.get("integrated_time"),
                    str(rekor.get("log_id", "")),
                    rekor.get("log_index"),
                    rekor.get("signed_entry_timestamp"),
                    rekor_public_key_pem=rekor_public_key_pem,
                )
                if not ok_set:
                    errors.append(f"Rekor SET verification failed (CRIT-01): {set_msg}")

                cp = inc.get("checkpoint")
                ok_cp, cp_msg = verify_checkpoint_matches_root(
                    cp if isinstance(cp, str) else "",
                    ip_tree_size,
                    ip_root,
                    verify_signature=True,
                    rekor_public_key_pem=rekor_public_key_pem,
                )
                if not ok_cp:
                    errors.append(f"Rekor checkpoint signature failed (CRIT-01): {cp_msg}")

                rekor_verified = bool(merkle_ok and ok_set and ok_cp)

                if verify_external and rekor_verified:
                    entry_url = str(rekor.get("entry_url", "")).strip()
                    if not entry_url.startswith("https://rekor.sigstore.dev/"):
                        log_idx = rekor.get("log_index")
                        entry_url = f"https://rekor.sigstore.dev/api/v1/log/entries?logIndex={log_idx}"
                    status, live_body, _ = _http_get_json_or_text(entry_url)
                    if status != 200:
                        errors.append(f"Rekor online verification failed (HTTP {status})")
                        rekor_verified = False
                    else:
                        try:
                            live_map = json.loads(live_body)
                            live_uuid, live_entry = next(iter(live_map.items()))
                            if live_entry.get("body") != body_b64:
                                errors.append(f"Rekor online body_b64 mismatch for {live_uuid}")
                                rekor_verified = False
                        except Exception as exc:
                            errors.append(f"Rekor online response parse failed: {exc}")
                            rekor_verified = False
            else:
                errors.append("rekor.inclusion_proof missing or invalid")

    return len(errors) == 0, rekor_verified, errors


def discover_receipt_files(
    workspace: Path, explicit_files: list[Path], explicit_dirs: list[Path]
) -> list[Path]:
    found: list[Path] = []
    seen: set[Path] = set()

    def _add(p: Path) -> None:
        rp = p.resolve()
        if rp not in seen and rp.is_file():
            seen.add(rp)
            found.append(rp)

    for f in explicit_files:
        _add(f)

    dirs_to_scan = list(explicit_dirs)
    if not explicit_files and not explicit_dirs:
        for sub in ("docs_site/receipts", "data/corpus_receipts", "receipts", "data", "out", "reports", "benchmarks"):
            d = workspace / sub
            if d.is_dir():
                dirs_to_scan.append(d)

    for d in dirs_to_scan:
        if not d.is_dir():
            continue
        for fp in sorted(d.rglob("*.json")):
            try:
                if fp.stat().st_size > 5_000_000:
                    continue
                head = fp.read_text(encoding="utf-8", errors="ignore")[:500]
                if "verify-anytruth/receipt/v1" in head:
                    _add(fp)
            except Exception:
                continue
    return found


def validate_receipts_batch(
    workspace: Path,
    report: AuditReport,
    explicit_files: list[Path],
    explicit_dirs: list[Path],
    verify_external: bool = False,
) -> None:
    files = discover_receipt_files(workspace, explicit_files, explicit_dirs)
    if not files:
        report.add(
            "receipts",
            "receipt_discovery",
            True,
            "No generated Verify-AnyTruth receipt JSON files found yet (skipping batch receipt audit)",
        )
        return

    all_errors: list[str] = []
    for fp in files:
        rel = fp.relative_to(workspace.resolve()).as_posix() if fp.is_relative_to(workspace.resolve()) else str(fp)
        report.receipts_audited += 1
        try:
            data = json.loads(fp.read_text(encoding="utf-8"))
        except Exception as exc:
            all_errors.append(f"{rel}: JSON parse error: {exc}")
            continue
        passed, rekor_ok, errs = validate_single_receipt(data, rel, verify_external=verify_external)
        if passed:
            report.receipts_passed += 1
            rid = (data.get("payload") or {}).get("receipt_id")
            if isinstance(rid, str) and rid.strip():
                report.unique_receipt_ids_passed.add(rid.strip())
        else:
            for e in errs:
                all_errors.append(f"{rel}: {e}")
        if rekor_ok:
            report.rekor_proofs_verified += 1
            rk_idx = (data.get("rekor") or {}).get("log_index")
            if isinstance(rk_idx, int) and not isinstance(rk_idx, bool):
                report.unique_rekor_log_indices_verified.add(rk_idx)

    report.add(
        "receipts",
        "cryptographic_quorum_defamation_batch",
        len(all_errors) == 0,
        f"Audited {report.receipts_audited} receipt file(s): {report.receipts_passed} passed ({len(report.unique_receipt_ids_passed)} unique), {report.rekor_proofs_verified} Rekor proof(s) verified ({len(report.unique_rekor_log_indices_verified)} unique log_index)"
        if not all_errors
        else f"{len(all_errors)} failure(s) across {report.receipts_audited} receipt(s): " + " | ".join(all_errors[:10]),
    )


# ---------------------------------------------------------------------------
# Section 4: Generation Gate Checker (--check-gen 1..4)
# ---------------------------------------------------------------------------


def validate_generation_gate(
    workspace: Path,
    state: dict[str, Any] | None,
    target_gen: int,
    report: AuditReport,
) -> None:
    if target_gen >= 1:
        gen1_paths = [
            workspace / "docs" / "GEN1_RECON_REPORT.md",
            workspace / "audit" / "R22_RECEIPT_STRATEGY.md",
            workspace / "verify_anytruth" / "canonical.py",
            workspace / "verify_anytruth" / "schema.py",
            workspace / "verify_anytruth" / "crypto.py",
            workspace / "verify_anytruth" / "decomposer.py",
            workspace / "verify_anytruth" / "engine.py",
            workspace / "verify_anytruth" / "cli.py",
        ]
        missing_g1 = [p.relative_to(workspace).as_posix() for p in gen1_paths if not p.is_file()]
        report.add(
            "gen_gate",
            "gen1_core_artifacts",
            len(missing_g1) == 0,
            "All Gen 1 recon, audit, and core engine files exist"
            if not missing_g1
            else f"Missing Gen 1 files: {missing_g1}",
        )

    if target_gen >= 2:
        g2_audit = workspace / "redteam" / "GEN1_REDTEAM_AUDIT.md"
        g2_report = workspace / "redteam" / "GEN2_BENCHMARK_REPORT.md"
        g2_trap = workspace / "redteam" / "trap_server.py"
        g2_json = workspace / "redteam" / "results" / "gen2_verified.json"
        report.add(
            "gen_gate",
            "gen2_redteam_artifacts",
            g2_audit.is_file() and g2_trap.is_file() and g2_report.is_file(),
            f"GEN1_REDTEAM_AUDIT.md={g2_audit.is_file()}, GEN2_BENCHMARK_REPORT.md={g2_report.is_file()}, trap_server.py={g2_trap.is_file()}",
        )
        if g2_json.is_file():
            try:
                bm = json.loads(g2_json.read_text(encoding="utf-8"))
                sm = bm.get("summary") or {}
                catch = float(sm.get("trap_catch_rate", 0.0))
                fc_rate = float(sm.get("false_contradiction_rate", 1.0))
                traps_tot = int(sm.get("traps_total", 0))
                q_viol = int(sm.get("quorum_violations", 1))
                d_viol = int(sm.get("defamation_violations", 1))
                bm_ok = (
                    traps_tot >= 60
                    and catch >= 0.98
                    and fc_rate < 0.01
                    and q_viol == 0
                    and d_viol == 0
                    and bool(sm.get("gen2_gate_passed"))
                )
                report.add(
                    "gen_gate",
                    "gen2_benchmark_metrics",
                    bm_ok,
                    f"traps={sm.get('traps_caught')}/{traps_tot} ({catch*100:.2f}% >= 98%), false_contradictions={fc_rate*100:.2f}% (<1%), quorum_viol={q_viol}, defam_viol={d_viol}",
                )
            except Exception as exc:
                report.add("gen_gate", "gen2_benchmark_metrics", False, f"Failed parsing {g2_json.name}: {exc}")
        else:
            report.add(
                "gen_gate",
                "gen2_benchmark_metrics",
                False,
                "Missing redteam/results/gen2_verified.json benchmark results",
            )

    if target_gen >= 3:
        gen3_required = [
            workspace / "verify_anytruth" / "server.py",
            workspace / "verify_anytruth" / "batch.py",
            workspace / "verify_receipt_standalone.py",
            workspace / "tests" / "test_gen3_server_mcp_x402.py",
            workspace / "docs_site" / "index.html",
            workspace / "docs_site" / "verifier.js",
            workspace / "audit" / "GEN4_CORPUS_MANIFEST.json",
            workspace / "audit" / "workflow_draft.yml",
        ]
        missing_g3 = [p.relative_to(workspace).as_posix() for p in gen3_required if not p.is_file()]
        report.add(
            "gen_gate",
            "gen3_deliverables_present",
            len(missing_g3) == 0,
            "All Gen 3 server, batch, standalone verifier, WebCrypto docs_site, corpus manifest, & CI draft files exist"
            if not missing_g3
            else f"Missing Gen 3 deliverables: {missing_g3}",
        )

        # Verify server.py enforces SSRF guard & implements REST + MCP + x402
        server_py = workspace / "verify_anytruth" / "server.py"
        if server_py.is_file():
            srv_txt = server_py.read_text(encoding="utf-8", errors="ignore")
            has_ssrf = "allow_private_targets" in srv_txt
            has_x402 = "PAYMENT-REQUIRED" in srv_txt and "402" in srv_txt
            has_mcp = "/mcp" in srv_txt and "tools/call" in srv_txt
            report.add(
                "gen_gate",
                "gen3_server_mcp_x402_ssrf",
                has_ssrf and has_x402 and has_mcp,
                f"server.py checks: ssrf_guard={has_ssrf}, x402_402={has_x402}, mcp_jsonrpc={has_mcp}",
            )

        # Verify GEN4_CORPUS_MANIFEST.json has >= 115 unique curated entities
        manifest_p = workspace / "audit" / "GEN4_CORPUS_MANIFEST.json"
        if manifest_p.is_file():
            try:
                mf = json.loads(manifest_p.read_text(encoding="utf-8"))
                ents = mf.get("entities") or []
                uniq_claims = {str(e.get("claim", "")).strip().lower() for e in ents if isinstance(e, dict) and e.get("claim")}
                report.add(
                    "gen_gate",
                    "gen3_corpus_manifest_size",
                    len(uniq_claims) >= 115,
                    f"GEN4_CORPUS_MANIFEST.json contains {len(uniq_claims)} unique real entities (required >= 115)",
                )
            except Exception as exc:
                report.add("gen_gate", "gen3_corpus_manifest_size", False, f"Invalid GEN4_CORPUS_MANIFEST.json: {exc}")

        g3_rt = workspace / "redteam" / "test_gen3_api_redteam.py"
        report.add(
            "gen_gate",
            "gen3_api_redteam_suite",
            g3_rt.is_file(),
            "redteam/test_gen3_api_redteam.py present" if g3_rt.is_file() else "Missing redteam/test_gen3_api_redteam.py",
        )

    if target_gen >= 4:
        uniq_rcpts = len(report.unique_receipt_ids_passed)
        uniq_rekor = len(report.unique_rekor_log_indices_verified)
        report.add(
            "gen_gate",
            "gen4_sealed_corpus_100_receipts",
            uniq_rcpts >= 100 and report.receipts_passed == report.receipts_audited,
            f"Unique cryptographically verified receipts={uniq_rcpts} (required >= 100; file pass={report.receipts_passed}/{report.receipts_audited})",
        )
        report.add(
            "gen_gate",
            "gen4_rekor_anchored_100_proofs",
            uniq_rekor >= 100,
            f"Unique official Sigstore Rekor proofs (SET+Checkpoint+Merkle) verified={uniq_rekor} (required >= 100)",
        )

        # Verify corpus_ledger.json exists with >= 100 sealed items
        ledger_found = None
        for cand in (workspace / "docs_site" / "corpus_ledger.json", workspace / "data" / "corpus_ledger.json"):
            if cand.is_file():
                ledger_found = cand
                break
        if ledger_found is not None:
            try:
                ld = json.loads(ledger_found.read_text(encoding="utf-8"))
                items = ld.get("receipts") or ld.get("entries") or ld.get("items") or []
                report.add(
                    "gen_gate",
                    "gen4_corpus_ledger_present",
                    isinstance(items, list) and len(items) >= 100,
                    f"{ledger_found.relative_to(workspace)} contains {len(items) if isinstance(items, list) else 0} entries (required >= 100)",
                )
            except Exception as exc:
                report.add("gen_gate", "gen4_corpus_ledger_present", False, f"Invalid corpus_ledger.json: {exc}")
        else:
            report.add(
                "gen_gate",
                "gen4_corpus_ledger_present",
                False,
                "Missing docs_site/corpus_ledger.json or data/corpus_ledger.json",
            )

        wf_live = workspace / ".github" / "workflows" / "verify-receipts-and-benchmark.yml"
        wf_draft = workspace / "audit" / "workflow_draft.yml"
        report.add(
            "gen_gate",
            "gen4_github_actions_workflow",
            wf_live.is_file() or wf_draft.is_file(),
            f".github/workflows/verify-receipts-and-benchmark.yml={wf_live.is_file()}, audit/workflow_draft.yml={wf_draft.is_file()}",
        )

        rcpts = (state or {}).get("external_receipts_count", 0)
        rcpt_list = (state or {}).get("receipts", [])
        report.add(
            "gen_gate",
            "gen4_external_receipts_bar",
            isinstance(rcpts, int) and rcpts >= 3 and isinstance(rcpt_list, list) and len(rcpt_list) == rcpts,
            f"Gen 4 requires external_receipts_count >= 3 backed by receipts[] (current count={rcpts}, list_len={len(rcpt_list) if isinstance(rcpt_list, list) else 'invalid'})",
        )


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="WISH-V2-M02 (Verify-AnyTruth) R22 Art. 25 Independent State & Receipt Validator"
    )
    default_ws = Path(__file__).resolve().parent.parent
    parser.add_argument(
        "--workspace",
        type=Path,
        default=default_ws,
        help="Path to WISH-V2-M02 expedition directory (default: parent of audit/)",
    )
    parser.add_argument(
        "--receipt",
        type=Path,
        action="append",
        default=[],
        help="Specific Verify-AnyTruth receipt JSON file to audit (repeatable)",
    )
    parser.add_argument(
        "--receipts-dir",
        type=Path,
        action="append",
        default=[],
        help="Directory containing Verify-AnyTruth receipt JSON files to audit (repeatable)",
    )
    parser.add_argument(
        "--check-gen",
        type=int,
        choices=(1, 2, 3, 4),
        default=None,
        help="Enforce generation exit gate artifact checks for Gen 1..4",
    )
    parser.add_argument(
        "--verify-external",
        action="store_true",
        help="Perform live HTTPS verification of WISH_STATE receipts and Rekor entries",
    )
    parser.add_argument(
        "--allow-missing-state",
        action="store_true",
        help="Allow missing WISH_STATE.json (for public GitHub Actions checkout)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output machine-readable JSON audit report",
    )
    args = parser.parse_args(argv)

    workspace = args.workspace.resolve()
    now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    report = AuditReport(workspace=str(workspace), checked_at=now_iso)

    state = validate_wish_state(
        workspace,
        report,
        verify_external=args.verify_external,
        allow_missing_state=args.allow_missing_state,
    )
    validate_workspace_guardrails(workspace, report)
    validate_receipts_batch(
        workspace,
        report,
        explicit_files=args.receipt,
        explicit_dirs=args.receipts_dir,
        verify_external=args.verify_external,
    )
    if args.check_gen is not None:
        validate_generation_gate(workspace, state, args.check_gen, report)

    if args.json:
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
    else:
        status_str = "PASS" if report.passed else "FAIL"
        print(
            f"[WISH-V2-M02 R22 AUDIT] {status_str} | "
            f"checks={len(report.checks)} errors={report.error_count} warnings={report.warning_count} | "
            f"receipts={report.receipts_passed}/{report.receipts_audited} rekor_ok={report.rekor_proofs_verified}"
        )
        for chk in report.checks:
            icon = "PASS" if chk.passed else chk.severity
            print(f"  [{icon:5s}] {chk.category}.{chk.name}: {chk.detail}")

    return 0 if report.passed else 1


if __name__ == "__main__":
    sys.exit(main())
