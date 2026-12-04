"""Cryptographic receipt signing, local 0600 keypair management, and Sigstore Rekor anchoring.

Gen-2 Hardened Verification:
- Enforces strict signature metadata (`canonicalization == "RFC-8785"`, `digest_algorithm == "sha256"`).
- Pins official Sigstore Rekor transparency log ECDSA P-256 public key (logID `c0d23d6a...`).
- Offline Rekor verification cryptographically verifies ALL 5 proofs with zero trust in untrusted receipt fields:
  1. Rekor `log_id` matches pinned Rekor public key SHA-256 fingerprint.
  2. Rekor `hashedrekord` entry body binds receipt `canonical_sha256`, `signature_b64`, and `public_key_pem`.
  3. RFC 6962 Merkle inclusion proof (`SHA-256(0x00 || body)`) reproduces `rootHash` at shard-local `inclusionProof.logIndex`.
  4. C2SP Signed Note Checkpoint (`— rekor.sigstore.dev <hint||sig>`) verifies against pinned Rekor ECDSA P-256 public key AND matches `treeSize` & `rootHash`.
  5. Signed Entry Timestamp (SET) ECDSA P-256 signature verifies over canonical Rekor entry metadata against pinned Rekor public key.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from verify_anytruth.canonical import canonical_sha256, canonicalize_bytes
from verify_anytruth.connectors.base import DEFAULT_USER_AGENT
from verify_anytruth.schema import (
    ReceiptPayload,
    RekorProof,
    SignatureBlock,
    VerificationReceipt,
    lint_receipt_defamation,
)

DEFAULT_REKOR_URL = "https://rekor.sigstore.dev"

# Official live public Sigstore Rekor log ECDSA P-256 public key
# Verified directly via GET https://rekor.sigstore.dev/api/v1/log/publicKey
SIGSTORE_REKOR_PUBLIC_KEY_PEM = (
    "-----BEGIN PUBLIC KEY-----\n"
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwr\n"
    "kBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw==\n"
    "-----END PUBLIC KEY-----\n"
)
SIGSTORE_REKOR_LOG_ID = "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d"

_PROJECT_ROOT = Path(__file__).resolve().parent.parent


def default_key_dir() -> Path:
    env_dir = os.environ.get("VERIFY_ANYTRUTH_KEY_DIR")
    if env_dir:
        return Path(env_dir)
    return _PROJECT_ROOT / ".keys"


def default_key_path(algorithm: Literal["ecdsa-p256-sha256", "ed25519"] = "ecdsa-p256-sha256") -> Path:
    filename = "ecdsa_p256_signing_key.pem" if algorithm == "ecdsa-p256-sha256" else "ed25519_signing_key.pem"
    return default_key_dir() / filename


def _ensure_secure_permissions(key_dir: Path, key_path: Path) -> None:
    key_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(key_dir, stat.S_IRWXU)  # 0700
    if key_path.exists():
        os.chmod(key_path, stat.S_IRUSR | stat.S_IWUSR)  # 0600


def load_or_create_signing_key(
    key_path: Path | None = None,
    algorithm: Literal["ecdsa-p256-sha256", "ed25519"] = "ecdsa-p256-sha256",
) -> tuple[
    ec.EllipticCurvePrivateKey | ed25519.Ed25519PrivateKey,
    str,
    str,
    Literal["ecdsa-p256-sha256", "ed25519"],
]:
    """Load local 0600 signing keypair or generate a fresh one if absent."""
    target_path = key_path or default_key_path(algorithm)
    target_dir = target_path.parent
    target_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(target_dir, stat.S_IRWXU)

    if target_path.exists():
        os.chmod(target_path, stat.S_IRUSR | stat.S_IWUSR)
        pem_bytes = target_path.read_bytes()
        priv = serialization.load_pem_private_key(pem_bytes, password=None)
    else:
        if algorithm == "ecdsa-p256-sha256":
            priv = ec.generate_private_key(ec.SECP256R1())
        elif algorithm == "ed25519":
            priv = ed25519.Ed25519PrivateKey.generate()
        else:
            raise ValueError(f"Unsupported signing algorithm: {algorithm}")

        pem_bytes = priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        fd = os.open(
            str(target_path),
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
            stat.S_IRUSR | stat.S_IWUSR,
        )
        try:
            os.write(fd, pem_bytes)
        finally:
            os.close(fd)
        _ensure_secure_permissions(target_dir, target_path)

    if isinstance(priv, ec.EllipticCurvePrivateKey):
        actual_alg: Literal["ecdsa-p256-sha256", "ed25519"] = "ecdsa-p256-sha256"
    elif isinstance(priv, ed25519.Ed25519PrivateKey):
        actual_alg = "ed25519"
    else:
        raise TypeError(f"Unsupported private key type loaded from {target_path}: {type(priv).__name__}")

    pub = priv.public_key()
    pub_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    pub_der = pub.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    key_id = hashlib.sha256(pub_der).hexdigest()
    return priv, pub_pem, key_id, actual_alg


def sign_receipt_payload(
    payload: ReceiptPayload,
    *,
    key_path: Path | None = None,
    algorithm: Literal["ecdsa-p256-sha256", "ed25519"] = "ecdsa-p256-sha256",
) -> VerificationReceipt:
    """Serialize payload with RFC 8785 JCS and sign it with the local keypair."""
    payload_dict = payload.model_dump(mode="json")
    canon_bytes = canonicalize_bytes(payload_dict)
    digest_hex = hashlib.sha256(canon_bytes).hexdigest()

    priv, pub_pem, key_id, actual_alg = load_or_create_signing_key(
        key_path=key_path, algorithm=algorithm
    )

    if isinstance(priv, ec.EllipticCurvePrivateKey):
        sig_bytes = priv.sign(canon_bytes, ec.ECDSA(hashes.SHA256()))
    elif isinstance(priv, ed25519.Ed25519PrivateKey):
        sig_bytes = priv.sign(canon_bytes)
    else:
        raise TypeError(f"Unsupported key type: {type(priv).__name__}")

    sig_block = SignatureBlock(
        canonicalization="RFC-8785",
        digest_algorithm="sha256",
        canonical_sha256=digest_hex,
        signature_algorithm=actual_alg,
        signature_b64=base64.b64encode(sig_bytes).decode("ascii"),
        public_key_pem=pub_pem,
        key_id=key_id,
    )
    return VerificationReceipt(payload=payload, signature=sig_block, rekor=None)


def build_rekor_hashedrekord_request(receipt: VerificationReceipt) -> dict[str, Any]:
    """Construct Sigstore Rekor `hashedrekord` v0.0.1 entry payload."""
    if receipt.signature.signature_algorithm != "ecdsa-p256-sha256":
        raise ValueError(
            "Sigstore Rekor hashedrekord v0.0.1 requires ECDSA P-256 SHA-256 prehash-compatible "
            f"signatures; receipt was signed with {receipt.signature.signature_algorithm!r}."
        )
    pub_pem_b64 = base64.b64encode(receipt.signature.public_key_pem.encode("ascii")).decode("ascii")
    return {
        "apiVersion": "0.0.1",
        "kind": "hashedrekord",
        "spec": {
            "data": {
                "hash": {
                    "algorithm": "sha256",
                    "value": receipt.signature.canonical_sha256,
                }
            },
            "signature": {
                "content": receipt.signature.signature_b64,
                "publicKey": {
                    "content": pub_pem_b64,
                },
            },
        },
    }


def _parse_rekor_entry_response(rekor_url: str, response_json: dict[str, Any]) -> RekorProof:
    if not isinstance(response_json, dict) or not response_json:
        raise ValueError("Empty or malformed Rekor entry response")
    entry_uuid, entry_body = next(iter(response_json.items()))
    log_index = int(entry_body["logIndex"])
    log_id = str(entry_body["logID"])
    integrated_time = int(entry_body["integratedTime"])
    body_b64 = str(entry_body["body"])
    verification = entry_body.get("verification") or {}
    inclusion_proof = verification.get("inclusionProof") or {}
    signed_ts = verification.get("signedEntryTimestamp")
    base = rekor_url.rstrip("/")
    return RekorProof(
        rekor_url=base,
        entry_uuid=str(entry_uuid),
        log_index=log_index,
        log_id=log_id,
        integrated_time=integrated_time,
        entry_url=f"{base}/api/v1/log/entries?logIndex={log_index}",
        body_b64=body_b64,
        inclusion_proof=inclusion_proof,
        signed_entry_timestamp=str(signed_ts) if signed_ts else None,
    )


async def anchor_receipt_to_rekor(
    receipt: VerificationReceipt,
    *,
    rekor_url: str = DEFAULT_REKOR_URL,
    client: httpx.AsyncClient | None = None,
) -> VerificationReceipt:
    """Submit signed receipt hash + signature to live public Sigstore Rekor log."""
    req_body = build_rekor_hashedrekord_request(receipt)
    base = rekor_url.rstrip("/")
    entries_url = f"{base}/api/v1/log/entries"

    owns_client = client is None
    http_client = client or httpx.AsyncClient(
        timeout=httpx.Timeout(30.0, connect=15.0),
        headers={"User-Agent": DEFAULT_USER_AGENT},
    )
    try:
        resp: httpx.Response | None = None
        last_exc: Exception | None = None
        for attempt in range(3):
            try:
                resp = await http_client.post(
                    entries_url,
                    json=req_body,
                    headers={"Content-Type": "application/json", "Accept": "application/json"},
                    timeout=30.0,
                )
                last_exc = None
                break
            except (httpx.TimeoutException, httpx.ConnectError, httpx.RemoteProtocolError, httpx.ReadError) as exc:
                last_exc = exc
                if attempt < 2:
                    continue
                raise
        if last_exc is not None or resp is None:
            raise RuntimeError(f"Rekor POST failed: {last_exc}")
        if resp.status_code == 409:
            location = resp.headers.get("Location")
            if location:
                fetch_url = location if location.startswith("http") else f"{base}{location}"
                get_resp = await http_client.get(fetch_url, headers={"Accept": "application/json"}, timeout=25.0)
                get_resp.raise_for_status()
                proof = _parse_rekor_entry_response(base, get_resp.json())
                return receipt.model_copy(update={"rekor": proof})
        if resp.status_code not in (200, 201):
            raise RuntimeError(
                f"Rekor anchoring failed with HTTP {resp.status_code}: {resp.text[:400]}"
            )
        proof = _parse_rekor_entry_response(base, resp.json())
        return receipt.model_copy(update={"rekor": proof})
    finally:
        if owns_client:
            await http_client.aclose()


def verify_rfc6962_inclusion_proof(
    *,
    leaf_hash: bytes,
    leaf_index: int,
    tree_size: int,
    proof_hashes: list[bytes],
    expected_root: bytes,
) -> bool:
    """Verify an RFC 6962 / Trillian Merkle Tree inclusion proof completely offline."""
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


def _verify_rekor_signed_checkpoint(
    checkpoint_text: str,
    *,
    expected_tree_size: int,
    expected_root_hex: str,
    rekor_pub_key: ec.EllipticCurvePublicKey,
    expected_key_hint: bytes,
) -> tuple[bool, str]:
    """Verify C2SP signed note checkpoint root consistency AND Rekor ECDSA P-256 signature."""
    if not checkpoint_text or not checkpoint_text.strip():
        return False, "Rekor inclusionProof.checkpoint is missing or empty"

    if "\n\n" not in checkpoint_text:
        return False, "Rekor checkpoint missing C2SP note signature separator ('\\n\\n')"

    note_body_raw, sig_block = checkpoint_text.split("\n\n", 1)
    body_lines = note_body_raw.splitlines()
    if len(body_lines) < 3:
        return False, "Rekor checkpoint note body has fewer than 3 lines"

    try:
        ckpt_size = int(body_lines[1].strip())
        ckpt_root_hex = base64.b64decode(body_lines[2].strip()).hex()
    except Exception as exc:
        return False, f"Rekor checkpoint treeSize/rootHash parse error: {exc}"

    if ckpt_size != expected_tree_size or ckpt_root_hex.lower() != expected_root_hex.lower():
        return False, (
            f"Rekor checkpoint disagrees with inclusionProof "
            f"(ckpt_size={ckpt_size} vs {expected_tree_size}, root mismatch={ckpt_root_hex != expected_root_hex.lower()})"
        )

    # Signed note payload includes trailing newline on the note body
    signed_payload = (note_body_raw + "\n").encode("utf-8")

    # Find signature line(s) starting with em-dash "\u2014 "
    sig_lines = [line.strip() for line in sig_block.splitlines() if line.strip().startswith("\u2014 ")]
    if not sig_lines:
        return False, "Rekor checkpoint contains no signed note signature line"

    for line in sig_lines:
        parts = line[2:].strip().split()
        if len(parts) < 2:
            continue
        b64_sig = parts[-1]
        try:
            raw_sig = base64.b64decode(b64_sig, validate=True)
        except Exception:
            continue
        if len(raw_sig) <= 4:
            continue
        key_hint = raw_sig[:4]
        der_sig = raw_sig[4:]
        if key_hint != expected_key_hint:
            continue
        try:
            rekor_pub_key.verify(der_sig, signed_payload, ec.ECDSA(hashes.SHA256()))
            return True, "OK"
        except InvalidSignature:
            return False, "Rekor checkpoint ECDSA P-256 signature failed cryptographic verification"

    return False, "Rekor checkpoint contains no valid signature matching pinned Rekor key hint"


def _verify_rekor_signed_entry_timestamp(
    rk: RekorProof,
    *,
    rekor_pub_key: ec.EllipticCurvePublicKey,
) -> tuple[bool, str]:
    """Verify Rekor Signed Entry Timestamp (SET) ECDSA P-256 signature offline."""
    if not rk.signed_entry_timestamp or not rk.signed_entry_timestamp.strip():
        return False, "Rekor signedEntryTimestamp (SET) is missing or empty"
    try:
        set_sig_bytes = base64.b64decode(rk.signed_entry_timestamp, validate=True)
    except Exception as exc:
        return False, f"Rekor SET base64 decode failed: {exc}"

    # Per Rekor v1 spec: SET signs canonical JSON of {body, integratedTime, logID, logIndex}
    set_payload_obj = {
        "body": rk.body_b64,
        "integratedTime": rk.integrated_time,
        "logID": rk.log_id,
        "logIndex": rk.log_index,
    }
    set_payload_bytes = canonicalize_bytes(set_payload_obj)
    try:
        rekor_pub_key.verify(set_sig_bytes, set_payload_bytes, ec.ECDSA(hashes.SHA256()))
        return True, "OK"
    except InvalidSignature:
        return False, "Rekor Signed Entry Timestamp (SET) ECDSA P-256 signature verification failed"
    except Exception as exc:
        return False, f"Rekor SET verification error: {exc}"


@dataclass(slots=True)
class ReceiptVerificationResult:
    """Result of independent offline (and optional online Rekor) receipt verification."""

    valid: bool
    canonical_hash_ok: bool
    signature_ok: bool
    key_id_ok: bool
    defamation_ok: bool
    rekor_present: bool
    rekor_body_binding_ok: bool | None = None
    rekor_merkle_proof_ok: bool | None = None
    rekor_checkpoint_sig_ok: bool | None = None
    rekor_set_sig_ok: bool | None = None
    rekor_online_ok: bool | None = None
    computed_canonical_sha256: str = ""
    errors: list[str] = field(default_factory=list)


def verify_receipt_offline(
    receipt_or_dict: VerificationReceipt | dict[str, Any],
    *,
    rekor_public_key_pem: str | None = None,
) -> ReceiptVerificationResult:
    """Independently verify receipt canonical hash, signature, metadata, defamation policy, and Rekor proofs offline."""
    errors: list[str] = []

    if isinstance(receipt_or_dict, VerificationReceipt):
        receipt = receipt_or_dict
    else:
        try:
            receipt = VerificationReceipt.model_validate(receipt_or_dict)
        except Exception as exc:
            return ReceiptVerificationResult(
                valid=False,
                canonical_hash_ok=False,
                signature_ok=False,
                key_id_ok=False,
                defamation_ok=False,
                rekor_present=False,
                errors=[f"Receipt schema validation failed: {exc}"],
            )

    # 0. Strict signature metadata validation (blocks canonicalization/digest downgrade tampering)
    metadata_ok = True
    if receipt.signature.canonicalization != "RFC-8785":
        metadata_ok = False
        errors.append(
            f"Unsupported or tampered signature.canonicalization={receipt.signature.canonicalization!r} (expected 'RFC-8785')"
        )
    if receipt.signature.digest_algorithm != "sha256":
        metadata_ok = False
        errors.append(
            f"Unsupported or tampered signature.digest_algorithm={receipt.signature.digest_algorithm!r} (expected 'sha256')"
        )

    # 1. Zero-defamation audit
    defam_violations = lint_receipt_defamation(receipt)
    defamation_ok = len(defam_violations) == 0
    errors.extend(defam_violations)

    # 2. RFC 8785 Canonical Hash check
    payload_dict = receipt.payload.model_dump(mode="json")
    canon_bytes = canonicalize_bytes(payload_dict)
    computed_sha = canonical_sha256(payload_dict)
    canonical_hash_ok = computed_sha == receipt.signature.canonical_sha256
    if not canonical_hash_ok:
        errors.append(
            f"Canonical SHA-256 mismatch: computed={computed_sha} vs declared={receipt.signature.canonical_sha256}"
        )

    # 3. Public key & Key ID & Signature check
    key_id_ok = False
    signature_ok = False
    try:
        pub_key = serialization.load_pem_public_key(receipt.signature.public_key_pem.encode("ascii"))
        pub_der = pub_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        expected_key_id = hashlib.sha256(pub_der).hexdigest()
        key_id_ok = expected_key_id == receipt.signature.key_id
        if not key_id_ok:
            errors.append(
                f"Public key fingerprint mismatch: computed={expected_key_id} vs declared={receipt.signature.key_id}"
            )

        sig_bytes = base64.b64decode(receipt.signature.signature_b64)
        if receipt.signature.signature_algorithm == "ecdsa-p256-sha256":
            if not isinstance(pub_key, ec.EllipticCurvePublicKey):
                raise TypeError("Signature algorithm ecdsa-p256-sha256 requires an EC public key")
            pub_key.verify(sig_bytes, canon_bytes, ec.ECDSA(hashes.SHA256()))
            signature_ok = True
        elif receipt.signature.signature_algorithm == "ed25519":
            if not isinstance(pub_key, ed25519.Ed25519PublicKey):
                raise TypeError("Signature algorithm ed25519 requires an Ed25519 public key")
            pub_key.verify(sig_bytes, canon_bytes)
            signature_ok = True
        else:
            errors.append(f"Unsupported signature algorithm: {receipt.signature.signature_algorithm}")
    except InvalidSignature:
        errors.append("Cryptographic signature verification failed (invalid signature for payload)")
    except Exception as exc:
        errors.append(f"Signature verification error: {exc}")

    # 4. Offline Sigstore Rekor full cryptographic verification (body + logID + Merkle + checkpoint sig + SET sig)
    rekor_present = receipt.rekor is not None
    rekor_body_ok: bool | None = None
    rekor_merkle_ok: bool | None = None
    rekor_ckpt_sig_ok: bool | None = None
    rekor_set_sig_ok: bool | None = None

    if receipt.rekor is not None:
        rk = receipt.rekor
        try:
            pinned_pem = rekor_public_key_pem or SIGSTORE_REKOR_PUBLIC_KEY_PEM
            rk_pub = serialization.load_pem_public_key(pinned_pem.encode("ascii"))
            if not isinstance(rk_pub, ec.EllipticCurvePublicKey):
                raise TypeError("Pinned Rekor public key must be ECDSA P-256")
            rk_pub_der = rk_pub.public_bytes(
                encoding=serialization.Encoding.DER,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            expected_rekor_log_id = hashlib.sha256(rk_pub_der).hexdigest()
            expected_key_hint = bytes.fromhex(expected_rekor_log_id)[:4]

            log_id_ok = rk.log_id.lower() == expected_rekor_log_id
            if not log_id_ok:
                errors.append(
                    f"Rekor log_id={rk.log_id!r} does not match pinned Sigstore Rekor key ID {expected_rekor_log_id!r}"
                )

            raw_entry_bytes = base64.b64decode(rk.body_b64)
            entry_obj = json.loads(raw_entry_bytes.decode("utf-8"))
            spec = entry_obj.get("spec") or {}
            rk_hash = ((spec.get("data") or {}).get("hash") or {}).get("value")
            rk_sig = (spec.get("signature") or {}).get("content")
            rk_pub_b64 = ((spec.get("signature") or {}).get("publicKey") or {}).get("content")
            rk_pub_pem = base64.b64decode(rk_pub_b64).decode("ascii") if rk_pub_b64 else ""

            rekor_body_ok = (
                log_id_ok
                and entry_obj.get("kind") == "hashedrekord"
                and rk_hash == receipt.signature.canonical_sha256
                and rk_sig == receipt.signature.signature_b64
                and rk_pub_pem.strip() == receipt.signature.public_key_pem.strip()
            )
            if not rekor_body_ok and log_id_ok:
                errors.append("Rekor entry body does not match receipt canonical_sha256 / signature / public key")

            # RFC 6962 leaf hash: SHA-256(0x00 || entry_body_bytes)
            leaf_hash = hashlib.sha256(b"\x00" + raw_entry_bytes).digest()
            ip = rk.inclusion_proof or {}
            tree_size = int(ip["treeSize"])
            shard_leaf_index = int(ip["logIndex"])
            root_hex = str(ip["rootHash"]).lower()
            proof_hashes = [bytes.fromhex(h) for h in (ip.get("hashes") or [])]

            merkle_valid = verify_rfc6962_inclusion_proof(
                leaf_hash=leaf_hash,
                leaf_index=shard_leaf_index,
                tree_size=tree_size,
                proof_hashes=proof_hashes,
                expected_root=bytes.fromhex(root_hex),
            )
            if not merkle_valid:
                errors.append("Rekor RFC 6962 Merkle inclusion proof failed verification against rootHash")

            # Signed checkpoint root consistency + Rekor ECDSA signature
            ckpt_ok, ckpt_err = _verify_rekor_signed_checkpoint(
                str(ip.get("checkpoint", "")),
                expected_tree_size=tree_size,
                expected_root_hex=root_hex,
                rekor_pub_key=rk_pub,
                expected_key_hint=expected_key_hint,
            )
            rekor_ckpt_sig_ok = ckpt_ok
            if not ckpt_ok:
                errors.append(ckpt_err)

            # Signed Entry Timestamp (SET) ECDSA signature
            set_ok, set_err = _verify_rekor_signed_entry_timestamp(rk, rekor_pub_key=rk_pub)
            rekor_set_sig_ok = set_ok
            if not set_ok:
                errors.append(set_err)

            rekor_merkle_ok = merkle_valid and ckpt_ok and set_ok and log_id_ok
        except Exception as exc:
            rekor_body_ok = False
            rekor_merkle_ok = False
            rekor_ckpt_sig_ok = False
            rekor_set_sig_ok = False
            errors.append(f"Rekor offline verification error: {exc}")

    overall_valid = (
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
                and bool(rekor_ckpt_sig_ok)
                and bool(rekor_set_sig_ok)
            )
        )
    )
    return ReceiptVerificationResult(
        valid=overall_valid,
        canonical_hash_ok=canonical_hash_ok,
        signature_ok=signature_ok,
        key_id_ok=key_id_ok,
        defamation_ok=defamation_ok,
        rekor_present=rekor_present,
        rekor_body_binding_ok=rekor_body_ok,
        rekor_merkle_proof_ok=rekor_merkle_ok,
        rekor_checkpoint_sig_ok=rekor_ckpt_sig_ok,
        rekor_set_sig_ok=rekor_set_sig_ok,
        computed_canonical_sha256=computed_sha,
        errors=errors,
    )


async def verify_receipt_online_rekor(
    receipt: VerificationReceipt,
    *,
    client: httpx.AsyncClient | None = None,
) -> tuple[bool, str]:
    """Cross-check a Rekor-anchored receipt against the live public Sigstore Rekor log."""
    if receipt.rekor is None:
        return False, "Receipt has no Rekor anchor proof"

    owns_client = client is None
    http_client = client or httpx.AsyncClient(
        timeout=httpx.Timeout(28.0, connect=15.0),
        headers={"User-Agent": DEFAULT_USER_AGENT},
    )
    try:
        resp: httpx.Response | None = None
        for attempt in range(3):
            try:
                resp = await http_client.get(
                    receipt.rekor.entry_url,
                    headers={"Accept": "application/json"},
                    timeout=28.0,
                )
                break
            except (httpx.TimeoutException, httpx.ConnectError, httpx.RemoteProtocolError, httpx.ReadError):
                if attempt == 2:
                    raise
        assert resp is not None
        if resp.status_code != 200:
            return False, f"Live Rekor returned HTTP {resp.status_code} for {receipt.rekor.entry_url}"
        data = resp.json()
        live_proof = _parse_rekor_entry_response(receipt.rekor.rekor_url, data)
        if live_proof.body_b64 != receipt.rekor.body_b64:
            return False, "Live Rekor entry body differs from stored receipt Rekor body"
        if live_proof.log_index != receipt.rekor.log_index:
            return False, "Live Rekor logIndex differs from stored receipt logIndex"
        if live_proof.integrated_time != receipt.rekor.integrated_time:
            return False, "Live Rekor integratedTime differs from stored receipt integratedTime"
        return True, f"Live Rekor logIndex={live_proof.log_index} uuid={live_proof.entry_uuid} matches stored proof"
    except Exception as exc:
        return False, f"Live Rekor lookup error: {exc}"
    finally:
        if owns_client:
            await http_client.aclose()
