"""Cryptographic signing, tamper detection, RFC 6962 Merkle proofs, and SQLite storage tests."""

from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path

from verify_anytruth.crypto import (
    sign_receipt_payload,
    verify_receipt_offline,
    verify_rfc6962_inclusion_proof,
)
from verify_anytruth.schema import (
    ClaimType,
    ReceiptPayload,
    SourceEvidence,
    VerdictTier,
    VerificationMetrics,
)
from verify_anytruth.storage import ReceiptStore


def _make_payload() -> ReceiptPayload:
    ev1 = SourceEvidence(
        authority="cloudflare_doh",
        url="https://cloudflare-dns.com/dns-query?name=github.com&type=A",
        fetched_at="2026-12-03T23:00:00Z",
        http_status=200,
        raw_sha256="1" * 64,
        tls_leaf_sha256="2" * 64,
        verbatim_excerpt="Status=0 answers=['140.82.121.4']",
        finding="corroborates",
        latency_ms=25.0,
    )
    ev2 = SourceEvidence(
        authority="google_doh",
        url="https://dns.google/resolve?name=github.com&type=A",
        fetched_at="2026-12-03T23:00:00Z",
        http_status=200,
        raw_sha256="3" * 64,
        tls_leaf_sha256="4" * 64,
        verbatim_excerpt="Status=0 answers=['140.82.121.4']",
        finding="corroborates",
        latency_ms=28.0,
    )
    metrics = VerificationMetrics(
        reachable=True,
        corroborated_sources=2,
        independent_authorities_queried=2,
        contradiction_count=0,
    )
    return ReceiptPayload(
        receipt_id="VAT-TESTRECEIPT0001",
        issued_at="2026-12-03T23:00:00Z",
        input_claim="github.com",
        claim_type=ClaimType.DOMAIN,
        predicates=[{"kind": "domain_dns", "domain": "github.com"}],
        reachable=True,
        corroborated_sources=2,
        contradictions=[],
        verdict_tier=VerdictTier.CORROBORATED,
        metrics=metrics,
        summary="Primary-record triangulation for domain target 'github.com' reached CORROBORATED across 2 authorities.",
        evidence=[ev1, ev2],
    )


def test_ecdsa_and_ed25519_signing_permissions_and_tamper_detection(tmp_path: Path) -> None:
    payload = _make_payload()
    for alg in ("ecdsa-p256-sha256", "ed25519"):
        key_file = tmp_path / "keys" / f"{alg}.pem"
        receipt = sign_receipt_payload(payload, key_path=key_file, algorithm=alg)  # type: ignore[arg-type]

        # Enforce 0600 file permissions & 0700 directory permissions
        mode = stat.S_IMODE(os.stat(key_file).st_mode)
        dir_mode = stat.S_IMODE(os.stat(key_file.parent).st_mode)
        assert mode == 0o600
        assert dir_mode == 0o700

        # Valid offline verification
        res = verify_receipt_offline(receipt)
        assert res.valid is True
        assert res.canonical_hash_ok is True
        assert res.signature_ok is True
        assert res.key_id_ok is True
        assert res.defamation_ok is True

        # Tamper 1 bit in payload -> detected immediately
        tampered = receipt.model_dump(mode="json")
        tampered["payload"]["corroborated_sources"] = 99
        res_tampered = verify_receipt_offline(tampered)
        assert res_tampered.valid is False
        assert res_tampered.canonical_hash_ok is False
        assert res_tampered.signature_ok is False

        # Tamper signature -> detected
        bad_sig = receipt.model_dump(mode="json")
        raw_sig = bad_sig["signature"]["signature_b64"]
        bad_sig["signature"]["signature_b64"] = ("A" if raw_sig[0] != "A" else "B") + raw_sig[1:]
        res_bad_sig = verify_receipt_offline(bad_sig)
        assert res_bad_sig.valid is False
        assert res_bad_sig.signature_ok is False


def _rfc6962_leaf(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def _rfc6962_node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _rfc6962_mth(leaves: list[bytes]) -> bytes:
    n = len(leaves)
    if n == 1:
        return leaves[0]
    k = 1 << (n - 1).bit_length() - 1
    return _rfc6962_node(_rfc6962_mth(leaves[:k]), _rfc6962_mth(leaves[k:]))


def _rfc6962_audit_path(m: int, leaves: list[bytes]) -> list[bytes]:
    n = len(leaves)
    if n <= 1:
        return []
    k = 1 << (n - 1).bit_length() - 1
    if m < k:
        return _rfc6962_audit_path(m, leaves[:k]) + [_rfc6962_mth(leaves[k:])]
    return _rfc6962_audit_path(m - k, leaves[k:]) + [_rfc6962_mth(leaves[:k])]


def test_rfc6962_merkle_inclusion_proof_all_sizes() -> None:
    """Verify RFC 6962 inclusion proof algorithm across tree sizes 1..11 and every leaf."""
    for size in range(1, 12):
        leaves = [_rfc6962_leaf(f"entry-{i}".encode()) for i in range(size)]
        root = _rfc6962_mth(leaves)
        for idx in range(size):
            path = _rfc6962_audit_path(idx, leaves)
            assert verify_rfc6962_inclusion_proof(
                leaf_hash=leaves[idx],
                leaf_index=idx,
                tree_size=size,
                proof_hashes=path,
                expected_root=root,
            ) is True
            # Tampered leaf must fail
            bad_leaf = _rfc6962_leaf(f"tampered-{idx}".encode())
            assert verify_rfc6962_inclusion_proof(
                leaf_hash=bad_leaf,
                leaf_index=idx,
                tree_size=size,
                proof_hashes=path,
                expected_root=root,
            ) is False


def test_sqlite_receipt_store_roundtrip(tmp_path: Path) -> None:
    store = ReceiptStore(db_path=tmp_path / "test.db")
    receipt = sign_receipt_payload(_make_payload(), key_path=tmp_path / "k.pem")
    store.save(receipt)

    assert store.count() == 1
    loaded = store.get(receipt.payload.receipt_id)
    assert loaded is not None
    assert loaded.signature.canonical_sha256 == receipt.signature.canonical_sha256

    by_sha = store.get_by_sha256(receipt.signature.canonical_sha256)
    assert by_sha is not None
    assert by_sha.payload.receipt_id == receipt.payload.receipt_id

    recent = store.list_recent(limit=10)
    assert len(recent) == 1
    assert recent[0]["reachable"] is True

    out_jsonl = tmp_path / "export.jsonl"
    assert store.export_jsonl(out_jsonl) == 1
    assert out_jsonl.exists()
