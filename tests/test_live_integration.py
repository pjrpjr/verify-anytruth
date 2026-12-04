"""Live end-to-end integration tests across all 8+ real public authorities + Sigstore Rekor."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from verify_anytruth.crypto import verify_receipt_offline, verify_receipt_online_rekor
from verify_anytruth.engine import TriangulationEngine
from verify_anytruth.schema import VerdictTier
from verify_anytruth.storage import ReceiptStore


@pytest.mark.asyncio
async def test_live_domain_corroborated_and_rekor_anchored(tmp_path: Path) -> None:
    """End-to-end live triangulation of github.com across DoH, TLS, CT, RDAP, Wayback, HTTP + LIVE Rekor anchor."""
    store = ReceiptStore(db_path=tmp_path / "live.db")
    engine = TriangulationEngine(store=store)

    receipt = await engine.verify("github.com", anchor_rekor=True)
    p = receipt.payload

    assert p.verdict_tier == VerdictTier.CORROBORATED
    assert p.reachable is True
    assert p.corroborated_sources >= 4
    assert len(p.contradictions) == 0

    authorities = {ev.authority for ev in p.evidence}
    assert {"cloudflare_doh", "google_doh", "direct_tls", "icann_rdap", "http_probe", "google_ct_log_list"}.issubset(authorities)

    # Confirm TLS leaf SHA-256 captured on HTTPS/TLS evidence
    direct_tls_ev = next(ev for ev in p.evidence if ev.authority == "direct_tls")
    assert direct_tls_ev.tls_leaf_sha256 is not None and len(direct_tls_ev.tls_leaf_sha256) == 64

    # Confirm live Sigstore Rekor anchor
    assert receipt.rekor is not None
    assert receipt.rekor.log_index >= 0
    assert "rekor.sigstore.dev" in receipt.rekor.entry_url

    # 100% OFFLINE cryptographic & RFC 6962 Merkle inclusion proof verification
    offline = verify_receipt_offline(receipt)
    assert offline.valid is True, f"Offline verify errors: {offline.errors}"
    assert offline.canonical_hash_ok is True
    assert offline.signature_ok is True
    assert offline.defamation_ok is True
    assert offline.rekor_body_binding_ok is True
    assert offline.rekor_merkle_proof_ok is True

    # Online live Rekor cross-check
    online_ok, online_detail = await verify_receipt_online_rekor(receipt)
    assert online_ok is True, online_detail

    # CLI verify-receipt offline + online test
    receipt_file = tmp_path / "github_rekor_receipt.json"
    receipt_file.write_text(receipt.model_dump_json(indent=2), encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, "-m", "verify_anytruth.cli", "verify-receipt", str(receipt_file), "--online-rekor", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"CLI verify failed: {proc.stdout}\n{proc.stderr}"
    cli_out = json.loads(proc.stdout)
    assert cli_out["valid"] is True
    assert cli_out["rekor_merkle_proof_ok"] is True
    assert cli_out["rekor_online_ok"] is True


@pytest.mark.asyncio
async def test_live_nonexistent_domain_contradicted(tmp_path: Path) -> None:
    engine = TriangulationEngine(store=ReceiptStore(db_path=tmp_path / "live.db"))
    receipt = await engine.verify("nonexistent-vat-99283741-probe.com")
    assert receipt.payload.verdict_tier in {VerdictTier.CONTRADICTED, VerdictTier.TRAP_DETECTED}
    assert receipt.payload.corroborated_sources == 0
    codes = {c.code for c in receipt.payload.contradictions}
    assert "DNS_NXDOMAIN" in codes
    assert verify_receipt_offline(receipt).valid is True


@pytest.mark.asyncio
async def test_live_academic_doi_valid_retracted_and_fabricated(tmp_path: Path) -> None:
    engine = TriangulationEngine(store=ReceiptStore(db_path=tmp_path / "live.db"))

    # Valid real DOI
    valid_r = await engine.verify("10.1038/nature12373")
    assert valid_r.payload.verdict_tier == VerdictTier.CORROBORATED
    assert valid_r.payload.corroborated_sources == 2

    # Known retracted DOI (Wakefield 1998)
    retracted_r = await engine.verify("10.1016/S0140-6736(97)11096-0")
    assert retracted_r.payload.verdict_tier == VerdictTier.TRAP_DETECTED
    assert any(c.code == "DOI_RETRACTED" for c in retracted_r.payload.contradictions)

    # Fabricated hallucinated DOI
    fake_r = await engine.verify("10.9999/fake-hallucinated-doi-2026")
    assert fake_r.payload.verdict_tier == VerdictTier.CONTRADICTED
    assert any(c.code == "DOI_NOT_FOUND" for c in fake_r.payload.contradictions)


@pytest.mark.asyncio
async def test_live_sec_edgar_accurate_and_doctored(tmp_path: Path) -> None:
    engine = TriangulationEngine(store=ReceiptStore(db_path=tmp_path / "live.db"))

    # Accurate Apple FY2024 audited revenue ($391,035,000,000)
    ok_r = await engine.verify("AAPL FY2024 revenue 391035000000")
    assert ok_r.payload.verdict_tier == VerdictTier.CORROBORATED
    assert ok_r.payload.corroborated_sources >= 2

    # Doctored Apple FY2024 revenue (off by >2x)
    bad_r = await engine.verify("AAPL FY2024 revenue 999000000000")
    assert bad_r.payload.verdict_tier == VerdictTier.TRAP_DETECTED
    assert any(c.code == "SEC_VALUE_MISMATCH" for c in bad_r.payload.contradictions)


@pytest.mark.asyncio
async def test_live_packages_osv_and_github_commit(tmp_path: Path) -> None:
    engine = TriangulationEngine(store=ReceiptStore(db_path=tmp_path / "live.db"))

    pypi_ok = await engine.verify("pypi:requests")
    assert pypi_ok.payload.verdict_tier == VerdictTier.CORROBORATED
    assert pypi_ok.payload.corroborated_sources >= 2

    npm_ok = await engine.verify("npm:express")
    assert npm_ok.payload.verdict_tier == VerdictTier.CORROBORATED
    assert npm_ok.payload.corroborated_sources >= 2

    typo_bad = await engine.verify("pypi:reqeusts")
    assert typo_bad.payload.verdict_tier == VerdictTier.TRAP_DETECTED
    assert any(c.code == "PACKAGE_TYPOSQUAT_SUSPECT" for c in typo_bad.payload.contradictions)

    fake_commit = await engine.verify("github:python/cpython@0000000000000000000000000000000000000000")
    assert fake_commit.payload.verdict_tier == VerdictTier.CONTRADICTED
    assert any(c.code == "COMMIT_NOT_FOUND" for c in fake_commit.payload.contradictions)
