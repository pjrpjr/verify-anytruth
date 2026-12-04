"""Dedicated Gen-2 architectural hardening & regression tests (CRIT-01..MEDIUM-10)."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path

import pytest

from verify_anytruth.antifake200 import analyze_http_response, compare_spa_catchall
from verify_anytruth.connectors.academic import _author_matches
from verify_anytruth.connectors.base import check_ssrf_host, extract_registrable_domain, is_private_or_reserved_ip
from verify_anytruth.connectors.http_probe import _build_sibling_canary_path
from verify_anytruth.crypto import sign_receipt_payload, verify_receipt_offline
from verify_anytruth.decomposer import decompose_claim
from verify_anytruth.engine import TriangulationEngine, adjudicate_verdict
from verify_anytruth.schema import (
    ClaimType,
    ReceiptPayload,
    SourceEvidence,
    VerdictTier,
    VerificationMetrics,
)


def _ev(
    authority: str,
    finding: str,
    http_status: int | None = 200,
    structured: dict | None = None,
) -> SourceEvidence:
    return SourceEvidence(
        authority=authority,
        url=f"https://{authority}.example.test/",
        fetched_at="2026-12-04T00:00:00Z",
        http_status=http_status,
        raw_sha256="a" * 64,
        tls_leaf_sha256="b" * 64 if http_status is not None else None,
        verbatim_excerpt="sample",
        finding=finding,  # type: ignore[arg-type]
        latency_ms=10.0,
        structured=structured or {},
    )


def _signed_sample_dict(tmp_path: Path) -> dict:
    payload = ReceiptPayload(
        receipt_id="VAT-GEN2TEST00001",
        issued_at="2026-12-04T00:00:00Z",
        input_claim="github.com",
        claim_type=ClaimType.DOMAIN,
        predicates=[{"kind": "domain_dns", "domain": "github.com"}],
        reachable=True,
        corroborated_sources=2,
        contradictions=[],
        verdict_tier=VerdictTier.CORROBORATED,
        metrics=VerificationMetrics(
            reachable=True,
            corroborated_sources=2,
            independent_authorities_queried=2,
            contradiction_count=0,
        ),
        summary="Primary-record triangulation for domain target 'github.com' reached CORROBORATED across 2 authorities.",
        evidence=[_ev("cloudflare_doh", "corroborates"), _ev("google_doh", "corroborates")],
    )
    receipt = sign_receipt_payload(payload, key_path=tmp_path / "k.pem")
    return receipt.model_dump(mode="json")


def test_crit01_forged_rekor_and_signature_metadata_tamper_rejected(tmp_path: Path) -> None:
    raw = _signed_sample_dict(tmp_path)

    # 1. Forged Rekor block with empty checkpoint & no SET
    body_obj = {
        "apiVersion": "0.0.1",
        "kind": "hashedrekord",
        "spec": {
            "data": {"hash": {"algorithm": "sha256", "value": raw["signature"]["canonical_sha256"]}},
            "signature": {
                "content": raw["signature"]["signature_b64"],
                "publicKey": {"content": base64.b64encode(raw["signature"]["public_key_pem"].encode()).decode()},
            },
        },
    }
    body_bytes = json.dumps(body_obj).encode("utf-8")
    fake_leaf = hashlib.sha256(b"\x00" + body_bytes).hexdigest()
    forged = copy.deepcopy(raw)
    forged["rekor"] = {
        "rekor_url": "https://rekor.sigstore.dev",
        "entry_uuid": "0" * 64,
        "log_index": 999,
        "log_id": "forged-log-id",
        "integrated_time": 1700000000,
        "entry_url": "https://rekor.sigstore.dev/api/v1/log/entries?logIndex=999",
        "body_b64": base64.b64encode(body_bytes).decode("ascii"),
        "inclusion_proof": {
            "treeSize": 1,
            "logIndex": 0,
            "rootHash": fake_leaf,
            "hashes": [],
            "checkpoint": "",
        },
        "signed_entry_timestamp": None,
    }
    res1 = verify_receipt_offline(forged)
    assert res1.valid is False
    assert res1.rekor_merkle_proof_ok is False
    assert res1.rekor_checkpoint_sig_ok is False
    assert res1.rekor_set_sig_ok is False

    # 2. Tampered signature metadata
    bad_meta = copy.deepcopy(raw)
    bad_meta["signature"]["canonicalization"] = "NOT-RFC8785"
    bad_meta["signature"]["digest_algorithm"] = "md5"
    res2 = verify_receipt_offline(bad_meta)
    assert res2.valid is False


def test_crit02_dead_subdomain_nodata_never_corroborated() -> None:
    evs = [
        _ev("cloudflare_doh", "neutral", 200, {"domain": "dead.github.com", "dns_status": 0, "answer_count": 0}),
        _ev("google_doh", "neutral", 200, {"domain": "dead.github.com", "dns_status": 0, "answer_count": 0}),
        _ev("icann_rdap", "neutral", 200, {"is_parent_apex_lookup": True}),
        _ev("certspotter_ct", "neutral", 200, {"exact_fqdn_in_ct": False}),
        _ev("direct_tls", "error", None),
        _ev("http_probe", "error", None),
    ]
    verdict, metrics, cons = adjudicate_verdict(
        claim_type=ClaimType.DOMAIN,
        evidence=evs,
        contradictions=[],
    )
    assert verdict == VerdictTier.CONTRADICTED
    assert metrics.reachable is False
    assert metrics.corroborated_sources == 0
    assert any(c.code == "DNS_NO_ADDRESS_RECORDS" for c in cons)


def test_crit03_editorial_protection_and_new_traps() -> None:
    # Editorial article about 404 -> NO false positive
    art_404 = analyze_http_response(
        requested_url="https://docs.example/http-404",
        final_url="https://docs.example/http-404",
        status_code=200,
        headers={"content-type": "text/html"},
        body_bytes=(
            b"<html><head><title>Understanding HTTP 404 Status Codes</title></head>"
            b"<body><article><h1>Understanding HTTP 404 Status Codes</h1>"
            b"<p>RFC 9110 defines 404 Not Found to signal missing resources in REST APIs across modern distributed systems.</p>"
            b"<p>Avoid rendering 'Page Not Found' with HTTP 200 OK status lines because crawlers treat them as valid content.</p>"
            b"</article></body></html>"
        ),
    )
    assert art_404.is_fake_200 is False
    assert art_404.is_editorial is True

    # Editorial article mentioning Sedo/Afternic/Dan.com -> NO false positive
    art_park = analyze_http_response(
        requested_url="https://research.example/parking",
        final_url="https://research.example/parking",
        status_code=200,
        headers={"content-type": "text/html"},
        body_bytes=(
            b"<html><head><title>Measuring Domain Parking Trends</title></head>"
            b"<body><article><h1>Measuring Domain Parking Trends</h1>"
            b"<p>Platforms such as Sedo, Afternic, and Dan.com serve aftermarket broker templates for speculative domains.</p>"
            b"<p>We analyzed passive DNS, RDAP registration timestamps, and CT issuance logs across one million domains.</p>"
            b"</article></body></html>"
        ),
    )
    assert art_park.is_fake_200 is False

    # Subpath sibling canary path builder
    assert _build_sibling_canary_path("/trap/a03/pricing", "abc").startswith("/trap/a03/__vat_nonexistent_abc")
    assert _build_sibling_canary_path("/app/", "abc") == "/app/__vat_nonexistent_abc"
    assert _build_sibling_canary_path("/", "abc") == "/__vat_nonexistent_abc"

    # Dynamic nonce/UUID/timestamp SPA comparison
    a = '<title>App</title><script nonce="11223344556677889900aabbccddeeff">id="11111111-2222-3333-4444-555555555555";t=1796340000123;</script><div id="app"></div>'
    b = '<title>App</title><script nonce="ffeeddccbbaa00998877665544332211">id="99999999-8888-7777-6666-aaaaaaaaaaaa";t=1796349999999;</script><div id="app"></div>'
    is_spa, _ = compare_spa_catchall(
        target_path="/app/x",
        target_body=a,
        target_title="App",
        probe_path="/app/__vat_nonexistent_123",
        probe_status=200,
        probe_body=b,
        probe_title="App",
    )
    assert is_spa is True

    # Mid-chain HTTPS -> HTTP -> HTTPS downgrade
    mid_down = analyze_http_response(
        requested_url="https://secure.example/",
        final_url="https://secure.example/",
        status_code=200,
        headers={"content-type": "text/html"},
        body_bytes=b"<html><head><title>Home</title></head><body><p>Welcome home.</p></body></html>",
        redirect_chain=["https://secure.example/", "http://hop.example/", "https://secure.example/"],
    )
    assert mid_down.is_fake_200 is True
    assert "TLS_HTTP_DOWNGRADE" in mid_down.signals


def test_crit04_fail_open_sec_xbrl_error_blocked() -> None:
    evs = [
        _ev("sec_edgar_tickers", "corroborates", 200),
        _ev("sec_edgar_submissions", "corroborates", 200),
        _ev("sec_edgar_xbrl", "error", 503, {"metric": "revenue", "claimed_value_usd": 999e9}),
    ]
    verdict, _, _ = adjudicate_verdict(
        claim_type=ClaimType.SEC_CLAIM,
        evidence=evs,
        contradictions=[],
    )
    assert verdict != VerdictTier.CORROBORATED
    assert verdict == VerdictTier.INCONCLUSIVE


def test_high06_07_08_sec_long_ticker_author_matching_psl_and_stale_wayback() -> None:
    # HIGH-06: Long prefixed SEC ticker decomposes cleanly without ValueError
    dec = decompose_claim("sec:ZXQFAKE FY2024 revenue 10000000000")
    assert dec.claim_type == ClaimType.SEC_CLAIM
    assert dec.predicates[0]["ticker"] == "ZXQFAKE"

    # HIGH-07: Strict word-bounded author surname matching
    assert _author_matches("Georg Washington", ["Georg Kucsko", "Peter C. Maurer"]) is False
    assert _author_matches("John Doe", ["John Smith"]) is False
    assert _author_matches("Alan", ["David Malan"]) is False
    assert _author_matches("Georg Kucsko", ["Georg Kucsko", "Peter C. Maurer"]) is True
    assert _author_matches("Wakefield", ["A. J. Wakefield", "S. H. Murch"]) is True
    assert _author_matches("A. Wakefield", ["A. J. Wakefield"]) is True
    assert _author_matches("Andrew Wakefield", ["S. Wakefield"]) is False

    # HIGH-08: Multi-level PSL & Stale Wayback when RDAP lingers
    assert extract_registrable_domain("oink.me.uk") == "oink.me.uk"
    assert extract_registrable_domain("sub.oink.me.uk") == "oink.me.uk"
    assert extract_registrable_domain("geocities.co.jp") == "geocities.co.jp"

    wb_evs = [
        _ev("cloudflare_doh", "error", 200, {"dns_status": 2}),
        _ev("google_doh", "error", 200, {"dns_status": 2}),
        _ev("icann_rdap", "corroborates", 200),
        _ev("http_probe", "error", None),
        _ev("direct_tls", "error", None),
        _ev("wayback_availability", "neutral", 200, {"has_snapshot": True}),
    ]
    v_wb, _, cons_wb = adjudicate_verdict(
        claim_type=ClaimType.DOMAIN,
        evidence=wb_evs,
        contradictions=[],
    )
    assert v_wb == VerdictTier.TRAP_DETECTED
    assert any(c.code == "STALE_WAYBACK_ONLY" for c in cons_wb)


@pytest.mark.asyncio
async def test_medium10_ssrf_guard_blocks_private_targets_when_disabled(tmp_path: Path) -> None:
    assert is_private_or_reserved_ip("127.0.0.1") is True
    assert is_private_or_reserved_ip("169.254.169.254") is True
    assert is_private_or_reserved_ip("10.0.0.1") is True
    assert is_private_or_reserved_ip("::1") is True
    assert is_private_or_reserved_ip("::ffff:127.0.0.1") is True
    assert is_private_or_reserved_ip("140.82.121.4") is False

    assert check_ssrf_host("127.0.0.1", allow_private_targets=False) is not None
    assert check_ssrf_host("localhost", allow_private_targets=False) is not None
    assert check_ssrf_host("169.254.169.254", allow_private_targets=False) is not None
    assert check_ssrf_host("127.0.0.1", allow_private_targets=True) is None

    engine = TriangulationEngine(store=None, key_path=tmp_path / "k.pem", allow_private_targets=False)
    receipt = await engine.verify("http://169.254.169.254/latest/meta-data/", persist=False)
    assert receipt.payload.verdict_tier == VerdictTier.TRAP_DETECTED
    assert any(c.code == "SSRF_PRIVATE_TARGET_BLOCKED" for c in receipt.payload.contradictions)
