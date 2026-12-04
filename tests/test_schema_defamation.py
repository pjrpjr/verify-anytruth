"""Schema validation and Zero-Defamation Guard tests."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from verify_anytruth.schema import (
    ClaimType,
    Contradiction,
    DefamationGuardError,
    ReceiptPayload,
    SourceEvidence,
    VerdictTier,
    VerificationMetrics,
    lint_receipt_defamation,
    validate_neutral_prose,
)


def _sample_evidence() -> SourceEvidence:
    return SourceEvidence(
        authority="cloudflare_doh",
        url="https://cloudflare-dns.com/dns-query?name=example.com&type=A",
        fetched_at="2026-12-03T23:00:00Z",
        http_status=200,
        raw_sha256="a" * 64,
        tls_leaf_sha256="b" * 64,
        verbatim_excerpt="Status=0 (NOERROR) answers=['93.184.216.34']",
        finding="corroborates",
        latency_ms=42.5,
    )


@pytest.mark.parametrize(
    "bad_word",
    ["scam", "fraudster", "criminal", "liar", "illegal", "Fraud", "HOAX", "conman", "swindler"],
)
def test_zero_defamation_rejects_banned_terms(bad_word: str) -> None:
    with pytest.raises(DefamationGuardError):
        validate_neutral_prose(f"This entity appears to be a {bad_word} operation.")


def test_receipt_payload_rejects_defamatory_summary_and_contradiction() -> None:
    metrics = VerificationMetrics(
        reachable=True,
        corroborated_sources=0,
        independent_authorities_queried=2,
        contradiction_count=1,
        trap_signals=["FAKE_200_PARKED_DOMAIN"],
    )
    with pytest.raises(ValidationError):
        ReceiptPayload(
            receipt_id="VAT-1234567890ABCDEF",
            issued_at="2026-12-03T23:00:00Z",
            input_claim="example.com",
            claim_type=ClaimType.DOMAIN,
            reachable=True,
            corroborated_sources=0,
            contradictions=[],
            verdict_tier=VerdictTier.TRAP_DETECTED,
            metrics=metrics,
            summary="This website is a scam operated by a fraudster.",
            evidence=[_sample_evidence()],
        )

    with pytest.raises(ValidationError):
        Contradiction(
            code="FAKE_200_PARKED_DOMAIN",
            authority="http_probe",
            field="http.response",
            claimed="active company site",
            observed="domain parking template",
            detail="This illegal fake company is run by liars.",
            is_trap=True,
        )


def test_neutral_receipt_passes_defamation_linter() -> None:
    con = Contradiction(
        code="SEC_VALUE_MISMATCH",
        authority="sec_edgar_xbrl",
        field="sec.xbrl.revenue",
        claimed="999,000,000,000 USD",
        observed="391,035,000,000 USD (Form 10-K)",
        detail="SEC EDGAR audited 10-K reports 391,035,000,000 USD, differing from claimed value by 155.48%.",
        is_trap=True,
    )
    metrics = VerificationMetrics(
        reachable=True,
        corroborated_sources=1,
        independent_authorities_queried=2,
        contradiction_count=1,
        trap_signals=["SEC_VALUE_MISMATCH"],
    )
    payload = ReceiptPayload(
        receipt_id="VAT-1234567890ABCDEF",
        issued_at="2026-12-03T23:00:00Z",
        input_claim="AAPL FY2024 revenue 999000000000",
        claim_type=ClaimType.SEC_CLAIM,
        reachable=True,
        corroborated_sources=1,
        contradictions=[con],
        verdict_tier=VerdictTier.TRAP_DETECTED,
        metrics=metrics,
        summary="Primary-record triangulation detected SEC_VALUE_MISMATCH against audited 10-K filing.",
        evidence=[_sample_evidence()],
    )
    assert lint_receipt_defamation({"payload": payload.model_dump(mode="json")}) == []
