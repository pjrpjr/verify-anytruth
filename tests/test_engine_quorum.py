"""Multi-Source Quorum Law and Stale Wayback Illusion adjudication tests."""

from __future__ import annotations

from verify_anytruth.engine import adjudicate_verdict
from verify_anytruth.schema import ClaimType, Contradiction, SourceEvidence, VerdictTier


def _ev(
    authority: str,
    finding: str,
    http_status: int | None = 200,
    structured: dict | None = None,
) -> SourceEvidence:
    return SourceEvidence(
        authority=authority,
        url=f"https://{authority}.example.test/",
        fetched_at="2026-12-03T23:00:00Z",
        http_status=http_status,
        raw_sha256="a" * 64,
        tls_leaf_sha256="b" * 64 if http_status is not None else None,
        verbatim_excerpt="sample",
        finding=finding,  # type: ignore[arg-type]
        latency_ms=10.0,
        structured=structured or {},
    )


def test_single_source_never_corroborated() -> None:
    verdict, metrics, _ = adjudicate_verdict(
        claim_type=ClaimType.URL,
        evidence=[_ev("http_probe", "corroborates", 200)],
        contradictions=[],
    )
    assert verdict == VerdictTier.INCONCLUSIVE
    assert metrics.reachable is True
    assert metrics.corroborated_sources == 1


def test_two_independent_sources_zero_contradictions_corroborated() -> None:
    verdict, metrics, _ = adjudicate_verdict(
        claim_type=ClaimType.DOI,
        evidence=[
            _ev("openalex", "corroborates", 200),
            _ev("crossref", "corroborates", 200),
        ],
        contradictions=[],
    )
    assert verdict == VerdictTier.CORROBORATED
    assert metrics.corroborated_sources == 2
    assert metrics.contradiction_count == 0


def test_duplicate_authority_does_not_bypass_quorum() -> None:
    verdict, metrics, _ = adjudicate_verdict(
        claim_type=ClaimType.URL,
        evidence=[
            _ev("http_probe", "corroborates", 200),
            _ev("http_probe", "corroborates", 200),
        ],
        contradictions=[],
    )
    assert verdict == VerdictTier.INCONCLUSIVE
    assert metrics.corroborated_sources == 1


def test_zero_sources_unreachable_or_unverified() -> None:
    verdict, metrics, _ = adjudicate_verdict(
        claim_type=ClaimType.DOMAIN,
        evidence=[
            _ev("cloudflare_doh", "error", None),
            _ev("http_probe", "error", None),
        ],
        contradictions=[],
    )
    assert verdict == VerdictTier.UNREACHABLE_OR_UNVERIFIED
    assert metrics.reachable is False
    assert metrics.corroborated_sources == 0


def test_fake_200_trap_separates_reachable_from_verdict() -> None:
    con = Contradiction(
        code="FAKE_200_SOFT_404_TITLE",
        authority="http_probe",
        field="http.response",
        claimed="valid resource",
        observed="title 404 Not Found",
        detail="HTTP 200 HTML title indicates 404 Not Found.",
        is_trap=True,
    )
    verdict, metrics, _ = adjudicate_verdict(
        claim_type=ClaimType.URL,
        evidence=[
            _ev("cloudflare_doh", "corroborates", 200),
            _ev("google_doh", "corroborates", 200),
            _ev("http_probe", "contradicts", 200),
        ],
        contradictions=[con],
    )
    assert metrics.reachable is True
    assert metrics.corroborated_sources == 2
    assert verdict == VerdictTier.TRAP_DETECTED
    assert "FAKE_200_SOFT_404_TITLE" in metrics.trap_signals


def test_stale_wayback_illusion_never_corroborated() -> None:
    con = Contradiction(
        code="DNS_NXDOMAIN",
        authority="cloudflare_doh",
        field="dns.status",
        claimed="defunct-old-domain.example",
        observed="NXDOMAIN (RCODE 3)",
        detail="Cloudflare DoH returned NXDOMAIN.",
    )
    verdict, metrics, final_cons = adjudicate_verdict(
        claim_type=ClaimType.DOMAIN,
        evidence=[
            _ev("cloudflare_doh", "contradicts", 200),
            _ev("google_doh", "contradicts", 200),
            _ev("wayback_availability", "neutral", 200, {"has_snapshot": True, "closest_timestamp": "20180101"}),
        ],
        contradictions=[con],
    )
    assert verdict == VerdictTier.TRAP_DETECTED
    assert metrics.corroborated_sources == 0
    assert any(c.code == "STALE_WAYBACK_ONLY" for c in final_cons)
