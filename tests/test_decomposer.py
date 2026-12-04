"""Universal Claim & Entity Predicate Decomposer tests."""

from __future__ import annotations

import pytest

from verify_anytruth.decomposer import decompose_claim, parse_financial_amount
from verify_anytruth.schema import ClaimType


def test_decompose_domain_and_url() -> None:
    d = decompose_claim("github.com")
    assert d.claim_type == ClaimType.DOMAIN
    kinds = {p["kind"] for p in d.predicates}
    assert kinds == {"domain_dns", "domain_rdap", "domain_ct", "direct_tls", "wayback", "http_probe"}

    u = decompose_claim("https://example.com/pricing")
    assert u.claim_type == ClaimType.URL
    assert u.normalized_target == "https://example.com/pricing"

    local = decompose_claim("http://127.0.0.1:8765/soft404")
    assert local.claim_type == ClaimType.URL
    assert [p["kind"] for p in local.predicates] == ["http_probe"]


def test_decompose_doi_and_citation() -> None:
    d1 = decompose_claim("10.1038/nature12373")
    assert d1.claim_type == ClaimType.DOI
    assert d1.predicates[0]["doi"] == "10.1038/nature12373"

    d2 = decompose_claim("https://doi.org/10.1016/S0140-6736(97)11096-0")
    assert d2.claim_type == ClaimType.DOI
    assert d2.predicates[0]["doi"] == "10.1016/S0140-6736(97)11096-0"

    c = decompose_claim('Wakefield (1998) "Ileal-lymphoid-nodular hyperplasia" doi:10.1016/S0140-6736(97)11096-0')
    assert c.claim_type == ClaimType.CITATION
    assert c.predicates[0]["claimed_year"] == 1998
    assert c.predicates[0]["claimed_author"] == "Wakefield"
    assert "Ileal-lymphoid" in c.predicates[0]["claimed_title"]

    mal = decompose_claim("doi:not-a-valid-prefix/abc")
    assert mal.claim_type == ClaimType.DOI
    assert mal.predicates[0]["malformed"] is True


def test_decompose_sec_claims() -> None:
    s1 = decompose_claim("AAPL FY2024 revenue 391035000000")
    assert s1.claim_type == ClaimType.SEC_CLAIM
    p = s1.predicates[0]
    assert p["ticker"] == "AAPL"
    assert p["fiscal_year"] == 2024
    assert p["metric"] == "revenue"
    assert p["claimed_value"] == 391035000000.0

    s2 = decompose_claim("NVDA FY2025 revenue $130.5B")
    assert s2.claim_type == ClaimType.SEC_CLAIM
    assert s2.predicates[0]["claimed_value"] == pytest.approx(130.5e9)

    s3 = decompose_claim("CIK0000320193")
    assert s3.claim_type == ClaimType.SEC_CLAIM
    assert s3.predicates[0]["cik"] == "0000320193"

    assert parse_financial_amount("$12.5 million") == pytest.approx(12.5e6)


def test_decompose_packages_commits_and_vendor_profile() -> None:
    p1 = decompose_claim("pypi:requests==2.31.0")
    assert p1.claim_type == ClaimType.PACKAGE
    assert p1.predicates[0] == {"kind": "software_package", "ecosystem": "pypi", "package": "requests", "version": "2.31.0"}

    p2 = decompose_claim("npm:@types/node@20.0.0")
    assert p2.claim_type == ClaimType.PACKAGE
    assert p2.predicates[0]["package"] == "@types/node"
    assert p2.predicates[0]["version"] == "20.0.0"

    c1 = decompose_claim("github:python/cpython@abcdef1234567")
    assert c1.claim_type == ClaimType.COMMIT
    assert c1.predicates[0] == {"kind": "github_commit", "owner": "python", "repo": "cpython", "ref": "abcdef1234567"}

    v = decompose_claim("vendor: domain=github.com ticker=MSFT github=microsoft/vscode")
    assert v.claim_type == ClaimType.VENDOR_PROFILE
    kinds = {p["kind"] for p in v.predicates}
    assert {"domain_dns", "domain_rdap", "sec_filing", "github_commit", "http_probe"}.issubset(kinds)
