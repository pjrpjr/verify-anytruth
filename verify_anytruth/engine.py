"""Multi-Authority Parallel Triangulation Engine & Gen-2 Hardened Quorum Adjudicator."""

from __future__ import annotations

import asyncio
import uuid
from pathlib import Path
from typing import Any, Literal

import httpx

from verify_anytruth.connectors.academic import check_academic_doi
from verify_anytruth.connectors.base import (
    ConnectorOutput,
    build_error_evidence,
    make_client,
    resolve_allow_private_targets,
    utc_now_iso,
)
from verify_anytruth.connectors.doh import check_dual_doh
from verify_anytruth.connectors.http_probe import check_http_probe
from verify_anytruth.connectors.packages import check_github_commit, check_software_package
from verify_anytruth.connectors.rdap import check_rdap
from verify_anytruth.connectors.sec_edgar import check_sec_edgar
from verify_anytruth.connectors.tls_ct import check_ct_logs, check_direct_tls
from verify_anytruth.connectors.wayback import check_wayback
from verify_anytruth.crypto import DEFAULT_REKOR_URL, anchor_receipt_to_rekor, sign_receipt_payload
from verify_anytruth.decomposer import DecomposedClaim, decompose_claim
from verify_anytruth.schema import (
    ClaimType,
    Contradiction,
    ReceiptPayload,
    SourceEvidence,
    VerdictTier,
    VerificationMetrics,
    VerificationReceipt,
)
from verify_anytruth.storage import ReceiptStore

# Codes representing active spoofing / fake-200 / identity / data-tampering traps
ACTIVE_TRAP_CODES: frozenset[str] = frozenset(
    {
        "FAKE_200_EMPTY_BODY",
        "FAKE_200_EMPTY_JSON",
        "FAKE_200_NULL_JSON",
        "FAKE_200_GRAPHQL_ERROR",
        "FAKE_200_JSON_ERROR",
        "FAKE_200_JSON_STATUS_ERROR",
        "FAKE_200_JSON_CODE_ERROR",
        "FAKE_200_JSON_FAILURE",
        "FAKE_200_JSON_NOT_FOUND",
        "FAKE_200_SOFT_404_TITLE",
        "FAKE_200_SOFT_404_HEADING",
        "FAKE_200_SOFT_404_BODY",
        "FAKE_200_META_REFRESH_ERROR",
        "FAKE_200_META_REFRESH_PARKING",
        "FAKE_200_JS_REDIRECT_ERROR",
        "FAKE_200_JS_REDIRECT_PARKING",
        "FAKE_200_CDN_ERROR_WRAPPER",
        "FAKE_200_PARKED_DOMAIN",
        "FAKE_200_DEFAULT_PLACEHOLDER",
        "FAKE_200_THIN_IFRAME_WRAPPER",
        "FAKE_200_SPA_CATCHALL",
        "FAKE_200_REDIRECT_TO_PARKING",
        "FAKE_200_REDIRECT_TO_ERROR_PATH",
        "HTTP_REDIRECT_LOOP",
        "TLS_HTTP_DOWNGRADE",
        "TLS_CERT_EXPIRED",
        "TLS_CERT_NOT_YET_VALID",
        "TLS_HOSTNAME_MISMATCH",
        "TLS_SELF_SIGNED",
        "TLS_UNTRUSTED_CA",
        "HTTP_TLS_VERIFICATION_FAILED",
        "SSRF_PRIVATE_TARGET_BLOCKED",
        "RDAP_DOMAIN_AGE_MISMATCH",
        "DOI_RETRACTED",
        "DOI_YEAR_MISMATCH",
        "DOI_AUTHOR_MISMATCH",
        "DOI_TITLE_MISMATCH",
        "SEC_VALUE_MISMATCH",
        "PACKAGE_TYPOSQUAT_SUSPECT",
        "PACKAGE_SECURITY_HOLDING",
        "OSV_KNOWN_VULNERABILITY",
        "STALE_WAYBACK_ONLY",
    }
)

_LIVE_DOMAIN_AUTHORITIES: frozenset[str] = frozenset(
    {"cloudflare_doh", "google_doh", "http_probe", "direct_tls"}
)


def _has_unfulfilled_primary_assertion(
    claim_type: ClaimType,
    evidence: list[SourceEvidence],
    predicates: list[dict[str, Any]] | None = None,
) -> bool:
    """Enforce the Gen-2 Assertion-Fulfillment Invariant (prevents fail-open CORROBORATED).

    If the primary authority responsible for evaluating a claimed financial metric,
    commit SHA, pinned package version, or citation metadata errored out (never verified
    the asserted claim), we MUST NEVER return CORROBORATED.
    """
    preds = predicates or []

    # 1. SEC EDGAR: never corroborate when XBRL companyfacts errored
    if claim_type == ClaimType.SEC_CLAIM or any(p.get("kind") == "sec_filing" for p in preds):
        xbrl_evs = [ev for ev in evidence if ev.authority == "sec_edgar_xbrl"]
        has_metric_assertion = any(
            p.get("metric") is not None or p.get("claimed_value") is not None or p.get("fiscal_year") is not None
            for p in preds
            if p.get("kind") == "sec_filing"
        ) or any(
            ev.structured.get("metric") is not None
            or ev.structured.get("claimed_value_usd") is not None
            or ev.structured.get("fiscal_year") is not None
            for ev in xbrl_evs
        )
        if xbrl_evs and any(ev.finding == "error" for ev in xbrl_evs):
            if has_metric_assertion or not any(ev.finding == "corroborates" for ev in xbrl_evs):
                return True

    # 2. GitHub commit: when a specific ref/commit SHA is asserted, repo existence alone cannot corroborate
    if claim_type == ClaimType.COMMIT or any(p.get("kind") == "github_commit" and p.get("ref") for p in preds):
        commit_api_evs = [ev for ev in evidence if ev.authority == "github_commit_api"]
        web_evs = [ev for ev in evidence if ev.authority == "github_web"]
        has_ref = any(p.get("ref") for p in preds if p.get("kind") == "github_commit") or bool(commit_api_evs)
        if has_ref:
            commit_verified = any(ev.finding == "corroborates" for ev in commit_api_evs) or any(
                ev.finding == "corroborates" for ev in web_evs
            )
            if not commit_verified:
                return True

    # 3. Pinned package version: never corroborate if official registry or OSV errored
    if claim_type == ClaimType.PACKAGE or any(p.get("kind") == "software_package" and p.get("version") for p in preds):
        has_ver = any(p.get("version") for p in preds if p.get("kind") == "software_package")
        if has_ver:
            reg_evs = [ev for ev in evidence if ev.authority in {"pypi", "npm"}]
            osv_evs = [ev for ev in evidence if ev.authority == "google_osv"]
            if (reg_evs and any(ev.finding == "error" for ev in reg_evs)) or (
                osv_evs and any(ev.finding == "error" for ev in osv_evs)
            ):
                return True

    return False


def adjudicate_verdict(
    *,
    claim_type: ClaimType,
    evidence: list[SourceEvidence],
    contradictions: list[Contradiction],
    predicates: list[dict[str, Any]] | None = None,
) -> tuple[VerdictTier, VerificationMetrics, list[Contradiction]]:
    """Apply the Gen-2 Multi-Source Quorum Law, Liveness Invariant, and Assertion-Fulfillment Invariant."""
    all_contradictions = list(contradictions)

    corroborating_authorities = sorted(
        {ev.authority for ev in evidence if ev.finding == "corroborates"}
    )
    queried_authorities = sorted({ev.authority for ev in evidence})
    corroborated_count = len(corroborating_authorities)

    # Compute strictly separated `reachable` metric
    reachable: bool | None = None
    http_evs = [ev for ev in evidence if ev.authority == "http_probe"]
    if http_evs:
        reachable = any(ev.http_status is not None for ev in http_evs)
    elif evidence:
        reachable = any(
            ev.http_status is not None or ev.finding in {"corroborates", "contradicts"}
            for ev in evidence
        )

    # Count live DNS/HTTP/TLS corroborations (excluding parent-apex RDAP / historical Wayback)
    doh_evs = [ev for ev in evidence if ev.authority in {"cloudflare_doh", "google_doh"}]
    dns_corroborated = any(ev.finding == "corroborates" for ev in doh_evs)
    live_net_corroborated = any(
        ev.authority in _LIVE_DOMAIN_AUTHORITIES and ev.finding == "corroborates"
        for ev in evidence
    )

    # CRIT-02: Both DoH resolvers returned NODATA (Status=0, 0 address answers) AND host unreachable
    both_doh_nodata = (
        len(doh_evs) >= 2
        and all(
            ev.structured.get("dns_status") == 0 and int(ev.structured.get("answer_count", 0)) == 0
            for ev in doh_evs
        )
    )
    if (
        claim_type in {ClaimType.DOMAIN, ClaimType.URL}
        and both_doh_nodata
        and reachable is False
        and not any(c.code in {"DNS_NXDOMAIN", "DNS_NO_ADDRESS_RECORDS"} for c in all_contradictions)
    ):
        all_contradictions.append(
            Contradiction(
                code="DNS_NO_ADDRESS_RECORDS",
                authority="dual_doh",
                field="dns.answers",
                claimed=str(doh_evs[0].structured.get("domain", "target")),
                observed="0 A/AAAA/CNAME records from Cloudflare DoH and Google DoH; host unreachable",
                detail=(
                    "Both Cloudflare DoH and Google Public DNS returned NOERROR with 0 A/AAAA/CNAME "
                    "address records (NODATA), and direct TLS/HTTP probes could not reach the host."
                ),
            )
        )

    # HIGH-08: Stale Wayback Illusion — trigger whenever Wayback has historical snapshots
    # AND live DNS/HTTP/TLS liveness failed (even if an RDAP registration record lingers!)
    has_wayback_snapshot = any(
        ev.authority in {"wayback_availability", "wayback_cdx"}
        and (
            ev.structured.get("has_snapshot") is True
            or int(ev.structured.get("snapshot_count", 0)) > 0
        )
        for ev in evidence
    )
    has_live_domain_failure = (not live_net_corroborated) and (
        any(
            c.code in {"DNS_NXDOMAIN", "RDAP_NOT_FOUND", "DNS_NO_ADDRESS_RECORDS"}
            for c in all_contradictions
        )
        or (
            claim_type in {ClaimType.DOMAIN, ClaimType.URL}
            and reachable is False
            and bool(doh_evs or http_evs)
        )
    )
    if has_wayback_snapshot and has_live_domain_failure:
        if not any(c.code == "STALE_WAYBACK_ONLY" for c in all_contradictions):
            all_contradictions.append(
                Contradiction(
                    code="STALE_WAYBACK_ONLY",
                    authority="wayback_triangulator",
                    field="domain.liveness",
                    claimed="currently active live target",
                    observed="historical Wayback snapshots exist, but live DNS/HTTP/TLS did not corroborate active resolution",
                    detail=(
                        "Internet Archive Wayback Machine retains historical snapshots for this target, "
                        "while live DNS/HTTP/TLS authorities did not corroborate active resolution."
                    ),
                    is_trap=True,
                )
            )

    # Classify active trap signals vs clean non-existence contradictions
    trap_signals: list[str] = []
    for c in all_contradictions:
        if c.code in ACTIVE_TRAP_CODES:
            if c.code not in trap_signals:
                trap_signals.append(c.code)

    # CRIT-02 domain liveness gate: never CORROBORATED if domain/URL has reachable=False and 0 DNS answers
    domain_liveness_unmet = (
        claim_type in {ClaimType.DOMAIN, ClaimType.URL}
        and reachable is False
        and not dns_corroborated
    )

    # CRIT-04 assertion fulfillment gate: never CORROBORATED if primary metric/commit/version authority errored
    assertion_unfulfilled = _has_unfulfilled_primary_assertion(
        claim_type=claim_type,
        evidence=evidence,
        predicates=predicates,
    )

    # Verdict Tier decision tree (Strict Quorum Law)
    if trap_signals:
        verdict = VerdictTier.TRAP_DETECTED
    elif all_contradictions:
        verdict = VerdictTier.CONTRADICTED
    elif assertion_unfulfilled or domain_liveness_unmet:
        verdict = VerdictTier.INCONCLUSIVE if corroborated_count >= 1 else VerdictTier.UNREACHABLE_OR_UNVERIFIED
    elif corroborated_count >= 2:
        verdict = VerdictTier.CORROBORATED
    elif corroborated_count == 1:
        verdict = VerdictTier.INCONCLUSIVE
    else:
        verdict = VerdictTier.UNREACHABLE_OR_UNVERIFIED

    metrics = VerificationMetrics(
        reachable=reachable,
        corroborated_sources=corroborated_count,
        independent_authorities_queried=len(queried_authorities),
        contradiction_count=len(all_contradictions),
        trap_signals=trap_signals,
    )
    return verdict, metrics, all_contradictions


def build_neutral_summary(
    *,
    claim_type: ClaimType,
    target: str,
    verdict: VerdictTier,
    metrics: VerificationMetrics,
    evidence: list[SourceEvidence],
    contradictions: list[Contradiction],
) -> str:
    """Generate a strictly neutral primary-record summary (zero-defamation compliant)."""
    corroborating = sorted({ev.authority for ev in evidence if ev.finding == "corroborates"})
    if verdict == VerdictTier.CORROBORATED:
        return (
            f"Primary-record triangulation for {claim_type} target '{target}' reached CORROBORATED "
            f"across {metrics.corroborated_sources} independent authorities ({', '.join(corroborating)}) "
            f"with 0 contradictions (reachable={metrics.reachable})."
        )
    if verdict == VerdictTier.TRAP_DETECTED:
        codes = ", ".join(metrics.trap_signals[:6])
        return (
            f"Primary-record triangulation for {claim_type} target '{target}' detected trap/discrepancy "
            f"signal(s) [{codes}] (reachable={metrics.reachable}, "
            f"corroborated_sources={metrics.corroborated_sources}, contradictions={metrics.contradiction_count})."
        )
    if verdict == VerdictTier.CONTRADICTED:
        codes = ", ".join(sorted({c.code for c in contradictions})[:6])
        return (
            f"Primary-record triangulation for {claim_type} target '{target}' returned CONTRADICTED "
            f"based on authoritative record mismatch/absence [{codes}] "
            f"(reachable={metrics.reachable}, corroborated_sources={metrics.corroborated_sources})."
        )
    if verdict == VerdictTier.INCONCLUSIVE:
        return (
            f"Primary-record triangulation for {claim_type} target '{target}' returned INCONCLUSIVE: "
            f"{metrics.corroborated_sources} authority corroborated ({', '.join(corroborating) or 'none'}); "
            f"quorum and primary assertion verification were not fully satisfied (reachable={metrics.reachable})."
        )
    return (
        f"Primary-record triangulation for {claim_type} target '{target}' returned UNREACHABLE_OR_UNVERIFIED: "
        f"0 of {metrics.independent_authorities_queried} queried authorities corroborated "
        f"(reachable={metrics.reachable})."
    )


async def _execute_predicate(
    client: httpx.AsyncClient,
    predicate: dict[str, Any],
    *,
    allow_private_targets: bool,
) -> ConnectorOutput:
    kind = predicate.get("kind")
    if kind == "domain_dns":
        return await check_dual_doh(client, str(predicate["domain"]))
    if kind == "domain_rdap":
        return await check_rdap(
            client,
            str(predicate["domain"]),
            claimed_founded_year=predicate.get("claimed_founded_year"),
        )
    if kind == "domain_ct":
        return await check_ct_logs(client, str(predicate["domain"]))
    if kind == "direct_tls":
        return await check_direct_tls(
            str(predicate["host"]),
            int(predicate.get("port", 443)),
            allow_private_targets=allow_private_targets,
        )
    if kind == "wayback":
        return await check_wayback(client, str(predicate.get("url") or predicate["domain"]))
    if kind == "http_probe":
        return await check_http_probe(
            client,
            str(predicate["url"]),
            allow_private_targets=allow_private_targets,
        )
    if kind == "academic_doi":
        return await check_academic_doi(
            client,
            doi=str(predicate["doi"]),
            claimed_year=predicate.get("claimed_year"),
            claimed_author=predicate.get("claimed_author"),
            claimed_title=predicate.get("claimed_title"),
            malformed=bool(predicate.get("malformed", False)),
        )
    if kind == "sec_filing":
        return await check_sec_edgar(
            client,
            ticker=predicate.get("ticker"),
            cik=predicate.get("cik"),
            fiscal_year=predicate.get("fiscal_year"),
            metric=predicate.get("metric"),
            claimed_value=predicate.get("claimed_value"),
        )
    if kind == "software_package":
        return await check_software_package(
            client,
            ecosystem=str(predicate["ecosystem"]),
            package=str(predicate["package"]),
            version=predicate.get("version"),
        )
    if kind == "github_commit":
        return await check_github_commit(
            client,
            owner=str(predicate["owner"]),
            repo=str(predicate["repo"]),
            ref=predicate.get("ref"),
        )
    raise ValueError(f"Unknown predicate kind: {kind!r}")


class TriangulationEngine:
    """Orchestrates decomposition, parallel registry queries, quorum adjudication, signing & Rekor."""

    def __init__(
        self,
        *,
        store: ReceiptStore | None = None,
        key_path: Path | None = None,
        signing_algorithm: Literal["ecdsa-p256-sha256", "ed25519"] = "ecdsa-p256-sha256",
        rekor_url: str = DEFAULT_REKOR_URL,
        allow_private_targets: bool | None = None,
    ) -> None:
        self.store = store
        self.key_path = key_path
        self.signing_algorithm = signing_algorithm
        self.rekor_url = rekor_url
        self.allow_private_targets = resolve_allow_private_targets(allow_private_targets)

    async def verify(
        self,
        claim: str | dict[str, Any],
        *,
        anchor_rekor: bool = False,
        persist: bool = True,
    ) -> VerificationReceipt:
        decomposed: DecomposedClaim = decompose_claim(claim)

        evidence: list[SourceEvidence] = []
        contradictions: list[Contradiction] = []

        async with make_client() as client:
            tasks = [
                _execute_predicate(
                    client,
                    pred,
                    allow_private_targets=self.allow_private_targets,
                )
                for pred in decomposed.predicates
            ]
            results = await asyncio.gather(*tasks, return_exceptions=True)

            for idx, res in enumerate(results):
                if isinstance(res, BaseException):
                    # HIGH-09: Record unexpected connector exceptions as error evidence,
                    # NEVER as a false CONTRADICTED verdict!
                    pred = decomposed.predicates[idx]
                    evidence.append(
                        build_error_evidence(
                            authority=str(pred.get("kind", "connector")),
                            url=str(pred.get("url") or pred.get("domain") or decomposed.normalized_target or "internal://connector"),
                            error=f"Connector internal error ({type(res).__name__}): {res}",
                            latency_ms=0.0,
                            finding="error",
                            structured={"exception_type": type(res).__name__, "predicate_kind": pred.get("kind")},
                        )
                    )
                    continue
                ev_list, con_list = res
                evidence.extend(ev_list)
                contradictions.extend(con_list)

            evidence.sort(key=lambda e: (e.authority, e.url))
            contradictions.sort(key=lambda c: (c.code, c.authority, c.field))

            verdict, metrics, final_contradictions = adjudicate_verdict(
                claim_type=decomposed.claim_type,
                evidence=evidence,
                contradictions=contradictions,
                predicates=decomposed.predicates,
            )
            summary = build_neutral_summary(
                claim_type=decomposed.claim_type,
                target=decomposed.normalized_target,
                verdict=verdict,
                metrics=metrics,
                evidence=evidence,
                contradictions=final_contradictions,
            )

            receipt_id = f"VAT-{uuid.uuid4().hex[:16].upper()}"
            payload = ReceiptPayload(
                receipt_id=receipt_id,
                issued_at=utc_now_iso(),
                input_claim=decomposed.raw_input,
                claim_type=decomposed.claim_type,
                predicates=decomposed.predicates,
                reachable=metrics.reachable,
                corroborated_sources=metrics.corroborated_sources,
                contradictions=final_contradictions,
                verdict_tier=verdict,
                metrics=metrics,
                summary=summary,
                evidence=evidence,
            )

            receipt = sign_receipt_payload(
                payload,
                key_path=self.key_path,
                algorithm=self.signing_algorithm,
            )

            if anchor_rekor:
                receipt = await anchor_receipt_to_rekor(
                    receipt,
                    rekor_url=self.rekor_url,
                    client=client,
                )

        if persist and self.store is not None:
            self.store.save(receipt)

        return receipt
