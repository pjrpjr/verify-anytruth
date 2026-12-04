"""SEC EDGAR connector: company_tickers.json, submissions, and XBRL companyfacts."""

from __future__ import annotations

import asyncio
from datetime import date
from typing import Any

import httpx

from verify_anytruth.connectors.base import (
    ConnectorOutput,
    build_error_evidence,
    build_response_evidence,
    fetch_with_capture,
)
from verify_anytruth.schema import Contradiction, SourceEvidence

SEC_TICKERS_URL = "https://www.sec.gov/files/company_tickers.json"
SEC_SUBMISSIONS_TMPL = "https://data.sec.gov/submissions/CIK{cik10}.json"
SEC_COMPANYFACTS_TMPL = "https://data.sec.gov/api/xbrl/companyfacts/CIK{cik10}.json"

# SEC EDGAR strictly requires a descriptive User-Agent with contact info
SEC_HEADERS = {
    "User-Agent": "Verify-AnyTruth/0.1.0 (ops@verify-anytruth.org)",
    "Accept": "application/json",
    "Accept-Encoding": "gzip",
}

METRIC_XBRL_TAGS: dict[str, tuple[str, ...]] = {
    "revenue": (
        "RevenueFromContractWithCustomerExcludingAssessedTax",
        "Revenues",
        "SalesRevenueNet",
        "RevenueFromContractWithCustomerIncludingAssessedTax",
        "TotalRevenuesAndOtherIncome",
        "RevenuesNetOfInterestExpense",
    ),
    "net_income": (
        "NetIncomeLoss",
        "ProfitLoss",
        "NetIncomeLossAvailableToCommonStockholdersBasic",
    ),
    "assets": ("Assets",),
    "liabilities": ("Liabilities",),
    "operating_income": ("OperatingIncomeLoss",),
    "cash": (
        "CashAndCashEquivalentsAtCarryingValue",
        "CashCashEquivalentsRestrictedCashAndRestrictedCashEquivalents",
    ),
}

DURATION_METRICS: frozenset[str] = frozenset({"revenue", "net_income", "operating_income"})
ANNUAL_FORMS: frozenset[str] = frozenset({"10-K", "10-K/A", "20-F", "20-F/A", "40-F"})

_TICKERS_CACHE: dict[str, dict[str, Any]] | None = None
_TICKERS_META_CACHE: dict[str, Any] | None = None
_TICKERS_LOCK = asyncio.Lock()


async def _load_sec_tickers(
    client: httpx.AsyncClient,
) -> tuple[dict[str, dict[str, Any]], SourceEvidence]:
    """Fetch and cache SEC company_tickers.json mapping uppercase ticker -> {cik10, title}."""
    global _TICKERS_CACHE, _TICKERS_META_CACHE
    async with _TICKERS_LOCK:
        if _TICKERS_CACHE is not None and _TICKERS_META_CACHE is not None:
            meta = _TICKERS_META_CACHE
            ev = SourceEvidence(
                authority="sec_edgar_tickers",
                url=SEC_TICKERS_URL,
                fetched_at=meta["fetched_at"],
                http_status=meta["http_status"],
                raw_sha256=meta["raw_sha256"],
                tls_leaf_sha256=meta["tls_leaf_sha256"],
                verbatim_excerpt=meta["verbatim_excerpt"],
                finding="neutral",
                latency_ms=0.0,
                structured=meta["structured"],
            )
            return _TICKERS_CACHE, ev

        resp, latency_ms, tls_sha, err = await fetch_with_capture(
            client, "GET", SEC_TICKERS_URL, headers=SEC_HEADERS, timeout=28.0, retries=2
        )
        if err or resp is None:
            ev = build_error_evidence(
                authority="sec_edgar_tickers",
                url=SEC_TICKERS_URL,
                error=err or "SEC company_tickers fetch failed",
                latency_ms=latency_ms,
            )
            return {}, ev
        if resp.status_code != 200:
            ev = build_response_evidence(
                authority="sec_edgar_tickers",
                url=SEC_TICKERS_URL,
                response=resp,
                latency_ms=latency_ms,
                tls_leaf_sha256=tls_sha,
                finding="error",
            )
            return {}, ev

        data = resp.json()
        mapping: dict[str, dict[str, Any]] = {}
        for item in data.values():
            if not isinstance(item, dict):
                continue
            ticker = str(item.get("ticker", "")).upper().strip()
            cik_raw = item.get("cik_str")
            if ticker and cik_raw is not None:
                cik10 = str(int(cik_raw)).zfill(10)
                mapping[ticker] = {
                    "cik10": cik10,
                    "title": str(item.get("title", "")),
                    "ticker": ticker,
                }
        structured = {"issuer_count": len(mapping)}
        excerpt = f"SEC EDGAR company_tickers.json loaded ({len(mapping)} registered issuers)"
        ev = build_response_evidence(
            authority="sec_edgar_tickers",
            url=SEC_TICKERS_URL,
            response=resp,
            latency_ms=latency_ms,
            tls_leaf_sha256=tls_sha,
            finding="neutral",
            excerpt=excerpt,
            structured=structured,
        )
        _TICKERS_CACHE = mapping
        _TICKERS_META_CACHE = {
            "fetched_at": ev.fetched_at,
            "http_status": ev.http_status,
            "raw_sha256": ev.raw_sha256,
            "tls_leaf_sha256": ev.tls_leaf_sha256,
            "verbatim_excerpt": ev.verbatim_excerpt,
            "structured": structured,
        }
        return mapping, ev


def _parse_iso_date(val: str | None) -> date | None:
    if not val:
        return None
    try:
        return date.fromisoformat(val[:10])
    except ValueError:
        return None


def _is_full_fiscal_year_row(row: dict[str, Any], is_duration: bool) -> bool:
    form = str(row.get("form", "")).upper()
    if form not in ANNUAL_FORMS:
        return False
    fp = str(row.get("fp", "")).upper()
    if fp and fp != "FY":
        return False
    if is_duration:
        start_d = _parse_iso_date(row.get("start"))
        end_d = _parse_iso_date(row.get("end"))
        if start_d is None or end_d is None:
            return False
        days = (end_d - start_d).days
        return 340 <= days <= 385
    return _parse_iso_date(row.get("end")) is not None


def extract_xbrl_annual_fact(
    companyfacts: dict[str, Any],
    *,
    metric: str,
    fiscal_year: int | None = None,
) -> dict[str, Any] | None:
    """Extract audited annual 10-K/20-F XBRL fact for a metric and fiscal year.

    Correctly handles comparative prior-year rows inside later 10-K filings by
    grouping by period end-date rather than trusting the filing's `fy` column alone.
    """
    tags = METRIC_XBRL_TAGS.get(metric, ())
    if not tags:
        return None
    is_duration = metric in DURATION_METRICS
    facts_root = companyfacts.get("facts") or {}

    # Search us-gaap first, then ifrs-full for foreign private issuers (20-F)
    taxonomies = [facts_root.get("us-gaap") or {}, facts_root.get("ifrs-full") or {}]

    # Collect candidate rows across prioritized tags
    # Map period_end -> best row (latest filed date, highest-priority tag)
    candidates_by_end: dict[str, tuple[int, str, dict[str, Any]]] = {}
    fy_to_target_end: dict[int, str] = {}

    for tax in taxonomies:
        for priority, tag in enumerate(tags):
            tag_obj = tax.get(tag)
            if not isinstance(tag_obj, dict):
                continue
            units = tag_obj.get("units") or {}
            usd_rows = units.get("USD") or []
            for row in usd_rows:
                if not isinstance(row, dict) or row.get("val") is None:
                    continue
                if not _is_full_fiscal_year_row(row, is_duration):
                    continue
                end_str = str(row.get("end", ""))[:10]
                filed_str = str(row.get("filed", ""))
                fy_val = row.get("fy")
                if isinstance(fy_val, int):
                    prev_end = fy_to_target_end.get(fy_val)
                    if prev_end is None or end_str > prev_end:
                        fy_to_target_end[fy_val] = end_str

                enriched = {
                    "tag": tag,
                    "val": float(row["val"]),
                    "fy": fy_val,
                    "fp": row.get("fp"),
                    "form": row.get("form"),
                    "start": row.get("start"),
                    "end": end_str,
                    "filed": filed_str,
                    "accn": row.get("accn"),
                    "frame": row.get("frame"),
                }
                existing = candidates_by_end.get(end_str)
                # Prefer latest filed value for same end date (captures restatements),
                # breaking ties by tag priority (lower priority index wins).
                if existing is None or (filed_str > existing[1]) or (
                    filed_str == existing[1] and priority < existing[0]
                ):
                    candidates_by_end[end_str] = (priority, filed_str, enriched)

    if not candidates_by_end:
        return None

    if fiscal_year is None:
        latest_end = max(candidates_by_end.keys())
        return candidates_by_end[latest_end][2]

    # 1. Exact match via the maximum `end` date reported in the 10-K with `fy == fiscal_year`
    target_end = fy_to_target_end.get(fiscal_year)
    if target_end and target_end in candidates_by_end:
        return candidates_by_end[target_end][2]

    # 2. Fallback: match period end date inside target calendar year (or Jan/early Feb of year+1)
    year_matches = [
        end_str
        for end_str in candidates_by_end
        if end_str.startswith(f"{fiscal_year}-")
    ]
    if year_matches:
        best_end = max(year_matches)
        return candidates_by_end[best_end][2]

    return None


async def check_sec_edgar(
    client: httpx.AsyncClient,
    *,
    ticker: str | None = None,
    cik: str | None = None,
    fiscal_year: int | None = None,
    metric: str | None = None,
    claimed_value: float | None = None,
) -> ConnectorOutput:
    """Verify an SEC entity and optional financial claim against live SEC EDGAR + XBRL."""
    evidence: list[SourceEvidence] = []
    contradictions: list[Contradiction] = []

    resolved_cik10: str | None = None
    company_title: str | None = None

    if cik:
        digits = "".join(ch for ch in str(cik) if ch.isdigit())
        if not digits or len(digits) > 10:
            contradictions.append(
                Contradiction(
                    code="SEC_INVALID_CIK",
                    authority="sec_edgar",
                    field="sec.cik",
                    claimed=str(cik),
                    observed="invalid CIK format",
                    detail=f"Claimed SEC CIK {cik!r} is not a valid 1-10 digit numeric identifier.",
                    is_trap=True,
                )
            )
            return evidence, contradictions
        resolved_cik10 = digits.zfill(10)

    if ticker:
        tickers_map, tickers_ev = await _load_sec_tickers(client)
        t_upper = ticker.upper().strip()
        match = tickers_map.get(t_upper) or tickers_map.get(t_upper.replace(".", "-"))
        if match is None:
            # Update evidence finding to contradicts for unknown ticker
            tickers_ev = tickers_ev.model_copy(
                update={
                    "finding": "contradicts",
                    "verbatim_excerpt": f"Ticker {t_upper} not present in SEC EDGAR company_tickers.json ({len(tickers_map)} issuers)",
                    "structured": {"ticker": t_upper, "found": False, "issuer_count": len(tickers_map)},
                }
            )
            evidence.append(tickers_ev)
            contradictions.append(
                Contradiction(
                    code="SEC_ENTITY_NOT_FOUND",
                    authority="sec_edgar_tickers",
                    field="sec.ticker",
                    claimed=t_upper,
                    observed="ticker absent from SEC EDGAR issuer directory",
                    detail=f"Ticker {t_upper} was not found in SEC EDGAR company_tickers.json.",
                    is_trap=True,
                )
            )
            return evidence, contradictions

        resolved_cik10 = match["cik10"]
        company_title = match["title"]
        # When a specific financial metric/value is asserted, the static ticker directory
        # is only an identifier lookup (neutral); corroboration must come from submissions + XBRL.
        ticker_finding = "neutral" if (metric is not None or claimed_value is not None) else "corroborates"
        tickers_ev = tickers_ev.model_copy(
            update={
                "finding": ticker_finding,
                "verbatim_excerpt": f"SEC ticker {t_upper} -> CIK{resolved_cik10} ({company_title})",
                "structured": {"ticker": t_upper, "cik10": resolved_cik10, "title": company_title, "found": True},
            }
        )
        evidence.append(tickers_ev)

    if not resolved_cik10:
        return evidence, contradictions

    sub_url = SEC_SUBMISSIONS_TMPL.format(cik10=resolved_cik10)
    facts_url = SEC_COMPANYFACTS_TMPL.format(cik10=resolved_cik10)

    sub_task = fetch_with_capture(client, "GET", sub_url, headers=SEC_HEADERS, timeout=28.0, retries=2)
    facts_task = fetch_with_capture(client, "GET", facts_url, headers=SEC_HEADERS, timeout=32.0, retries=2)
    (sub_resp, sub_lat, sub_tls, sub_err), (facts_resp, facts_lat, facts_tls, facts_err) = (
        await asyncio.gather(sub_task, facts_task)
    )

    # 1. Submissions endpoint
    if sub_err or sub_resp is None:
        evidence.append(
            build_error_evidence(
                authority="sec_edgar_submissions",
                url=sub_url,
                error=sub_err or "SEC submissions fetch failed",
                latency_ms=sub_lat,
            )
        )
    elif sub_resp.status_code == 404:
        evidence.append(
            build_response_evidence(
                authority="sec_edgar_submissions",
                url=sub_url,
                response=sub_resp,
                latency_ms=sub_lat,
                tls_leaf_sha256=sub_tls,
                finding="contradicts",
                excerpt=f"SEC EDGAR submissions HTTP 404 for CIK{resolved_cik10}",
            )
        )
        contradictions.append(
            Contradiction(
                code="SEC_ENTITY_NOT_FOUND",
                authority="sec_edgar_submissions",
                field="sec.cik",
                claimed=f"CIK{resolved_cik10}",
                observed="HTTP 404 in SEC EDGAR submissions",
                detail=f"SEC EDGAR submissions endpoint returned HTTP 404 for CIK{resolved_cik10}.",
                is_trap=True,
            )
        )
    elif sub_resp.status_code == 200:
        sub_data = sub_resp.json()
        entity_name = str(sub_data.get("name") or company_title or "")
        recent = (sub_data.get("filings") or {}).get("recent") or {}
        forms = recent.get("form") or []
        filing_dates = recent.get("filingDate") or []
        ten_k_dates = [
            filing_dates[i]
            for i, f in enumerate(forms)
            if str(f).upper() in ANNUAL_FORMS and i < len(filing_dates)
        ]
        structured = {
            "cik10": resolved_cik10,
            "name": entity_name,
            "tickers": sub_data.get("tickers") or [],
            "sic": sub_data.get("sic"),
            "sic_description": sub_data.get("sicDescription"),
            "recent_annual_filings": ten_k_dates[:5],
        }
        excerpt = (
            f"SEC EDGAR entity={entity_name} CIK{resolved_cik10} "
            f"tickers={structured['tickers']} latest_10K={ten_k_dates[:1]}"
        )
        evidence.append(
            build_response_evidence(
                authority="sec_edgar_submissions",
                url=sub_url,
                response=sub_resp,
                latency_ms=sub_lat,
                tls_leaf_sha256=sub_tls,
                finding="corroborates",
                excerpt=excerpt,
                structured=structured,
            )
        )
    else:
        evidence.append(
            build_response_evidence(
                authority="sec_edgar_submissions",
                url=sub_url,
                response=sub_resp,
                latency_ms=sub_lat,
                tls_leaf_sha256=sub_tls,
                finding="error",
            )
        )

    # 2. XBRL Companyfacts endpoint
    xbrl_err_meta = {
        "cik10": resolved_cik10,
        "metric": metric,
        "fiscal_year": fiscal_year,
        "claimed_value_usd": claimed_value,
    }
    if facts_err or facts_resp is None:
        evidence.append(
            build_error_evidence(
                authority="sec_edgar_xbrl",
                url=facts_url,
                error=facts_err or "SEC XBRL companyfacts fetch failed",
                latency_ms=facts_lat,
                structured={**xbrl_err_meta, "error": facts_err},
            )
        )
        return evidence, contradictions

    if facts_resp.status_code == 404:
        evidence.append(
            build_response_evidence(
                authority="sec_edgar_xbrl",
                url=facts_url,
                response=facts_resp,
                latency_ms=facts_lat,
                tls_leaf_sha256=facts_tls,
                finding="contradicts",
                excerpt=f"SEC EDGAR XBRL companyfacts HTTP 404 for CIK{resolved_cik10}",
            )
        )
        contradictions.append(
            Contradiction(
                code="SEC_XBRL_NOT_FOUND",
                authority="sec_edgar_xbrl",
                field="sec.xbrl",
                claimed=f"CIK{resolved_cik10}",
                observed="HTTP 404 in SEC EDGAR XBRL companyfacts",
                detail=f"No XBRL companyfacts dataset exists in SEC EDGAR for CIK{resolved_cik10}.",
            )
        )
        return evidence, contradictions

    if facts_resp.status_code != 200:
        evidence.append(
            build_response_evidence(
                authority="sec_edgar_xbrl",
                url=facts_url,
                response=facts_resp,
                latency_ms=facts_lat,
                tls_leaf_sha256=facts_tls,
                finding="error",
                structured={**xbrl_err_meta, "http_status": facts_resp.status_code},
            )
        )
        return evidence, contradictions

    facts_data = facts_resp.json()
    entity_name = str(facts_data.get("entityName") or company_title or f"CIK{resolved_cik10}")

    if metric is None:
        # Entity-level XBRL existence verification (grab latest annual revenue as summary proof)
        latest_rev = extract_xbrl_annual_fact(facts_data, metric="revenue", fiscal_year=fiscal_year)
        if fiscal_year is not None and latest_rev is None:
            evidence.append(
                build_response_evidence(
                    authority="sec_edgar_xbrl",
                    url=facts_url,
                    response=facts_resp,
                    latency_ms=facts_lat,
                    tls_leaf_sha256=facts_tls,
                    finding="contradicts",
                    excerpt=f"No audited annual 10-K/20-F revenue fact found for {entity_name} FY{fiscal_year}",
                    structured={"cik10": resolved_cik10, "fiscal_year": fiscal_year, "found": False},
                )
            )
            contradictions.append(
                Contradiction(
                    code="SEC_FISCAL_YEAR_NOT_FOUND",
                    authority="sec_edgar_xbrl",
                    field="sec.fiscal_year",
                    claimed=f"FY{fiscal_year}",
                    observed="no annual XBRL filing found for requested fiscal year",
                    detail=f"SEC EDGAR XBRL companyfacts for {entity_name} (CIK{resolved_cik10}) contain no annual filing for FY{fiscal_year}.",
                    is_trap=True,
                )
            )
        else:
            excerpt = (
                f"SEC XBRL verified {entity_name} CIK{resolved_cik10}"
                + (
                    f" latest_revenue={latest_rev['val']:,.0f} USD (end={latest_rev['end']}, form={latest_rev['form']})"
                    if latest_rev
                    else ""
                )
            )
            evidence.append(
                build_response_evidence(
                    authority="sec_edgar_xbrl",
                    url=facts_url,
                    response=facts_resp,
                    latency_ms=facts_lat,
                    tls_leaf_sha256=facts_tls,
                    finding="corroborates",
                    excerpt=excerpt,
                    structured={"cik10": resolved_cik10, "entity_name": entity_name, "latest_revenue": latest_rev},
                )
            )
        return evidence, contradictions

    # Specific metric + optional fiscal year + optional claimed value check
    fact = extract_xbrl_annual_fact(facts_data, metric=metric, fiscal_year=fiscal_year)
    if fact is None:
        evidence.append(
            build_response_evidence(
                authority="sec_edgar_xbrl",
                url=facts_url,
                response=facts_resp,
                latency_ms=facts_lat,
                tls_leaf_sha256=facts_tls,
                finding="contradicts",
                excerpt=(
                    f"SEC XBRL contains no audited annual 10-K/20-F fact for "
                    f"{entity_name} metric={metric} fiscal_year={fiscal_year}"
                ),
                structured={
                    "cik10": resolved_cik10,
                    "metric": metric,
                    "fiscal_year": fiscal_year,
                    "found": False,
                },
            )
        )
        contradictions.append(
            Contradiction(
                code="SEC_FISCAL_YEAR_NOT_FOUND" if fiscal_year else "SEC_METRIC_NOT_FOUND",
                authority="sec_edgar_xbrl",
                field=f"sec.xbrl.{metric}",
                claimed=f"FY{fiscal_year} {metric}" if fiscal_year else metric,
                observed="not present in SEC EDGAR annual XBRL companyfacts",
                detail=(
                    f"No audited annual XBRL record for {metric} "
                    f"(FY{fiscal_year}) exists in SEC EDGAR for {entity_name} (CIK{resolved_cik10})."
                ),
                is_trap=True,
            )
        )
        return evidence, contradictions

    observed_val = float(fact["val"])
    structured = {
        "cik10": resolved_cik10,
        "entity_name": entity_name,
        "metric": metric,
        "fiscal_year": fiscal_year or fact.get("fy"),
        "xbrl_tag": fact["tag"],
        "observed_value_usd": observed_val,
        "period_start": fact.get("start"),
        "period_end": fact.get("end"),
        "form": fact.get("form"),
        "filed": fact.get("filed"),
        "accession": fact.get("accn"),
        "claimed_value_usd": claimed_value,
    }

    if claimed_value is not None:
        rel_diff = abs(claimed_value - observed_val) / max(abs(observed_val), 1.0)
        structured["relative_diff"] = round(rel_diff, 6)
        if rel_diff > 0.02:
            excerpt = (
                f"SEC XBRL {entity_name} {fact['tag']} (end={fact['end']}, {fact['form']}): "
                f"observed={observed_val:,.0f} USD vs claimed={claimed_value:,.0f} USD "
                f"(diff={rel_diff * 100:.2f}%)"
            )
            evidence.append(
                build_response_evidence(
                    authority="sec_edgar_xbrl",
                    url=facts_url,
                    response=facts_resp,
                    latency_ms=facts_lat,
                    tls_leaf_sha256=facts_tls,
                    finding="contradicts",
                    excerpt=excerpt,
                    structured=structured,
                )
            )
            contradictions.append(
                Contradiction(
                    code="SEC_VALUE_MISMATCH",
                    authority="sec_edgar_xbrl",
                    field=f"sec.xbrl.{metric}",
                    claimed=f"{claimed_value:,.0f} USD",
                    observed=f"{observed_val:,.0f} USD ({fact['tag']}, period end {fact['end']}, {fact['form']})",
                    detail=(
                        f"SEC EDGAR audited XBRL filing ({fact['form']}, accn={fact['accn']}, end={fact['end']}) "
                        f"reports {fact['tag']}={observed_val:,.0f} USD for {entity_name}, "
                        f"differing from claimed {claimed_value:,.0f} USD by {rel_diff * 100:.2f}%."
                    ),
                    is_trap=True,
                )
            )
            return evidence, contradictions

    excerpt = (
        f"SEC XBRL corroborated {entity_name} {fact['tag']}={observed_val:,.0f} USD "
        f"(end={fact['end']}, form={fact['form']}, filed={fact['filed']})"
    )
    evidence.append(
        build_response_evidence(
            authority="sec_edgar_xbrl",
            url=facts_url,
            response=facts_resp,
            latency_ms=facts_lat,
            tls_leaf_sha256=facts_tls,
            finding="corroborates",
            excerpt=excerpt,
            structured=structured,
        )
    )
    return evidence, contradictions
