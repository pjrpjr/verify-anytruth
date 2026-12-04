"""Dual-resolver DNS-over-HTTPS (DoH) connector: Cloudflare DoH + Google DNS."""

from __future__ import annotations

import asyncio
from typing import Any

import httpx

from verify_anytruth.connectors.base import (
    ConnectorOutput,
    build_error_evidence,
    build_response_evidence,
    fetch_with_capture,
)
from verify_anytruth.schema import Contradiction, FindingType, SourceEvidence

CLOUDFLARE_DOH_URL = "https://cloudflare-dns.com/dns-query"
GOOGLE_DOH_URL = "https://dns.google/resolve"


async def _query_single_doh(
    client: httpx.AsyncClient,
    *,
    authority: str,
    endpoint: str,
    domain: str,
    record_type: str = "A",
) -> tuple[SourceEvidence, dict[str, Any]]:
    headers = {"Accept": "application/dns-json"}
    params = {"name": domain, "type": record_type}
    resp, latency_ms, tls_sha, err = await fetch_with_capture(
        client, "GET", endpoint, headers=headers, params=params, timeout=22.0, retries=2
    )
    query_url = f"{endpoint}?name={domain}&type={record_type}"
    if err or resp is None:
        ev = build_error_evidence(
            authority=authority,
            url=query_url,
            error=err or "DoH request failed",
            latency_ms=latency_ms,
        )
        return ev, {"error": err}

    if resp.status_code != 200:
        ev = build_response_evidence(
            authority=authority,
            url=query_url,
            response=resp,
            latency_ms=latency_ms,
            tls_leaf_sha256=tls_sha,
            finding="error",
            structured={"http_status": resp.status_code},
        )
        return ev, {"http_status": resp.status_code}

    try:
        data = resp.json()
    except Exception as exc:
        ev = build_response_evidence(
            authority=authority,
            url=query_url,
            response=resp,
            latency_ms=latency_ms,
            tls_leaf_sha256=tls_sha,
            finding="error",
            excerpt=f"Invalid JSON from DoH resolver: {exc}",
        )
        return ev, {"error": str(exc)}

    status = data.get("Status")
    ad_flag = bool(data.get("AD", False))
    answers = data.get("Answer") or []
    # Filter by exact RR types (1=A, 28=AAAA, 5=CNAME), ignoring RRSIG (type 46), and strip trailing dots
    rr_allowed = {1, 5} if record_type == "A" else {28, 5}
    answer_values = [
        str(a.get("data", "")).rstrip(".")
        for a in answers
        if isinstance(a, dict) and a.get("type") in rr_allowed and a.get("data")
    ]

    # If A query returned NOERROR with no answers, check AAAA fallback (IPv6-only or CNAME)
    if status == 0 and not answer_values and record_type == "A":
        resp_aaaa, lat2, tls2, err2 = await fetch_with_capture(
            client,
            "GET",
            endpoint,
            headers=headers,
            params={"name": domain, "type": "AAAA"},
            timeout=10.0,
        )
        if not err2 and resp_aaaa is not None and resp_aaaa.status_code == 200:
            try:
                data_aaaa = resp_aaaa.json()
                ans_aaaa = data_aaaa.get("Answer") or []
                if ans_aaaa:
                    resp = resp_aaaa
                    latency_ms = round(latency_ms + lat2, 2)
                    tls_sha = tls2 or tls_sha
                    data = data_aaaa
                    status = data.get("Status")
                    ad_flag = bool(data.get("AD", False))
                    answers = ans_aaaa
                    answer_values = [str(a.get("data", "")) for a in answers if isinstance(a, dict)]
                    record_type = "AAAA"
                    query_url = f"{endpoint}?name={domain}&type=AAAA"
            except Exception:
                pass

    finding: FindingType
    if status == 0 and answer_values:
        finding = "corroborates"
        excerpt = f"Status=0 (NOERROR) AD={ad_flag} {record_type} answers={answer_values[:5]}"
    elif status == 3:
        finding = "contradicts"
        excerpt = f"Status=3 (NXDOMAIN) AD={ad_flag} domain={domain}"
    elif status == 0:
        finding = "neutral"
        excerpt = f"Status=0 (NOERROR, no {record_type} answer records) AD={ad_flag}"
    else:
        finding = "error"
        excerpt = f"DNS Status={status} AD={ad_flag} domain={domain}"

    structured = {
        "domain": domain,
        "record_type": record_type,
        "dns_status": status,
        "dnssec_ad": ad_flag,
        "answers": answer_values,
        "answer_count": len(answer_values),
    }
    ev = build_response_evidence(
        authority=authority,
        url=query_url,
        response=resp,
        latency_ms=latency_ms,
        tls_leaf_sha256=tls_sha,
        finding=finding,
        excerpt=excerpt,
        structured=structured,
    )
    return ev, structured


async def check_dual_doh(client: httpx.AsyncClient, domain: str) -> ConnectorOutput:
    """Query Cloudflare DoH and Google Public DNS in parallel for a domain."""
    cf_task = _query_single_doh(
        client,
        authority="cloudflare_doh",
        endpoint=CLOUDFLARE_DOH_URL,
        domain=domain,
    )
    gg_task = _query_single_doh(
        client,
        authority="google_doh",
        endpoint=GOOGLE_DOH_URL,
        domain=domain,
    )
    (cf_ev, cf_meta), (gg_ev, gg_meta) = await asyncio.gather(cf_task, gg_task)

    evidence = [cf_ev, gg_ev]
    contradictions: list[Contradiction] = []

    cf_status = cf_meta.get("dns_status")
    gg_status = gg_meta.get("dns_status")

    if cf_status == 3:
        contradictions.append(
            Contradiction(
                code="DNS_NXDOMAIN",
                authority="cloudflare_doh",
                field="dns.status",
                claimed=domain,
                observed="NXDOMAIN (RCODE 3)",
                detail=f"Cloudflare DoH returned NXDOMAIN (RCODE 3) for {domain}.",
            )
        )
    if gg_status == 3:
        contradictions.append(
            Contradiction(
                code="DNS_NXDOMAIN",
                authority="google_doh",
                field="dns.status",
                claimed=domain,
                observed="NXDOMAIN (RCODE 3)",
                detail=f"Google Public DNS returned NXDOMAIN (RCODE 3) for {domain}.",
            )
        )
    if (
        cf_status in (0, 3)
        and gg_status in (0, 3)
        and cf_status != gg_status
    ):
        contradictions.append(
            Contradiction(
                code="DNS_RESOLVER_DIVERGENCE",
                authority="dual_doh",
                field="dns.consensus",
                claimed=domain,
                observed=f"cloudflare={cf_status}, google={gg_status}",
                detail=(
                    f"Dual DoH resolvers diverged for {domain}: "
                    f"Cloudflare RCODE={cf_status}, Google RCODE={gg_status}."
                ),
            )
        )

    return evidence, contradictions
