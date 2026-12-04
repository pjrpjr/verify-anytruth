"""Internet Archive Wayback Machine Availability + CDX connector."""

from __future__ import annotations

import asyncio

import httpx

from verify_anytruth.connectors.base import (
    ConnectorOutput,
    build_error_evidence,
    build_response_evidence,
    fetch_with_capture,
)
from verify_anytruth.schema import SourceEvidence

WAYBACK_AVAIL_URL = "https://archive.org/wayback/available"
WAYBACK_CDX_URL = "https://web.archive.org/cdx/search/cdx"


async def check_wayback(client: httpx.AsyncClient, url_or_domain: str) -> ConnectorOutput:
    """Query Wayback availability + CDX historical snapshots.

    Note: Historical archive snapshots are strictly recorded as 'neutral'
    contextual evidence so defunct/NXDOMAIN domains with old archives can NEVER
    be falsely corroborated as live.
    """
    avail_task = fetch_with_capture(
        client,
        "GET",
        WAYBACK_AVAIL_URL,
        params={"url": url_or_domain},
        timeout=15.0,
        retries=1,
    )
    cdx_task = fetch_with_capture(
        client,
        "GET",
        WAYBACK_CDX_URL,
        params={
            "url": url_or_domain,
            "output": "json",
            "limit": "-3",
            "fastLatest": "true",
            "fl": "timestamp,original,statuscode,digest",
        },
        timeout=15.0,
        retries=1,
    )
    (avail_resp, avail_lat, avail_tls, avail_err), (cdx_resp, cdx_lat, cdx_tls, cdx_err) = (
        await asyncio.gather(avail_task, cdx_task)
    )

    evidence: list[SourceEvidence] = []

    # 1. Availability API
    avail_query_url = f"{WAYBACK_AVAIL_URL}?url={url_or_domain}"
    if avail_err or avail_resp is None:
        evidence.append(
            build_error_evidence(
                authority="wayback_availability",
                url=avail_query_url,
                error=avail_err or "Wayback availability timeout/error",
                latency_ms=avail_lat,
            )
        )
    elif avail_resp.status_code != 200:
        evidence.append(
            build_response_evidence(
                authority="wayback_availability",
                url=avail_query_url,
                response=avail_resp,
                latency_ms=avail_lat,
                tls_leaf_sha256=avail_tls,
                finding="error",
            )
        )
    else:
        try:
            data = avail_resp.json()
            closest = (data.get("archived_snapshots") or {}).get("closest") or {}
            has_snap = bool(closest.get("available"))
            structured = {
                "target": url_or_domain,
                "has_snapshot": has_snap,
                "closest_timestamp": closest.get("timestamp"),
                "closest_status": closest.get("status"),
                "closest_url": closest.get("url"),
            }
            excerpt = (
                f"Wayback closest snapshot available={has_snap} "
                f"timestamp={closest.get('timestamp')} status={closest.get('status')}"
            )
            evidence.append(
                build_response_evidence(
                    authority="wayback_availability",
                    url=avail_query_url,
                    response=avail_resp,
                    latency_ms=avail_lat,
                    tls_leaf_sha256=avail_tls,
                    finding="neutral",
                    excerpt=excerpt,
                    structured=structured,
                )
            )
        except Exception as exc:
            evidence.append(
                build_response_evidence(
                    authority="wayback_availability",
                    url=avail_query_url,
                    response=avail_resp,
                    latency_ms=avail_lat,
                    tls_leaf_sha256=avail_tls,
                    finding="error",
                    excerpt=f"Wayback availability JSON parse error: {exc}",
                )
            )

    # 2. CDX API
    cdx_query_url = f"{WAYBACK_CDX_URL}?url={url_or_domain}&output=json&limit=5"
    if cdx_err or cdx_resp is None:
        evidence.append(
            build_error_evidence(
                authority="wayback_cdx",
                url=cdx_query_url,
                error=cdx_err or "Wayback CDX timeout/error",
                latency_ms=cdx_lat,
            )
        )
    elif cdx_resp.status_code != 200:
        evidence.append(
            build_response_evidence(
                authority="wayback_cdx",
                url=cdx_query_url,
                response=cdx_resp,
                latency_ms=cdx_lat,
                tls_leaf_sha256=cdx_tls,
                finding="error",
            )
        )
    else:
        try:
            rows = cdx_resp.json()
            snaps = rows[1:] if isinstance(rows, list) and len(rows) > 1 else []
            structured = {
                "target": url_or_domain,
                "snapshot_count": len(snaps),
                "timestamps": [r[0] for r in snaps if isinstance(r, list) and r],
                "statuses": [r[2] for r in snaps if isinstance(r, list) and len(r) >= 3],
            }
            excerpt = f"Wayback CDX snapshots={len(snaps)} timestamps={structured['timestamps'][:3]}"
            evidence.append(
                build_response_evidence(
                    authority="wayback_cdx",
                    url=cdx_query_url,
                    response=cdx_resp,
                    latency_ms=cdx_lat,
                    tls_leaf_sha256=cdx_tls,
                    finding="neutral",
                    excerpt=excerpt,
                    structured=structured,
                )
            )
        except Exception as exc:
            evidence.append(
                build_response_evidence(
                    authority="wayback_cdx",
                    url=cdx_query_url,
                    response=cdx_resp,
                    latency_ms=cdx_lat,
                    tls_leaf_sha256=cdx_tls,
                    finding="error",
                    excerpt=f"Wayback CDX JSON parse error: {exc}",
                )
            )

    return evidence, []
