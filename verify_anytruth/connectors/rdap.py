"""ICANN RDAP connector using IANA RDAP DNS bootstrap + authoritative registries."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any

import httpx

from verify_anytruth.connectors.base import (
    ConnectorOutput,
    build_error_evidence,
    build_response_evidence,
    extract_registrable_domain,
    fetch_with_capture,
)
from verify_anytruth.schema import Contradiction, SourceEvidence

IANA_RDAP_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
RDAP_FALLBACK_BASE = "https://rdap.org/"

_BOOTSTRAP_MAP: dict[str, str] | None = None
_BOOTSTRAP_LOCK = asyncio.Lock()


async def _load_rdap_bootstrap(client: httpx.AsyncClient) -> dict[str, str]:
    """Fetch and cache TLD -> authoritative RDAP base URL map from IANA."""
    global _BOOTSTRAP_MAP
    async with _BOOTSTRAP_LOCK:
        if _BOOTSTRAP_MAP is not None:
            return _BOOTSTRAP_MAP
        mapping: dict[str, str] = {}
        resp, _, _, err = await fetch_with_capture(
            client, "GET", IANA_RDAP_BOOTSTRAP_URL, timeout=25.0, retries=2
        )
        if not err and resp is not None and resp.status_code == 200:
            try:
                data = resp.json()
                for entry in data.get("services") or []:
                    if not isinstance(entry, list) or len(entry) < 2:
                        continue
                    tlds, urls = entry[0], entry[1]
                    if not urls:
                        continue
                    # Prefer HTTPS URL
                    https_urls = [u for u in urls if isinstance(u, str) and u.startswith("https://")]
                    base = (https_urls[0] if https_urls else str(urls[0])).rstrip("/") + "/"
                    for tld in tlds:
                        if isinstance(tld, str):
                            mapping[tld.lower().lstrip(".")] = base
            except Exception:
                pass
        if mapping:
            _BOOTSTRAP_MAP = mapping
        return mapping


def _parse_iso_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        norm = value.replace("Z", "+00:00")
        dt = datetime.fromisoformat(norm)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def _extract_registrar(entities: list[Any]) -> str | None:
    for ent in entities:
        if not isinstance(ent, dict):
            continue
        roles = [str(r).lower() for r in (ent.get("roles") or [])]
        if "registrar" in roles:
            vcard = ent.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
                for item in vcard[1]:
                    if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                        return str(item[3])
            handle = ent.get("handle")
            if handle:
                return str(handle)
    return None


async def check_rdap(
    client: httpx.AsyncClient,
    domain: str,
    *,
    claimed_founded_year: int | None = None,
) -> ConnectorOutput:
    """Query authoritative ICANN RDAP registry for a domain.

    For subdomains (domain != registrable apex), parent-apex RDAP registration is
    recorded as 'neutral' contextual evidence so a nonexistent child subdomain
    can NEVER be corroborated solely via its parent apex registration.
    """
    clean_domain = domain.strip().lower().rstrip(".")
    reg_domain = extract_registrable_domain(clean_domain)
    is_subdomain = clean_domain != reg_domain
    tld = reg_domain.rsplit(".", 1)[-1].lower() if "." in reg_domain else ""
    bootstrap = await _load_rdap_bootstrap(client)
    has_iana_rdap = tld in bootstrap
    base_url = bootstrap.get(tld, RDAP_FALLBACK_BASE)
    rdap_url = f"{base_url}domain/{reg_domain}"

    resp, latency_ms, tls_sha, err = await fetch_with_capture(
        client,
        "GET",
        rdap_url,
        headers={"Accept": "application/rdap+json, application/json"},
        timeout=25.0,
        retries=2,
    )
    if err or resp is None:
        ev = build_error_evidence(
            authority="icann_rdap",
            url=rdap_url,
            error=err or "RDAP request failed",
            latency_ms=latency_ms,
            structured={"domain": reg_domain, "tld": tld},
        )
        return [ev], []

    contradictions: list[Contradiction] = []

    if resp.status_code == 404:
        if not has_iana_rdap:
            # TLD has no IANA-bootstrapped authoritative RDAP server (e.g. .io);
            # rdap.org HTTP 404 indicates unsupported TLD, NOT domain non-existence.
            ev = build_response_evidence(
                authority="icann_rdap",
                url=rdap_url,
                response=resp,
                latency_ms=latency_ms,
                tls_leaf_sha256=tls_sha,
                finding="neutral",
                excerpt=f"No IANA-bootstrapped authoritative RDAP server for .{tld} (fallback {base_url} returned HTTP 404)",
                structured={"domain": reg_domain, "tld": tld, "iana_rdap_supported": False, "rdap_base": base_url},
            )
            return [ev], []
        ev = build_response_evidence(
            authority="icann_rdap",
            url=rdap_url,
            response=resp,
            latency_ms=latency_ms,
            tls_leaf_sha256=tls_sha,
            finding="contradicts",
            excerpt=f"RDAP HTTP 404: domain {reg_domain} not registered at {base_url}",
            structured={"domain": reg_domain, "registered": False, "iana_rdap_supported": True, "rdap_base": base_url},
        )
        contradictions.append(
            Contradiction(
                code="RDAP_NOT_FOUND",
                authority="icann_rdap",
                field="rdap.domain",
                claimed=reg_domain,
                observed="HTTP 404 (not found in authoritative RDAP registry)",
                detail=f"Authoritative ICANN RDAP registry ({base_url}) returned HTTP 404 for {reg_domain}.",
            )
        )
        return [ev], contradictions

    if resp.status_code != 200:
        ev = build_response_evidence(
            authority="icann_rdap",
            url=rdap_url,
            response=resp,
            latency_ms=latency_ms,
            tls_leaf_sha256=tls_sha,
            finding="error",
            excerpt=f"RDAP returned HTTP {resp.status_code} for {reg_domain}",
            structured={"domain": reg_domain, "http_status": resp.status_code},
        )
        return [ev], []

    try:
        data = resp.json()
    except Exception as exc:
        ev = build_response_evidence(
            authority="icann_rdap",
            url=rdap_url,
            response=resp,
            latency_ms=latency_ms,
            tls_leaf_sha256=tls_sha,
            finding="error",
            excerpt=f"RDAP JSON parse error: {exc}",
        )
        return [ev], []

    events: dict[str, str] = {}
    for ev_item in data.get("events") or []:
        if isinstance(ev_item, dict) and ev_item.get("eventAction") and ev_item.get("eventDate"):
            events[str(ev_item["eventAction"]).lower()] = str(ev_item["eventDate"])

    reg_date_str = events.get("registration")
    exp_date_str = events.get("expiration")
    reg_dt = _parse_iso_dt(reg_date_str)
    age_days: int | None = None
    reg_year: int | None = None
    if reg_dt is not None:
        age_days = max(0, (datetime.now(timezone.utc) - reg_dt).days)
        reg_year = reg_dt.year

    statuses = [str(s) for s in (data.get("status") or [])]
    nameservers = [
        str(ns.get("ldhName", "")).lower()
        for ns in (data.get("nameservers") or [])
        if isinstance(ns, dict) and ns.get("ldhName")
    ]
    registrar = _extract_registrar(data.get("entities") or [])
    ldh_name = str(data.get("ldhName") or reg_domain).lower()

    structured = {
        "domain": ldh_name,
        "queried_host": clean_domain,
        "is_parent_apex_lookup": is_subdomain,
        "registered": True,
        "registration_date": reg_date_str,
        "registration_year": reg_year,
        "expiration_date": exp_date_str,
        "domain_age_days": age_days,
        "registrar": registrar,
        "status": statuses,
        "nameservers": nameservers[:8],
    }

    finding = "neutral" if is_subdomain else "corroborates"
    # Check claimed founded/operating year against RDAP domain registration date
    if claimed_founded_year is not None and reg_year is not None:
        if reg_year > claimed_founded_year + 5:
            finding = "contradicts"
            contradictions.append(
                Contradiction(
                    code="RDAP_DOMAIN_AGE_MISMATCH",
                    authority="icann_rdap",
                    field="rdap.registration_year",
                    claimed=f"founded/established {claimed_founded_year}",
                    observed=f"domain registered {reg_date_str} (year {reg_year}, age {age_days} days)",
                    detail=(
                        f"RDAP registration date for {ldh_name} is {reg_date_str} "
                        f"(year {reg_year}), postdating claimed year {claimed_founded_year} by "
                        f"{reg_year - claimed_founded_year} years."
                    ),
                    is_trap=True,
                )
            )

    excerpt = (
        f"RDAP domain={ldh_name}"
        + (f" (parent apex of {clean_domain})" if is_subdomain else "")
        + f" registered={reg_date_str} expires={exp_date_str} "
        f"registrar={registrar} status={statuses[:3]}"
    )
    ev = build_response_evidence(
        authority="icann_rdap",
        url=rdap_url,
        response=resp,
        latency_ms=latency_ms,
        tls_leaf_sha256=tls_sha,
        finding=finding,  # type: ignore[arg-type]
        excerpt=excerpt,
        structured=structured,
    )
    return [ev], contradictions
