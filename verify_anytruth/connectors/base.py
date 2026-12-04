"""Shared live HTTPS/TLS request helpers, PSL extraction, SSRF guard, and evidence builders."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import os
import re
import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import httpx

from verify_anytruth.schema import Contradiction, FindingType, SourceEvidence

DEFAULT_USER_AGENT = "Verify-AnyTruth/0.2.0 (https://github.com/verify-anytruth; mailto:ops@verify-anytruth.org)"
DEFAULT_TIMEOUT_S = 28.0

_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

# Comprehensive multi-level Public Suffix List (ccTLD second-level zones)
_TWO_LEVEL_PUBLIC_SUFFIXES: frozenset[str] = frozenset(
    {
        # UK
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "ltd.uk", "plc.uk", "sch.uk", "mod.uk", "nhs.uk",
        # Australia
        "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au", "asn.au",
        # Japan
        "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp", "ed.jp", "gr.jp", "lg.jp",
        # China / HK / TW / SG
        "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
        "com.hk", "org.hk", "gov.hk", "edu.hk", "net.hk",
        "com.tw", "org.tw", "gov.tw", "edu.tw", "net.tw",
        "com.sg", "org.sg", "gov.sg", "edu.sg", "net.sg",
        # South Korea
        "co.kr", "or.kr", "ne.kr", "go.kr", "ac.kr",
        # New Zealand
        "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz", "school.nz",
        # India / Pakistan / Bangladesh
        "co.in", "net.in", "org.in", "gov.in", "ac.in", "nic.in", "res.in",
        "com.pk", "org.pk", "gov.pk", "edu.pk",
        "com.bd", "org.bd", "gov.bd", "edu.bd",
        # Latin America
        "com.br", "net.br", "org.br", "gov.br", "edu.br",
        "com.mx", "org.mx", "gob.mx", "edu.mx", "net.mx",
        "com.ar", "org.ar", "gov.ar", "gob.ar", "edu.ar",
        "com.co", "org.co", "gov.co", "edu.co",
        "com.pe", "org.pe", "gob.pe", "edu.pe",
        "com.ve", "co.ve", "org.ve", "gob.ve",
        "com.uy", "org.uy", "gub.uy",
        "com.ec", "org.ec", "gob.ec",
        "com.gt", "com.do", "com.pa", "com.pr",
        # Africa / Middle East
        "co.za", "org.za", "gov.za", "ac.za", "net.za",
        "co.il", "org.il", "gov.il", "ac.il", "net.il",
        "com.sa", "org.sa", "gov.sa", "edu.sa",
        "com.eg", "org.eg", "gov.eg", "edu.eg",
        "co.ke", "or.ke", "go.ke", "ac.ke",
        "com.ng", "org.ng", "gov.ng", "edu.ng",
        "com.gh", "org.gh", "gov.gh",
        # SE Asia
        "com.my", "org.my", "gov.my", "edu.my",
        "co.id", "or.id", "go.id", "ac.id", "web.id",
        "com.vn", "org.vn", "gov.vn", "edu.vn",
        "com.ph", "org.ph", "gov.ph", "edu.ph",
        "co.th", "or.th", "go.th", "ac.th",
        # Europe / Other
        "com.tr", "org.tr", "gov.tr", "edu.tr", "gen.tr",
        "com.ua", "org.ua", "gov.ua", "edu.ua", "net.ua", "kiev.ua",
        "com.pl", "net.pl", "org.pl", "gov.pl", "edu.pl",
        "com.cy", "com.mt", "co.at", "or.at",
    }
)


def utc_now_iso() -> str:
    """Return ISO-8601 UTC timestamp with Z suffix."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sanitize_excerpt(text: str, max_len: int = 400) -> str:
    """Return a clean verbatim excerpt bounded to max_len characters."""
    cleaned = _CTRL_RE.sub(" ", text)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if len(cleaned) <= max_len:
        return cleaned
    return cleaned[: max_len - 3] + "..."


def is_private_or_reserved_ip(ip_str: str) -> bool:
    """Return True if IP address is loopback, private, link-local, metadata, or reserved."""
    try:
        addr = ipaddress.ip_address(ip_str.strip("[]"))
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def resolve_allow_private_targets(explicit: bool | None = None) -> bool:
    """Resolve effective SSRF policy: explicit parameter overrides environment variable."""
    if explicit is not None:
        return explicit
    if os.environ.get("VERIFY_ANYTRUTH_PUBLIC_MODE", "").strip().lower() in {"1", "true", "yes"}:
        return False
    if os.environ.get("VERIFY_ANYTRUTH_BLOCK_PRIVATE_TARGETS", "").strip().lower() in {"1", "true", "yes"}:
        return False
    return True


def check_ssrf_host(host: str, *, allow_private_targets: bool) -> str | None:
    """Return SSRF denial reason if host targets a private/loopback/metadata IP and allow_private_targets is False."""
    if allow_private_targets:
        return None
    clean = host.strip().lower().rstrip(".")
    if not clean:
        return "Empty target host is not permitted"
    if clean in {"localhost", "localhost.localdomain", "metadata.google.internal"} or clean.endswith(".localhost"):
        return f"Target host {clean!r} is a blocked local/metadata hostname under SSRF protection"
    if is_private_or_reserved_ip(clean):
        return f"Target IP {clean!r} is a blocked private/loopback/link-local address under SSRF protection"
    # Check local DNS resolution when no outbound proxy forces fake-IP (skip Clash 198.18.0.0/15 bench pool)
    try:
        infos = socket.getaddrinfo(clean, None, proto=socket.IPPROTO_TCP)
        for info in infos:
            ip_s = str(info[4][0])
            try:
                addr = ipaddress.ip_address(ip_s)
                # 198.18.0.0/15 is RFC 2544 benchmarking / TUN proxy fake-IP space, not an internal host
                if isinstance(addr, ipaddress.IPv4Address) and addr in ipaddress.ip_network("198.18.0.0/15"):
                    continue
            except ValueError:
                pass
            if is_private_or_reserved_ip(ip_s):
                return f"Target host {clean!r} resolved to blocked private/loopback IP {ip_s!r}"
    except OSError:
        # Unresolvable hostnames will fail cleanly in connector; don't mistake NXDOMAIN for SSRF
        pass
    return None


def extract_tls_leaf_sha256_from_response(response: httpx.Response) -> str | None:
    """Extract lowercase SHA-256 hex of peer TLS leaf cert from httpx response stream."""
    try:
        network_stream = response.extensions.get("network_stream")
        if network_stream is None:
            return None
        ssl_obj = network_stream.get_extra_info("ssl_object")
        if ssl_obj is None:
            return None
        der_cert = ssl_obj.getpeercert(binary_form=True)
        if der_cert:
            return hashlib.sha256(der_cert).hexdigest()
    except Exception:
        return None
    return None


def make_client(
    *,
    timeout: float = DEFAULT_TIMEOUT_S,
    follow_redirects: bool = True,
    verify: bool | ssl.SSLContext = True,
    headers: dict[str, str] | None = None,
    http2: bool = False,
) -> httpx.AsyncClient:
    merged_headers = {
        "User-Agent": DEFAULT_USER_AGENT,
        "Accept-Encoding": "gzip, deflate",
    }
    if headers:
        merged_headers.update(headers)
    return httpx.AsyncClient(
        timeout=httpx.Timeout(timeout, connect=min(timeout, 15.0)),
        follow_redirects=follow_redirects,
        verify=verify,
        headers=merged_headers,
        http2=http2,
    )


async def fetch_with_capture(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    json_body: Any = None,
    timeout: float | None = None,
    retries: int = 2,
) -> tuple[httpx.Response | None, float, str | None, str | None]:
    """Execute HTTP request with bounded transport retries and capture TLS/latency metadata."""
    t0 = time.perf_counter()
    last_err: str | None = None
    attempts = max(1, retries + 1)

    for attempt in range(attempts):
        try:
            kwargs: dict[str, Any] = {}
            if headers:
                kwargs["headers"] = headers
            if params:
                kwargs["params"] = params
            if json_body is not None:
                kwargs["json"] = json_body
            if timeout is not None:
                kwargs["timeout"] = timeout
            resp = await client.request(method, url, **kwargs)
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            tls_sha = extract_tls_leaf_sha256_from_response(resp)
            return resp, latency_ms, tls_sha, None
        except (httpx.TimeoutException, httpx.ConnectError, httpx.RemoteProtocolError, httpx.ReadError) as exc:
            last_err = f"{type(exc).__name__}: {exc}"
            if attempt < attempts - 1:
                await asyncio.sleep(0.5 * (attempt + 1))
                continue
        except Exception as exc:
            last_err = f"{type(exc).__name__}: {exc}"
            break

    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return None, latency_ms, None, last_err


def build_error_evidence(
    *,
    authority: str,
    url: str,
    error: str,
    latency_ms: float,
    finding: FindingType = "error",
    structured: dict[str, Any] | None = None,
) -> SourceEvidence:
    return SourceEvidence(
        authority=authority,
        url=url,
        fetched_at=utc_now_iso(),
        http_status=None,
        raw_sha256=sha256_text(error),
        tls_leaf_sha256=None,
        verbatim_excerpt=sanitize_excerpt(error),
        finding=finding,
        latency_ms=latency_ms,
        structured=structured or {"error": error},
    )


def extract_registrable_domain(host: str) -> str:
    """Return registrable domain respecting multi-level public suffixes (e.g. oink.me.uk -> oink.me.uk)."""
    clean = host.strip().lower().rstrip(".")
    parts = [p for p in clean.split(".") if p]
    if len(parts) <= 2:
        return clean
    tail2 = ".".join(parts[-2:])
    if tail2 in _TWO_LEVEL_PUBLIC_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return tail2


def build_response_evidence(
    *,
    authority: str,
    url: str,
    response: httpx.Response,
    latency_ms: float,
    tls_leaf_sha256: str | None,
    finding: FindingType,
    excerpt: str | None = None,
    structured: dict[str, Any] | None = None,
) -> SourceEvidence:
    raw = response.content
    final_excerpt = excerpt if excerpt is not None else response.text[:400]
    return SourceEvidence(
        authority=authority,
        url=str(response.url) if str(response.url) else url,
        fetched_at=utc_now_iso(),
        http_status=response.status_code,
        raw_sha256=sha256_bytes(raw),
        tls_leaf_sha256=tls_leaf_sha256,
        verbatim_excerpt=sanitize_excerpt(final_excerpt or f"HTTP {response.status_code}"),
        finding=finding,
        latency_ms=latency_ms,
        structured=structured or {},
    )


ConnectorOutput = tuple[list[SourceEvidence], list[Contradiction]]


def url_host(url: str) -> str:
    return (urlparse(url).hostname or "").lower().rstrip(".")
