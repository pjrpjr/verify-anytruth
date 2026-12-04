"""Direct TLS Handshake (Proxy-Aware HTTP CONNECT + Direct TCP) + CT (crt.sh, Certspotter v1, Google CT Log List v3)."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import os
import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import httpx
from cryptography import x509
from cryptography.x509.oid import NameOID

from verify_anytruth.connectors.base import (
    ConnectorOutput,
    build_error_evidence,
    build_response_evidence,
    check_ssrf_host,
    extract_registrable_domain,
    fetch_with_capture,
    sanitize_excerpt,
    sha256_bytes,
    sha256_text,
    utc_now_iso,
)
from verify_anytruth.decomposer import is_ip_or_localhost
from verify_anytruth.schema import Contradiction, SourceEvidence

CRT_SH_URL = "https://crt.sh/"
CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances"
GOOGLE_CT_LOG_LIST_URL = "https://www.gstatic.com/ct/log_list/v3/log_list.json"

_CT_LOG_LIST_CACHE: dict[str, Any] | None = None
_CT_CACHE_LOCK = asyncio.Lock()


def _hostname_matches_pattern(hostname: str, pattern: str) -> bool:
    """RFC 6125 single-label wildcard DNS hostname matching."""
    h = hostname.lower().rstrip(".")
    p = pattern.lower().rstrip(".")
    if h == p:
        return True
    if p.startswith("*."):
        suffix = p[2:]
        if h.endswith("." + suffix):
            prefix = h[: -(len(suffix) + 1)]
            return "." not in prefix and len(prefix) > 0
    return False


def _cert_matches_host(cert: x509.Certificate, host: str) -> tuple[bool, list[str]]:
    """Verify host against X.509 SAN DNSNames / IPAddresses (and CN fallback)."""
    sans: list[str] = []
    ip_sans: list[str] = []
    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        sans = list(san_ext.value.get_values_for_type(x509.DNSName))
        ip_sans = [str(ip) for ip in san_ext.value.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        pass

    all_names = sans + ip_sans
    try:
        target_ip = ipaddress.ip_address(host.strip("[]"))
        return (str(target_ip) in ip_sans), all_names
    except ValueError:
        pass

    if sans:
        return any(_hostname_matches_pattern(host, s) for s in sans), all_names

    cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    cns = [str(a.value) for a in cn_attrs]
    return any(_hostname_matches_pattern(host, cn) for cn in cns), cns


def _parse_x509_der(der_bytes: bytes, host: str) -> dict[str, Any]:
    cert = x509.load_der_x509_certificate(der_bytes)
    now = datetime.now(timezone.utc)
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    host_matches, san_list = _cert_matches_host(cert, host)
    cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    subject_cn = str(cn_attrs[0].value) if cn_attrs else cert.subject.rfc4514_string()
    issuer_cn_attrs = cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
    issuer_cn = str(issuer_cn_attrs[0].value) if issuer_cn_attrs else cert.issuer.rfc4514_string()
    return {
        "leaf_sha256": hashlib.sha256(der_bytes).hexdigest(),
        "subject": cert.subject.rfc4514_string(),
        "subject_cn": subject_cn,
        "issuer": cert.issuer.rfc4514_string(),
        "issuer_cn": issuer_cn,
        "sans": san_list[:20],
        "not_before": not_before.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "not_after": not_after.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "is_expired": now > not_after,
        "not_yet_valid": now < not_before,
        "is_self_signed": cert.subject == cert.issuer,
        "hostname_matches": host_matches,
        "serial_number": format(cert.serial_number, "x"),
    }


def _get_http_proxy_for_host(host: str) -> tuple[str, int] | None:
    """Return (proxy_host, proxy_port) if HTTPS_PROXY/HTTP_PROXY is configured for non-local host."""
    if is_ip_or_localhost(host):
        return None
    no_proxy = os.environ.get("NO_PROXY") or os.environ.get("no_proxy") or ""
    h_low = host.lower().rstrip(".")
    for entry in (e.strip().lower() for e in no_proxy.split(",") if e.strip()):
        if entry == "*" or h_low == entry.lstrip(".") or h_low.endswith("." + entry.lstrip(".")):
            return None

    raw_proxy = (
        os.environ.get("HTTPS_PROXY")
        or os.environ.get("https_proxy")
        or os.environ.get("HTTP_PROXY")
        or os.environ.get("http_proxy")
    )
    if not raw_proxy:
        return None
    parsed = urlparse(raw_proxy if "://" in raw_proxy else f"http://{raw_proxy}")
    if parsed.scheme in {"http", "https"} and parsed.hostname and parsed.port:
        return parsed.hostname, parsed.port
    return None


def _open_tcp_or_connect_tunnel(host: str, port: int, timeout: float) -> socket.socket:
    """Open TCP socket directly, or via HTTP CONNECT tunnel when HTTPS_PROXY is set."""
    proxy = _get_http_proxy_for_host(host)
    if proxy is None:
        return socket.create_connection((host, port), timeout=timeout)

    proxy_host, proxy_port = proxy
    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    try:
        req = (
            f"CONNECT {host}:{port} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Proxy-Connection: Keep-Alive\r\n\r\n"
        ).encode("ascii")
        sock.sendall(req)
        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                raise ConnectionError("Proxy closed connection during HTTP CONNECT")
            buf.extend(chunk)
            if len(buf) > 16384:
                raise ConnectionError("Proxy HTTP CONNECT response header too large")
        status_line = bytes(buf).split(b"\r\n", 1)[0].decode("ascii", errors="replace")
        parts = status_line.split(" ", 2)
        if len(parts) < 2 or not parts[1].startswith("2"):
            raise ConnectionError(f"Proxy HTTP CONNECT rejected {host}:{port}: {status_line}")
        return sock
    except Exception:
        sock.close()
        raise


def _sync_direct_tls_probe(host: str, port: int = 443, timeout: float = 15.0) -> dict[str, Any]:
    """Perform a live TLS handshake with full CA & hostname verification, plus diagnostic fallback."""
    t0 = time.perf_counter()
    last_net_err: str | None = None

    for attempt in range(2):
        ctx = ssl.create_default_context()
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        try:
            with _open_tcp_or_connect_tunnel(host, port, timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    der = ssock.getpeercert(binary_form=True)
                    if not der:
                        raise ssl.SSLError("Peer presented no TLS certificate")
                    info = _parse_x509_der(der, host)
                    info["verified"] = True
                    info["tls_version"] = ssock.version()
                    info["cipher"] = ssock.cipher()[0] if ssock.cipher() else None
                    info["latency_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
                    info["der_bytes"] = der
                    return info
        except ssl.SSLCertVerificationError as verify_err:
            diag_err_msg = f"{verify_err.verify_message or verify_err} (code={verify_err.verify_code})"
            unverified_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            unverified_ctx.check_hostname = False
            unverified_ctx.verify_mode = ssl.CERT_NONE
            try:
                with _open_tcp_or_connect_tunnel(host, port, timeout=timeout) as sock2:
                    with unverified_ctx.wrap_socket(sock2, server_hostname=host) as ssock2:
                        der2 = ssock2.getpeercert(binary_form=True)
                        if der2:
                            info = _parse_x509_der(der2, host)
                            info["verified"] = False
                            info["verify_error"] = diag_err_msg
                            info["tls_version"] = ssock2.version()
                            info["cipher"] = ssock2.cipher()[0] if ssock2.cipher() else None
                            info["latency_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
                            info["der_bytes"] = der2
                            return info
            except Exception:
                pass
            return {
                "verified": False,
                "verify_error": diag_err_msg,
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }
        except Exception as exc:
            last_net_err = f"{type(exc).__name__}: {exc}"
            if attempt == 0:
                time.sleep(0.4)
                continue

    return {
        "verified": None,
        "network_error": last_net_err or "TLS connection failed",
        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


async def check_direct_tls(
    host: str,
    port: int = 443,
    *,
    allow_private_targets: bool = True,
) -> ConnectorOutput:
    """Inspect live TLS handshake, certificate validity, SAN/CN match, and leaf SHA-256."""
    tls_url = f"tls://{host}:{port}"
    ssrf_err = check_ssrf_host(host, allow_private_targets=allow_private_targets)
    if ssrf_err is not None:
        ev = build_error_evidence(
            authority="direct_tls",
            url=tls_url,
            error=f"SSRF_BLOCKED: {ssrf_err}",
            latency_ms=0.0,
            finding="contradicts",
            structured={"host": host, "port": port, "ssrf_blocked": True},
        )
        return [ev], [
            Contradiction(
                code="SSRF_PRIVATE_TARGET_BLOCKED",
                authority="direct_tls",
                field="tls.target",
                claimed=tls_url,
                observed=ssrf_err[:240],
                detail=f"Direct TLS probe blocked target {tls_url} under SSRF protection: {ssrf_err[:240]}",
                is_trap=True,
            )
        ]

    info = await asyncio.to_thread(_sync_direct_tls_probe, host, port)
    latency_ms = float(info.get("latency_ms", 0.0))

    if info.get("verified") is None:
        ev = build_error_evidence(
            authority="direct_tls",
            url=tls_url,
            error=str(info.get("network_error", "TLS connection failed")),
            latency_ms=latency_ms,
            structured={"host": host, "port": port, "error": info.get("network_error")},
        )
        return [ev], []

    der_bytes: bytes = info.pop("der_bytes", b"")
    leaf_sha: str | None = info.get("leaf_sha256")
    raw_sha = sha256_bytes(der_bytes) if der_bytes else sha256_text(str(info.get("verify_error", "")))

    if info.get("verified") is True:
        excerpt = (
            f"TLS {info.get('tls_version')} verified CN={info.get('subject_cn')} "
            f"issuer={info.get('issuer_cn')} SANs={info.get('sans', [])[:4]} "
            f"notAfter={info.get('not_after')}"
        )
        ev = SourceEvidence(
            authority="direct_tls",
            url=tls_url,
            fetched_at=utc_now_iso(),
            http_status=None,
            raw_sha256=raw_sha,
            tls_leaf_sha256=leaf_sha,
            verbatim_excerpt=sanitize_excerpt(excerpt),
            finding="corroborates",
            latency_ms=latency_ms,
            structured=info,
        )
        return [ev], []

    contradictions: list[Contradiction] = []
    verify_err = str(info.get("verify_error", "TLS verification failed"))

    if info.get("is_expired"):
        contradictions.append(
            Contradiction(
                code="TLS_CERT_EXPIRED",
                authority="direct_tls",
                field="tls.not_after",
                claimed=f"valid TLS certificate for {host}",
                observed=f"expired at {info.get('not_after')}",
                detail=f"TLS certificate presented by {host}:{port} expired on {info.get('not_after')}.",
                is_trap=True,
            )
        )
    if info.get("not_yet_valid"):
        contradictions.append(
            Contradiction(
                code="TLS_CERT_NOT_YET_VALID",
                authority="direct_tls",
                field="tls.not_before",
                claimed=f"valid TLS certificate for {host}",
                observed=f"not valid before {info.get('not_before')}",
                detail=f"TLS certificate presented by {host}:{port} is not valid until {info.get('not_before')}.",
                is_trap=True,
            )
        )
    if info.get("hostname_matches") is False:
        contradictions.append(
            Contradiction(
                code="TLS_HOSTNAME_MISMATCH",
                authority="direct_tls",
                field="tls.san",
                claimed=host,
                observed=f"SANs={info.get('sans', [])[:6]} CN={info.get('subject_cn')}",
                detail=(
                    f"TLS certificate SAN/CN mismatch for {host}: "
                    f"presented SANs {info.get('sans', [])[:6]} do not match requested hostname."
                ),
                is_trap=True,
            )
        )
    if info.get("is_self_signed"):
        contradictions.append(
            Contradiction(
                code="TLS_SELF_SIGNED",
                authority="direct_tls",
                field="tls.issuer",
                claimed=f"CA-trusted TLS certificate for {host}",
                observed=f"self-signed subject==issuer ({info.get('subject_cn')})",
                detail=f"TLS certificate presented by {host}:{port} is self-signed ({info.get('subject_cn')}).",
                is_trap=True,
            )
        )
    if not contradictions:
        contradictions.append(
            Contradiction(
                code="TLS_UNTRUSTED_CA",
                authority="direct_tls",
                field="tls.chain",
                claimed=f"CA-trusted TLS certificate for {host}",
                observed=verify_err[:200],
                detail=f"TLS certificate chain for {host}:{port} failed CA trust verification: {verify_err[:200]}",
                is_trap=True,
            )
        )

    excerpt = (
        f"TLS verification failed: {verify_err}; "
        f"CN={info.get('subject_cn')} SANs={info.get('sans', [])[:4]} notAfter={info.get('not_after')}"
    )
    ev = SourceEvidence(
        authority="direct_tls",
        url=tls_url,
        fetched_at=utc_now_iso(),
        http_status=None,
        raw_sha256=raw_sha,
        tls_leaf_sha256=leaf_sha,
        verbatim_excerpt=sanitize_excerpt(excerpt),
        finding="contradicts",
        latency_ms=latency_ms,
        structured=info,
    )
    return [ev], contradictions


async def _fetch_google_ct_log_list(client: httpx.AsyncClient) -> SourceEvidence:
    """Fetch Google CT Log List v3 (cached per process after first live HTTPS fetch)."""
    global _CT_LOG_LIST_CACHE
    async with _CT_CACHE_LOCK:
        if _CT_LOG_LIST_CACHE is not None:
            cached = _CT_LOG_LIST_CACHE
            return SourceEvidence(
                authority="google_ct_log_list",
                url=GOOGLE_CT_LOG_LIST_URL,
                fetched_at=cached["fetched_at"],
                http_status=cached["http_status"],
                raw_sha256=cached["raw_sha256"],
                tls_leaf_sha256=cached["tls_leaf_sha256"],
                verbatim_excerpt=cached["verbatim_excerpt"],
                finding="neutral",
                latency_ms=0.0,
                structured=cached["structured"],
            )

        resp, latency_ms, tls_sha, err = await fetch_with_capture(
            client, "GET", GOOGLE_CT_LOG_LIST_URL, timeout=20.0
        )
        if err or resp is None:
            return build_error_evidence(
                authority="google_ct_log_list",
                url=GOOGLE_CT_LOG_LIST_URL,
                error=err or "Google CT log list fetch failed",
                latency_ms=latency_ms,
            )
        if resp.status_code != 200:
            return build_response_evidence(
                authority="google_ct_log_list",
                url=GOOGLE_CT_LOG_LIST_URL,
                response=resp,
                latency_ms=latency_ms,
                tls_leaf_sha256=tls_sha,
                finding="error",
            )
        try:
            payload = resp.json()
            operators = payload.get("operators") or []
            total_logs = sum(len(op.get("logs") or []) for op in operators if isinstance(op, dict))
            version = payload.get("version", "unknown")
            structured = {
                "version": version,
                "operator_count": len(operators),
                "log_count": total_logs,
            }
            excerpt = f"Google CT Log List v3 version={version} operators={len(operators)} logs={total_logs}"
        except Exception as exc:
            structured = {"parse_error": str(exc)}
            excerpt = f"Google CT Log List parse error: {exc}"

        ev = build_response_evidence(
            authority="google_ct_log_list",
            url=GOOGLE_CT_LOG_LIST_URL,
            response=resp,
            latency_ms=latency_ms,
            tls_leaf_sha256=tls_sha,
            finding="neutral",
            excerpt=excerpt,
            structured=structured,
        )
        _CT_LOG_LIST_CACHE = {
            "fetched_at": ev.fetched_at,
            "http_status": ev.http_status,
            "raw_sha256": ev.raw_sha256,
            "tls_leaf_sha256": ev.tls_leaf_sha256,
            "verbatim_excerpt": ev.verbatim_excerpt,
            "structured": structured,
        }
        return ev


async def _query_certspotter(
    client: httpx.AsyncClient,
    target_domain: str,
    *,
    is_subdomain: bool = False,
) -> SourceEvidence:
    """Query Certspotter CT API v1 (live fallback when crt.sh returns 502/timeout)."""
    url = f"{CERTSPOTTER_URL}?domain={target_domain}&include_subdomains=false&expand=dns_names&expand=issuer"
    resp, latency_ms, tls_sha, err = await fetch_with_capture(
        client, "GET", url, timeout=20.0, retries=1
    )
    if err or resp is None:
        return build_error_evidence(
            authority="certspotter_ct",
            url=url,
            error=err or "Certspotter request failed",
            latency_ms=latency_ms,
        )
    if resp.status_code != 200:
        return build_response_evidence(
            authority="certspotter_ct",
            url=url,
            response=resp,
            latency_ms=latency_ms,
            tls_leaf_sha256=tls_sha,
            finding="error",
            excerpt=f"Certspotter returned HTTP {resp.status_code} for {target_domain}",
            structured={"domain": target_domain, "http_status": resp.status_code},
        )
    try:
        rows = resp.json()
        if not isinstance(rows, list):
            rows = []
        cert_count = len(rows)
        if cert_count > 0:
            issuers = sorted(
                {
                    str((r.get("issuer") or {}).get("friendly_name", ""))[:80]
                    for r in rows[:20]
                    if isinstance(r, dict) and (r.get("issuer") or {}).get("friendly_name")
                }
            )
            dns_names = sorted(
                {
                    str(n).lower().rstrip(".")
                    for r in rows[:20]
                    if isinstance(r, dict)
                    for n in (r.get("dns_names") or [])
                }
            )
            # For subdomains, require EXACT FQDN presence in CT dns_names (wildcard *.parent.com
            # or parent.com does NOT corroborate an arbitrary nonexistent child subdomain!)
            exact_match = target_domain.lower().rstrip(".") in dns_names
            ct_finding = "corroborates" if (not is_subdomain or exact_match) else "neutral"
            structured = {
                "domain": target_domain,
                "is_subdomain": is_subdomain,
                "exact_fqdn_in_ct": exact_match,
                "certificate_count": cert_count,
                "sample_issuers": issuers[:5],
                "dns_names": dns_names[:10],
            }
            return build_response_evidence(
                authority="certspotter_ct",
                url=url,
                response=resp,
                latency_ms=latency_ms,
                tls_leaf_sha256=tls_sha,
                finding=ct_finding,  # type: ignore[arg-type]
                excerpt=f"Certspotter CT issuances={cert_count} for {target_domain} exact_match={exact_match} issuers={issuers[:3]}",
                structured=structured,
            )
        return build_response_evidence(
            authority="certspotter_ct",
            url=url,
            response=resp,
            latency_ms=latency_ms,
            tls_leaf_sha256=tls_sha,
            finding="neutral",
            excerpt=f"Certspotter returned 0 CT issuances for {target_domain}",
            structured={"domain": target_domain, "certificate_count": 0, "exact_fqdn_in_ct": False},
        )
    except Exception as exc:
        return build_response_evidence(
            authority="certspotter_ct",
            url=url,
            response=resp,
            latency_ms=latency_ms,
            tls_leaf_sha256=tls_sha,
            finding="error",
            excerpt=f"Certspotter JSON parse error: {exc}",
        )


async def check_ct_logs(client: httpx.AsyncClient, domain: str) -> ConnectorOutput:
    """Query crt.sh + Certspotter v1 CT fallback + Google CT Log List v3."""
    clean_domain = domain.strip().lower().rstrip(".")
    reg_domain = extract_registrable_domain(clean_domain)
    is_subdomain = clean_domain != reg_domain
    ct_target = clean_domain if is_subdomain else reg_domain
    query_url = f"{CRT_SH_URL}?q={ct_target}&output=json"

    crt_task = fetch_with_capture(
        client,
        "GET",
        CRT_SH_URL,
        params={"q": ct_target, "output": "json"},
        timeout=10.0,
        retries=0,
    )
    google_ct_task = _fetch_google_ct_log_list(client)
    (resp, latency_ms, tls_sha, err), google_ev = await asyncio.gather(crt_task, google_ct_task)

    evidence: list[SourceEvidence] = []
    crt_ok = False

    if err or resp is None:
        evidence.append(
            build_error_evidence(
                authority="crt_sh",
                url=query_url,
                error=err or "crt.sh request failed",
                latency_ms=latency_ms,
            )
        )
    elif resp.status_code != 200:
        evidence.append(
            build_response_evidence(
                authority="crt_sh",
                url=query_url,
                response=resp,
                latency_ms=latency_ms,
                tls_leaf_sha256=tls_sha,
                finding="error",
                excerpt=f"crt.sh returned HTTP {resp.status_code} for {ct_target}",
                structured={"domain": ct_target, "http_status": resp.status_code},
            )
        )
    else:
        try:
            rows = resp.json()
            if not isinstance(rows, list):
                rows = []
            crt_ok = True
            cert_count = len(rows)
            if cert_count > 0:
                not_befores = sorted(
                    str(r.get("not_before", "")) for r in rows if isinstance(r, dict) and r.get("not_before")
                )
                not_afters = sorted(
                    str(r.get("not_after", "")) for r in rows if isinstance(r, dict) and r.get("not_after")
                )
                issuers = sorted(
                    {str(r.get("issuer_name", ""))[:80] for r in rows[:25] if isinstance(r, dict) and r.get("issuer_name")}
                )
                exact_fqdn_seen = any(
                    clean_domain in {n.strip().lower().rstrip(".") for n in str(r.get("name_value", "")).splitlines()}
                    for r in rows[:50]
                    if isinstance(r, dict)
                )
                ct_finding = "corroborates" if (not is_subdomain or exact_fqdn_seen) else "neutral"
                structured = {
                    "domain": ct_target,
                    "is_subdomain": is_subdomain,
                    "exact_fqdn_in_ct": exact_fqdn_seen,
                    "certificate_count": cert_count,
                    "earliest_not_before": not_befores[0] if not_befores else None,
                    "latest_not_after": not_afters[-1] if not_afters else None,
                    "sample_issuers": issuers[:5],
                }
                excerpt = (
                    f"crt.sh CT entries={cert_count} for {ct_target} exact_match={exact_fqdn_seen} "
                    f"earliest={structured['earliest_not_before']} latest_expiry={structured['latest_not_after']}"
                )
                evidence.append(
                    build_response_evidence(
                        authority="crt_sh",
                        url=query_url,
                        response=resp,
                        latency_ms=latency_ms,
                        tls_leaf_sha256=tls_sha,
                        finding=ct_finding,  # type: ignore[arg-type]
                        excerpt=excerpt,
                        structured=structured,
                    )
                )
            else:
                evidence.append(
                    build_response_evidence(
                        authority="crt_sh",
                        url=query_url,
                        response=resp,
                        latency_ms=latency_ms,
                        tls_leaf_sha256=tls_sha,
                        finding="neutral",
                        excerpt=f"crt.sh returned 0 CT entries for {ct_target}",
                        structured={"domain": ct_target, "certificate_count": 0, "exact_fqdn_in_ct": False},
                    )
                )
        except Exception as exc:
            evidence.append(
                build_response_evidence(
                    authority="crt_sh",
                    url=query_url,
                    response=resp,
                    latency_ms=latency_ms,
                    tls_leaf_sha256=tls_sha,
                    finding="error",
                    excerpt=f"crt.sh JSON parse error: {exc}",
                )
            )

    if not crt_ok:
        certspotter_ev = await _query_certspotter(client, ct_target, is_subdomain=is_subdomain)
        evidence.append(certspotter_ev)

    evidence.append(google_ev)
    return evidence, []
