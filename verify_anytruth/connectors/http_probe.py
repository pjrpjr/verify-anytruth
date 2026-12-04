"""Live HTTP/HTTPS Probe Connector with Gen-2 Subpath SPA Canary, Mid-Chain Redirect & SSRF Guard."""

from __future__ import annotations

import posixpath
import time
import uuid
from urllib.parse import urljoin, urlparse

import httpx

from verify_anytruth.antifake200 import (
    analyze_http_response,
    compare_spa_catchall,
    extract_title,
)
from verify_anytruth.connectors.base import (
    ConnectorOutput,
    build_error_evidence,
    build_response_evidence,
    check_ssrf_host,
    extract_tls_leaf_sha256_from_response,
)
from verify_anytruth.schema import Contradiction

_MAX_REDIRECTS = 10


def _build_sibling_canary_path(path: str, token: str) -> str:
    """Build a sibling random nonexistent canary path under the target URL's directory prefix.

    Examples:
    - '/trap/a03-spa-shell-static/pricing' -> '/trap/a03-spa-shell-static/__vat_nonexistent_<token>'
    - '/app/' -> '/app/__vat_nonexistent_<token>'
    - '/' -> '/__vat_nonexistent_<token>'
    """
    if not path or path == "/":
        return f"/__vat_nonexistent_{token}"
    if path.endswith("/"):
        base = path.rstrip("/")
    else:
        parent = posixpath.dirname(path)
        base = "" if parent == "/" else parent
    return f"{base}/__vat_nonexistent_{token}"


async def _fetch_following_redirects_with_ssrf_check(
    client: httpx.AsyncClient,
    url: str,
    *,
    allow_private_targets: bool,
    timeout: float = 25.0,
) -> tuple[httpx.Response, list[str]]:
    """Fetch URL following up to _MAX_REDIRECTS hops while enforcing SSRF check on EVERY hop."""
    current_url = url
    redirect_chain: list[str] = [url]

    for hop in range(_MAX_REDIRECTS + 1):
        parsed = urlparse(current_url)
        host = (parsed.hostname or "").lower().rstrip(".")
        ssrf_err = check_ssrf_host(host, allow_private_targets=allow_private_targets)
        if ssrf_err is not None:
            raise PermissionError(f"SSRF_BLOCKED: {ssrf_err}")

        resp: httpx.Response | None = None
        last_exc: Exception | None = None
        for attempt in range(2):
            try:
                resp = await client.get(current_url, timeout=timeout, follow_redirects=False)
                last_exc = None
                break
            except (httpx.TimeoutException, httpx.ConnectError, httpx.RemoteProtocolError, httpx.ReadError) as exc:
                last_exc = exc
                if attempt == 0 and "ssl" not in str(exc).lower() and "certificate" not in str(exc).lower():
                    continue
                break
        if last_exc is not None:
            raise last_exc
        assert resp is not None

        if resp.status_code in {301, 302, 303, 307, 308} and "location" in resp.headers:
            if hop >= _MAX_REDIRECTS:
                raise httpx.TooManyRedirects(f"Exceeded {_MAX_REDIRECTS} redirects starting at {url}")
            next_url = urljoin(str(resp.url), resp.headers["location"])
            redirect_chain.append(next_url)
            current_url = next_url
            continue

        return resp, redirect_chain

    raise httpx.TooManyRedirects(f"Exceeded {_MAX_REDIRECTS} redirects starting at {url}")


async def check_http_probe(
    client: httpx.AsyncClient,
    url: str,
    *,
    run_spa_probe: bool = True,
    allow_private_targets: bool = True,
) -> ConnectorOutput:
    """Fetch live HTTP/HTTPS URL, inspect every redirect hop & TLS leaf cert, and run Gen-2 Anti-Fake-200."""
    contradictions: list[Contradiction] = []

    t0 = time.perf_counter()
    try:
        resp, redirect_chain = await _fetch_following_redirects_with_ssrf_check(
            client,
            url,
            allow_private_targets=allow_private_targets,
            timeout=25.0,
        )
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    except PermissionError as exc:
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        msg = str(exc)
        ev = build_error_evidence(
            authority="http_probe",
            url=url,
            error=msg,
            latency_ms=latency_ms,
            finding="contradicts",
            structured={"ssrf_blocked": True, "reachable": False},
        )
        contradictions.append(
            Contradiction(
                code="SSRF_PRIVATE_TARGET_BLOCKED",
                authority="http_probe",
                field="http.target",
                claimed=url,
                observed=msg[:240],
                detail=f"HTTP probe blocked target {url} under SSRF protection: {msg[:240]}",
                is_trap=True,
            )
        )
        return [ev], contradictions
    except httpx.TooManyRedirects as exc:
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        ev = build_error_evidence(
            authority="http_probe",
            url=url,
            error=f"TooManyRedirects: {exc}",
            latency_ms=latency_ms,
            finding="contradicts",
            structured={"redirect_loop": True},
        )
        contradictions.append(
            Contradiction(
                code="HTTP_REDIRECT_LOOP",
                authority="http_probe",
                field="http.redirects",
                claimed=f"resolvable HTTP resource at {url}",
                observed="excessive redirect loop",
                detail=f"HTTP probe encountered a redirect loop while fetching {url}.",
                is_trap=True,
            )
        )
        return [ev], contradictions
    except Exception as exc:
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        err_str = f"{type(exc).__name__}: {exc}"
        is_tls_err = "ssl" in err_str.lower() or "certificate" in err_str.lower()
        ev = build_error_evidence(
            authority="http_probe",
            url=url,
            error=err_str,
            latency_ms=latency_ms,
            finding="contradicts" if is_tls_err else "error",
            structured={"reachable": False, "tls_error": is_tls_err, "error": err_str},
        )
        if is_tls_err:
            contradictions.append(
                Contradiction(
                    code="HTTP_TLS_VERIFICATION_FAILED",
                    authority="http_probe",
                    field="http.tls",
                    claimed=f"valid HTTPS endpoint at {url}",
                    observed=err_str[:220],
                    detail=f"HTTPS probe failed TLS verification for {url}: {err_str[:220]}",
                    is_trap=True,
                )
            )
        return [ev], contradictions

    tls_sha = extract_tls_leaf_sha256_from_response(resp)
    headers_dict = {k.lower(): v for k, v in resp.headers.items()}
    body_bytes = resp.content

    analysis = analyze_http_response(
        requested_url=url,
        final_url=str(resp.url),
        status_code=resp.status_code,
        headers=headers_dict,
        body_bytes=body_bytes,
        redirect_chain=redirect_chain,
    )

    # Gen-2 Subpath-Aware SPA / catch-all soft-404 canary probe
    parsed_req = urlparse(url)
    has_subpath = parsed_req.path not in ("", "/")
    text_body = body_bytes.decode("utf-8", errors="replace")

    if (
        run_spa_probe
        and 200 <= resp.status_code < 300
        and analysis.content_kind == "html"
        and not analysis.is_fake_200
        and (has_subpath or analysis.is_spa_shell)
    ):
        final_parsed = urlparse(str(resp.url))
        canary_token = uuid.uuid4().hex[:16]
        sibling_path = _build_sibling_canary_path(final_parsed.path or "/", canary_token)
        probe_url = f"{final_parsed.scheme}://{final_parsed.netloc}{sibling_path}"
        try:
            probe_resp, _ = await _fetch_following_redirects_with_ssrf_check(
                client,
                probe_url,
                allow_private_targets=allow_private_targets,
                timeout=10.0,
            )
            probe_text = probe_resp.content.decode("utf-8", errors="replace")
            probe_title = extract_title(probe_text)
            is_catchall, catchall_reason = compare_spa_catchall(
                target_path=final_parsed.path or "/",
                target_body=text_body,
                target_title=analysis.title,
                probe_path=sibling_path,
                probe_status=probe_resp.status_code,
                probe_body=probe_text,
                probe_title=probe_title,
            )
            if is_catchall:
                analysis.is_fake_200 = True
                analysis.signals.append("FAKE_200_SPA_CATCHALL")
                analysis.reasons.append(catchall_reason)
        except Exception:
            pass

    structured = {
        "requested_url": url,
        "final_url": str(resp.url),
        "http_status": resp.status_code,
        "redirect_count": max(0, len(redirect_chain) - 1),
        "redirect_chain": redirect_chain[:10],
        "content_type": headers_dict.get("content-type"),
        "content_kind": analysis.content_kind,
        "body_bytes": len(body_bytes),
        "visible_text_len": analysis.visible_text_len,
        "title": analysis.title,
        "is_editorial": analysis.is_editorial,
        "is_fake_200": analysis.is_fake_200,
        "trap_signals": analysis.signals,
        "reachable": True,
    }

    if analysis.is_fake_200:
        for sig, reason in zip(analysis.signals, analysis.reasons, strict=False):
            contradictions.append(
                Contradiction(
                    code=sig,
                    authority="http_probe",
                    field="http.response",
                    claimed=f"valid non-trap resource at {url}",
                    observed=reason[:280],
                    detail=reason[:360],
                    is_trap=True,
                )
            )
        excerpt = f"HTTP {resp.status_code} FAKE-200 trap signals={analysis.signals} title={analysis.title!r}"
        ev = build_response_evidence(
            authority="http_probe",
            url=url,
            response=resp,
            latency_ms=latency_ms,
            tls_leaf_sha256=tls_sha,
            finding="contradicts",
            excerpt=excerpt,
            structured=structured,
        )
        return [ev], contradictions

    if resp.status_code in {401, 403, 405, 429}:
        # Access-control / WAF / rate-limit response proves the endpoint responded over live HTTP/TLS
        # without contradicting domain existence; record honestly as neutral (zero WAF bypass).
        structured["access_gated_or_ratelimited"] = True
        ev = build_response_evidence(
            authority="http_probe",
            url=url,
            response=resp,
            latency_ms=latency_ms,
            tls_leaf_sha256=tls_sha,
            finding="neutral",
            excerpt=f"HTTP {resp.status_code} access-control/rate-limit gate at {resp.url}",
            structured=structured,
        )
        return [ev], contradictions

    if resp.status_code >= 400:
        contradictions.append(
            Contradiction(
                code=f"HTTP_STATUS_{resp.status_code}",
                authority="http_probe",
                field="http.status",
                claimed=f"HTTP 2xx resource at {url}",
                observed=f"HTTP {resp.status_code}",
                detail=f"Live HTTP probe to {url} returned status code HTTP {resp.status_code}.",
                is_trap=False,
            )
        )
        ev = build_response_evidence(
            authority="http_probe",
            url=url,
            response=resp,
            latency_ms=latency_ms,
            tls_leaf_sha256=tls_sha,
            finding="contradicts",
            excerpt=f"HTTP {resp.status_code} final_url={resp.url}",
            structured=structured,
        )
        return [ev], contradictions

    excerpt = (
        f"HTTP {resp.status_code} ({analysis.content_kind}, {len(body_bytes)}B, "
        f"visible={analysis.visible_text_len}c) title={analysis.title!r}"
    )
    ev = build_response_evidence(
        authority="http_probe",
        url=url,
        response=resp,
        latency_ms=latency_ms,
        tls_leaf_sha256=tls_sha,
        finding="corroborates",
        excerpt=excerpt,
        structured=structured,
    )
    return [ev], contradictions
