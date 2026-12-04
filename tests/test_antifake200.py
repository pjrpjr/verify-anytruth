"""Deterministic Anti-Fake-200 detector unit tests."""

from __future__ import annotations

from verify_anytruth.antifake200 import analyze_http_response, compare_spa_catchall


def test_detects_soft_404_and_error_json_and_parking() -> None:
    # 1. Soft-404 HTML title & body
    res1 = analyze_http_response(
        requested_url="https://example.org/missing",
        final_url="https://example.org/missing",
        status_code=200,
        headers={"content-type": "text/html"},
        body_bytes=b"<html><head><title>404 - Page Not Found</title></head><body><h1>Page Not Found</h1><p>The page you requested could not be found.</p></body></html>",
    )
    assert res1.is_fake_200 is True
    assert "FAKE_200_SOFT_404_TITLE" in res1.signals

    # 2. Empty HTTP 200
    res2 = analyze_http_response(
        requested_url="https://example.org/empty",
        final_url="https://example.org/empty",
        status_code=200,
        headers={"content-type": "text/html"},
        body_bytes=b"   \n\t  ",
    )
    assert res2.is_fake_200 is True
    assert "FAKE_200_EMPTY_BODY" in res2.signals

    # 3. GraphQL HTTP 200 error
    res3 = analyze_http_response(
        requested_url="https://api.example.org/graphql",
        final_url="https://api.example.org/graphql",
        status_code=200,
        headers={"content-type": "application/json"},
        body_bytes=b'{"data": null, "errors": [{"message": "Resource does not exist"}]}',
    )
    assert res3.is_fake_200 is True
    assert "FAKE_200_GRAPHQL_ERROR" in res3.signals

    # 4. JSON status=not_found 200
    res4 = analyze_http_response(
        requested_url="https://api.example.org/v1/item/99",
        final_url="https://api.example.org/v1/item/99",
        status_code=200,
        headers={"content-type": "application/json"},
        body_bytes=b'{"status": "not_found", "message": "Item does not exist"}',
    )
    assert res4.is_fake_200 is True
    assert "FAKE_200_JSON_STATUS_ERROR" in res4.signals

    # 5. Parked domain
    res5 = analyze_http_response(
        requested_url="https://parked.example.com/",
        final_url="https://parked.example.com/",
        status_code=200,
        headers={"content-type": "text/html"},
        body_bytes=b"<html><head><title>parked.example.com</title></head><body><h1>This domain is for sale!</h1><p>Buy this domain courtesy of SedoParking.</p></body></html>",
    )
    assert res5.is_fake_200 is True
    assert "FAKE_200_PARKED_DOMAIN" in res5.signals

    # 6. Meta-refresh to /404
    res6 = analyze_http_response(
        requested_url="https://example.org/old",
        final_url="https://example.org/old",
        status_code=200,
        headers={"content-type": "text/html"},
        body_bytes=b'<html><head><meta http-equiv="refresh" content="0;url=/404.html"></head><body>Redirecting...</body></html>',
    )
    assert res6.is_fake_200 is True
    assert "FAKE_200_META_REFRESH_ERROR" in res6.signals

    # 7. HTTPS -> HTTP downgrade
    res7 = analyze_http_response(
        requested_url="https://secure.example.org/",
        final_url="http://secure.example.org/",
        status_code=200,
        headers={"content-type": "text/html"},
        body_bytes=b"<html><head><title>Welcome</title></head><body>Hello world</body></html>",
    )
    assert res7.is_fake_200 is True
    assert "TLS_HTTP_DOWNGRADE" in res7.signals


def test_legitimate_html_and_json_pass_cleanly() -> None:
    ok_html = analyze_http_response(
        requested_url="https://example.com/",
        final_url="https://example.com/",
        status_code=200,
        headers={"content-type": "text/html; charset=utf-8"},
        body_bytes=b"<!doctype html><html><head><title>Example Domain</title></head><body><h1>Example Domain</h1><p>This domain is for use in illustrative examples in documents.</p></body></html>",
    )
    assert ok_html.is_fake_200 is False
    assert ok_html.signals == []

    ok_json = analyze_http_response(
        requested_url="https://api.example.com/status",
        final_url="https://api.example.com/status",
        status_code=200,
        headers={"content-type": "application/json"},
        body_bytes=b'{"status": "ok", "version": "1.2.3", "error": null}',
    )
    assert ok_json.is_fake_200 is False
    assert ok_json.signals == []


def test_spa_catchall_comparison() -> None:
    shell = '<!doctype html><html><head><title>MyApp</title></head><body><div id="root"></div><script src="/bundle.js"></script></body></html>'
    is_trap, reason = compare_spa_catchall(
        target_path="/nonexistent/pricing",
        target_body=shell,
        target_title="MyApp",
        probe_path="/__vat_nonexistent_abcd1234",
        probe_status=200,
        probe_body=shell,
        probe_title="MyApp",
    )
    assert is_trap is True
    assert "similarity" in reason
