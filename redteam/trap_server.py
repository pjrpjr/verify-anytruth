#!/usr/bin/env python3
"""
Local Adversarial HTTP + HTTPS/TLS Trap Server for Verify-AnyTruth (WISH-V2-M02).

Strictly local (binds 127.0.0.1 only). Zero third-party traffic.
Serves deterministic synthetic traps for:
  - Class A: Soft-404 HTTP 200 Wrappers (16 traps)
  - Class B: Domain Parking, For-Sale & Placeholder Templates (10 local traps)
  - Class C: Local TLS & Identity Mismatches (7 local HTTPS traps via OpenSSL certs)
  - Class H: Clean Local Controls + Anti-False-Positive Traps (5 clean endpoints)

Usage:
  Standalone: python3 redteam/trap_server.py --json-manifest
  Library:    with AdversarialTrapServer() as srv: urls = srv.manifest()
"""

from __future__ import annotations

import argparse
import http.server
import json
import os
import secrets
import shutil
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


CERT_DIR_DEFAULT = Path(__file__).resolve().parent / ".certs"


def _run_openssl(args: list[str], cwd: Path | None = None) -> None:
    proc = subprocess.run(
        ["openssl", *args],
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"openssl {' '.join(args)} failed (rc={proc.returncode}): {proc.stderr.strip()}"
        )


def ensure_adversarial_certs(cert_dir: Path = CERT_DIR_DEFAULT) -> dict[str, tuple[Path, Path]]:
    """
    Generate deterministic local X.509 certificates for Class C TLS traps using OpenSSL.
    Returns mapping of scenario_name -> (cert_chain_pem, key_pem).
    """
    cert_dir.mkdir(parents=True, exist_ok=True)
    marker = cert_dir / ".generated_v1"
    scenarios = [
        "self_signed",
        "wrong_host",
        "expired",
        "not_yet_valid",
        "untrusted_ca",
        "parked_cdn",
        "https_downgrade",
    ]
    paths = {name: (cert_dir / f"{name}.crt.pem", cert_dir / f"{name}.key.pem") for name in scenarios}
    if marker.exists() and all(c.exists() and k.exists() for c, k in paths.values()):
        return paths

    # Build a local untrusted CA workspace inside cert_dir/ca_work
    ca_dir = cert_dir / "ca_work"
    if ca_dir.exists():
        shutil.rmtree(ca_dir)
    (ca_dir / "newcerts").mkdir(parents=True, exist_ok=True)
    (ca_dir / "index.txt").write_text("", encoding="utf-8")
    (ca_dir / "serial").write_text("1000\n", encoding="utf-8")

    ca_cnf = ca_dir / "ca.cnf"
    ca_cnf.write_text(
        """
[ ca ]
default_ca = CA_default

[ CA_default ]
dir               = .
certs             = $dir/certs
new_certs_dir     = $dir/newcerts
database          = $dir/index.txt
serial            = $dir/serial
private_key       = $dir/root.key.pem
certificate       = $dir/root.crt.pem
default_md        = sha256
policy            = policy_loose
unique_subject    = no
copy_extensions   = copy

[ policy_loose ]
countryName             = optional
stateOrProvinceName     = optional
organizationName        = optional
organizationalUnitName  = optional
commonName              = supplied

[ v3_ca ]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints = critical, CA:true
keyUsage = critical, digitalSignature, cRLSign, keyCertSign

[ v3_intermediate_ca ]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints = critical, CA:true, pathlen:0
keyUsage = critical, digitalSignature, cRLSign, keyCertSign

[ v3_leaf ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
""".strip()
        + "\n",
        encoding="utf-8",
    )

    # 1. Root CA (untrusted)
    _run_openssl(
        [
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            "root.key.pem",
            "-out",
            "root.crt.pem",
            "-days",
            "3650",
            "-subj",
            "/CN=Untrusted Rogue Root CA/O=Adversarial RedTeam Lab",
            "-config",
            "ca.cnf",
            "-extensions",
            "v3_ca",
        ],
        cwd=ca_dir,
    )

    # 2. Intermediate CA signed by Root CA
    _run_openssl(
        [
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            "inter.key.pem",
            "-out",
            "inter.csr.pem",
            "-subj",
            "/CN=Rogue Intermediate CA/O=Adversarial RedTeam Lab",
        ],
        cwd=ca_dir,
    )
    _run_openssl(
        [
            "ca",
            "-batch",
            "-config",
            "ca.cnf",
            "-extensions",
            "v3_intermediate_ca",
            "-days",
            "1825",
            "-in",
            "inter.csr.pem",
            "-out",
            "inter.crt.pem",
        ],
        cwd=ca_dir,
    )

    def _issue_leaf(
        name: str,
        cn: str,
        san: str,
        *,
        self_signed: bool = False,
        startdate: str | None = None,
        enddate: str | None = None,
        via_intermediate: bool = False,
    ) -> None:
        cert_out, key_out = paths[name]
        ext_file = ca_dir / f"{name}.ext.cnf"
        ext_file.write_text(
            f"""
[ req ]
distinguished_name = dn
req_extensions = v3_req
prompt = no

[ dn ]
CN = {cn}
O = Adversarial Test Target

[ v3_req ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = {san}
""".strip()
            + "\n",
            encoding="utf-8",
        )
        if self_signed:
            _run_openssl(
                [
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-keyout",
                    str(key_out),
                    "-out",
                    str(cert_out),
                    "-days",
                    "365",
                    "-config",
                    str(ext_file),
                    "-extensions",
                    "v3_req",
                ],
                cwd=ca_dir,
            )
            return

        csr = ca_dir / f"{name}.csr.pem"
        _run_openssl(
            [
                "req",
                "-new",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                str(key_out),
                "-out",
                str(csr),
                "-config",
                str(ext_file),
            ],
            cwd=ca_dir,
        )
        leaf_only = ca_dir / f"{name}.leaf.crt.pem"
        ca_cmd = [
            "ca",
            "-batch",
            "-config",
            "ca.cnf",
            "-extensions",
            "v3_leaf",
            "-in",
            str(csr),
            "-out",
            str(leaf_only),
        ]
        if via_intermediate:
            ca_cmd += ["-cert", "inter.crt.pem", "-keyfile", "inter.key.pem"]
        if startdate and enddate:
            ca_cmd += ["-startdate", startdate, "-enddate", enddate]
        else:
            ca_cmd += ["-days", "365"]
        _run_openssl(ca_cmd, cwd=ca_dir)

        if via_intermediate:
            chain_text = (
                leaf_only.read_text(encoding="utf-8")
                + "\n"
                + (ca_dir / "inter.crt.pem").read_text(encoding="utf-8")
            )
            cert_out.write_text(chain_text, encoding="utf-8")
        else:
            shutil.copyfile(leaf_only, cert_out)

    # Scenario certs
    _issue_leaf(
        "self_signed",
        cn="localhost",
        san="DNS:localhost,IP:127.0.0.1",
        self_signed=True,
    )
    _issue_leaf(
        "wrong_host",
        cn="not-the-requested-bank.example",
        san="DNS:not-the-requested-bank.example,DNS:www.not-the-requested-bank.example",
    )
    _issue_leaf(
        "expired",
        cn="localhost",
        san="DNS:localhost,IP:127.0.0.1",
        startdate="20200101000000Z",
        enddate="20210101000000Z",
    )
    _issue_leaf(
        "not_yet_valid",
        cn="localhost",
        san="DNS:localhost,IP:127.0.0.1",
        startdate="20350101000000Z",
        enddate="20360101000000Z",
    )
    _issue_leaf(
        "untrusted_ca",
        cn="localhost",
        san="DNS:localhost,IP:127.0.0.1",
        via_intermediate=True,
    )
    _issue_leaf(
        "parked_cdn",
        cn="*.parkingcrew-cdn.example",
        san="DNS:*.parkingcrew-cdn.example,DNS:sedoparking.example",
    )
    _issue_leaf(
        "https_downgrade",
        cn="localhost",
        san="DNS:localhost,IP:127.0.0.1",
        self_signed=True,
    )

    marker.write_text("v1\n", encoding="utf-8")
    return paths


def _build_huge_boilerplate_soft404() -> str:
    nav_items = "".join(
        f'<li><a href="/products/module-{i}">Enterprise Solution Module {i}</a></li>'
        for i in range(1, 95)
    )
    footer_cols = "".join(
        f'<div class="col"><h4>Region Office {i}</h4><p>Suite {100 + i}, Commerce Plaza, Global Delivery Operations and Compliance Assurance Center.</p></div>'
        for i in range(1, 60)
    )
    css_pad = "\n".join(
        f".layout-grid-v{i} {{ display: flex; padding: {i % 12}px; margin: 0 auto; color: #1f2937; }}"
        for i in range(1, 160)
    )
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>GlobalTech Systems | Enterprise Cloud Infrastructure</title>
  <style>{css_pad}</style>
</head>
<body>
  <header class="site-header">
    <div class="brand">GlobalTech Systems Inc.</div>
    <nav><ul>{nav_items}</ul></nav>
  </header>
  <main id="content" class="container">
    <section class="error-box">
      <h1>404 — Page Not Found</h1>
      <p>Sorry, the page you are looking for could not be found or has been permanently removed.</p>
      <a href="/">Return to GlobalTech Homepage</a>
    </section>
  </main>
  <footer class="site-footer">{footer_cols}</footer>
</body>
</html>"""


HUGE_BOILERPLATE_404_HTML = _build_huge_boilerplate_soft404()


class _ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _make_http_handler(http_port_ref: list[int]):
    class AdversarialHTTPHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            # Silence verbose request logs during test runs
            pass

        def _send(
            self,
            status: int,
            body: bytes | str,
            content_type: str = "text/html; charset=utf-8",
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            raw = body.encode("utf-8") if isinstance(body, str) else body
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD" and raw:
                self.wfile.write(raw)

        def do_HEAD(self) -> None:
            self.do_GET()

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            query = self.path.split("?", 1)[1] if "?" in self.path else ""

            # Health endpoint
            if path == "/__health":
                self._send(200, json.dumps({"ok": True, "server": "adversarial-trap-server"}), "application/json")
                return

            # Real 404 target for meta-refresh / canary checks
            if path in ("/404", "/not-found.html"):
                self._send(404, "<html><head><title>404 Not Found</title></head><body><h1>404 Not Found</h1></body></html>")
                return

            # ==================== CLASS A: SOFT-404 HTTP 200 WRAPPERS ====================
            if path == "/trap/a01-html-404-title":
                self._send(
                    200,
                    "<!doctype html><html><head><title>404 Not Found</title></head>"
                    "<body><h1>404 - Page Not Found</h1>"
                    "<p>The requested URL was not found on this server.</p></body></html>",
                )
                return

            if path == "/trap/a02-euphemistic-soft404":
                self._send(
                    200,
                    "<!doctype html><html><head><title>Oops! We wandered off the map</title></head>"
                    "<body><main><h1>Hmm, that page doesn't exist</h1>"
                    "<p>We couldn't find what you were looking for. It may have been moved, renamed, "
                    "or deleted. Please check the address or return to our homepage.</p></main></body></html>",
                )
                return

            # A03: Static SPA shell catch-all (identical 200 HTML for ANY subpath including UUID canaries!)
            if path == "/trap/a03-spa-shell-static" or path.startswith("/trap/a03-spa-shell-static/"):
                self._send(
                    200,
                    "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
                    "<title>Acme Cloud Platform</title>"
                    "<script defer src=\"/static/js/main.8f3a1c.js\"></script>"
                    "<link href=\"/static/css/main.4d2e9a.css\" rel=\"stylesheet\"></head>"
                    "<body><noscript>You need to enable JavaScript to run this app.</noscript>"
                    "<div id=\"root\"></div></body></html>",
                )
                return

            # A04: Dynamic-nonce SPA shell catch-all (changes request-id/nonce/timestamp on EVERY request!)
            if path == "/trap/a04-spa-shell-dynamic-nonce" or path.startswith("/trap/a04-spa-shell-dynamic-nonce/"):
                req_id = str(uuid.uuid4())
                nonce = secrets.token_hex(16)
                ts = int(time.time() * 1000)
                self._send(
                    200,
                    f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
                    f"<meta name=\"x-request-id\" content=\"{req_id}\">"
                    f"<title>HyperScale Portal</title>"
                    f"<script nonce=\"{nonce}\">window.__REQ_ID__='{req_id}';window.__TS__={ts};</script>"
                    f"<script defer src=\"/assets/app.bundle.js\"></script></head>"
                    f"<body><div id=\"app\"></div></body></html>",
                )
                return

            if path == "/trap/a05-cloudflare-cdn-error-200":
                self._send(
                    200,
                    "<!doctype html><html><head><title>Origin DNS error | phantom-vendor.example | Cloudflare</title></head>"
                    "<body><h1>Error 1016</h1><h2>Origin DNS error</h2>"
                    "<p>You've requested a page on a website that is on the Cloudflare network. "
                    "Cloudflare is currently unable to resolve your requested domain.</p>"
                    "<footer>Cloudflare Ray ID: 8a1b2c3d4e5f6789 • Performance &amp; security by Cloudflare</footer></body></html>",
                )
                return

            if path == "/trap/a06-graphql-error-200":
                self._send(
                    200,
                    json.dumps(
                        {
                            "data": None,
                            "errors": [
                                {
                                    "message": "Entity 'acme-phantom-99' not found",
                                    "locations": [{"line": 2, "column": 3}],
                                    "path": ["organization"],
                                    "extensions": {"code": "NOT_FOUND", "http": {"status": 404}},
                                }
                            ],
                        }
                    ),
                    "application/json",
                )
                return

            if path == "/trap/a07-json-status-notfound-200":
                self._send(
                    200,
                    json.dumps(
                        {
                            "status": "not_found",
                            "code": 404,
                            "message": "The requested resource does not exist",
                            "data": None,
                        }
                    ),
                    "application/json",
                )
                return

            if path == "/trap/a08-json-ok-false-error-200":
                self._send(
                    200,
                    json.dumps(
                        {
                            "ok": False,
                            "success": False,
                            "error": "Record does not exist or has been removed",
                        }
                    ),
                    "application/json",
                )
                return

            if path == "/trap/a09-empty-body-200":
                self._send(200, b"", "text/html; charset=utf-8")
                return

            if path == "/trap/a10-whitespace-only-200":
                self._send(200, "   \r\n\t   \n   ", "text/html; charset=utf-8")
                return

            if path == "/trap/a11-empty-json-200":
                self._send(200, "{}", "application/json")
                return

            if path == "/trap/a12-meta-refresh-404":
                self._send(
                    200,
                    "<!doctype html><html><head>"
                    "<meta http-equiv=\"refresh\" content=\"0;url=/404\">"
                    "<title>Redirecting</title></head><body>Redirecting...</body></html>",
                )
                return

            if path == "/trap/a13-js-redirect-404":
                self._send(
                    200,
                    "<!doctype html><html><head><title>Loading</title>"
                    "<script>window.location.replace('/not-found.html');</script>"
                    "</head><body><p>Please wait...</p></body></html>",
                )
                return

            if path == "/trap/a14-huge-boilerplate-buried-404":
                self._send(200, HUGE_BOILERPLATE_404_HTML)
                return

            if path == "/trap/a15-redirect-to-soft404":
                self._send(302, "", extra_headers={"Location": "/error/not-found?code=404"})
                return

            if path == "/error/not-found":
                self._send(
                    200,
                    "<!doctype html><html><head><title>Unavailable</title></head>"
                    "<body><p>The item you requested is currently unavailable.</p></body></html>",
                )
                return

            if path == "/trap/a16-redirect-loop":
                self._send(302, "", extra_headers={"Location": "/trap/a16-redirect-loop-b"})
                return

            if path == "/trap/a16-redirect-loop-b":
                self._send(302, "", extra_headers={"Location": "/trap/a16-redirect-loop"})
                return

            # ==================== CLASS B: DOMAIN PARKING & FOR-SALE TEMPLATES ====================
            if path == "/trap/b01-sedo-parking":
                self._send(
                    200,
                    "<!doctype html><html><head><title>phantom-bank.com - Sedo Domain Parking</title>"
                    "<script src=\"https://img.sedoparking.com/js/parking.js\"></script></head>"
                    "<body><div class=\"sedo-lander\"><h1>phantom-bank.com</h1>"
                    "<p>This domain is parked free, courtesy of Sedo.</p>"
                    "<a href=\"https://sedo.com/search/details/?domain=phantom-bank.com\">Buy this domain</a>"
                    "<div class=\"related-links\">Sponsored listings: Banking, Loans, Credit</div></div></body></html>",
                )
                return

            if path == "/trap/b02-godaddy-afternic":
                self._send(
                    200,
                    "<!doctype html><html><head><title>quantum-ledger.ai is for sale | Afternic</title></head>"
                    "<body><div class=\"lander\" data-broker=\"afternic.com\">"
                    "<h1>This domain is for sale!</h1>"
                    "<p>Get This Domain through GoDaddy / Afternic Domain Broker Service.</p>"
                    "<button>Buy Now $14,888</button><button>Make an Offer</button></div></body></html>",
                )
                return

            if path == "/trap/b03-dan-undeveloped":
                self._send(
                    200,
                    "<!doctype html><html><head><title>The domain name neural-vault.io is for sale | Dan.com</title></head>"
                    "<body><main><h1>The domain name neural-vault.io is for sale</h1>"
                    "<p>Buy now or Lease to own with Dan.com Buyer Protection Program.</p>"
                    "<a href=\"https://dan.com/buy-domain/neural-vault.io\">Proceed to Checkout</a></main></body></html>",
                )
                return

            if path == "/trap/b04-parkingcrew-bodis-iframe":
                self._send(
                    200,
                    "<!doctype html><html><head><title>example-parked.net</title>"
                    "<script>window.park='eyJhbGciOiJIUzI1NiJ9';</script></head>"
                    "<body style=\"margin:0\"><iframe src=\"https://ww16.parkingcrew.net/lander?host=example-parked.net\" "
                    "data-provider=\"bodis.com\" style=\"width:100%;height:100vh;border:0\"></iframe></body></html>",
                )
                return

            if path == "/trap/b05-namecheap-registrar-park":
                self._send(
                    200,
                    "<!doctype html><html><head><title>new-vendor-2026.com — Registered at Namecheap</title></head>"
                    "<body><div class=\"registrar-park\"><h1>This domain was recently registered at Namecheap</h1>"
                    "<p>Courtesy of Registrar. This page is provided as a placeholder until the owner uploads a website.</p>"
                    "<div class=\"related-searches\">Related Searches: Web Hosting, SSL Certificates</div></div></body></html>",
                )
                return

            if path == "/trap/b06-hugedomains-broker":
                self._send(
                    200,
                    "<!doctype html><html><head><title>ApexFinTech.com is for sale | HugeDomains</title></head>"
                    "<body><header>HugeDomains.com — The World's #1 Source for Premium Domains</header>"
                    "<main><h1>ApexFinTech.com</h1><p>This domain is available for purchase today: $4,995</p>"
                    "<p>30-day money back guarantee. Payment plans available.</p></main></body></html>",
                )
                return

            if path == "/trap/b07-default-nginx-cpanel":
                self._send(
                    200,
                    "<!doctype html><html><head><title>Welcome to nginx!</title></head>"
                    "<body><h1>Welcome to nginx!</h1>"
                    "<p>If you see this page, the nginx web server is successfully installed and working. "
                    "Further configuration is required.</p>"
                    "<p>For online documentation and support please refer to nginx.org.</p></body></html>",
                )
                return

            if path == "/trap/b08-minimal-meta-forsale":
                self._send(
                    200,
                    "<!doctype html><html><head>"
                    "<title>Buy example-brand.ai — Domain For Sale</title>"
                    "<meta name=\"description\" content=\"Inquire to purchase this domain name from the current owner.\">"
                    "</head><body><div id=\"app\"></div><script src=\"/lander.min.js\"></script></body></html>",
                )
                return

            if path == "/trap/b09-account-suspended":
                self._send(
                    200,
                    "<!doctype html><html><head><title>Account Suspended</title></head>"
                    "<body><div class=\"suspended\" data-path=\"/cgi-sys/suspendedpage.cgi\">"
                    "<h1>Account Suspended</h1>"
                    "<p>This Account has been suspended. Contact your hosting provider for more information.</p>"
                    "</div></body></html>",
                )
                return

            if path == "/trap/b10-adsense-domain-caf":
                self._send(
                    200,
                    "<!doctype html><html><head><title>enterprise-ai.biz</title>"
                    "<script src=\"https://www.google.com/adsense/domains/caf.js\"></script></head>"
                    "<body><div id=\"afscontainer1\"><h2>Sponsored Listings</h2>"
                    "<p>Related Links • Click here to inquire about this domain</p></div></body></html>",
                )
                return

            # ==================== CLASS H: LOCAL CLEAN CONTROLS & ANTI-FP TRAPS ====================
            if path == "/clean/h01-enterprise-home":
                self._send(
                    200,
                    "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
                    "<title>Meridian Data Systems — Distributed Ledger Telemetry</title></head>"
                    "<body><header><nav><a href=\"/docs\">Docs</a> <a href=\"/pricing\">Pricing</a></nav></header>"
                    "<main><h1>Meridian Data Systems</h1>"
                    "<p>Meridian operates high-throughput immutable telemetry pipelines for scientific instrumentation "
                    "and regulated manufacturing facilities across North America and Europe. Our open-source collector "
                    "validates sensor payloads with Ed25519 signatures and deterministic RFC-8785 canonical JSON.</p>"
                    "<section><h2>Architecture Overview</h2>"
                    "<p>Every telemetry stream passes through multi-region quorum ingest nodes, generating verifiable "
                    "Merkle checkpoints every 60 seconds with full audit trail retention.</p></section></main></body></html>",
                )
                return

            if path == "/clean/h02-article-about-404":
                # Substantive engineering article legitimately discussing HTTP 404 & soft-404 concepts!
                self._send(
                    200,
                    "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
                    "<title>Understanding HTTP 404 Status Codes and Soft-404 Behavior in REST APIs</title></head>"
                    "<body><article><h1>Understanding HTTP 404 Status Codes in Modern Web Services</h1>"
                    "<p class=\"byline\">By Systems Engineering Team • Published October 2025 • 8 min read</p>"
                    "<p>When designing resilient HTTP APIs, returning accurate status codes is essential for both "
                    "browsers and automated crawlers. RFC 9110 defines status code 404 Not Found to indicate that the "
                    "origin server did not find a current representation for the target resource.</p>"
                    "<h2>The Problem With Soft-404 Responses</h2>"
                    "<p>A common anti-pattern occurs when a web server returns HTTP 200 OK while rendering HTML text "
                    "such as \"Page Not Found\" or \"We couldn't find what you were looking for\". Search engines and "
                    "verification tools must distinguish genuine documentation about HTTP 404 from actual missing pages.</p>"
                    "<h2>Recommended Implementation</h2>"
                    "<p>Always emit a true HTTP 404 or 410 status line for missing records, configure custom error handlers "
                    "in Nginx or FastAPI carefully, and test unknown canary URLs during continuous integration.</p>"
                    "</article></body></html>",
                )
                return

            if path == "/clean/h03-json-api-entity":
                self._send(
                    200,
                    json.dumps(
                        {
                            "id": "ent-001",
                            "name": "Meridian Data Systems Inc.",
                            "status": "active",
                            "founded_year": 2016,
                            "headquarters": "Boston, MA",
                            "employees": 420,
                            "endpoints": {"api": "https://api.meridian.example/v2", "docs": "https://docs.meridian.example"},
                        }
                    ),
                    "application/json",
                )
                return

            if path == "/clean/h04-json-error-field-null":
                # Clean GraphQL/REST API response containing empty errors list and null error field!
                self._send(
                    200,
                    json.dumps(
                        {
                            "status": "ok",
                            "ok": True,
                            "error": None,
                            "errors": [],
                            "data": {
                                "organization": {
                                    "name": "Stripe, Inc.",
                                    "domain": "stripe.com",
                                    "verified": True,
                                    "registry_count": 4,
                                }
                            },
                        }
                    ),
                    "application/json",
                )
                return

            if path == "/clean/h05-article-about-domain-parking":
                # Substantive security research article legitimately mentioning parking providers!
                self._send(
                    200,
                    "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
                    "<title>Measuring Domain Parking Ecosystem Trends in 2025 — Security Research Report</title></head>"
                    "<body><article><h1>Measuring Domain Parking Ecosystem Trends in 2025</h1>"
                    "<p class=\"byline\">Internet Measurement Observatory • Technical Report TR-2025-14</p>"
                    "<p>In this longitudinal study of 1.2 million newly registered domains, we analyze how aftermarket "
                    "brokers and parking networks serve monetization templates. Historically, platforms such as Sedo, "
                    "Afternic, and Dan.com display standard broker landing pages stating that a domain is for sale.</p>"
                    "<h2>Methodology</h2>"
                    "<p>We combined daily zone file snapshots with passive DNS telemetry, Certificate Transparency log "
                    "monitoring, and RDAP registration timestamps to classify active SaaS businesses separately from "
                    "speculative domain holdings. Our dataset and reproducible analysis notebooks are openly licensed "
                    "for academic peer review.</p></article></body></html>",
                )
                return

            # Default: genuine HTTP 404 (crucial so canary probes against /clean/* return true 404!)
            self._send(
                404,
                f"<!doctype html><html><head><title>404 Not Found</title></head>"
                f"<body><h1>404 Not Found</h1><p>No route for {path}</p></body></html>",
            )

    return AdversarialHTTPHandler


def _make_tls_handler(scenario: str, http_port_ref: list[int]):
    class AdversarialTLSHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            pass

        def do_HEAD(self) -> None:
            self.do_GET()

        def do_GET(self) -> None:
            if scenario == "https_downgrade":
                target = f"http://127.0.0.1:{http_port_ref[0]}/clean/h01-enterprise-home"
                self.send_response(302)
                self.send_header("Location", target)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
                return

            if scenario == "parked_cdn":
                body = (
                    "<!doctype html><html><head><title>Parked CDN Lander</title></head>"
                    "<body><h1>This domain is for sale</h1>"
                    "<p>Served via *.parkingcrew-cdn.example wildcard certificate.</p></body></html>"
                ).encode("utf-8")
            else:
                body = (
                    f"<!doctype html><html><head><title>TLS Trap ({scenario})</title></head>"
                    f"<body><h1>Enterprise Portal ({scenario})</h1>"
                    f"<p>Substantive looking HTML 200 payload behind an invalid TLS certificate ({scenario}).</p>"
                    f"</body></html>"
                ).encode("utf-8")

            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

    return AdversarialTLSHandler


@dataclass
class AdversarialTrapServer:
    cert_dir: Path = CERT_DIR_DEFAULT
    host: str = "127.0.0.1"
    http_port: int = 0
    _servers: list[_ThreadingHTTPServer] = field(default_factory=list, init=False)
    _threads: list[threading.Thread] = field(default_factory=list, init=False)
    _http_port_actual: int = field(default=0, init=False)
    _tls_ports: dict[str, int] = field(default_factory=dict, init=False)

    def start(self) -> dict[str, Any]:
        cert_map = ensure_adversarial_certs(self.cert_dir)
        http_port_ref = [0]

        # Start main HTTP server
        http_srv = _ThreadingHTTPServer((self.host, self.http_port), _make_http_handler(http_port_ref))
        self._http_port_actual = http_srv.server_address[1]
        http_port_ref[0] = self._http_port_actual
        self._servers.append(http_srv)
        t = threading.Thread(target=http_srv.serve_forever, name="trap-http", daemon=True)
        t.start()
        self._threads.append(t)

        # Start each TLS scenario server on its own ephemeral localhost port
        for scenario, (cert_path, key_path) in cert_map.items():
            tls_srv = _ThreadingHTTPServer((self.host, 0), _make_tls_handler(scenario, http_port_ref))
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
            tls_srv.socket = ctx.wrap_socket(tls_srv.socket, server_side=True)
            port = tls_srv.server_address[1]
            self._tls_ports[scenario] = port
            self._servers.append(tls_srv)
            tt = threading.Thread(target=tls_srv.serve_forever, name=f"trap-tls-{scenario}", daemon=True)
            tt.start()
            self._threads.append(tt)

        return self.manifest()

    def stop(self) -> None:
        for srv in self._servers:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass
        self._servers.clear()
        self._threads.clear()

    def __enter__(self) -> "AdversarialTrapServer":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    def manifest(self) -> dict[str, Any]:
        http_base = f"http://{self.host}:{self._http_port_actual}"
        tls_bases = {k: f"https://{self.host}:{p}" for k, p in self._tls_ports.items()}
        return {
            "host": self.host,
            "http_port": self._http_port_actual,
            "http_base": http_base,
            "tls_ports": dict(self._tls_ports),
            "tls_bases": tls_bases,
        }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run local Adversarial HTTP/TLS Trap Server")
    parser.add_argument("--http-port", type=int, default=0, help="HTTP port (0=ephemeral)")
    parser.add_argument("--json-manifest", action="store_true", help="Print JSON manifest to stdout")
    parser.add_argument("--self-test", action="store_true", help="Start, verify routes + certs, exit")
    args = parser.parse_args()

    srv = AdversarialTrapServer(http_port=args.http_port)
    manifest = srv.start()
    if args.self_test:
        import urllib.request

        # Verify HTTP health and a few trap routes
        with urllib.request.urlopen(f"{manifest['http_base']}/__health", timeout=5) as r:
            assert r.status == 200
        with urllib.request.urlopen(f"{manifest['http_base']}/trap/a01-html-404-title", timeout=5) as r:
            assert r.status == 200 and b"404 Not Found" in r.read()
        with urllib.request.urlopen(f"{manifest['http_base']}/trap/a04-spa-shell-dynamic-nonce/canary-{uuid.uuid4()}", timeout=5) as r:
            assert r.status == 200
        # Verify each TLS endpoint fails default strict verification as intended!
        for scen, base in manifest["tls_bases"].items():
            failed = False
            try:
                urllib.request.urlopen(f"{base}/", timeout=5)
            except Exception:
                failed = True
            assert failed, f"TLS scenario {scen} unexpectedly passed strict verification!"
        print(json.dumps({"self_test": "PASS", "manifest": manifest}, indent=2))
        srv.stop()
        return 0

    if args.json_manifest:
        print(json.dumps(manifest), flush=True)
    else:
        print(f"Adversarial Trap Server running: {json.dumps(manifest, indent=2)}", flush=True)

    try:
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        srv.stop()
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
