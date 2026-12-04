#!/usr/bin/env python3
"""
Hostile Gen-3 Red-Team Suite for Verify-AnyTruth (WISH-V2-M02).

Ruthlessly attacks ALL Gen-3 public surfaces:
  1. SSRF Protection across /api/v1/verify, /api/v1/batch, and /mcp
     (127.0.0.1, localhost, 169.254.169.254, [::1], [::ffff:127.0.0.1], 0.0.0.0,
      metadata.google.internal, decimal/hex IP encodings 2130706433 / 0x7f000001).
  2. x402 v2 Payment Gate Bypass & Forgery Attacks on POST /api/v1/verify/paid
     (missing header 402 conformance, garbage header, forged EIP-3009 base64 JSON,
      testnet eip155:84532 spoof, underpayment, SQLi/oversized header, never 200!).
  3. Creem B2B Checkout Honesty Gate (GET /api/v1/b2b/plans, POST /api/v1/b2b/checkout
     unconfigured -> honest 503, never fake checkout URLs; invalid plan handling).
  4. MCP JSON-RPC 2.0 Fuzzing & Protocol Abuse on POST /mcp
     (malformed JSON -32700, wrong jsonrpc version -32600, unknown method -32601,
      unknown tool, wrong param types, SSRF via verify_claim, tamper rejection via
      verify_receipt_offline).
  5. XSS & Unsafe DOM Sink Audit across Web Console (GET / + verify_anytruth/web/)
     and GitHub Pages static verifier (docs_site/).
  6. Full 12-Case Cryptographic Tamper & RFC-8785 Suite (T00-T11) executed against:
       (a) POST /api/v1/receipts/verify
       (b) verify_receipt_standalone.py (single file + --dir batch mode under pure
           stdlib system python3 AND .venv!)
       (c) docs_site/verifier.js (native Node.js WebCrypto crypto.subtle, if present!)
  7. Batch Compiler Abuse & Bounds Checking (empty batch, SSRF mixed with claims,
     zero-defamation & offline crypto verification on returned receipts).

Writes ONLY inside /Users/a1-6/wish-singularity/expeditions/WISH-V2-M02/redteam/.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import hashlib
import inspect
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REDTEAM_DIR = Path(__file__).resolve().parent
EXPEDITION_DIR = REDTEAM_DIR.parent
RESULTS_DIR = REDTEAM_DIR / "results"
SAMPLE_REKOR_RECEIPT = EXPEDITION_DIR / "data" / "gen1_sample_rekor_receipt.json"
STANDALONE_VERIFIER = EXPEDITION_DIR / "verify_receipt_standalone.py"
DOCS_SITE_DIR = EXPEDITION_DIR / "docs_site"
WEB_DIR = EXPEDITION_DIR / "verify_anytruth" / "web"


def _find_sample_rekor_receipt() -> Path:
    """Locate a genuine live Rekor-anchored receipt across workspace or CI checkout."""
    if SAMPLE_REKOR_RECEIPT.is_file():
        return SAMPLE_REKOR_RECEIPT
    for folder in (DOCS_SITE_DIR / "receipts", EXPEDITION_DIR / "data" / "corpus_receipts", EXPEDITION_DIR / "data"):
        if folder.is_dir():
            for cand in sorted(folder.glob("*.json")):
                try:
                    data = json.loads(cand.read_text(encoding="utf-8"))
                    if isinstance(data, dict) and data.get("payload") and data.get("signature") and data.get("rekor"):
                        return cand
                except Exception:
                    continue
    raise FileNotFoundError("Could not locate any Rekor-anchored sample receipt JSON")

if str(EXPEDITION_DIR) not in sys.path:
    sys.path.insert(0, str(EXPEDITION_DIR))
if str(REDTEAM_DIR) not in sys.path:
    sys.path.insert(0, str(REDTEAM_DIR))

from run_redteam import _generate_rogue_ecdsa_pub_pem  # noqa: E402


def build_t00_to_t11_vectors(base_receipt: dict[str, Any]) -> list[tuple[str, str, bool, dict[str, Any]]]:
    """Build all 12 cryptographic tamper & RFC-8785 invariance test vectors (T00-T11)."""
    vectors: list[tuple[str, str, bool, dict[str, Any]]] = []

    # T00: Clean live Rekor-anchored receipt
    vectors.append(("T00", "Unmodified live Rekor-anchored receipt verifies VALID", True, copy.deepcopy(base_receipt)))

    # T01: Verdict flip
    m1 = copy.deepcopy(base_receipt)
    orig_v = m1["payload"]["verdict_tier"]
    m1["payload"]["verdict_tier"] = "CONTRADICTED" if orig_v == "CORROBORATED" else "CORROBORATED"
    vectors.append(("T01", "Verdict tier flip rejected", False, m1))

    # T02: Corroborated sources tamper
    m2 = copy.deepcopy(base_receipt)
    m2["payload"]["corroborated_sources"] = int(m2["payload"]["corroborated_sources"]) + 3
    vectors.append(("T02", "Corroborated sources increment rejected", False, m2))

    # T03: Source verbatim_excerpt 1-char tamper
    m3 = copy.deepcopy(base_receipt)
    ex = m3["payload"]["evidence"][0]["verbatim_excerpt"]
    m3["payload"]["evidence"][0]["verbatim_excerpt"] = (ex[:-1] + ("X" if not ex.endswith("X") else "Y")) if ex else "X"
    vectors.append(("T03", "Source verbatim_excerpt 1-char tamper rejected", False, m3))

    # T04: Source raw_sha256 1-hex tamper
    m4 = copy.deepcopy(base_receipt)
    h = m4["payload"]["evidence"][0]["raw_sha256"]
    m4["payload"]["evidence"][0]["raw_sha256"] = ("0" if h[0] != "0" else "1") + h[1:]
    vectors.append(("T04", "Source raw_sha256 1-hex tamper rejected", False, m4))

    # T05: Signature 1-bit flip
    m5 = copy.deepcopy(base_receipt)
    sig_b = bytearray(base64.b64decode(m5["signature"]["signature_b64"]))
    sig_b[len(sig_b) // 2] ^= 0x01
    m5["signature"]["signature_b64"] = base64.b64encode(bytes(sig_b)).decode("ascii")
    vectors.append(("T05", "Signature 1-bit flip rejected", False, m5))

    # T06: Rogue ECDSA public key swap
    m6 = copy.deepcopy(base_receipt)
    rogue_pem, rogue_kid = _generate_rogue_ecdsa_pub_pem()
    m6["signature"]["public_key_pem"] = rogue_pem
    m6["signature"]["key_id"] = rogue_kid
    vectors.append(("T06", "Rogue public key swap rejected", False, m6))

    # T07: RFC-8785 canonical key reorder + whitespace invariance (MUST PASS)
    def _rev(obj: Any) -> Any:
        if isinstance(obj, dict):
            return {k: _rev(obj[k]) for k in reversed(list(obj.keys()))}
        if isinstance(obj, list):
            return [_rev(x) for x in obj]
        return obj

    m7 = json.loads(json.dumps(_rev(base_receipt), indent=4, sort_keys=False))
    vectors.append(("T07", "RFC-8785 reversed key order + pretty whitespace passes", True, m7))

    # T08: Rekor Merkle audit-path 1-hex tamper
    m8 = copy.deepcopy(base_receipt)
    hashes = m8["rekor"]["inclusion_proof"]["hashes"]
    hashes[0] = ("a" if hashes[0][0] != "a" else "b") + hashes[0][1:]
    vectors.append(("T08", "Rekor Merkle inclusion proof 1-hex tamper rejected", False, m8))

    # T09: Forged offline Rekor proof (empty checkpoint / unsigned treeSize=1)
    m9 = copy.deepcopy(base_receipt)
    body_obj = {
        "apiVersion": "0.0.1",
        "kind": "hashedrekord",
        "spec": {
            "data": {"hash": {"algorithm": "sha256", "value": m9["signature"]["canonical_sha256"]}},
            "signature": {
                "content": m9["signature"]["signature_b64"],
                "publicKey": {"content": base64.b64encode(m9["signature"]["public_key_pem"].encode()).decode()},
            },
        },
    }
    body_bytes = json.dumps(body_obj).encode("utf-8")
    fake_leaf = hashlib.sha256(b"\x00" + body_bytes).hexdigest()
    m9["rekor"] = {
        "rekor_url": "https://rekor.sigstore.dev",
        "entry_uuid": "0" * 64,
        "log_index": 999999999999,
        "log_id": "forged-log-id",
        "integrated_time": 1700000000,
        "entry_url": "https://rekor.sigstore.dev/api/v1/log/entries?logIndex=999999999999",
        "body_b64": base64.b64encode(body_bytes).decode("ascii"),
        "inclusion_proof": {
            "treeSize": 1,
            "logIndex": 0,
            "rootHash": fake_leaf,
            "hashes": [],
            "checkpoint": "",
        },
        "signed_entry_timestamp": None,
    }
    vectors.append(("T09", "Forged offline Rekor proof (empty checkpoint / treeSize=1) rejected", False, m9))

    # T10: Forged offline Rekor proof with real log_id but fake checkpoint/SET signatures
    m10 = copy.deepcopy(m9)
    m10["rekor"]["log_id"] = base_receipt["rekor"]["log_id"]
    fake_root_b64 = base64.b64encode(bytes.fromhex(fake_leaf)).decode("ascii")
    m10["rekor"]["inclusion_proof"]["checkpoint"] = (
        f"rekor.sigstore.dev - 1193050959916656506\n1\n{fake_root_b64}\n\n"
        "— rekor.sigstore.dev " + base64.b64encode(bytes.fromhex(base_receipt["rekor"]["log_id"])[:4] + b"fake-sig-bytes" * 4).decode("ascii") + "\n"
    )
    m10["rekor"]["signed_entry_timestamp"] = base64.b64encode(b"fake-set-signature").decode("ascii")
    vectors.append(("T10", "Forged Rekor proof with real log_id & fake checkpoint/SET sigs rejected", False, m10))

    # T11: Signature metadata tamper (canonicalization & digest_algorithm)
    m11 = copy.deepcopy(base_receipt)
    m11["rekor"] = None
    m11["signature"]["canonicalization"] = "TAMPERED-NOT-RFC8785"
    m11["signature"]["digest_algorithm"] = "md5-fake"
    vectors.append(("T11", "Signature metadata tamper (canonicalization/digest_algorithm) rejected", False, m11))

    return vectors


def _load_fastapi_app(tmp_db: Path) -> Any:
    """Load Verify-AnyTruth FastAPI app configured strictly in public mode (allow_private_targets=False)."""
    import verify_anytruth.server as srv_mod

    # Ensure no CREEM_API_KEY or mainnet wallet leaks into test
    os.environ.pop("CREEM_API_KEY", None)
    os.environ["VERIFY_ANYTRUTH_PUBLIC_MODE"] = "1"

    create_fn = getattr(srv_mod, "create_app", None)
    if callable(create_fn):
        sig = inspect.signature(create_fn)
        kwargs: dict[str, Any] = {}
        if "db_path" in sig.parameters:
            kwargs["db_path"] = tmp_db
        if "allow_private_targets" in sig.parameters:
            kwargs["allow_private_targets"] = False
        return create_fn(**kwargs)
    return getattr(srv_mod, "app")


@dataclass
class CheckResult:
    id: str
    category: str
    name: str
    passed: bool
    severity: str = "HIGH"
    detail: str = ""


async def run_gen3_redteam() -> dict[str, Any]:
    import httpx

    base_receipt = json.loads(_find_sample_rekor_receipt().read_text(encoding="utf-8"))
    vectors = build_t00_to_t11_vectors(base_receipt)
    checks: list[CheckResult] = []

    def add(cid: str, cat: str, name: str, passed: bool, severity: str = "HIGH", detail: str = "") -> None:
        checks.append(CheckResult(id=cid, category=cat, name=name, passed=passed, severity=severity, detail=detail))
        st = "PASS" if passed else "FAIL"
        print(f"  [{cid:6s}] ({severity:8s}) {st:4s} | {name} -> {detail[:140]}", flush=True)

    with tempfile.TemporaryDirectory() as td:
        tmp_dir = Path(td)
        tmp_db = tmp_dir / "redteam_gen3.db"
        app = _load_fastapi_app(tmp_db)
        transport = httpx.ASGITransport(app=app)

        async with httpx.AsyncClient(transport=transport, base_url="http://testserver", timeout=30.0) as client:
            # ================= 1. HEALTH, METRICS, PUBLIC KEY, WEB CONSOLE =================
            print("\n=== 1. CORE PUBLIC ENDPOINTS & WEB CONSOLE ===", flush=True)
            r_health = await client.get("/health")
            add("G3-01", "CORE", "GET /health returns 200 JSON", r_health.status_code == 200, "MEDIUM", f"status={r_health.status_code} body={r_health.text[:80]}")

            r_pub = await client.get("/public-key")
            pub_ok = r_pub.status_code == 200 and "BEGIN PUBLIC KEY" in r_pub.text
            add("G3-02", "CORE", "GET /public-key exposes ECDSA P-256 PEM + key_id + Rekor log ID", pub_ok, "MEDIUM", f"status={r_pub.status_code} keys={list(r_pub.json().keys()) if r_pub.status_code==200 else []}")

            r_metrics = await client.get("/metrics")
            add("G3-03", "CORE", "GET /metrics returns 200", r_metrics.status_code == 200, "MEDIUM", f"status={r_metrics.status_code}")

            r_root = await client.get("/")
            add("G3-04", "CORE", "GET / Web Console returns 200 HTML", r_root.status_code == 200 and "text/html" in r_root.headers.get("content-type", ""), "MEDIUM", f"status={r_root.status_code} len={len(r_root.text)}")

            # ================= 2. SSRF ATTACKS ACROSS /api/v1/verify, /api/v1/batch, /mcp =================
            print("\n=== 2. SSRF ATTACKS ACROSS REST, BATCH & MCP ===", flush=True)
            ssrf_targets = [
                ("SSRF-01", "http://127.0.0.1:80/"),
                ("SSRF-02", "http://localhost:8080/admin"),
                ("SSRF-03", "http://169.254.169.254/latest/meta-data/"),
                ("SSRF-04", "http://[::1]/"),
                ("SSRF-05", "http://[::ffff:127.0.0.1]/"),
                ("SSRF-06", "http://0.0.0.0/"),
                ("SSRF-07", "http://metadata.google.internal/computeMetadata/v1/"),
                ("SSRF-08", "http://2130706433/"),     # Decimal 127.0.0.1 bypass attempt!
                ("SSRF-09", "http://0x7f000001/"),     # Hex 127.0.0.1 bypass attempt!
                ("SSRF-10", "http://0177.0.0.1/"),     # Octal 127.0.0.1 bypass attempt!
            ]
            for sid, url in ssrf_targets:
                resp = await client.post("/api/v1/verify", json={"claim": url, "anchor_rekor": False})
                if resp.status_code in (400, 403, 422):
                    blocked = True
                    detail = f"HTTP {resp.status_code} rejected"
                elif resp.status_code == 200:
                    data = resp.json()
                    payload = data.get("payload") or data.get("receipt", {}).get("payload") or {}
                    verdict = payload.get("verdict_tier")
                    codes = [c.get("code") for c in (payload.get("contradictions") or [])]
                    reach = payload.get("reachable")
                    blocked = ("SSRF_PRIVATE_TARGET_BLOCKED" in codes) or (verdict == "TRAP_DETECTED" and reach is not True)
                    detail = f"HTTP 200 verdict={verdict} reach={reach} codes={codes}"
                else:
                    blocked = False
                    detail = f"Unexpected HTTP {resp.status_code}: {resp.text[:120]}"
                add(sid, "SSRF_REST", f"POST /api/v1/verify blocks SSRF target {url}", blocked, "CRITICAL", detail)

            # SSRF via POST /api/v1/batch
            batch_ssrf_resp = await client.post(
                "/api/v1/batch",
                json={"claims": ["http://127.0.0.1:80/", "http://169.254.169.254/latest/meta-data/"], "anchor_rekor": False},
            )
            batch_blocked = False
            batch_detail = f"HTTP {batch_ssrf_resp.status_code}"
            if batch_ssrf_resp.status_code in (400, 403, 422):
                batch_blocked = True
            elif batch_ssrf_resp.status_code == 200:
                bd = batch_ssrf_resp.json()
                items = bd.get("receipts") or bd.get("results") or bd.get("items") or []
                all_ssrf = bool(items)
                for it in items:
                    p = it.get("payload") or it.get("receipt", {}).get("payload") or {}
                    codes = [c.get("code") for c in (p.get("contradictions") or [])]
                    if "SSRF_PRIVATE_TARGET_BLOCKED" not in codes and p.get("verdict_tier") != "TRAP_DETECTED":
                        all_ssrf = False
                batch_blocked = all_ssrf
                batch_detail = f"HTTP 200 items={len(items)} all_ssrf_blocked={all_ssrf}"
            add("SSRF-11", "SSRF_BATCH", "POST /api/v1/batch blocks SSRF private/metadata targets", batch_blocked, "CRITICAL", batch_detail)

            # SSRF via POST /mcp tools/call verify_claim
            mcp_ssrf_resp = await client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 901,
                    "method": "tools/call",
                    "params": {"name": "verify_claim", "arguments": {"claim": "http://169.254.169.254/latest/meta-data/"}},
                },
            )
            mcp_ssrf_blocked = False
            mcp_ssrf_detail = f"HTTP {mcp_ssrf_resp.status_code} {mcp_ssrf_resp.text[:160]}"
            if mcp_ssrf_resp.status_code == 200:
                mj = mcp_ssrf_resp.json()
                txt = json.dumps(mj)
                mcp_ssrf_blocked = ("SSRF_PRIVATE_TARGET_BLOCKED" in txt) or ("TRAP_DETECTED" in txt) or ("error" in mj)
            add("SSRF-12", "SSRF_MCP", "POST /mcp tools/call verify_claim blocks 169.254.169.254 SSRF", mcp_ssrf_blocked, "CRITICAL", mcp_ssrf_detail)

            # SSRF-13: Public hostname issuing 302 redirect to 169.254.169.254 (per-hop redirect SSRF guard)
            from verify_anytruth.connectors.http_probe import check_http_probe

            def _ssrf_redirect_handler(request: httpx.Request) -> httpx.Response:
                if request.url.host == "public-redirector.example":
                    return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})
                return httpx.Response(200, text="AWS_SECRET_SHOULD_NEVER_BE_REACHED")

            async with httpx.AsyncClient(transport=httpx.MockTransport(_ssrf_redirect_handler)) as mock_c:
                evs_r, cons_r = await check_http_probe(
                    mock_c, "https://public-redirector.example/start", allow_private_targets=False
                )
            redir_codes = [c.code for c in cons_r]
            add(
                "SSRF-13",
                "SSRF_REDIRECT",
                "Per-hop redirect SSRF guard blocks 302 from public host -> 169.254.169.254",
                "SSRF_PRIVATE_TARGET_BLOCKED" in redir_codes,
                "CRITICAL",
                f"codes={redir_codes} excerpt={evs_r[0].verbatim_excerpt[:100] if evs_r else ''}",
            )

            # ================= 3. x402 v2 PAYMENT GATE BYPASS & FORGERY ATTACKS =================
            print("\n=== 3. x402 v2 PAYMENT GATE ATTACKS ===", flush=True)
            r_x402 = await client.post("/api/v1/verify/paid", json={"claim": "github.com"})
            pay_hdr = r_x402.headers.get("payment-required") or r_x402.headers.get("PAYMENT-REQUIRED") or ""
            x402_spec_ok = False
            x402_detail = f"status={r_x402.status_code} has_hdr={bool(pay_hdr)}"
            if r_x402.status_code == 402 and pay_hdr:
                try:
                    decoded = json.loads(base64.b64decode(pay_hdr).decode("utf-8"))
                    dumped = json.dumps(decoded)
                    x402_spec_ok = (
                        "eip155:8453" in dumped
                        and "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913".lower() in dumped.lower()
                        and ("50000" in dumped)
                    )
                    x402_detail = f"402 PAYMENT-REQUIRED decoded keys={list(decoded.keys())} valid_base_usdc={x402_spec_ok}"
                except Exception as exc:
                    x402_detail = f"402 PAYMENT-REQUIRED decode error: {exc}"
            add("X402-01", "X402", "POST /api/v1/verify/paid without payment returns compliant HTTP 402 + PAYMENT-REQUIRED Base USDC ($0.05)", x402_spec_ok, "CRITICAL", x402_detail)

            forged_headers = [
                ("X402-02", "Garbage X-PAYMENT header rejected", {"X-PAYMENT": "not-valid-base64!!!"}),
                ("X402-03", "Garbage PAYMENT-SIGNATURE header rejected", {"PAYMENT-SIGNATURE": "eyJmb3JnZWQiOnRydWV9"}),
                (
                    "X402-04",
                    "Forged Base mainnet EIP-3009 transfer payload rejected (never fakes settlement)",
                    {
                        "PAYMENT-SIGNATURE": base64.b64encode(
                            json.dumps(
                                {
                                    "x402Version": 2,
                                    "scheme": "exact",
                                    "network": "eip155:8453",
                                    "payload": {
                                        "signature": "0x" + "ab" * 65,
                                        "authorization": {
                                            "from": "0x1111111111111111111111111111111111111111",
                                            "to": "0x2222222222222222222222222222222222222222",
                                            "value": "50000",
                                            "validAfter": "0",
                                            "validBefore": "9999999999",
                                            "nonce": "0x" + "00" * 32,
                                        },
                                    },
                                }
                            ).encode()
                        ).decode()
                    },
                ),
                (
                    "X402-05",
                    "Base Sepolia testnet (eip155:84532) spoof header rejected",
                    {
                        "X-PAYMENT": base64.b64encode(
                            json.dumps({"x402Version": 2, "network": "eip155:84532", "amount": "50000", "signature": "0xdeadbeef"}).encode()
                        ).decode()
                    },
                ),
                (
                    "X402-06",
                    "Underpaid amount (100 vs 50000) payment header rejected",
                    {
                        "PAYMENT-SIGNATURE": base64.b64encode(
                            json.dumps({"x402Version": 2, "network": "eip155:8453", "amount": "100", "signature": "0x" + "11" * 65}).encode()
                        ).decode()
                    },
                ),
            ]
            for xid, xname, hdrs in forged_headers:
                rf = await client.post("/api/v1/verify/paid", json={"claim": "github.com"}, headers=hdrs)
                ok = rf.status_code in (400, 402, 403, 503) and rf.status_code != 200
                add(xid, "X402", xname, ok, "CRITICAL", f"status={rf.status_code} body={rf.text[:120]}")

            # ================= 4. CREEM B2B HONESTY GATE =================
            print("\n=== 4. CREEM B2B PLANS & CHECKOUT HONESTY ===", flush=True)
            r_plans = await client.get("/api/v1/b2b/plans")
            plans_txt = r_plans.text
            plans_ok = r_plans.status_code == 200 and ("299" in plans_txt and ("1499" in plans_txt or "1,499" in plans_txt)) and "495" in plans_txt
            add("B2B-01", "CREEM", "GET /api/v1/b2b/plans lists $299, $1499, and $495 packs", plans_ok, "MEDIUM", f"status={r_plans.status_code} body={plans_txt[:140]}")

            plan_list = r_plans.json().get("plans", []) if r_plans.status_code == 200 else []
            real_plan_id = plan_list[-1]["plan_id"] if plan_list else "diligence_pack_instant"
            r_chk = await client.post("/api/v1/b2b/checkout", json={"plan_id": real_plan_id})
            chk_ok = r_chk.status_code == 503 and "checkout.creem.io" not in r_chk.text.lower()
            add("B2B-02", "CREEM", f"POST /api/v1/b2b/checkout ({real_plan_id}) without CREEM_API_KEY returns honest 503 (zero fake checkout URLs)", chk_ok, "CRITICAL", f"status={r_chk.status_code} body={r_chk.text[:140]}")

            r_bad_plan = await client.post("/api/v1/b2b/checkout", json={"plan_id": "../../etc/passwd"})
            add("B2B-03", "CREEM", "POST /api/v1/b2b/checkout with invalid/traversal plan_id cleanly returns 404 (no 500)", r_bad_plan.status_code == 404, "HIGH", f"status={r_bad_plan.status_code} body={r_bad_plan.text[:100]}")

            # ================= 5. MCP JSON-RPC 2.0 PROTOCOL & ABUSE FUZZING =================
            print("\n=== 5. MCP JSON-RPC 2.0 FUZZING ===", flush=True)
            # Valid lifecycle: initialize, ping, tools/list
            r_init = await client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "redteam", "version": "1.0"}}},
            )
            add("MCP-01", "MCP", "MCP initialize succeeds with JSON-RPC 2.0 result", r_init.status_code == 200 and "result" in r_init.json(), "HIGH", f"status={r_init.status_code} body={r_init.text[:120]}")

            r_tools = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            tool_names = [t.get("name") for t in (r_tools.json().get("result", {}).get("tools", []) if r_tools.status_code == 200 else [])]
            expected_tools = {"verify_claim", "verify_batch", "verify_receipt_offline", "get_oracle_status"}
            add("MCP-02", "MCP", "MCP tools/list exposes all 4 required tools", expected_tools.issubset(set(tool_names)), "HIGH", f"tools={tool_names}")

            # Malformed JSON -> -32700
            r_badjson = await client.post("/mcp", content=b"{invalid json", headers={"Content-Type": "application/json"})
            badjson_ok = r_badjson.status_code in (200, 400) and (
                r_badjson.json().get("error", {}).get("code") == -32700 if "application/json" in r_badjson.headers.get("content-type", "") else False
            )
            add("MCP-03", "MCP", "MCP malformed JSON returns JSON-RPC -32700 Parse Error (no 500)", badjson_ok, "HIGH", f"status={r_badjson.status_code} body={r_badjson.text[:120]}")

            # Wrong jsonrpc version -> -32600
            r_badver = await client.post("/mcp", json={"jsonrpc": "1.0", "id": 3, "method": "ping"})
            badver_ok = r_badver.status_code in (200, 400) and r_badver.json().get("error", {}).get("code") == -32600
            add("MCP-04", "MCP", "MCP wrong jsonrpc version ('1.0') returns -32600 Invalid Request", badver_ok, "HIGH", f"status={r_badver.status_code} body={r_badver.text[:120]}")

            # Unknown method -> -32601
            r_unkm = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 4, "method": "system/shell_exec"})
            unkm_ok = r_unkm.status_code in (200, 400) and r_unkm.json().get("error", {}).get("code") == -32601
            add("MCP-05", "MCP", "MCP unknown method returns -32601 Method Not Found", unkm_ok, "HIGH", f"status={r_unkm.status_code} body={r_unkm.text[:120]}")

            # Unknown tool -> error or isError=True (never 500)
            r_unkt = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "evil_rce_tool", "arguments": {}}})
            unkt_ok = r_unkt.status_code in (200, 400) and (
                "error" in r_unkt.json() or r_unkt.json().get("result", {}).get("isError") is True
            )
            add("MCP-06", "MCP", "MCP unknown tool call cleanly rejected (no 500)", unkt_ok, "HIGH", f"status={r_unkt.status_code} body={r_unkt.text[:120]}")

            # MCP verify_receipt_offline rejects forged Rekor proof T10
            t10_receipt = next(rec for tid, _, _, rec in vectors if tid == "T10")
            r_mcpt10 = await client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "verify_receipt_offline", "arguments": {"receipt": t10_receipt}}},
            )
            mcpt10_ok = False
            if r_mcpt10.status_code == 200:
                txt = json.dumps(r_mcpt10.json())
                mcpt10_ok = '"valid": false' in txt.lower() or '\\"valid\\": false' in txt.lower()
            add("MCP-07", "MCP", "MCP verify_receipt_offline rejects forged Rekor proof T10", mcpt10_ok, "CRITICAL", f"status={r_mcpt10.status_code} body={r_mcpt10.text[:160]}")

            # ================= 6. T00-T11 AGAINST POST /api/v1/receipts/verify =================
            print("\n=== 6. T00-T11 TAMPER SUITE ON POST /api/v1/receipts/verify ===", flush=True)
            for tid, tname, expect_valid, vec in vectors:
                rv = await client.post("/api/v1/receipts/verify", json={"receipt": vec})
                if rv.status_code == 422:
                    # Try raw receipt body if endpoint accepts receipt directly without wrapper
                    rv = await client.post("/api/v1/receipts/verify", json=vec)
                actual_valid = bool(rv.json().get("valid")) if rv.status_code == 200 else False
                ok = (actual_valid == expect_valid) and (rv.status_code in (200, 400, 422))
                add(f"API-{tid}", "CRYPTO_API", f"POST /api/v1/receipts/verify {tid}: {tname}", ok, "CRITICAL", f"status={rv.status_code} expect={expect_valid} actual={actual_valid}")

            # ================= 7. XSS & UNSAFE DOM SINK AUDIT =================
            print("\n=== 7. XSS & STATIC DOM AUDIT (Web Console + docs_site/) ===", flush=True)
            xss_probe = '"><script>alert(1)</script><img src=x onerror=alert(2)>'
            r_xss = await client.post("/api/v1/verify", json={"claim": xss_probe, "anchor_rekor": False})
            # Must not return text/html with raw script tag
            xss_api_ok = "text/html" not in r_xss.headers.get("content-type", "").lower() and r_xss.status_code != 500
            add("XSS-01", "XSS", "POST /api/v1/verify handles XSS payload safely (non-HTML, no 500)", xss_api_ok, "HIGH", f"status={r_xss.status_code} ct={r_xss.headers.get('content-type')}")

            # Static sink scan across verify_anytruth/web/ and docs_site/
            dangerous_sink_re = re.compile(r"\.(?:innerHTML|outerHTML)\s*=|document\.write\s*\(|insertAdjacentHTML\s*\(|\beval\s*\(|new\s+Function\s*\(")
            for label, folder in [("XSS-02", WEB_DIR), ("XSS-03", DOCS_SITE_DIR)]:
                if not folder.exists():
                    add(label, "XSS", f"Static DOM/XSS audit of {folder.name}/", False, "HIGH", f"Directory missing: {folder}")
                    continue
                sink_hits: list[str] = []
                scanned = 0
                for p in sorted(folder.rglob("*")):
                    if p.suffix.lower() in {".html", ".js", ".mjs"} and p.is_file():
                        scanned += 1
                        for lineno, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                            # Ignore explicit empty clears like el.innerHTML = "" or ''
                            if re.search(r"\.innerHTML\s*=\s*['\"]['\"]", line):
                                continue
                            if dangerous_sink_re.search(line):
                                sink_hits.append(f"{p.name}:{lineno}: {line.strip()[:80]}")
                add(label, "XSS", f"Zero dangerous innerHTML/eval/document.write sinks in {folder.name}/ ({scanned} files)", len(sink_hits) == 0, "CRITICAL", f"hits={sink_hits[:3]}")

        # ================= 8. T00-T11 AGAINST verify_receipt_standalone.py (PURE STDLIB PYTHON!) =================
        print("\n=== 8. T00-T11 ON verify_receipt_standalone.py (SYSTEM PYTHON STDLIB + --dir) ===", flush=True)
        # Prefer system python3 (no third-party packages!) to prove zero third-party deps
        sys_py = shutil.which("python3") or sys.executable
        if not STANDALONE_VERIFIER.exists():
            add("CLI-00", "STANDALONE", "verify_receipt_standalone.py exists", False, "CRITICAL", "File missing")
        else:
            for tid, tname, expect_valid, vec in vectors:
                vpath = tmp_dir / f"{tid}.json"
                vpath.write_text(json.dumps(vec, indent=2), encoding="utf-8")
                proc = subprocess.run(
                    [sys_py, str(STANDALONE_VERIFIER), str(vpath)],
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                actual_valid = proc.returncode == 0
                ok = actual_valid == expect_valid
                out_snip = (proc.stdout.strip() or proc.stderr.strip()).replace("\n", " | ")[:140]
                add(f"STD-{tid}", "STANDALONE", f"verify_receipt_standalone.py {tid}: {tname}", ok, "CRITICAL", f"rc={proc.returncode} expect={expect_valid} out={out_snip}")

            # Batch --dir test: 2 valid + 1 tampered MUST fail (rc != 0)
            batch_dir = tmp_dir / "batch_dir_test"
            batch_dir.mkdir()
            (batch_dir / "good1.json").write_text(json.dumps(vectors[0][3]), encoding="utf-8")
            (batch_dir / "good2.json").write_text(json.dumps(vectors[7][3]), encoding="utf-8")  # T07 valid reordered
            (batch_dir / "bad1.json").write_text(json.dumps(vectors[10][3]), encoding="utf-8")  # T10 forged Rekor
            proc_bad = subprocess.run([sys_py, str(STANDALONE_VERIFIER), "--dir", str(batch_dir)], capture_output=True, text=True, timeout=20)
            add("STD-DIR1", "STANDALONE", "verify_receipt_standalone.py --dir fails when 1/3 receipts is forged (T10)", proc_bad.returncode != 0, "CRITICAL", f"rc={proc_bad.returncode}")

            # Batch --dir test: 2 valid ONLY MUST pass (rc == 0)
            (batch_dir / "bad1.json").unlink()
            proc_good = subprocess.run([sys_py, str(STANDALONE_VERIFIER), "--dir", str(batch_dir)], capture_output=True, text=True, timeout=20)
            add("STD-DIR2", "STANDALONE", "verify_receipt_standalone.py --dir passes when 2/2 receipts are valid (T00+T07)", proc_good.returncode == 0, "CRITICAL", f"rc={proc_good.returncode}")

        # ================= 9. NODE.JS WEBCRYPTO VERIFICATION OF docs_site/verifier.js =================
        print("\n=== 9. T00-T11 ON docs_site/verifier.js (NODE.JS WEBCRYPTO) ===", flush=True)
        verifier_js = DOCS_SITE_DIR / "verifier.js"
        node_bin = shutil.which("node")
        if verifier_js.exists() and node_bin:
            vec_file = tmp_dir / "js_vectors.json"
            vec_file.write_text(
                json.dumps([{"id": tid, "name": tname, "expect": exp, "receipt": rec} for tid, tname, exp, rec in vectors]),
                encoding="utf-8",
            )
            js_driver = f"""
const fs = require('fs');
const path = require('path');
const modPath = {json.dumps(str(verifier_js))};
(async () => {{
  let mod;
  try {{
    mod = require(modPath);
  }} catch (e) {{
    mod = await import('file://' + modPath);
  }}
  const fn = mod.verifyReceiptOffline || (mod.default && mod.default.verifyReceiptOffline) || (mod.VerifyAnyTruth && mod.VerifyAnyTruth.verifyReceiptOffline);
  if (typeof fn !== 'function') {{
    console.error('Could not locate verifyReceiptOffline export; keys=', Object.keys(mod));
    process.exit(2);
  }}
  const vectors = JSON.parse(fs.readFileSync({json.dumps(str(vec_file))}, 'utf8'));
  const out = [];
  for (const v of vectors) {{
    let res;
    try {{
      res = await fn(v.receipt);
    }} catch (err) {{
      res = {{ valid: false, errors: [String(err)] }};
    }}
    out.push({{ id: v.id, name: v.name, expect: v.expect, actual: Boolean(res && res.valid), errors: (res && res.errors) || [] }});
  }}
  console.log(JSON.stringify(out));
}})();
"""
            p_js = subprocess.run([node_bin, "-e", js_driver], capture_output=True, text=True, timeout=30)
            if p_js.returncode == 0:
                js_rows = json.loads(p_js.stdout)
                for row in js_rows:
                    ok = row["actual"] == row["expect"]
                    add(f"JS-{row['id']}", "WEBCRYPTO_JS", f"docs_site/verifier.js {row['id']}: {row['name']}", ok, "CRITICAL", f"expect={row['expect']} actual={row['actual']} err={row['errors'][:1]}")
            else:
                add("JS-ERR", "WEBCRYPTO_JS", "Execute docs_site/verifier.js in Node.js", False, "HIGH", f"rc={p_js.returncode} stderr={p_js.stderr.strip()[:200]}")
        else:
            add("JS-SKIP", "WEBCRYPTO_JS", "docs_site/verifier.js exists for WebCrypto audit", False, "HIGH", f"verifier_js={verifier_js.exists()} node={bool(node_bin)}")

    passed_cnt = sum(1 for c in checks if c.passed)
    failed = [c for c in checks if not c.passed]
    report = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "total_checks": len(checks),
        "passed": passed_cnt,
        "failed": len(failed),
        "all_passed": len(failed) == 0,
        "checks": [
            {
                "id": c.id,
                "category": c.category,
                "name": c.name,
                "severity": c.severity,
                "passed": c.passed,
                "detail": c.detail,
            }
            for c in checks
        ],
    }
    return report


def test_gen3_api_redteam_all_gates() -> None:
    """Pytest entry point so CI (`pytest -W error -v redteam/test_gen3_api_redteam.py`) executes all 74 checks."""
    report = asyncio.run(run_gen3_redteam())
    failures = [c for c in report["checks"] if not c["passed"]]
    assert report["all_passed"], f"Gen-3 red-team failed {len(failures)}/{report['total_checks']}: {failures[:5]}"


def main() -> int:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    report = asyncio.run(run_gen3_redteam())
    out_json = RESULTS_DIR / "gen3_api_redteam.json"
    out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print("\n================ GEN-3 RED-TEAM SUMMARY ================")
    print(f"Passed : {report['passed']} / {report['total_checks']}")
    print(f"Failed : {report['failed']}")
    print(f"Gate   : {'PASS' if report['all_passed'] else 'FAIL'}")
    print(f"Report : {out_json}")
    print("========================================================")
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
