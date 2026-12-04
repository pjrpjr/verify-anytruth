"""Gen-3 Server, Web Console, x402 v2, Creem B2B, MCP (HTTP + stdio), Batch & Standalone Verifier Tests."""

from __future__ import annotations

import base64
import copy
import json
import subprocess
import sys
from pathlib import Path

import httpx
import pytest

from verify_anytruth.batch import extract_claims_from_dossier, load_batch_items
from verify_anytruth.server import (
    X402_NETWORK_BASE_MAINNET,
    X402_PRICE_ATOMIC_USDC,
    X402_USDC_BASE_MAINNET,
    create_app,
)

EXPEDITION_DIR = Path(__file__).resolve().parent.parent
SAMPLE_REKOR_RECEIPT = EXPEDITION_DIR / "data" / "gen1_sample_rekor_receipt.json"
STANDALONE_VERIFIER = EXPEDITION_DIR / "verify_receipt_standalone.py"
CORPUS_MANIFEST = EXPEDITION_DIR / "audit" / "GEN4_CORPUS_MANIFEST.json"


def _make_asgi_client(tmp_path: Path) -> httpx.AsyncClient:
    app = create_app(
        db_path=tmp_path / "server.db",
        key_path=tmp_path / "keys" / "signing.pem",
        allow_private_targets=False,
    )
    transport = httpx.ASGITransport(app=app)
    return httpx.AsyncClient(transport=transport, base_url="http://testserver")


@pytest.mark.asyncio
async def test_console_health_metrics_public_key_and_security_headers(tmp_path: Path) -> None:
    async with _make_asgi_client(tmp_path) as client:
        r_home = await client.get("/")
        assert r_home.status_code == 200
        assert "Verify-AnyTruth Oracle" in r_home.text
        assert "innerHTML" not in r_home.text
        assert r_home.headers.get("x-content-type-options") == "nosniff"
        assert r_home.headers.get("x-frame-options") == "DENY"

        r_health = await client.get("/health")
        assert r_health.status_code == 200
        h = r_health.json()
        assert h["status"] == "ok"
        assert h["public_mode"] is True
        assert h["allow_private_targets"] is False
        assert len(h["signing_key_id"]) == 64

        r_metrics = await client.get("/metrics")
        assert r_metrics.status_code == 200
        m = r_metrics.json()
        assert m["total_receipts"] == 0
        assert m["allow_private_targets"] is False

        r_pk = await client.get("/public-key")
        assert r_pk.status_code == 200
        pk = r_pk.json()
        assert pk["algorithm"] == "ecdsa-p256-sha256"
        assert "BEGIN PUBLIC KEY" in pk["public_key_pem"]
        assert "BEGIN PUBLIC KEY" in pk["pinned_rekor_public_key_pem"]
        assert pk["pinned_rekor_log_id"].startswith("c0d23d6a")


@pytest.mark.asyncio
async def test_ssrf_blocked_across_verify_batch_and_mcp(tmp_path: Path) -> None:
    targets = [
        "http://127.0.0.1:8787/secret",
        "http://localhost/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/internal",
        "http://[::ffff:127.0.0.1]/loopback",
    ]
    async with _make_asgi_client(tmp_path) as client:
        for url in targets:
            resp = await client.post("/api/v1/verify", json={"claim": url})
            assert resp.status_code == 403, f"Expected 403 SSRF block for {url}, got {resp.status_code}"
            body = resp.json()
            assert body["payload"]["verdict_tier"] == "TRAP_DETECTED"
            assert body["payload"]["reachable"] is False
            assert "SSRF_PRIVATE_TARGET_BLOCKED" in body["payload"]["metrics"]["trap_signals"]

        # Batch SSRF rejection
        b_resp = await client.post(
            "/api/v1/batch",
            json={"claims": ["http://127.0.0.1:9999/", "http://169.254.169.254/latest/meta-data/"]},
        )
        assert b_resp.status_code == 200
        b_data = b_resp.json()
        assert b_data["summary"]["sealed"] == 2
        for ent in b_data["entries"]:
            assert ent["verdict_tier"] == "TRAP_DETECTED"
            assert ent["reachable"] is False
            assert "SSRF_PRIVATE_TARGET_BLOCKED" in ent["trap_signals"]

        # MCP SSRF rejection
        m_resp = await client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {"name": "verify_claim", "arguments": {"claim": "http://169.254.169.254/latest/meta-data/"}},
            },
        )
        assert m_resp.status_code == 200
        m_res = m_resp.json()["result"]
        assert m_res["isError"] is True
        assert m_res["structuredContent"]["payload"]["verdict_tier"] == "TRAP_DETECTED"
        assert "SSRF_PRIVATE_TARGET_BLOCKED" in m_res["structuredContent"]["payload"]["metrics"]["trap_signals"]


@pytest.mark.asyncio
async def test_x402_v2_conformance_and_forged_payment_rejection(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VERIFY_ANYTRUTH_X402_PAY_TO", raising=False)
    monkeypatch.delenv("VERIFY_ANYTRUTH_X402_FACILITATOR_URL", raising=False)

    async with _make_asgi_client(tmp_path) as client:
        # 1. No payment header -> HTTP 402 + base64 PAYMENT-REQUIRED header
        r0 = await client.post("/api/v1/verify/paid", json={"claim": "github.com"})
        assert r0.status_code == 402
        hdr = r0.headers.get("payment-required")
        assert hdr is not None
        decoded = json.loads(base64.b64decode(hdr).decode("utf-8"))
        assert decoded["x402Version"] == 2
        acc = decoded["accepts"][0]
        assert acc["network"] == X402_NETWORK_BASE_MAINNET
        assert acc["asset"] == X402_USDC_BASE_MAINNET
        assert acc["amount"] == X402_PRICE_ATOMIC_USDC

        # 2. Malformed header -> HTTP 402
        r1 = await client.post(
            "/api/v1/verify/paid",
            json={"claim": "github.com"},
            headers={"X-PAYMENT": "not-valid-base64!!!"},
        )
        assert r1.status_code == 402

        # 3. Testnet (Base Sepolia eip155:84532) forged payment -> HTTP 402
        testnet_pay = base64.b64encode(
            json.dumps(
                {
                    "x402Version": 2,
                    "accepted": {"scheme": "exact", "network": "eip155:84532"},
                    "payload": {
                        "signature": "0x" + "ab" * 65,
                        "authorization": {"from": "0x1111", "to": "0x2222", "value": "50000"},
                    },
                }
            ).encode()
        ).decode()
        r2 = await client.post(
            "/api/v1/verify/paid",
            json={"claim": "github.com"},
            headers={"PAYMENT-SIGNATURE": testnet_pay},
        )
        assert r2.status_code == 402

        # 4. Structurally valid mainnet forged header when facilitator unconfigured -> STILL HTTP 402
        forged_mainnet = base64.b64encode(
            json.dumps(
                {
                    "x402Version": 2,
                    "accepted": {"scheme": "exact", "network": X402_NETWORK_BASE_MAINNET},
                    "payload": {
                        "signature": "0x" + "cd" * 65,
                        "authorization": {"from": "0x" + "1" * 40, "to": "0x" + "2" * 40, "value": "50000"},
                    },
                }
            ).encode()
        ).decode()
        r3 = await client.post(
            "/api/v1/verify/paid",
            json={"claim": "github.com"},
            headers={"PAYMENT-SIGNATURE": forged_mainnet},
        )
        assert r3.status_code == 402


@pytest.mark.asyncio
async def test_b2b_plans_and_honest_unconfigured_creem_checkout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CREEM_API_KEY", raising=False)
    async with _make_asgi_client(tmp_path) as client:
        r_plans = await client.get("/api/v1/b2b/plans")
        assert r_plans.status_code == 200
        data = r_plans.json()
        assert data["creem_live_checkout_configured"] is False
        prices = {p["plan_id"]: p["price_display"] for p in data["plans"]}
        assert prices["b2b_pro_monthly"] == "$299/mo"
        assert prices["b2b_enterprise_monthly"] == "$1,499/mo"
        assert prices["diligence_pack_instant"] == "$495"

        r_co = await client.post("/api/v1/b2b/checkout", json={"plan_id": "b2b_pro_monthly"})
        assert r_co.status_code == 503
        assert r_co.json()["status"] == "unconfigured_human_root_blocker"

        r_bad = await client.post("/api/v1/b2b/checkout", json={"plan_id": "nonexistent"})
        assert r_bad.status_code == 404


@pytest.mark.asyncio
async def test_receipts_verify_and_mcp_http_and_stdio(tmp_path: Path) -> None:
    sample_receipt = json.loads(SAMPLE_REKOR_RECEIPT.read_text(encoding="utf-8"))
    tampered_receipt = copy.deepcopy(sample_receipt)
    tampered_receipt["payload"]["corroborated_sources"] = 999

    async with _make_asgi_client(tmp_path) as client:
        # REST receipt verify: valid + tampered
        rv_ok = await client.post("/api/v1/receipts/verify", json={"receipt": sample_receipt})
        assert rv_ok.status_code == 200
        v_ok = rv_ok.json()
        assert v_ok["valid"] is True
        assert v_ok["rekor_merkle_proof_ok"] is True
        assert v_ok["rekor_checkpoint_sig_ok"] is True
        assert v_ok["rekor_set_sig_ok"] is True

        rv_bad = await client.post("/api/v1/receipts/verify", json={"receipt": tampered_receipt})
        assert rv_bad.status_code == 200
        assert rv_bad.json()["valid"] is False

        # Receipt lookup 404
        r404 = await client.get("/api/v1/receipts/VAT-DOESNOTEXIST")
        assert r404.status_code == 404

        # MCP JSON-RPC 2.0 lifecycle
        r_init = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        assert r_init.status_code == 200
        assert r_init.json()["result"]["serverInfo"]["name"] == "verify-anytruth"

        r_notif = await client.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"})
        assert r_notif.status_code == 202

        r_ping = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "ping"})
        assert r_ping.status_code == 200
        assert r_ping.json()["result"] == {}

        r_tools = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
        tool_names = {t["name"] for t in r_tools.json()["result"]["tools"]}
        assert tool_names == {"verify_claim", "verify_batch", "verify_receipt_offline", "get_oracle_status"}

        r_status = await client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "get_oracle_status", "arguments": {}}},
        )
        assert r_status.json()["result"]["isError"] is False
        assert r_status.json()["result"]["structuredContent"]["allow_private_targets"] is False

        r_mver = await client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "verify_receipt_offline", "arguments": {"receipt": sample_receipt}},
            },
        )
        assert r_mver.json()["result"]["structuredContent"]["valid"] is True

        # JSON-RPC 2.0 error codes
        r_parse = await client.post("/mcp", content=b"{invalid json", headers={"Content-Type": "application/json"})
        assert r_parse.status_code == 400
        assert r_parse.json()["error"]["code"] == -32700

        r_badver = await client.post("/mcp", json={"jsonrpc": "1.0", "id": 6, "method": "ping"})
        assert r_badver.json()["error"]["code"] == -32600

        r_nomethod = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 7, "method": "nonexistent/method"})
        assert r_nomethod.json()["error"]["code"] == -32601

        r_notool = await client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "bogus_tool", "arguments": {}}},
        )
        assert r_notool.json()["error"]["code"] == -32601

    # MCP STDIO transport test
    stdio_in = (
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}) + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}) + "\n"
    )
    proc = subprocess.run(
        [sys.executable, "-m", "verify_anytruth.cli", "mcp-stdio", "--db", str(tmp_path / "stdio.db")],
        input=stdio_in,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    lines = [json.loads(line) for line in proc.stdout.strip().splitlines()]
    assert len(lines) == 2
    assert lines[0]["result"]["serverInfo"]["name"] == "verify-anytruth"
    assert len(lines[1]["result"]["tools"]) == 4


def test_batch_dossier_extractor_and_manifest_loader() -> None:
    dossier = """
    # Vendor Diligence Dossier
    - Primary site: https://github.com/
    - Academic reference: doi:10.1038/nature12373
    - Core package: pypi:requests
    - SEC filing: sec:AAPL FY2024 revenue 391035000000
    """
    claims = extract_claims_from_dossier(dossier)
    assert any("github.com" in c for c in claims)
    assert any("10.1038/nature12373" in c for c in claims)
    assert any("pypi:requests" in c for c in claims)
    assert any("AAPL" in c for c in claims)

    if CORPUS_MANIFEST.exists():
        items = load_batch_items(CORPUS_MANIFEST)
        assert len(items) >= 115


def test_standalone_verifier_zero_deps_single_dir_and_tamper(tmp_path: Path) -> None:
    # Run under system /usr/bin/python3 if available (proves zero third-party deps!), else sys.executable
    py_bin = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else sys.executable

    # 1. Valid live Rekor-anchored receipt
    proc_ok = subprocess.run(
        [py_bin, str(STANDALONE_VERIFIER), str(SAMPLE_REKOR_RECEIPT), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_ok.returncode == 0, proc_ok.stdout + proc_ok.stderr
    res_ok = json.loads(proc_ok.stdout)
    assert res_ok["valid"] is True
    assert res_ok["rekor_merkle_proof_ok"] is True
    assert res_ok["rekor_checkpoint_sig_ok"] is True
    assert res_ok["rekor_set_sig_ok"] is True

    # 2. Directory batch mode
    batch_dir = tmp_path / "receipts"
    batch_dir.mkdir()
    (batch_dir / "r1.json").write_text(SAMPLE_REKOR_RECEIPT.read_text(encoding="utf-8"), encoding="utf-8")
    proc_dir = subprocess.run(
        [py_bin, str(STANDALONE_VERIFIER), "--dir", str(batch_dir), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_dir.returncode == 0, proc_dir.stdout + proc_dir.stderr
    dres = json.loads(proc_dir.stdout)
    assert dres["valid"] is True
    assert dres["passed"] == 1
    assert dres["rekor_verified"] == 1

    # 3. Forged Rekor block & signature metadata tamper MUST fail with exit code 1
    raw = json.loads(SAMPLE_REKOR_RECEIPT.read_text(encoding="utf-8"))
    forged = copy.deepcopy(raw)
    forged["rekor"]["inclusion_proof"]["checkpoint"] = ""
    forged_path = tmp_path / "forged.json"
    forged_path.write_text(json.dumps(forged), encoding="utf-8")
    proc_forged = subprocess.run(
        [py_bin, str(STANDALONE_VERIFIER), str(forged_path), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_forged.returncode == 1
    assert json.loads(proc_forged.stdout)["valid"] is False

    meta_tamper = copy.deepcopy(raw)
    meta_tamper["rekor"] = None
    meta_tamper["signature"]["canonicalization"] = "TAMPERED"
    meta_path = tmp_path / "meta_tamper.json"
    meta_path.write_text(json.dumps(meta_tamper), encoding="utf-8")
    proc_meta = subprocess.run(
        [py_bin, str(STANDALONE_VERIFIER), str(meta_path), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_meta.returncode == 1
    assert json.loads(proc_meta.stdout)["valid"] is False
