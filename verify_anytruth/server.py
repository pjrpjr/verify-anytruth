"""Production FastAPI / Uvicorn HTTPS Verification Oracle, REST API, x402 v2, Creem B2B & MCP Server.

Enforces `allow_private_targets=False` by default (strict SSRF protection across ALL
public REST, Batch, x402, and MCP JSON-RPC 2.0 endpoints).
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import sys
import time
import uuid
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from verify_anytruth import __version__
from verify_anytruth.batch import BatchItem, extract_claims_from_dossier, run_batch_verification
from verify_anytruth.connectors.base import DEFAULT_USER_AGENT, utc_now_iso
from verify_anytruth.crypto import (
    SIGSTORE_REKOR_LOG_ID,
    SIGSTORE_REKOR_PUBLIC_KEY_PEM,
    load_or_create_signing_key,
    verify_receipt_offline,
    verify_receipt_online_rekor,
)
from verify_anytruth.engine import TriangulationEngine
from verify_anytruth.schema import VerificationReceipt
from verify_anytruth.storage import ReceiptStore

# x402 v2 Base Mainnet USDC constants ($0.05 = 50,000 atomic 6-decimal USDC)
X402_NETWORK_BASE_MAINNET = "eip155:8453"
X402_USDC_BASE_MAINNET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
X402_PRICE_ATOMIC_USDC = "50000"
X402_PRICE_USD_DISPLAY = "$0.05"
CREEM_API_CHECKOUTS_URL = "https://api.creem.io/v1/checkouts"

B2B_PLANS: tuple[dict[str, Any], ...] = (
    {
        "plan_id": "b2b_pro_monthly",
        "name": "Continuous B2B Vendor & Compliance Diligence",
        "provider": "Creem",
        "billing_cycle": "monthly",
        "price_usd_cents": 29900,
        "price_display": "$299/mo",
        "included_receipts": 2500,
        "description": "Continuous multi-registry vendor, domain, TLS, RDAP, SEC EDGAR, and package diligence with Rekor-anchored receipts.",
        "env_product_var": "CREEM_PRODUCT_ID_PRO",
    },
    {
        "plan_id": "b2b_enterprise_monthly",
        "name": "Enterprise Reality Oracle & MCP SLA",
        "provider": "Creem",
        "billing_cycle": "monthly",
        "price_usd_cents": 149900,
        "price_display": "$1,499/mo",
        "included_receipts": 25000,
        "description": "High-throughput REST + MCP verification oracle, custom compliance policies, and continuous Sigstore Rekor audit trails.",
        "env_product_var": "CREEM_PRODUCT_ID_ENTERPRISE",
    },
    {
        "plan_id": "diligence_pack_instant",
        "name": "Instant Batch Due-Diligence Receipt Pack (100 Claims)",
        "provider": "Creem",
        "billing_cycle": "one_time",
        "price_usd_cents": 49500,
        "price_display": "$495",
        "included_receipts": 100,
        "description": "100-entity cryptographic due-diligence pack replacing $5,000 manual analyst sweeps with offline-replayable receipts.",
        "env_product_var": "CREEM_PRODUCT_ID_PACK",
    },
)

_CONSOLE_HTML_PATH = Path(__file__).resolve().parent / "web" / "console.html"
_MAX_BATCH_HTTP_ITEMS = 50


# ---------------------------------------------------------------------------
# Request Models
# ---------------------------------------------------------------------------

class VerifyClaimRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    claim: str | dict[str, Any] = Field(..., description="Claim string or structured claim object")
    anchor_rekor: bool = Field(default=False, description="Anchor canonical receipt hash in live Sigstore Rekor")
    persist: bool = Field(default=True, description="Persist receipt to local SQLite WAL store")


class BatchVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    claims: list[str] | None = Field(default=None, description="Explicit list of claim strings (max 50)")
    dossier_text: str | None = Field(default=None, description="Freeform or Markdown dossier to extract claims from")
    anchor_rekor: bool = Field(default=False)
    concurrency: int = Field(default=4, ge=1, le=8)
    persist: bool = Field(default=True)


class VerifyReceiptRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    receipt: dict[str, Any]
    online_rekor: bool = Field(default=False)


class B2BCheckoutRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    plan_id: str
    customer_email: str | None = None
    success_url: str | None = None


# ---------------------------------------------------------------------------
# x402 v2 Protocol Helpers (Zero Simulated Settlement!)
# ---------------------------------------------------------------------------

def build_x402_payment_required(resource_url: str) -> tuple[dict[str, Any], str]:
    """Construct x402 v2 PaymentRequired JSON payload and base64 PAYMENT-REQUIRED header."""
    pay_to = os.environ.get("VERIFY_ANYTRUTH_X402_PAY_TO", "").strip()
    configured = bool(pay_to and pay_to.startswith("0x") and len(pay_to) == 42)
    payload: dict[str, Any] = {
        "x402Version": 2,
        "error": (
            "Payment Required: $0.05 USDC (50000 atomic units) on Base Mainnet (eip155:8453)"
            if configured
            else "Payment Required: x402 v2 Base Mainnet USDC ($0.05 / 50000 atomic units). "
            "Settlement currently awaits Founder Base Mainnet payTo wallet & CDP facilitator configuration."
        ),
        "resource": {
            "url": resource_url,
            "description": "Verify-AnyTruth cryptographic multi-authority verification receipt ($0.05 USDC)",
            "mimeType": "application/json",
        },
        "accepts": [
            {
                "scheme": "exact",
                "network": X402_NETWORK_BASE_MAINNET,
                "amount": X402_PRICE_ATOMIC_USDC,
                "maxAmountRequired": X402_PRICE_ATOMIC_USDC,
                "asset": X402_USDC_BASE_MAINNET,
                "payTo": pay_to if configured else "UNCONFIGURED_REQUIRES_FOUNDER_BASE_WALLET",
                "maxTimeoutSeconds": 60,
                "extra": {
                    "name": "USD Coin",
                    "version": "2",
                    "priceDisplay": X402_PRICE_USD_DISPLAY,
                    "configured": configured,
                },
            }
        ],
    }
    encoded = base64.b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).decode("ascii")
    return payload, encoded


async def verify_x402_payment_header(
    raw_header: str,
    payment_req: dict[str, Any],
) -> tuple[bool, str, dict[str, Any] | None]:
    """Strictly validate an incoming x402 v2 PAYMENT-SIGNATURE / X-PAYMENT header.

    NEVER simulates or accepts forged/self-signed/testnet payment proofs.
    Requires both structural conformance AND live verification against a configured
    mainnet x402 facilitator (`VERIFY_ANYTRUTH_X402_FACILITATOR_URL` + `VERIFY_ANYTRUTH_X402_PAY_TO`).
    """
    if not raw_header or not raw_header.strip():
        return False, "Missing PAYMENT-SIGNATURE / X-PAYMENT header", None

    try:
        decoded = base64.b64decode(raw_header.strip(), validate=True)
        payment_obj = json.loads(decoded.decode("utf-8"))
    except Exception:
        return False, "Malformed base64 JSON in PAYMENT-SIGNATURE / X-PAYMENT header", None

    if not isinstance(payment_obj, dict):
        return False, "Decoded payment header must be a JSON object", None

    version = payment_obj.get("x402Version")
    if version not in (1, 2):
        return False, f"Unsupported x402Version={version!r} (expected 2)", None

    accepted = payment_obj.get("accepted") if isinstance(payment_obj.get("accepted"), dict) else payment_obj
    network = str(accepted.get("network", ""))
    scheme = str(accepted.get("scheme", ""))
    if network != X402_NETWORK_BASE_MAINNET:
        return False, f"Invalid x402 network={network!r} (required Base Mainnet {X402_NETWORK_BASE_MAINNET!r})", None
    if scheme != "exact":
        return False, f"Unsupported x402 scheme={scheme!r} (required 'exact')", None

    payload_part = payment_obj.get("payload")
    if not isinstance(payload_part, dict):
        return False, "Missing x402 payment payload object", None
    sig = payload_part.get("signature")
    auth = payload_part.get("authorization")
    if not isinstance(sig, str) or not sig.startswith("0x") or len(sig) < 130:
        return False, "Invalid or truncated EIP-3009 payment signature", None
    if not isinstance(auth, dict) or not auth.get("from") or not auth.get("to") or not auth.get("value"):
        return False, "Incomplete EIP-3009 authorization fields in payment payload", None

    pay_to = os.environ.get("VERIFY_ANYTRUTH_X402_PAY_TO", "").strip()
    facilitator_url = os.environ.get("VERIFY_ANYTRUTH_X402_FACILITATOR_URL", "").strip().rstrip("/")
    facilitator_key = os.environ.get("VERIFY_ANYTRUTH_X402_FACILITATOR_KEY", "").strip()

    if not pay_to or not facilitator_url:
        return (
            False,
            "x402 Base Mainnet facilitator and payTo wallet are not configured (zero simulated settlement permitted)",
            None,
        )

    if str(auth.get("to", "")).lower() != pay_to.lower():
        return False, "Payment authorization 'to' address does not match configured payTo wallet", None
    try:
        if int(str(auth.get("value", "0"))) < int(X402_PRICE_ATOMIC_USDC):
            return False, f"Payment amount below required {X402_PRICE_ATOMIC_USDC} atomic USDC", None
    except ValueError:
        return False, "Non-numeric payment authorization value", None

    headers = {"Content-Type": "application/json", "User-Agent": DEFAULT_USER_AGENT}
    if facilitator_key:
        headers["Authorization"] = f"Bearer {facilitator_key}"

    req_body = {
        "x402Version": version,
        "paymentPayload": payment_obj,
        "paymentRequirements": payment_req["accepts"][0],
    }
    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            v_resp = await client.post(f"{facilitator_url}/verify", json=req_body, headers=headers)
            if v_resp.status_code != 200:
                return False, f"x402 facilitator /verify rejected payment (HTTP {v_resp.status_code})", None
            v_data = v_resp.json()
            if not v_data.get("isValid"):
                return False, f"x402 facilitator rejected payment: {v_data.get('invalidReason', 'invalid')}", None
            s_resp = await client.post(f"{facilitator_url}/settle", json=req_body, headers=headers)
            if s_resp.status_code != 200:
                return False, f"x402 facilitator /settle failed (HTTP {s_resp.status_code})", None
            s_data = s_resp.json()
            if not s_data.get("success"):
                return False, f"x402 settlement unsuccessful: {s_data.get('errorReason', 'failed')}", None
            return True, "Settled", s_data
    except Exception as exc:
        return False, f"x402 facilitator verification error: {type(exc).__name__}: {exc}", None


# ---------------------------------------------------------------------------
# JSON-RPC 2.0 MCP Server (Shared by Streamable HTTP /mcp & CLI mcp-stdio)
# ---------------------------------------------------------------------------

MCP_TOOLS_SPEC: list[dict[str, Any]] = [
    {
        "name": "verify_claim",
        "description": (
            "Triangulate a domain, URL, academic DOI/citation, SEC EDGAR financial claim, "
            "PyPI/npm package, GitHub commit, or composite vendor profile across >= 8 live public "
            "authorities into an RFC-8785 canonical cryptographically signed Verification Receipt."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "claim": {
                    "type": "string",
                    "description": "Claim string or JSON object (e.g., 'github.com', 'doi:10.1038/nature12373', 'sec:AAPL FY2024 revenue 391035000000', 'pypi:requests').",
                },
                "anchor_rekor": {
                    "type": "boolean",
                    "default": False,
                    "description": "If true, anchor the signed RFC-8785 canonical hash in live public Sigstore Rekor.",
                },
            },
            "required": ["claim"],
            "additionalProperties": False,
        },
    },
    {
        "name": "verify_batch",
        "description": (
            "Batch Vendor & Document Diligence Compiler: verify a list of claims (max 25) or "
            "extract & verify claims from a Markdown dossier in parallel."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "claims": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "List of claims to verify (max 25).",
                },
                "dossier_text": {
                    "type": "string",
                    "description": "Optional freeform or Markdown dossier text from which claims are extracted.",
                },
                "anchor_rekor": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "verify_receipt_offline",
        "description": (
            "Independently verify a Verify-AnyTruth signed receipt JSON offline: RFC-8785 SHA-256, "
            "ECDSA/Ed25519 signature, key_id, zero-defamation policy, pinned Sigstore Rekor SET & "
            "checkpoint note signatures, and RFC 6962 Merkle inclusion proof."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "receipt": {"type": "object", "description": "Full VerificationReceipt JSON object."},
                "online_rekor": {"type": "boolean", "default": False},
            },
            "required": ["receipt"],
            "additionalProperties": False,
        },
    },
    {
        "name": "get_oracle_status",
        "description": "Return oracle health, signing public key_id, pinned Rekor log ID, SSRF policy, and receipt counts.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
]


def _jsonrpc_error(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _jsonrpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


async def handle_mcp_jsonrpc(
    message: Any,
    *,
    engine: TriangulationEngine,
    store: ReceiptStore,
    started_at: float,
) -> dict[str, Any] | None:
    """Process one JSON-RPC 2.0 MCP message; returns response dict or None for notifications."""
    if not isinstance(message, dict):
        return _jsonrpc_error(None, -32600, "Invalid Request: JSON-RPC message must be an object")

    req_id = message.get("id")
    is_notification = "id" not in message

    if message.get("jsonrpc") != "2.0":
        return _jsonrpc_error(req_id, -32600, "Invalid Request: 'jsonrpc' must be '2.0'")

    method = message.get("method")
    if not isinstance(method, str) or not method:
        return _jsonrpc_error(req_id, -32600, "Invalid Request: 'method' must be a non-empty string")

    params = message.get("params")
    if params is None:
        params = {}
    if not isinstance(params, dict):
        return _jsonrpc_error(req_id, -32602, "Invalid params: 'params' must be an object")

    if method == "notifications/initialized":
        return None if is_notification else _jsonrpc_result(req_id, {})

    if method == "initialize":
        return _jsonrpc_result(
            req_id,
            {
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "verify-anytruth", "version": __version__},
            },
        )

    if method == "ping":
        return _jsonrpc_result(req_id, {})

    if method == "tools/list":
        return _jsonrpc_result(req_id, {"tools": MCP_TOOLS_SPEC})

    if method == "tools/call":
        tool_name = params.get("name")
        arguments = params.get("arguments")
        if not isinstance(tool_name, str) or not tool_name:
            return _jsonrpc_error(req_id, -32602, "Invalid params: 'name' must be a non-empty string")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            return _jsonrpc_error(req_id, -32602, "Invalid params: 'arguments' must be an object")

        if tool_name == "get_oracle_status":
            _, pub_pem, key_id, alg = load_or_create_signing_key(
                key_path=engine.key_path, algorithm=engine.signing_algorithm
            )
            stats = store.metrics_summary()
            status_obj = {
                "status": "ok",
                "version": __version__,
                "allow_private_targets": engine.allow_private_targets,
                "signing_algorithm": alg,
                "signing_key_id": key_id,
                "public_key_pem": pub_pem,
                "pinned_rekor_log_id": SIGSTORE_REKOR_LOG_ID,
                "uptime_seconds": round(time.monotonic() - started_at, 2),
                **stats,
            }
            return _jsonrpc_result(
                req_id,
                {
                    "content": [{"type": "text", "text": json.dumps(status_obj, indent=2)}],
                    "structuredContent": status_obj,
                    "isError": False,
                },
            )

        if tool_name == "verify_claim":
            claim = arguments.get("claim")
            if not isinstance(claim, (str, dict)) or (isinstance(claim, str) and not claim.strip()):
                return _jsonrpc_error(req_id, -32602, "Invalid params: 'claim' must be a non-empty string or object")
            anchor_rekor = bool(arguments.get("anchor_rekor", False))
            try:
                receipt = await engine.verify(claim, anchor_rekor=anchor_rekor, persist=True)
            except ValueError as exc:
                return _jsonrpc_error(req_id, -32602, f"Invalid claim: {exc}")
            except Exception as exc:
                return _jsonrpc_error(req_id, -32603, f"Verification error: {type(exc).__name__}: {exc}")

            rdict = receipt.model_dump(mode="json")
            ssrf_blocked = "SSRF_PRIVATE_TARGET_BLOCKED" in receipt.payload.metrics.trap_signals
            return _jsonrpc_result(
                req_id,
                {
                    "content": [{"type": "text", "text": json.dumps(rdict, indent=2)}],
                    "structuredContent": rdict,
                    "isError": ssrf_blocked,
                },
            )

        if tool_name == "verify_batch":
            raw_claims = arguments.get("claims")
            dossier = arguments.get("dossier_text")
            if raw_claims is None and not dossier:
                return _jsonrpc_error(req_id, -32602, "Invalid params: provide 'claims' array or 'dossier_text'")
            if raw_claims is not None:
                if not isinstance(raw_claims, list) or not all(isinstance(x, str) for x in raw_claims):
                    return _jsonrpc_error(req_id, -32602, "Invalid params: 'claims' must be an array of strings")
                claim_list = [c.strip() for c in raw_claims if c.strip()][:25]
            else:
                claim_list = extract_claims_from_dossier(str(dossier), max_claims=25)
            if not claim_list:
                return _jsonrpc_error(req_id, -32602, "No verifiable claims found in batch input")
            items = [BatchItem(item_id=f"MCP-{i:03d}", claim=c) for i, c in enumerate(claim_list, start=1)]
            ledger, receipts = await run_batch_verification(
                items,
                engine=engine,
                anchor_rekor=bool(arguments.get("anchor_rekor", False)),
                concurrency=4,
                resume=False,
                persist=True,
            )
            batch_out = {
                "summary": ledger["summary"],
                "entries": ledger["entries"],
                "receipts": [r.model_dump(mode="json") for r in receipts],
            }
            return _jsonrpc_result(
                req_id,
                {
                    "content": [{"type": "text", "text": json.dumps(batch_out, indent=2)}],
                    "structuredContent": batch_out,
                    "isError": False,
                },
            )

        if tool_name == "verify_receipt_offline":
            receipt_obj = arguments.get("receipt")
            if not isinstance(receipt_obj, dict):
                return _jsonrpc_error(req_id, -32602, "Invalid params: 'receipt' must be an object")
            res = verify_receipt_offline(receipt_obj)
            online_detail: str | None = None
            if bool(arguments.get("online_rekor", False)) and res.rekor_present:
                try:
                    vr = VerificationReceipt.model_validate(receipt_obj)
                    ok, online_detail = await verify_receipt_online_rekor(vr)
                    res.rekor_online_ok = ok
                    if not ok:
                        res.valid = False
                        res.errors.append(online_detail)
                except Exception as exc:
                    res.rekor_online_ok = False
                    res.valid = False
                    res.errors.append(str(exc))
            out = {
                "valid": res.valid,
                "canonical_hash_ok": res.canonical_hash_ok,
                "signature_ok": res.signature_ok,
                "key_id_ok": res.key_id_ok,
                "defamation_ok": res.defamation_ok,
                "rekor_present": res.rekor_present,
                "rekor_body_binding_ok": res.rekor_body_binding_ok,
                "rekor_merkle_proof_ok": res.rekor_merkle_proof_ok,
                "rekor_checkpoint_sig_ok": res.rekor_checkpoint_sig_ok,
                "rekor_set_sig_ok": res.rekor_set_sig_ok,
                "rekor_online_ok": res.rekor_online_ok,
                "rekor_online_detail": online_detail,
                "computed_canonical_sha256": res.computed_canonical_sha256,
                "errors": res.errors,
            }
            return _jsonrpc_result(
                req_id,
                {
                    "content": [{"type": "text", "text": json.dumps(out, indent=2)}],
                    "structuredContent": out,
                    "isError": not res.valid,
                },
            )

        return _jsonrpc_error(req_id, -32601, f"Unknown tool: {tool_name!r}")

    return _jsonrpc_error(req_id, -32601, f"Method not found: {method!r}")


async def run_mcp_stdio(
    *,
    db_path: Path | None = None,
    key_path: Path | None = None,
    allow_private_targets: bool = False,
) -> int:
    """Run newline-delimited JSON-RPC 2.0 MCP server over stdin/stdout."""
    store = ReceiptStore(db_path=db_path)
    engine = TriangulationEngine(
        store=store,
        key_path=key_path,
        allow_private_targets=allow_private_targets,
    )
    started_at = time.monotonic()

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            resp = _jsonrpc_error(None, -32700, f"Parse error: {exc}")
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue

        resp = await handle_mcp_jsonrpc(msg, engine=engine, store=store, started_at=started_at)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0


# ---------------------------------------------------------------------------
# FastAPI Application Factory
# ---------------------------------------------------------------------------

def create_app(
    *,
    db_path: Path | str | None = None,
    key_path: Path | None = None,
    allow_private_targets: bool = False,
) -> FastAPI:
    """Build the Verify-AnyTruth FastAPI application with strict SSRF protection enabled by default."""
    store = ReceiptStore(db_path=db_path)
    engine = TriangulationEngine(
        store=store,
        key_path=key_path,
        allow_private_targets=allow_private_targets,
    )
    started_at = time.monotonic()

    api = FastAPI(
        title="Verify-AnyTruth Oracle",
        version=__version__,
        description=(
            "Universal multi-source reality triangulation oracle issuing RFC-8785 canonical "
            "cryptographically signed Verification Receipts anchored to Sigstore Rekor."
        ),
    )

    @api.middleware("http")
    async def _security_headers(request: Request, call_next: Any) -> Response:
        response: Response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'",
        )
        return response

    @api.get("/", response_class=HTMLResponse)
    async def web_console() -> HTMLResponse:
        html = _CONSOLE_HTML_PATH.read_text(encoding="utf-8")
        return HTMLResponse(content=html)

    @api.get("/health")
    async def health() -> dict[str, Any]:
        _, _, key_id, alg = load_or_create_signing_key(
            key_path=engine.key_path, algorithm=engine.signing_algorithm
        )
        return {
            "status": "ok",
            "version": __version__,
            "public_mode": not engine.allow_private_targets,
            "allow_private_targets": engine.allow_private_targets,
            "receipt_count": store.count(),
            "signing_algorithm": alg,
            "signing_key_id": key_id,
            "pinned_rekor_log_id": SIGSTORE_REKOR_LOG_ID,
            "uptime_seconds": round(time.monotonic() - started_at, 2),
        }

    @api.get("/metrics")
    async def metrics() -> dict[str, Any]:
        summary = store.metrics_summary()
        return {
            "version": __version__,
            "uptime_seconds": round(time.monotonic() - started_at, 2),
            "allow_private_targets": engine.allow_private_targets,
            **summary,
        }

    @api.get("/public-key")
    async def public_key() -> dict[str, Any]:
        _, pub_pem, key_id, alg = load_or_create_signing_key(
            key_path=engine.key_path, algorithm=engine.signing_algorithm
        )
        return {
            "algorithm": alg,
            "key_id": key_id,
            "public_key_pem": pub_pem,
            "pinned_rekor_log_id": SIGSTORE_REKOR_LOG_ID,
            "pinned_rekor_public_key_pem": SIGSTORE_REKOR_PUBLIC_KEY_PEM,
        }

    @api.post("/api/v1/verify")
    async def verify_claim_endpoint(req: VerifyClaimRequest) -> JSONResponse:
        if isinstance(req.claim, str) and not req.claim.strip():
            raise HTTPException(status_code=422, detail="Claim string must not be empty")
        try:
            receipt = await engine.verify(
                req.claim,
                anchor_rekor=req.anchor_rekor,
                persist=req.persist,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        rdict = receipt.model_dump(mode="json")
        if "SSRF_PRIVATE_TARGET_BLOCKED" in receipt.payload.metrics.trap_signals:
            return JSONResponse(status_code=403, content=rdict)
        return JSONResponse(status_code=200, content=rdict)

    @api.post("/api/v1/verify/paid")
    async def verify_claim_paid_x402(req: VerifyClaimRequest, request: Request) -> JSONResponse:
        resource_url = str(request.url)
        payment_req, payment_req_b64 = build_x402_payment_required(resource_url)
        raw_payment = (
            request.headers.get("payment-signature")
            or request.headers.get("x-payment")
            or ""
        )

        if not raw_payment.strip():
            return JSONResponse(
                status_code=402,
                content=payment_req,
                headers={"PAYMENT-REQUIRED": payment_req_b64},
            )

        valid_pay, pay_reason, settlement = await verify_x402_payment_header(raw_payment, payment_req)
        if not valid_pay:
            rejected = {**payment_req, "error": pay_reason}
            return JSONResponse(
                status_code=402,
                content=rejected,
                headers={"PAYMENT-REQUIRED": payment_req_b64},
            )

        try:
            receipt = await engine.verify(
                req.claim,
                anchor_rekor=req.anchor_rekor,
                persist=req.persist,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        rdict = receipt.model_dump(mode="json")
        status_code = 403 if "SSRF_PRIVATE_TARGET_BLOCKED" in receipt.payload.metrics.trap_signals else 200
        resp_headers: dict[str, str] = {}
        if settlement is not None:
            resp_headers["PAYMENT-RESPONSE"] = base64.b64encode(
                json.dumps(settlement, separators=(",", ":")).encode("utf-8")
            ).decode("ascii")
        return JSONResponse(status_code=status_code, content=rdict, headers=resp_headers)

    @api.post("/api/v1/batch")
    async def batch_verify_endpoint(req: BatchVerifyRequest) -> dict[str, Any]:
        if req.claims is None and not req.dossier_text:
            raise HTTPException(status_code=422, detail="Provide either 'claims' array or 'dossier_text'")
        if req.claims is not None:
            if len(req.claims) > _MAX_BATCH_HTTP_ITEMS:
                raise HTTPException(
                    status_code=422,
                    detail=f"Batch size {len(req.claims)} exceeds maximum {_MAX_BATCH_HTTP_ITEMS} claims per HTTP request",
                )
            claim_list = [c.strip() for c in req.claims if isinstance(c, str) and c.strip()]
        else:
            claim_list = extract_claims_from_dossier(req.dossier_text or "", max_claims=_MAX_BATCH_HTTP_ITEMS)

        if not claim_list:
            raise HTTPException(status_code=422, detail="No verifiable claims found in request")

        items = [BatchItem(item_id=f"BATCH-{i:03d}", claim=c) for i, c in enumerate(claim_list, start=1)]
        ledger, receipts = await run_batch_verification(
            items,
            engine=engine,
            anchor_rekor=req.anchor_rekor,
            concurrency=req.concurrency,
            resume=False,
            persist=req.persist,
        )
        return {
            "batch_id": f"VAT-BATCH-{uuid.uuid4().hex[:12].upper()}",
            "generated_at": utc_now_iso(),
            "summary": ledger["summary"],
            "errors": ledger["errors"],
            "entries": ledger["entries"],
            "receipts": [r.model_dump(mode="json") for r in receipts],
        }

    @api.get("/api/v1/receipts")
    async def list_receipts(limit: int = 50) -> dict[str, Any]:
        clamped = max(1, min(limit, 200))
        rows = store.list_recent(limit=clamped)
        return {"count": len(rows), "total": store.count(), "receipts": rows}

    @api.get("/api/v1/receipts/{receipt_id}")
    async def get_receipt(receipt_id: str) -> dict[str, Any]:
        receipt = store.get(receipt_id)
        if receipt is None:
            raise HTTPException(status_code=404, detail=f"Receipt {receipt_id!r} not found")
        return receipt.model_dump(mode="json")

    @api.post("/api/v1/receipts/verify")
    async def verify_receipt_endpoint(req: VerifyReceiptRequest) -> dict[str, Any]:
        res = verify_receipt_offline(req.receipt)
        online_detail: str | None = None
        if req.online_rekor and res.rekor_present:
            try:
                vr = VerificationReceipt.model_validate(req.receipt)
                ok, online_detail = await verify_receipt_online_rekor(vr)
                res.rekor_online_ok = ok
                if not ok:
                    res.valid = False
                    res.errors.append(online_detail)
            except Exception as exc:
                res.rekor_online_ok = False
                res.valid = False
                res.errors.append(str(exc))
        return {
            "valid": res.valid,
            "canonical_hash_ok": res.canonical_hash_ok,
            "signature_ok": res.signature_ok,
            "key_id_ok": res.key_id_ok,
            "defamation_ok": res.defamation_ok,
            "rekor_present": res.rekor_present,
            "rekor_body_binding_ok": res.rekor_body_binding_ok,
            "rekor_merkle_proof_ok": res.rekor_merkle_proof_ok,
            "rekor_checkpoint_sig_ok": res.rekor_checkpoint_sig_ok,
            "rekor_set_sig_ok": res.rekor_set_sig_ok,
            "rekor_online_ok": res.rekor_online_ok,
            "rekor_online_detail": online_detail,
            "computed_canonical_sha256": res.computed_canonical_sha256,
            "errors": res.errors,
        }

    @api.get("/api/v1/b2b/plans")
    async def b2b_plans() -> dict[str, Any]:
        creem_configured = bool(os.environ.get("CREEM_API_KEY", "").strip())
        x402_configured = bool(
            os.environ.get("VERIFY_ANYTRUTH_X402_PAY_TO", "").strip()
            and os.environ.get("VERIFY_ANYTRUTH_X402_FACILITATOR_URL", "").strip()
        )
        return {
            "creem_live_checkout_configured": creem_configured,
            "x402_mainnet_configured": x402_configured,
            "x402_pay_per_receipt": {
                "endpoint": "/api/v1/verify/paid",
                "protocol": "x402-v2",
                "network": X402_NETWORK_BASE_MAINNET,
                "asset": X402_USDC_BASE_MAINNET,
                "amount_atomic": X402_PRICE_ATOMIC_USDC,
                "price_display": X402_PRICE_USD_DISPLAY,
            },
            "plans": [
                {k: v for k, v in pl.items() if k != "env_product_var"}
                for pl in B2B_PLANS
            ],
        }

    @api.post("/api/v1/b2b/checkout")
    async def b2b_checkout(req: B2BCheckoutRequest) -> JSONResponse:
        plan = next((p for p in B2B_PLANS if p["plan_id"] == req.plan_id), None)
        if plan is None:
            raise HTTPException(status_code=404, detail=f"Unknown B2B plan_id: {req.plan_id!r}")

        creem_api_key = os.environ.get("CREEM_API_KEY", "").strip()
        product_id = os.environ.get(str(plan["env_product_var"]), "").strip()
        if not creem_api_key or not product_id:
            return JSONResponse(
                status_code=503,
                content={
                    "status": "unconfigured_human_root_blocker",
                    "plan_id": req.plan_id,
                    "detail": (
                        "Creem merchant checkout is not configured on this instance. "
                        f"Requires Founder CREEM_API_KEY and {plan['env_product_var']} environment variables; "
                        "zero simulated checkout URLs are emitted."
                    ),
                },
            )

        body: dict[str, Any] = {"product_id": product_id}
        if req.customer_email:
            body["customer"] = {"email": req.customer_email}
        if req.success_url:
            body["success_url"] = req.success_url

        try:
            async with httpx.AsyncClient(timeout=20.0) as client:
                resp = await client.post(
                    CREEM_API_CHECKOUTS_URL,
                    json=body,
                    headers={
                        "x-api-key": creem_api_key,
                        "Content-Type": "application/json",
                        "User-Agent": DEFAULT_USER_AGENT,
                    },
                )
            if resp.status_code not in (200, 201):
                return JSONResponse(
                    status_code=502,
                    content={"status": "creem_upstream_error", "http_status": resp.status_code},
                )
            return JSONResponse(status_code=200, content=resp.json())
        except Exception as exc:
            return JSONResponse(
                status_code=502,
                content={"status": "creem_connection_error", "detail": f"{type(exc).__name__}: {exc}"},
            )

    @api.post("/mcp")
    async def mcp_streamable_http(request: Request) -> Response:
        raw_bytes = await request.body()
        try:
            body = json.loads(raw_bytes.decode("utf-8"))
        except Exception as exc:
            return JSONResponse(
                status_code=400,
                content=_jsonrpc_error(None, -32700, f"Parse error: {exc}"),
            )

        if isinstance(body, list):
            if not body:
                return JSONResponse(
                    status_code=400,
                    content=_jsonrpc_error(None, -32600, "Invalid Request: empty JSON-RPC batch"),
                )
            responses = []
            for item in body[:20]:
                res = await handle_mcp_jsonrpc(item, engine=engine, store=store, started_at=started_at)
                if res is not None:
                    responses.append(res)
            if not responses:
                return Response(status_code=202)
            return JSONResponse(status_code=200, content=responses)

        res = await handle_mcp_jsonrpc(body, engine=engine, store=store, started_at=started_at)
        if res is None:
            return Response(status_code=202)
        return JSONResponse(status_code=200, content=res)

    return api


# Default ASGI app instance (`uvicorn verify_anytruth.server:app`)
app = create_app(allow_private_targets=False)
