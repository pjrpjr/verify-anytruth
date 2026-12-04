"""Command-line interface for Verify-AnyTruth Oracle, Offline Verifier, Batch Compiler, REST Server & MCP."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Any

from verify_anytruth.batch import load_batch_items, run_batch_verification
from verify_anytruth.crypto import verify_receipt_offline, verify_receipt_online_rekor
from verify_anytruth.engine import TriangulationEngine
from verify_anytruth.schema import VerificationReceipt
from verify_anytruth.storage import ReceiptStore


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="verify-anytruth",
        description="Universal multi-source reality triangulation oracle, offline verifier, batch compiler & MCP/REST server.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    check_p = sub.add_parser(
        "check",
        help="Triangulate a claim across live public authorities and issue a signed Verification Receipt.",
    )
    check_p.add_argument(
        "claim",
        help="Domain, URL, DOI/citation, SEC claim (e.g. 'AAPL FY2024 revenue 391035000000'), "
        "package ('pypi:requests', 'npm:express'), GitHub commit ('github:owner/repo@sha'), or JSON.",
    )
    check_p.add_argument("--anchor-rekor", action="store_true", help="Anchor canonical hash into live Sigstore Rekor.")
    check_p.add_argument("--out", type=Path, default=None, help="Write full signed JSON receipt to file path.")
    check_p.add_argument("--db", type=Path, default=None, help="Optional SQLite database path.")
    check_p.add_argument("--no-persist", action="store_true", help="Skip saving receipt to SQLite.")
    check_p.add_argument("--block-private-targets", action="store_true", help="Enable SSRF blocking for private IPs.")
    check_p.add_argument("--json", action="store_true", dest="json_output", help="Print full JSON receipt to stdout.")

    verify_p = sub.add_parser(
        "verify-receipt",
        help="Verify a signed Verification Receipt JSON file offline (and optionally online vs Rekor).",
    )
    verify_p.add_argument("receipt_file", type=Path, help="Path to the Verification Receipt JSON file.")
    verify_p.add_argument("--online-rekor", action="store_true", help="Also re-fetch live Sigstore Rekor log entry.")
    verify_p.add_argument("--json", action="store_true", dest="json_output", help="Emit machine-readable JSON.")

    batch_p = sub.add_parser(
        "batch",
        help="Batch-verify a corpus manifest JSON, claim list, or Markdown dossier with resumable checkpointing.",
    )
    batch_p.add_argument("source", type=Path, help="Manifest JSON (e.g. audit/GEN4_CORPUS_MANIFEST.json) or dossier file.")
    batch_p.add_argument("--out-dir", type=Path, required=True, help="Directory for individual signed *.json receipts.")
    batch_p.add_argument("--ledger", type=Path, default=None, help="Path for output corpus_ledger.json (default: <out-dir>/../corpus_ledger.json).")
    batch_p.add_argument("--concurrency", type=int, default=4, help="Max concurrent claim verifications.")
    batch_p.add_argument("--anchor-rekor", action="store_true", help="Anchor every sealed receipt in live Sigstore Rekor.")
    batch_p.add_argument("--rekor-pacing", type=float, default=0.25, help="Polite delay seconds between Rekor POSTs.")
    batch_p.add_argument("--limit", type=int, default=None, help="Optional cap on number of items to process.")
    batch_p.add_argument("--no-resume", action="store_true", help="Re-verify items even if valid receipt already exists.")
    batch_p.add_argument("--db", type=Path, default=None)
    batch_p.add_argument("--no-persist", action="store_true")

    serve_p = sub.add_parser(
        "serve",
        help="Run the FastAPI/Uvicorn Web Console, REST API, x402 v2, Creem B2B & Streamable HTTP MCP server.",
    )
    serve_p.add_argument("--host", default="127.0.0.1")
    serve_p.add_argument("--port", type=int, default=8787)
    serve_p.add_argument("--db", type=Path, default=None)
    serve_p.add_argument(
        "--allow-private-targets",
        action="store_true",
        help="Disable default SSRF blocking for local testing ONLY (default: strict public SSRF blocking).",
    )

    mcp_p = sub.add_parser(
        "mcp-stdio",
        help="Run the Verify-AnyTruth JSON-RPC 2.0 MCP server over stdio.",
    )
    mcp_p.add_argument("--db", type=Path, default=None)
    mcp_p.add_argument("--allow-private-targets", action="store_true")

    list_p = sub.add_parser("list", help="List recent receipts stored in SQLite.")
    list_p.add_argument("--limit", type=int, default=20)
    list_p.add_argument("--db", type=Path, default=None)

    return parser


async def _cmd_check(args: argparse.Namespace) -> int:
    store = None if args.no_persist else ReceiptStore(db_path=args.db)
    allow_priv = False if args.block_private_targets else None
    engine = TriangulationEngine(store=store, allow_private_targets=allow_priv)
    receipt = await engine.verify(
        args.claim,
        anchor_rekor=bool(args.anchor_rekor),
        persist=not bool(args.no_persist),
    )

    receipt_json = receipt.model_dump_json(indent=2)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(receipt_json + "\n", encoding="utf-8")

    if args.json_output:
        print(receipt_json)
    else:
        p = receipt.payload
        print(f"Receipt ID   : {p.receipt_id}")
        print(f"Claim Type   : {p.claim_type}")
        print(f"Verdict Tier : {p.verdict_tier}")
        print(f"Reachable    : {p.reachable}")
        print(f"Corroborated : {p.corroborated_sources} / {p.metrics.independent_authorities_queried} authorities")
        print(f"Contradicts  : {len(p.contradictions)}")
        print(f"SHA-256 (JCS): {receipt.signature.canonical_sha256}")
        if receipt.rekor:
            print(f"Rekor Anchor : logIndex={receipt.rekor.log_index} ({receipt.rekor.entry_url})")
        print(f"Summary      : {p.summary}")
        if p.contradictions:
            print("Contradictions:")
            for c in p.contradictions:
                print(f"  - [{c.code}] ({c.authority}): {c.detail}")
        if args.out is not None:
            print(f"Saved Receipt: {args.out}")
    return 0


async def _cmd_verify_receipt(args: argparse.Namespace) -> int:
    raw = json.loads(args.receipt_file.read_text(encoding="utf-8"))
    res = verify_receipt_offline(raw)
    online_detail: str | None = None

    if args.online_rekor and res.rekor_present:
        receipt = VerificationReceipt.model_validate(raw)
        online_ok, online_detail = await verify_receipt_online_rekor(receipt)
        res.rekor_online_ok = online_ok
        if not online_ok:
            res.valid = False
            res.errors.append(online_detail)

    out_dict: dict[str, Any] = {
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
    if args.json_output:
        print(json.dumps(out_dict, indent=2))
    else:
        status = "VALID" if res.valid else "INVALID"
        print(f"Verification Status : {status}")
        print(f"RFC-8785 SHA-256    : {'OK' if res.canonical_hash_ok else 'FAIL'} ({res.computed_canonical_sha256})")
        print(f"Crypto Signature    : {'OK' if res.signature_ok else 'FAIL'}")
        print(f"Key ID Match        : {'OK' if res.key_id_ok else 'FAIL'}")
        print(f"Zero-Defamation     : {'OK' if res.defamation_ok else 'FAIL'}")
        if res.rekor_present:
            print(f"Rekor Body Binding  : {'OK' if res.rekor_body_binding_ok else 'FAIL'}")
            print(f"Rekor Merkle Proof  : {'OK' if res.rekor_merkle_proof_ok else 'FAIL'}")
            print(f"Rekor Checkpoint Sig: {'OK' if res.rekor_checkpoint_sig_ok else 'FAIL'}")
            print(f"Rekor SET Sig       : {'OK' if res.rekor_set_sig_ok else 'FAIL'}")
            if args.online_rekor:
                print(f"Rekor Online Check  : {'OK' if res.rekor_online_ok else 'FAIL'} ({online_detail})")
        if res.errors:
            print("Errors:")
            for err in res.errors:
                print(f"  - {err}")
    return 0 if res.valid else 1


async def _cmd_batch(args: argparse.Namespace) -> int:
    items = load_batch_items(args.source)
    if args.limit is not None:
        items = items[: max(0, args.limit)]
    store = None if args.no_persist else ReceiptStore(db_path=args.db)
    engine = TriangulationEngine(store=store, allow_private_targets=False)
    ledger_path = args.ledger or (args.out_dir.parent / "corpus_ledger.json")

    def _on_progress(done: int, total: int, item: Any, receipt: VerificationReceipt | None, reused: bool) -> None:
        if receipt is None:
            print(f"[{done:03d}/{total:03d}] ERROR  {item.item_id} | {item.claim}", flush=True)
            return
        rk = f"rekor={receipt.rekor.log_index}" if receipt.rekor else "local"
        tag = "REUSED" if reused else "SEALED"
        print(
            f"[{done:03d}/{total:03d}] {tag} {item.item_id} | {receipt.payload.verdict_tier:15s} | "
            f"corrob={receipt.payload.corroborated_sources} | {rk}",
            flush=True,
        )

    ledger, _ = await run_batch_verification(
        items,
        engine=engine,
        out_dir=args.out_dir,
        ledger_path=ledger_path,
        anchor_rekor=bool(args.anchor_rekor),
        concurrency=max(1, args.concurrency),
        rekor_pacing_s=max(0.0, args.rekor_pacing),
        resume=not bool(args.no_resume),
        persist=not bool(args.no_persist),
        progress_cb=_on_progress,
    )
    s = ledger["summary"]
    print(
        f"\nBatch Complete: sealed={s['sealed']}/{s['requested']} "
        f"rekor_anchored={s['rekor_anchored']} errors={s['errors']} ledger={ledger_path}"
    )
    return 0 if s["errors"] == 0 else 1


def _cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from verify_anytruth.server import create_app

    api = create_app(
        db_path=args.db,
        allow_private_targets=bool(args.allow_private_targets),
    )
    uvicorn.run(api, host=args.host, port=args.port, log_level="info")
    return 0


def _cmd_list(args: argparse.Namespace) -> int:
    store = ReceiptStore(db_path=args.db)
    rows = store.list_recent(limit=args.limit)
    print(json.dumps(rows, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "check":
        return asyncio.run(_cmd_check(args))
    if args.command == "verify-receipt":
        return asyncio.run(_cmd_verify_receipt(args))
    if args.command == "batch":
        return asyncio.run(_cmd_batch(args))
    if args.command == "serve":
        return _cmd_serve(args)
    if args.command == "mcp-stdio":
        from verify_anytruth.server import run_mcp_stdio

        return asyncio.run(
            run_mcp_stdio(
                db_path=args.db,
                allow_private_targets=bool(args.allow_private_targets),
            )
        )
    if args.command == "list":
        return _cmd_list(args)
    parser.error(f"Unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
