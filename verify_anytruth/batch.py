"""Batch Vendor/Document Diligence Compiler & Resumable Corpus Sealer."""

from __future__ import annotations

import asyncio
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from verify_anytruth.connectors.base import utc_now_iso
from verify_anytruth.crypto import (
    SIGSTORE_REKOR_LOG_ID,
    anchor_receipt_to_rekor,
    load_or_create_signing_key,
    verify_receipt_offline,
)
from verify_anytruth.decomposer import decompose_claim
from verify_anytruth.engine import TriangulationEngine
from verify_anytruth.schema import VerificationReceipt
from verify_anytruth.storage import ReceiptStore

_URL_EXTRACT_RE = re.compile(r"https?://[^\s<>\"'\)\]]+")
_DOI_EXTRACT_RE = re.compile(r"\b(?:doi:)?(10\.\d{4,9}/[^\s\"'<>|,;\]]+)", re.IGNORECASE)
_PKG_EXTRACT_RE = re.compile(
    r"\b((?:pypi|npm):(?:@[A-Za-z0-9_.-]+/)?[A-Za-z0-9_.-]+(?:(?:==|@)[A-Za-z0-9_.+-]+)?)\b",
    re.IGNORECASE,
)
_GH_EXTRACT_RE = re.compile(
    r"\b(github:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:@[0-9a-fA-F]{6,40})?)\b",
    re.IGNORECASE,
)
_SEC_EXTRACT_RE = re.compile(
    r"\b((?:sec|edgar|ticker):(?:CIK0*\d{1,10}|[A-Z0-9][A-Z0-9.-]{0,15})"
    r"(?:\s+FY(?:19|20)\d{2}(?:\s+(?:revenue|revenues|net_income|assets|cash)\s+\$?\d[\d,]*(?:\.\d+)?[KMBT]?)?)?)\b",
    re.IGNORECASE,
)
_SAFE_SLUG_RE = re.compile(r"[^A-Za-z0-9_.-]+")


@dataclass(slots=True)
class BatchItem:
    item_id: str
    claim: str
    category: str = "general"
    source_expedition: str = "WISH-V2-M02"
    expected_verdict: str | None = None
    notes: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


def _safe_filename(item_id: str) -> str:
    slug = _SAFE_SLUG_RE.sub("_", item_id.strip()).strip("._")
    return slug or "item"


def extract_claims_from_dossier(text: str, *, max_claims: int = 50) -> list[str]:
    """Extract unique verifiable claims (URLs, DOIs, packages, GitHub commits, SEC claims) from freeform/Markdown text."""
    seen: set[str] = set()
    claims: list[str] = []

    def _add(raw: str) -> None:
        cleaned = raw.strip().rstrip(".,;:")
        if not cleaned or cleaned in seen:
            return
        try:
            decompose_claim(cleaned)
        except Exception:
            return
        seen.add(cleaned)
        claims.append(cleaned)

    # First check explicit line-by-line structured claims
    for line in text.splitlines():
        stripped = line.strip().lstrip("-*• ").strip()
        if not stripped or stripped.startswith("#"):
            continue
        if len(stripped) <= 220:
            try:
                decompose_claim(stripped)
                _add(stripped)
                if len(claims) >= max_claims:
                    return claims
                continue
            except Exception:
                pass

    # Extract embedded tokens across the full document
    for pat in (_SEC_EXTRACT_RE, _PKG_EXTRACT_RE, _GH_EXTRACT_RE, _URL_EXTRACT_RE):
        for m in pat.finditer(text):
            _add(m.group(1) if pat.groups else m.group(0))
            if len(claims) >= max_claims:
                return claims

    for m in _DOI_EXTRACT_RE.finditer(text):
        doi = m.group(1).rstrip(".,;:")
        while doi.endswith(")") and doi.count(")") > doi.count("("):
            doi = doi[:-1]
        _add(f"doi:{doi}")
        if len(claims) >= max_claims:
            return claims

    return claims


def load_batch_items(source: Path | str | list[Any]) -> list[BatchItem]:
    """Load batch verification items from a corpus manifest JSON, claim list, or dossier file."""
    if isinstance(source, list):
        items: list[BatchItem] = []
        for idx, raw in enumerate(source, start=1):
            if isinstance(raw, str):
                items.append(BatchItem(item_id=f"CLAIM-{idx:03d}", claim=raw.strip()))
            elif isinstance(raw, dict):
                claim_str = str(raw.get("claim", "")).strip()
                if not claim_str:
                    continue
                items.append(
                    BatchItem(
                        item_id=str(raw.get("id") or f"CLAIM-{idx:03d}"),
                        claim=claim_str,
                        category=str(raw.get("category") or "general"),
                        source_expedition=str(raw.get("source_expedition") or "WISH-V2-M02"),
                        expected_verdict=raw.get("expected_verdict"),
                        notes=str(raw.get("notes") or ""),
                    )
                )
        return items

    path = Path(source)
    text = path.read_text(encoding="utf-8")
    stripped = text.strip()
    if stripped.startswith("{") or stripped.startswith("["):
        data = json.loads(stripped)
        if isinstance(data, dict) and isinstance(data.get("entities"), list):
            return load_batch_items(data["entities"])
        if isinstance(data, list):
            return load_batch_items(data)

    extracted = extract_claims_from_dossier(text, max_claims=500)
    return [BatchItem(item_id=f"CLAIM-{idx:03d}", claim=c) for idx, c in enumerate(extracted, start=1)]


def _ledger_entry(item: BatchItem, receipt: VerificationReceipt, filename: str) -> dict[str, Any]:
    p = receipt.payload
    return {
        "id": item.item_id,
        "entity_id": item.item_id,
        "category": item.category,
        "source_expedition": item.source_expedition,
        "claim": item.claim,
        "claim_type": str(p.claim_type),
        "receipt_id": p.receipt_id,
        "receipt_file": f"./receipts/{filename}",
        "issued_at": p.issued_at,
        "verdict_tier": str(p.verdict_tier),
        "expected_verdict": item.expected_verdict,
        "reachable": p.reachable,
        "corroborated_sources": p.corroborated_sources,
        "authorities_queried": p.metrics.independent_authorities_queried,
        "contradiction_count": len(p.contradictions),
        "trap_signals": p.metrics.trap_signals,
        "canonical_sha256": receipt.signature.canonical_sha256,
        "rekor_anchored": receipt.rekor is not None,
        "rekor_log_index": receipt.rekor.log_index if receipt.rekor else None,
        "rekor_entry_uuid": receipt.rekor.entry_uuid if receipt.rekor else None,
        "rekor_entry_url": receipt.rekor.entry_url if receipt.rekor else None,
        "summary": p.summary,
        "notes": item.notes,
    }


async def run_batch_verification(
    items: list[BatchItem],
    *,
    engine: TriangulationEngine,
    out_dir: Path | None = None,
    ledger_path: Path | None = None,
    anchor_rekor: bool = False,
    concurrency: int = 4,
    rekor_pacing_s: float = 0.25,
    resume: bool = True,
    persist: bool = True,
    progress_cb: Any = None,
) -> tuple[dict[str, Any], list[VerificationReceipt]]:
    """Run bounded-concurrency, resumable batch verification and emit corpus_ledger.json."""
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)

    sem = asyncio.Semaphore(max(1, concurrency))
    rekor_lock = asyncio.Lock()
    receipts_by_id: dict[str, VerificationReceipt] = {}
    entries_by_id: dict[str, dict[str, Any]] = {}
    errors: list[dict[str, Any]] = []
    done_count = 0

    async def _process_one(item: BatchItem) -> None:
        nonlocal done_count
        fname = f"{_safe_filename(item.item_id)}.json"
        dest_file = (out_dir / fname) if out_dir is not None else None

        # Resumable checkpoint: reuse already-sealed valid receipt if present
        if resume and dest_file is not None and dest_file.exists():
            try:
                existing_data = json.loads(dest_file.read_text(encoding="utf-8"))
                off = verify_receipt_offline(existing_data)
                if off.valid:
                    existing_r = VerificationReceipt.model_validate(existing_data)
                    if (not anchor_rekor) or (existing_r.rekor is not None):
                        receipts_by_id[item.item_id] = existing_r
                        entries_by_id[item.item_id] = _ledger_entry(item, existing_r, fname)
                        done_count += 1
                        if progress_cb:
                            progress_cb(done_count, len(items), item, existing_r, True)
                        return
                    # Upgrade valid local receipt with live Rekor anchor
                    async with rekor_lock:
                        anchored_r = await anchor_receipt_to_rekor(existing_r, rekor_url=engine.rekor_url)
                        if rekor_pacing_s > 0:
                            await asyncio.sleep(rekor_pacing_s)
                    dest_file.write_text(anchored_r.model_dump_json(indent=2) + "\n", encoding="utf-8")
                    if persist and engine.store is not None:
                        engine.store.save(anchored_r)
                    receipts_by_id[item.item_id] = anchored_r
                    entries_by_id[item.item_id] = _ledger_entry(item, anchored_r, fname)
                    done_count += 1
                    if progress_cb:
                        progress_cb(done_count, len(items), item, anchored_r, False)
                    return
            except Exception:
                pass

        async with sem:
            try:
                receipt = await engine.verify(item.claim, anchor_rekor=False, persist=False)
                if anchor_rekor:
                    async with rekor_lock:
                        receipt = await anchor_receipt_to_rekor(receipt, rekor_url=engine.rekor_url)
                        if rekor_pacing_s > 0:
                            await asyncio.sleep(rekor_pacing_s)

                if dest_file is not None:
                    tmp_file = dest_file.with_suffix(".json.tmp")
                    tmp_file.write_text(receipt.model_dump_json(indent=2) + "\n", encoding="utf-8")
                    tmp_file.replace(dest_file)

                if persist and engine.store is not None:
                    engine.store.save(receipt)

                receipts_by_id[item.item_id] = receipt
                entries_by_id[item.item_id] = _ledger_entry(item, receipt, fname)
                done_count += 1
                if progress_cb:
                    progress_cb(done_count, len(items), item, receipt, False)
            except Exception as exc:
                errors.append({"id": item.item_id, "claim": item.claim, "error": f"{type(exc).__name__}: {exc}"})
                done_count += 1
                if progress_cb:
                    progress_cb(done_count, len(items), item, None, False)

    await asyncio.gather(*[_process_one(it) for it in items])

    ordered_entries = [entries_by_id[it.item_id] for it in items if it.item_id in entries_by_id]
    ordered_receipts = [receipts_by_id[it.item_id] for it in items if it.item_id in receipts_by_id]

    verdict_counts: dict[str, int] = {}
    category_counts: dict[str, int] = {}
    rekor_count = 0
    for ent in ordered_entries:
        vt = str(ent["verdict_tier"])
        cat = str(ent["category"])
        verdict_counts[vt] = verdict_counts.get(vt, 0) + 1
        category_counts[cat] = category_counts.get(cat, 0) + 1
        if ent["rekor_anchored"]:
            rekor_count += 1

    _, _, key_id, alg = load_or_create_signing_key(key_path=engine.key_path, algorithm=engine.signing_algorithm)

    ledger: dict[str, Any] = {
        "schema_version": "verify-anytruth/corpus-ledger/v1",
        "expedition_id": "EXP-WISH-V2-M02-CC02F4",
        "wish_id": "WISH-V2-M02",
        "generated_at": utc_now_iso(),
        "signing_algorithm": alg,
        "signing_key_id": key_id,
        "pinned_rekor_log_id": SIGSTORE_REKOR_LOG_ID,
        "counts": {
            "total": len(ordered_entries),
            "rekor_anchored": rekor_count,
            "corroborated": verdict_counts.get("CORROBORATED", 0),
            "contradicted": verdict_counts.get("CONTRADICTED", 0),
            "trap_detected": verdict_counts.get("TRAP_DETECTED", 0),
            "inconclusive": verdict_counts.get("INCONCLUSIVE", 0),
        },
        "summary": {
            "requested": len(items),
            "sealed": len(ordered_entries),
            "errors": len(errors),
            "rekor_anchored": rekor_count,
            "verdict_counts": verdict_counts,
            "category_counts": category_counts,
        },
        "errors": errors,
        "entries": ordered_entries,
    }

    if ledger_path is not None:
        ledger_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_l = ledger_path.with_suffix(".json.tmp")
        tmp_l.write_text(json.dumps(ledger, indent=2) + "\n", encoding="utf-8")
        tmp_l.replace(ledger_path)

    return ledger, ordered_receipts
