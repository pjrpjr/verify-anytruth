"""SQLite WAL persistence store for signed Verification Receipts."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from verify_anytruth.schema import VerificationReceipt

_PROJECT_ROOT = Path(__file__).resolve().parent.parent


def default_db_path() -> Path:
    return _PROJECT_ROOT / "data" / "verify_anytruth.db"


class ReceiptStore:
    """Thread-safe SQLite WAL storage for Verification Receipts and Rekor anchors."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        self.db_path = Path(db_path) if db_path is not None else default_db_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connection() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS receipts (
                    receipt_id TEXT PRIMARY KEY,
                    issued_at TEXT NOT NULL,
                    input_claim TEXT NOT NULL,
                    claim_type TEXT NOT NULL,
                    verdict_tier TEXT NOT NULL,
                    reachable INTEGER,
                    corroborated_sources INTEGER NOT NULL,
                    contradiction_count INTEGER NOT NULL,
                    canonical_sha256 TEXT NOT NULL,
                    rekor_log_index INTEGER,
                    rekor_entry_url TEXT,
                    receipt_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_receipts_claim ON receipts(input_claim);
                CREATE INDEX IF NOT EXISTS idx_receipts_verdict ON receipts(verdict_tier);
                CREATE INDEX IF NOT EXISTS idx_receipts_sha256 ON receipts(canonical_sha256);
                CREATE INDEX IF NOT EXISTS idx_receipts_issued ON receipts(issued_at DESC);
                """
            )

    def save(self, receipt: VerificationReceipt) -> None:
        p = receipt.payload
        reachable_int: int | None = None if p.reachable is None else (1 if p.reachable else 0)
        rekor_idx = receipt.rekor.log_index if receipt.rekor else None
        rekor_url = receipt.rekor.entry_url if receipt.rekor else None
        raw_json = receipt.model_dump_json()

        with self._connection() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO receipts (
                    receipt_id, issued_at, input_claim, claim_type, verdict_tier,
                    reachable, corroborated_sources, contradiction_count,
                    canonical_sha256, rekor_log_index, rekor_entry_url, receipt_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    p.receipt_id,
                    p.issued_at,
                    p.input_claim,
                    str(p.claim_type),
                    str(p.verdict_tier),
                    reachable_int,
                    p.corroborated_sources,
                    len(p.contradictions),
                    receipt.signature.canonical_sha256,
                    rekor_idx,
                    rekor_url,
                    raw_json,
                ),
            )

    def get(self, receipt_id: str) -> VerificationReceipt | None:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT receipt_json FROM receipts WHERE receipt_id = ?",
                (receipt_id,),
            ).fetchone()
        if row is None:
            return None
        return VerificationReceipt.model_validate_json(row["receipt_json"])

    def get_by_sha256(self, canonical_sha256: str) -> VerificationReceipt | None:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT receipt_json FROM receipts WHERE canonical_sha256 = ? ORDER BY issued_at DESC LIMIT 1",
                (canonical_sha256,),
            ).fetchone()
        if row is None:
            return None
        return VerificationReceipt.model_validate_json(row["receipt_json"])

    def list_recent(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connection() as conn:
            rows = conn.execute(
                """
                SELECT receipt_id, issued_at, input_claim, claim_type, verdict_tier,
                       reachable, corroborated_sources, contradiction_count,
                       canonical_sha256, rekor_log_index, rekor_entry_url
                FROM receipts
                ORDER BY issued_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        results: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            if d["reachable"] is not None:
                d["reachable"] = bool(d["reachable"])
            results.append(d)
        return results

    def count(self) -> int:
        with self._connection() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM receipts").fetchone()
        return int(row["cnt"]) if row else 0

    def metrics_summary(self) -> dict[str, Any]:
        with self._connection() as conn:
            total = int(conn.execute("SELECT COUNT(*) FROM receipts").fetchone()[0])
            rekor_cnt = int(
                conn.execute("SELECT COUNT(*) FROM receipts WHERE rekor_log_index IS NOT NULL").fetchone()[0]
            )
            verdict_rows = conn.execute(
                "SELECT verdict_tier, COUNT(*) AS cnt FROM receipts GROUP BY verdict_tier"
            ).fetchall()
            type_rows = conn.execute(
                "SELECT claim_type, COUNT(*) AS cnt FROM receipts GROUP BY claim_type"
            ).fetchall()
        return {
            "total_receipts": total,
            "rekor_anchored_receipts": rekor_cnt,
            "verdict_counts": {str(r["verdict_tier"]): int(r["cnt"]) for r in verdict_rows},
            "claim_type_counts": {str(r["claim_type"]): int(r["cnt"]) for r in type_rows},
        }

    def export_jsonl(self, out_path: Path | str) -> int:
        dest = Path(out_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        with self._connection() as conn:
            rows = conn.execute("SELECT receipt_json FROM receipts ORDER BY issued_at ASC").fetchall()
        with dest.open("w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(json.loads(r["receipt_json"]), separators=(",", ":")) + "\n")
        return len(rows)
