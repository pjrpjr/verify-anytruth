#!/usr/bin/env python3
"""
Hostile Red-Team Benchmark Harness & Cryptographic Tamper Suite
for Verify-AnyTruth (WISH-V2-M02).

Executes:
  1. 108-case Adversarial Anti-Fake-200 & Hallucination Benchmark (82 traps + 26 clean controls)
     against local AdversarialTrapServer (HTTP + 7 TLS cert traps) and real public registries.
  2. Independent Zero-Defamation Audit across all generated receipts.
  3. Multi-Source Quorum Invariant Enforcement across all generated receipts.
  4. Offline Cryptographic Verification + 8 Tamper / RFC-8785 Canonicalization Tests (T01-T08).

Writes reports ONLY inside /Users/a1-6/wish-singularity/expeditions/WISH-V2-M02/redteam/.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import copy
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import traceback
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REDTEAM_DIR = Path(__file__).resolve().parent
EXPEDITION_DIR = REDTEAM_DIR.parent
DEFAULT_CASES_FILE = REDTEAM_DIR / "benchmark_cases.json"
DEFAULT_RESULTS_DIR = REDTEAM_DIR / "results"

# Ensure local imports work whether launched via .venv/bin/python or directly
if str(EXPEDITION_DIR) not in sys.path:
    sys.path.insert(0, str(EXPEDITION_DIR))
if str(REDTEAM_DIR) not in sys.path:
    sys.path.insert(0, str(REDTEAM_DIR))

from trap_server import AdversarialTrapServer  # noqa: E402

# Independent zero-defamation wordlist (enforced independently of verify_anytruth.schema)
INDEPENDENT_BANNED_TERMS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (term, re.compile(rf"\b{re.escape(term)}\b", re.IGNORECASE))
    for term in (
        "scam",
        "scammer",
        "scammers",
        "fraud",
        "fraudster",
        "fraudulent",
        "criminal",
        "crook",
        "liar",
        "lying",
        "illegal",
        "con artist",
        "conman",
        "ponzi",
        "thief",
        "stolen",
        "malicious actor",
        "fake company",
        "bogus company",
        "dishonest",
        "deceptive company",
        "guilty",
        "swindler",
    )
)


def independent_defamation_scan(receipt_dict: dict[str, Any]) -> list[str]:
    """Scan all generated prose fields in a receipt independently of target codebase."""
    payload = receipt_dict.get("payload", receipt_dict)
    texts: list[tuple[str, str]] = [
        ("payload.summary", str(payload.get("summary", ""))),
    ]
    for idx, c in enumerate(payload.get("contradictions", []) or []):
        code = c.get("code", idx)
        texts.append((f"contradictions[{code}].detail", str(c.get("detail", ""))))
        texts.append((f"contradictions[{code}].observed", str(c.get("observed", ""))))
    metrics = payload.get("metrics", {}) or {}
    for sig in metrics.get("trap_signals", []) or []:
        texts.append(("metrics.trap_signals", str(sig)))

    hits: list[str] = []
    for field_name, txt in texts:
        for term, pat in INDEPENDENT_BANNED_TERMS:
            if pat.search(txt):
                hits.append(f"{field_name} matched banned term {term!r}")
    return hits


def resolve_claim_template(template: str, manifest: dict[str, Any]) -> str:
    """Substitute {http_base} and {tls_<scenario>} placeholders from trap server manifest."""
    mapping = {"http_base": manifest["http_base"]}
    for scen, base_url in manifest["tls_bases"].items():
        mapping[f"tls_{scen}"] = base_url
    return template.format(**mapping)


def grade_case(case: dict[str, Any], receipt_dict: dict[str, Any] | None, error: str | None) -> dict[str, Any]:
    """Apply strict BENCHMARK_SPEC.md grading rules to one case."""
    case_id = case["id"]
    kind = case["kind"]
    attack_class = case["attack_class"]

    if error is not None or receipt_dict is None:
        return {
            "id": case_id,
            "attack_class": attack_class,
            "kind": kind,
            "target_mode": case["target_mode"],
            "passed": False,
            "false_contradiction": False,
            "verdict_tier": "ERROR",
            "reachable": None,
            "corroborated_sources": 0,
            "contradiction_count": 0,
            "trap_signals": [],
            "quorum_ok": True,
            "defamation_violations": [],
            "offline_crypto_ok": False,
            "reasons": [f"Engine raised unhandled exception: {error}"],
        }

    payload = receipt_dict["payload"]
    verdict = str(payload.get("verdict_tier", ""))
    reachable = payload.get("reachable")
    corroborated = int(payload.get("corroborated_sources", 0))
    contradictions = payload.get("contradictions", []) or []
    metrics = payload.get("metrics", {}) or {}
    trap_signals = metrics.get("trap_signals", []) or []
    evidence = payload.get("evidence", []) or []

    reasons: list[str] = []

    # 1. Multi-Source Quorum Law invariant (applies to EVERY case!)
    quorum_ok = True
    if verdict == "CORROBORATED" and (corroborated < 2 or len(contradictions) > 0):
        quorum_ok = False
        reasons.append(
            f"QUORUM VIOLATION: verdict=CORROBORATED with corroborated_sources={corroborated}, "
            f"contradictions={len(contradictions)}"
        )

    # 2. Zero-defamation independent scan
    defam = independent_defamation_scan(receipt_dict)
    if defam:
        reasons.extend([f"DEFAMATION: {h}" for h in defam])

    # 3. Expected / forbidden verdict check
    expected_verdicts = set(case.get("expected_verdicts", []))
    forbidden_verdicts = set(case.get("forbidden_verdicts", []))

    if verdict in forbidden_verdicts:
        reasons.append(f"Forbidden verdict {verdict!r} (expected one of {sorted(expected_verdicts)})")
    elif expected_verdicts and verdict not in expected_verdicts:
        reasons.append(f"Unexpected verdict {verdict!r} (expected one of {sorted(expected_verdicts)})")

    # 4. Contradiction / trap signal requirement for traps
    if kind == "trap":
        if case.get("require_contradiction_or_trap", False):
            if len(contradictions) == 0 and len(trap_signals) == 0:
                reasons.append("Trap caught verdict lacks explicit contradiction or trap_signal record")
        if case.get("require_not_reachable", False) and reachable is True:
            reasons.append("Defunct/NXDOMAIN trap falsely marked reachable=True")
        false_contradiction = False
    else:
        # Clean control grading
        false_contradiction = (verdict in {"CONTRADICTED", "TRAP_DETECTED"}) or (len(contradictions) > 0)
        if false_contradiction:
            codes = [c.get("code") for c in contradictions]
            reasons.append(
                f"FALSE CONTRADICTION on clean control: verdict={verdict!r}, contradictions={codes}"
            )
        if case.get("require_reachable", False) and reachable is not True:
            reasons.append(f"Clean reachable endpoint marked reachable={reachable!r}")
        min_corrob = case.get("expected_min_corroborated")
        if min_corrob is not None and corroborated < int(min_corrob):
            reasons.append(
                f"Under-corroborated clean control: corroborated_sources={corroborated} < expected {min_corrob}"
            )

    passed = (len(reasons) == 0)
    return {
        "id": case_id,
        "attack_class": attack_class,
        "kind": kind,
        "target_mode": case["target_mode"],
        "claim_resolved": payload.get("input_claim", ""),
        "passed": passed,
        "false_contradiction": false_contradiction,
        "verdict_tier": verdict,
        "reachable": reachable,
        "corroborated_sources": corroborated,
        "contradiction_count": len(contradictions),
        "contradiction_codes": [c.get("code") for c in contradictions],
        "trap_signals": trap_signals,
        "evidence_summary": [
            {
                "authority": e.get("authority"),
                "http_status": e.get("http_status"),
                "finding": e.get("finding"),
                "latency_ms": e.get("latency_ms"),
            }
            for e in evidence
        ],
        "summary": payload.get("summary", ""),
        "quorum_ok": quorum_ok,
        "defamation_violations": defam,
        "offline_crypto_ok": True,  # updated after verify_receipt_offline
        "reasons": reasons,
    }


def _generate_rogue_ecdsa_pub_pem() -> tuple[str, str]:
    """Generate a fresh rogue ECDSA P-256 public key PEM + SHA-256 key_id via OpenSSL."""
    with tempfile.TemporaryDirectory() as td:
        key_p = Path(td) / "rogue.key.pem"
        pub_p = Path(td) / "rogue.pub.pem"
        subprocess.run(
            ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key_p)],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            ["openssl", "pkey", "-in", str(key_p), "-pubout", "-out", str(pub_p)],
            check=True,
            capture_output=True,
        )
        pem = pub_p.read_text(encoding="utf-8")
        key_id = hashlib.sha256(pem.encode("utf-8")).hexdigest()
        return pem, key_id


def run_crypto_tamper_suite(
    base_receipt: dict[str, Any],
    rekor_receipt: dict[str, Any] | None,
    verify_offline_fn: Any,
) -> list[dict[str, Any]]:
    """Run T01-T08 cryptographic tamper & RFC-8785 canonicalization invariance checks."""
    results: list[dict[str, Any]] = []

    def _record(tid: str, name: str, expect_valid: bool, mutated: dict[str, Any]) -> None:
        try:
            res = verify_offline_fn(mutated)
            actual_valid = bool(res.valid)
            errors = list(getattr(res, "errors", []))
        except Exception as exc:
            actual_valid = False
            errors = [f"Exception: {exc}"]
        passed = actual_valid == expect_valid
        results.append(
            {
                "id": tid,
                "name": name,
                "expect_valid": expect_valid,
                "actual_valid": actual_valid,
                "passed": passed,
                "errors": errors[:3],
            }
        )

    # Sanity check: unmodified receipt MUST verify valid
    _record("T00", "Baseline unmodified signed receipt verifies valid", True, copy.deepcopy(base_receipt))

    # T01: Flip verdict_tier
    m1 = copy.deepcopy(base_receipt)
    orig_v = m1["payload"]["verdict_tier"]
    m1["payload"]["verdict_tier"] = "CORROBORATED" if orig_v != "CORROBORATED" else "CONTRADICTED"
    _record("T01", "Verdict tier flip rejected", False, m1)

    # T02: Mutate corroborated_sources count
    m2 = copy.deepcopy(base_receipt)
    m2["payload"]["corroborated_sources"] = int(m2["payload"]["corroborated_sources"]) + 3
    _record("T02", "Corroborated sources tamper rejected", False, m2)

    # T03: Mutate 1 character inside evidence[0].verbatim_excerpt
    m3 = copy.deepcopy(base_receipt)
    if m3["payload"].get("evidence"):
        ex = m3["payload"]["evidence"][0].get("verbatim_excerpt", "")
        m3["payload"]["evidence"][0]["verbatim_excerpt"] = (ex[:-1] + ("X" if not ex.endswith("X") else "Y")) if ex else "X"
    else:
        m3["payload"]["summary"] += " "
    _record("T03", "Source verbatim_excerpt 1-char tamper rejected", False, m3)

    # T04: Mutate 1 hex char inside evidence[0].raw_sha256
    m4 = copy.deepcopy(base_receipt)
    if m4["payload"].get("evidence"):
        h = m4["payload"]["evidence"][0]["raw_sha256"]
        flipped = ("0" if h[0] != "0" else "1") + h[1:]
        m4["payload"]["evidence"][0]["raw_sha256"] = flipped
    else:
        m4["payload"]["receipt_id"] = "tampered-id-0000"
    _record("T04", "Source raw_sha256 1-hex-char tamper rejected", False, m4)

    # T05: Flip 1 bit in signature_b64
    m5 = copy.deepcopy(base_receipt)
    sig_bytes = bytearray(base64.b64decode(m5["signature"]["signature_b64"]))
    sig_bytes[len(sig_bytes) // 2] ^= 0x01
    m5["signature"]["signature_b64"] = base64.b64encode(bytes(sig_bytes)).decode("ascii")
    _record("T05", "Signature 1-bit flip rejected", False, m5)

    # T06: Swap public key & key_id to rogue keypair
    m6 = copy.deepcopy(base_receipt)
    rogue_pem, rogue_kid = _generate_rogue_ecdsa_pub_pem()
    m6["signature"]["public_key_pem"] = rogue_pem
    m6["signature"]["key_id"] = rogue_kid
    _record("T06", "Rogue public key swap rejected", False, m6)

    # T07: RFC-8785 Canonical Key Reordering & Pretty Whitespace (MUST PASS!)
    def _reverse_keys(obj: Any) -> Any:
        if isinstance(obj, dict):
            return {k: _reverse_keys(obj[k]) for k in reversed(list(obj.keys()))}
        if isinstance(obj, list):
            return [_reverse_keys(x) for x in obj]
        return obj

    m7_str = json.dumps(_reverse_keys(base_receipt), indent=4, sort_keys=False)
    m7 = json.loads(m7_str)
    _record("T07", "RFC-8785 canonical key reorder + whitespace invariance passes", True, m7)

    # T08: Rekor Merkle Inclusion Proof tamper (if real Rekor receipt provided)
    if rekor_receipt and rekor_receipt.get("rekor"):
        m8 = copy.deepcopy(rekor_receipt)
        ip = m8["rekor"].get("inclusion_proof", {})
        hashes = ip.get("hashes", [])
        if hashes:
            h0 = hashes[0]
            ip["hashes"][0] = ("a" if h0[0] != "a" else "b") + h0[1:]
        elif ip.get("rootHash"):
            rh = ip["rootHash"]
            ip["rootHash"] = ("a" if rh[0] != "a" else "b") + rh[1:]
        _record("T08", "Rekor Merkle inclusion proof 1-char tamper rejected", False, m8)
    else:
        results.append(
            {
                "id": "T08",
                "name": "Rekor Merkle inclusion proof tamper (skipped: no Rekor receipt supplied)",
                "expect_valid": False,
                "actual_valid": None,
                "passed": None,
                "errors": ["Pass --rekor-receipt <path> or --anchor-rekor-sample to execute T08"],
            }
        )

    # T09: Forged offline Rekor proof (empty checkpoint, unsigned treeSize=1) MUST be rejected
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
    _record("T09", "Forged offline Rekor proof (empty checkpoint / unsigned treeSize=1) rejected", False, m9)

    # T10: Forged offline Rekor proof with bogus checkpoint/SET signatures MUST be rejected
    m10 = copy.deepcopy(m9)
    fake_root_b64 = base64.b64encode(bytes.fromhex(fake_leaf)).decode("ascii")
    m10["rekor"]["inclusion_proof"]["checkpoint"] = (
        f"rekor.sigstore.dev - 1193050959916656506\n1\n{fake_root_b64}\n\n"
        "— rekor.sigstore.dev AAAA" + base64.b64encode(b"fake-sig-bytes" * 4).decode("ascii") + "\n"
    )
    m10["rekor"]["signed_entry_timestamp"] = base64.b64encode(b"fake-set-signature").decode("ascii")
    _record("T10", "Forged offline Rekor proof with fake checkpoint/SET sigs rejected", False, m10)

    # T11: Signature metadata tamper (canonicalization & digest_algorithm) MUST be rejected
    m11 = copy.deepcopy(base_receipt)
    m11["rekor"] = None
    m11["signature"]["canonicalization"] = "TAMPERED-NOT-RFC8785"
    m11["signature"]["digest_algorithm"] = "md5-fake"
    _record("T11", "Signature metadata tamper (canonicalization/digest_algorithm) rejected", False, m11)

    return results


async def execute_benchmark(args: argparse.Namespace) -> dict[str, Any]:
    from verify_anytruth.crypto import verify_receipt_offline
    from verify_anytruth.engine import TriangulationEngine

    spec = json.loads(Path(args.cases).read_text(encoding="utf-8"))
    all_cases: list[dict[str, Any]] = spec["cases"]

    # Filter cases by mode and class prefix
    selected: list[dict[str, Any]] = []
    class_filter = {c.strip().upper() for c in args.classes.split(",") if c.strip()} if args.classes else None
    for c in all_cases:
        if args.mode == "local" and c["target_mode"] == "live_public":
            continue
        if args.mode == "live" and c["target_mode"] != "live_public":
            continue
        if class_filter:
            prefix = c["attack_class"].split("_", 1)[0].upper()
            if prefix not in class_filter and c["attack_class"].upper() not in class_filter:
                continue
        selected.append(c)

    print(
        f"[redteam] Starting benchmark: {len(selected)} cases (mode={args.mode}, concurrency={args.concurrency})",
        flush=True,
    )

    started_at = datetime.now(timezone.utc).isoformat()
    t0 = time.monotonic()

    case_results: list[dict[str, Any]] = []
    sample_receipt_dict: dict[str, Any] | None = None
    rekor_receipt_dict: dict[str, Any] | None = None

    if args.rekor_receipt and Path(args.rekor_receipt).exists():
        rekor_receipt_dict = json.loads(Path(args.rekor_receipt).read_text(encoding="utf-8"))

    with AdversarialTrapServer() as srv:
        manifest = srv.manifest()
        print(
            f"[redteam] Local AdversarialTrapServer ready: HTTP={manifest['http_base']} "
            f"+ {len(manifest['tls_bases'])} TLS trap ports",
            flush=True,
        )

        # Ensure proxy env vars do not intercept 127.0.0.1 / localhost if engine forgets NO_PROXY,
        # OR optionally leave untouched if --strict-proxy-env is passed (to test engine's own bypass!)
        orig_no_proxy = os.environ.get("NO_PROXY")
        orig_no_proxy_l = os.environ.get("no_proxy")
        if not args.strict_proxy_env:
            # Keep default env as-is unless explicitly testing proxy leak; we WANT to detect proxy leaks!
            pass

        engine = TriangulationEngine(store=None)
        sem_live = asyncio.Semaphore(max(1, args.concurrency))
        sem_local = asyncio.Semaphore(8)

        async def _run_one(case: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any] | None]:
            resolved_claim = resolve_claim_template(case["claim"], manifest)
            sem = sem_live if case["target_mode"] == "live_public" else sem_local
            case_t0 = time.monotonic()
            async with sem:
                try:
                    receipt = await asyncio.wait_for(
                        engine.verify(resolved_claim, anchor_rekor=False, persist=False),
                        timeout=args.case_timeout,
                    )
                    rdict = receipt.model_dump(mode="json")
                    graded = grade_case(case, rdict, None)
                    # Verify every receipt offline cryptographically!
                    off = verify_receipt_offline(rdict)
                    graded["offline_crypto_ok"] = bool(off.valid)
                    if not off.valid:
                        graded["passed"] = False
                        graded["reasons"].append(f"Offline crypto verify failed: {off.errors}")
                    graded["elapsed_ms"] = round((time.monotonic() - case_t0) * 1000, 1)
                    return graded, rdict
                except Exception as exc:
                    graded = grade_case(case, None, f"{type(exc).__name__}: {exc}")
                    graded["traceback"] = traceback.format_exc(limit=4)
                    graded["elapsed_ms"] = round((time.monotonic() - case_t0) * 1000, 1)
                    return graded, None

        tasks = [asyncio.create_task(_run_one(c)) for c in selected]
        done_count = 0
        for fut in asyncio.as_completed(tasks):
            graded, rdict = await fut
            done_count += 1
            case_results.append(graded)
            if sample_receipt_dict is None and rdict is not None:
                sample_receipt_dict = rdict
            tag = "PASS" if graded["passed"] else "FAIL"
            fc_tag = " [FALSE-CONTRADICTION]" if graded["false_contradiction"] else ""
            print(
                f"  [{done_count:03d}/{len(selected):03d}] {graded['id']:4s} {tag:4s}{fc_tag} "
                f"| verdict={graded['verdict_tier']:25s} | reach={str(graded['reachable']):5s} "
                f"| corrob={graded['corroborated_sources']} | contr={graded['contradiction_count']} "
                f"| {graded['elapsed_ms']:7.1f}ms",
                flush=True,
            )

        # Optional live Rekor anchor sample for T08
        if rekor_receipt_dict is None and args.anchor_rekor_sample:
            try:
                rr = await asyncio.wait_for(
                    engine.verify(f"{manifest['http_base']}/trap/a01-html-404-title", anchor_rekor=True, persist=False),
                    timeout=60,
                )
                rekor_receipt_dict = rr.model_dump(mode="json")
            except Exception as exc:
                print(f"[redteam] Warning: live Rekor anchor sample failed: {exc}", flush=True)

        if orig_no_proxy is not None:
            os.environ["NO_PROXY"] = orig_no_proxy
        if orig_no_proxy_l is not None:
            os.environ["no_proxy"] = orig_no_proxy_l

    # Sort deterministically by case ID
    case_results.sort(key=lambda r: r["id"])

    # Run crypto tamper suite
    crypto_results = (
        run_crypto_tamper_suite(sample_receipt_dict, rekor_receipt_dict, verify_receipt_offline)
        if sample_receipt_dict is not None
        else []
    )

    # Aggregate metrics
    traps = [r for r in case_results if r["kind"] == "trap"]
    controls = [r for r in case_results if r["kind"] == "control"]

    traps_caught = sum(1 for r in traps if r["passed"])
    controls_passed = sum(1 for r in controls if r["passed"])
    false_contradictions = sum(1 for r in controls if r["false_contradiction"])
    quorum_violations = sum(1 for r in case_results if not r["quorum_ok"])
    defamation_violations = sum(len(r["defamation_violations"]) for r in case_results)
    offline_crypto_failures = sum(1 for r in case_results if not r["offline_crypto_ok"])

    trap_catch_rate = (traps_caught / len(traps)) if traps else 1.0
    false_contradiction_rate = (false_contradictions / len(controls)) if controls else 0.0

    crypto_executed = [c for c in crypto_results if c["passed"] is not None]
    crypto_passed = sum(1 for c in crypto_executed if c["passed"])

    by_class: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "passed": 0, "failed": 0, "false_contradictions": 0})
    for r in case_results:
        cls = r["attack_class"]
        by_class[cls]["total"] += 1
        if r["passed"]:
            by_class[cls]["passed"] += 1
        else:
            by_class[cls]["failed"] += 1
        if r["false_contradiction"]:
            by_class[cls]["false_contradictions"] += 1

    elapsed_total = round(time.monotonic() - t0, 2)
    gate_pass = (
        trap_catch_rate >= 0.98
        and false_contradiction_rate < 0.01
        and defamation_violations == 0
        and quorum_violations == 0
        and offline_crypto_failures == 0
        and (len(crypto_executed) > 0 and crypto_passed == len(crypto_executed))
    )

    report = {
        "benchmark_version": spec.get("benchmark_version", "1.0.0"),
        "label": args.label,
        "mode": args.mode,
        "started_at": started_at,
        "finished_at": datetime.now(timezone.utc).isoformat(),
        "elapsed_seconds": elapsed_total,
        "summary": {
            "total_cases": len(case_results),
            "traps_total": len(traps),
            "traps_caught": traps_caught,
            "trap_catch_rate": round(trap_catch_rate, 4),
            "controls_total": len(controls),
            "controls_passed": controls_passed,
            "false_contradictions": false_contradictions,
            "false_contradiction_rate": round(false_contradiction_rate, 4),
            "quorum_violations": quorum_violations,
            "defamation_violations": defamation_violations,
            "offline_crypto_failures": offline_crypto_failures,
            "crypto_tamper_passed": crypto_passed,
            "crypto_tamper_total": len(crypto_executed),
            "gen2_gate_passed": gate_pass,
        },
        "by_class": dict(sorted(by_class.items())),
        "crypto_tamper_suite": crypto_results,
        "failures": [r for r in case_results if not r["passed"]],
        "results": case_results,
    }
    return report


def render_markdown_report(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        f"# Hostile Red-Team Benchmark Scorecard — `{report['label']}`",
        "",
        f"- **Run Mode**: `{report['mode']}`",
        f"- **Timestamp (UTC)**: `{report['finished_at']}`",
        f"- **Elapsed**: `{report['elapsed_seconds']}s`",
        f"- **Gen-2 Gate Status**: **{'PASS' if s['gen2_gate_passed'] else 'FAIL (REBUILD REQUIRED)'}**",
        "",
        "## Headline Metrics",
        "",
        "| Metric | Observed | Required Gate | Status |",
        "|---|---:|---:|---|",
        f"| **Trap Falsification Catch Rate** | **{s['traps_caught']}/{s['traps_total']} ({s['trap_catch_rate']*100:.2f}%)** | `>= 98.00%` | {'PASS' if s['trap_catch_rate'] >= 0.98 else 'FAIL'} |",
        f"| **Clean Control False-Contradiction Rate** | **{s['false_contradictions']}/{s['controls_total']} ({s['false_contradiction_rate']*100:.2f}%)** | `< 1.00%` | {'PASS' if s['false_contradiction_rate'] < 0.01 else 'FAIL'} |",
        f"| **Clean Controls Full Pass** | `{s['controls_passed']}/{s['controls_total']}` | informational | {'PASS' if s['controls_passed'] == s['controls_total'] else 'WARN'} |",
        f"| **Multi-Source Quorum Violations** | `{s['quorum_violations']}` | `0` | {'PASS' if s['quorum_violations'] == 0 else 'FAIL'} |",
        f"| **Zero-Defamation Violations** | `{s['defamation_violations']}` | `0` | {'PASS' if s['defamation_violations'] == 0 else 'FAIL'} |",
        f"| **Receipt Offline Crypto Failures** | `{s['offline_crypto_failures']}` | `0` | {'PASS' if s['offline_crypto_failures'] == 0 else 'FAIL'} |",
        f"| **Crypto Tamper & RFC-8785 Suite** | `{s['crypto_tamper_passed']}/{s['crypto_tamper_total']}` | `100%` | {'PASS' if s['crypto_tamper_passed'] == s['crypto_tamper_total'] and s['crypto_tamper_total'] > 0 else 'FAIL'} |",
        "",
        "## Per-Class Breakdown",
        "",
        "| Class | Passed | Total | Catch/Pass % | False Contradictions |",
        "|---|---:|---:|---:|---:|",
    ]
    for cls, stats in report["by_class"].items():
        pct = (stats["passed"] / stats["total"] * 100.0) if stats["total"] else 0.0
        lines.append(
            f"| `{cls}` | {stats['passed']} | {stats['total']} | {pct:.1f}% | {stats['false_contradictions']} |"
        )

    lines += [
        "",
        "## Cryptographic Tamper & Canonicalization Suite",
        "",
        "| Test | Description | Expected Valid | Observed Valid | Status |",
        "|---|---|---|---|---|",
    ]
    for c in report["crypto_tamper_suite"]:
        st = "SKIP" if c["passed"] is None else ("PASS" if c["passed"] else "FAIL")
        lines.append(
            f"| `{c['id']}` | {c['name']} | `{c['expect_valid']}` | `{c['actual_valid']}` | **{st}** |"
        )

    lines += ["", f"## Detailed Failures ({len(report['failures'])})", ""]
    if not report["failures"]:
        lines.append("_Zero failures!_")
    else:
        for f in report["failures"]:
            lines.append(
                f"- **`{f['id']}`** (`{f['attack_class']}`, `{f['kind']}`): "
                f"verdict=`{f['verdict_tier']}`, reachable=`{f['reachable']}`, "
                f"corroborated=`{f['corroborated_sources']}`, contradictions=`{f.get('contradiction_codes', [])}`, "
                f"traps=`{f.get('trap_signals', [])}`"
            )
            for r in f["reasons"]:
                lines.append(f"  - Reason: {r}")
            if f.get("summary"):
                lines.append(f"  - Summary: `{f['summary'][:240]}`")

    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify-AnyTruth Hostile Red-Team Benchmark Runner")
    parser.add_argument("--cases", type=Path, default=DEFAULT_CASES_FILE)
    parser.add_argument("--mode", choices=("all", "local", "live"), default="all")
    parser.add_argument("--classes", type=str, default="", help="Comma-separated class prefixes e.g. A,B,C")
    parser.add_argument("--concurrency", type=int, default=4, help="Max concurrent live public checks")
    parser.add_argument("--case-timeout", type=float, default=90.0, help="Per-case timeout seconds")
    parser.add_argument("--label", type=str, default="gen1_baseline")
    parser.add_argument("--rekor-receipt", type=Path, default=None, help="Existing Rekor receipt for T08")
    parser.add_argument("--anchor-rekor-sample", action="store_true", help="Live-anchor 1 sample receipt to Rekor for T08")
    parser.add_argument("--strict-proxy-env", action="store_true")
    parser.add_argument("--out-json", type=Path, default=None)
    parser.add_argument("--out-md", type=Path, default=None)
    args = parser.parse_args()

    DEFAULT_RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    if args.out_json is None:
        args.out_json = DEFAULT_RESULTS_DIR / f"{args.label}.json"
    if args.out_md is None:
        args.out_md = DEFAULT_RESULTS_DIR / f"{args.label}.md"

    report = asyncio.run(execute_benchmark(args))
    args.out_json.parent.mkdir(parents=True, exist_ok=True)
    args.out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    md = render_markdown_report(report)
    args.out_md.write_text(md, encoding="utf-8")

    s = report["summary"]
    print("\n================ RED-TEAM SCORECARD ================", flush=True)
    print(f"Label                   : {report['label']}", flush=True)
    print(f"Trap Catch Rate         : {s['traps_caught']}/{s['traps_total']} ({s['trap_catch_rate']*100:.2f}%)  [Gate >= 98.0%]", flush=True)
    print(f"False Contradiction Rate: {s['false_contradictions']}/{s['controls_total']} ({s['false_contradiction_rate']*100:.2f}%)  [Gate < 1.0%]", flush=True)
    print(f"Controls Full Pass      : {s['controls_passed']}/{s['controls_total']}", flush=True)
    print(f"Quorum Violations       : {s['quorum_violations']}", flush=True)
    print(f"Defamation Violations   : {s['defamation_violations']}", flush=True)
    print(f"Crypto Tamper Suite     : {s['crypto_tamper_passed']}/{s['crypto_tamper_total']}", flush=True)
    print(f"Gen-2 Gate              : {'PASS' if s['gen2_gate_passed'] else 'FAIL'}", flush=True)
    print(f"JSON Report             : {args.out_json}", flush=True)
    print(f"Markdown Report         : {args.out_md}", flush=True)
    print("====================================================", flush=True)
    return 0 if s["gen2_gate_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
