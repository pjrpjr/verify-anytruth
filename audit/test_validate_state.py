#!/usr/bin/env python3
"""Self-test suite for WISH-V2-M02 independent R22 Art. 25 validator (audit/validate_state.py).

Covers WISH_STATE.json schema, R22 zero-simulation gates, workspace guardrails,
RFC-8785 tamper detection, detached ECDSA P-256 signing, CRIT-01 Rekor ECDSA P-256
SET & Signed-Checkpoint verification (X01/X02/X03), CRIT-02 unreachable domain quorum,
multi-source quorum law, and zero-defamation compliance.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

AUDIT_DIR = Path(__file__).resolve().parent
if str(AUDIT_DIR) not in sys.path:
    sys.path.insert(0, str(AUDIT_DIR))

import validate_state as vs  # noqa: E402


def _make_base_state() -> dict:
    return {
        "expedition_id": "EXP-WISH-V2-M02-TEST01",
        "wish_id": "WISH-V2-M02",
        "wish_name": "Verify-AnyTruth",
        "generation": 1,
        "phase": "gen1_recon",
        "state": "running",
        "external_receipts_count": 0,
        "external_usd_cents": 0,
        "receipts": [],
        "human_root_blockers": [],
        "s3a_salvage_notes": [],
        "fuel_allocation_usd": 6.0,
        "created_at": "2026-12-03T23:03:54Z",
        "updated_at": "2026-12-03T23:10:00Z",
    }


def _gen_ecdsa_keypair(tmpdir: Path, prefix: str) -> tuple[Path, str, str]:
    priv_f = tmpdir / f"{prefix}_priv.pem"
    pub_f = tmpdir / f"{prefix}_pub.pem"
    subprocess.run(
        ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(priv_f)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["openssl", "pkey", "-in", str(priv_f), "-pubout", "-out", str(pub_f)],
        check=True,
        capture_output=True,
    )
    pub_pem = pub_f.read_text(encoding="utf-8")
    key_id = vs.spki_der_sha256(pub_pem)
    return priv_f, pub_pem, key_id


def _sign_ecdsa_sha256(tmpdir: Path, priv_f: Path, data: bytes, tag: str) -> bytes:
    msg_f = tmpdir / f"{tag}_msg.bin"
    sig_f = tmpdir / f"{tag}_sig.bin"
    msg_f.write_bytes(data)
    subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", str(priv_f), "-out", str(sig_f), str(msg_f)],
        check=True,
        capture_output=True,
    )
    return sig_f.read_bytes()


def _generate_ecdsa_signed_receipt(tmpdir: Path, *, rekor: bool = True) -> tuple[dict, str]:
    """Create an ECDSA P-256 signed receipt + cryptographically signed test Rekor entry.

    Returns (receipt_dict, test_rekor_public_key_pem).
    """
    priv_f, pub_pem, key_id = _gen_ecdsa_keypair(tmpdir, "receipt")
    rekor_priv_f, rekor_pub_pem, rekor_log_id = _gen_ecdsa_keypair(tmpdir, "rekor_log")

    payload = {
        "schema_version": "verify-anytruth/receipt/v1",
        "receipt_id": "rcpt_test_0001",
        "issued_at": "2026-12-03T23:20:00Z",
        "input_claim": "github.com",
        "claim_type": "domain",
        "predicates": [{"type": "domain_liveness", "domain": "github.com"}],
        "reachable": True,
        "corroborated_sources": 2,
        "contradictions": [],
        "verdict_tier": "CORROBORATED",
        "metrics": {
            "reachable": True,
            "corroborated_sources": 2,
            "independent_authorities_queried": 2,
            "contradiction_count": 0,
            "trap_signals": [],
        },
        "summary": "Primary DNS and RDAP records corroborate active registration for github.com.",
        "quorum_rule": "min_2_independent_authorities_and_0_contradictions",
        "evidence": [
            {
                "authority": "cloudflare-doh",
                "url": "https://cloudflare-dns.com/dns-query?name=github.com&type=A",
                "fetched_at": "2026-12-03T23:19:58Z",
                "http_status": 200,
                "raw_sha256": hashlib.sha256(b"cf-dns-response").hexdigest(),
                "tls_leaf_sha256": hashlib.sha256(b"cf-tls").hexdigest(),
                "verbatim_excerpt": "Status=0 Answer=140.82.114.4",
                "finding": "corroborates",
                "latency_ms": 42.5,
                "structured": {"status": 0},
            },
            {
                "authority": "verisign-rdap",
                "url": "https://rdap.verisign.com/com/v1/domain/github.com",
                "fetched_at": "2026-12-03T23:19:59Z",
                "http_status": 200,
                "raw_sha256": hashlib.sha256(b"rdap-response").hexdigest(),
                "tls_leaf_sha256": hashlib.sha256(b"rdap-tls").hexdigest(),
                "verbatim_excerpt": "ldhName=GITHUB.COM status=client delete prohibited",
                "finding": "corroborates",
                "latency_ms": 88.0,
                "structured": {"ldhName": "GITHUB.COM"},
            },
        ],
    }

    canon_bytes = vs.jcs_canonicalize(payload).encode("utf-8")
    digest_hex = hashlib.sha256(canon_bytes).hexdigest()
    sig_b64 = base64.b64encode(_sign_ecdsa_sha256(tmpdir, priv_f, canon_bytes, "rcpt")).decode("ascii")

    receipt: dict = {
        "payload": payload,
        "signature": {
            "canonicalization": "RFC-8785",
            "digest_algorithm": "sha256",
            "canonical_sha256": digest_hex,
            "signature_algorithm": "ecdsa-p256-sha256",
            "signature_b64": sig_b64,
            "public_key_pem": pub_pem,
            "key_id": key_id,
        },
        "rekor": None,
    }

    if rekor:
        hashedrekord = {
            "apiVersion": "0.0.1",
            "kind": "hashedrekord",
            "spec": {
                "data": {"hash": {"algorithm": "sha256", "value": digest_hex}},
                "signature": {
                    "content": sig_b64,
                    "publicKey": {
                        "content": base64.b64encode(pub_pem.encode("utf-8")).decode("ascii")
                    },
                },
            },
        }
        body_bytes = json.dumps(hashedrekord, separators=(",", ":")).encode("utf-8")
        body_b64 = base64.b64encode(body_bytes).decode("ascii")
        integrated_time = 1796339000
        global_log_index = 101

        # Valid 3-leaf RFC 6962 Merkle tree (shard-local index 1)
        leaf0 = hashlib.sha256(b"\x00" + b"leaf-zero").digest()
        leaf1 = hashlib.sha256(b"\x00" + body_bytes).digest()
        leaf2 = hashlib.sha256(b"\x00" + b"leaf-two").digest()
        node01 = hashlib.sha256(b"\x01" + leaf0 + leaf1).digest()
        root = hashlib.sha256(b"\x01" + node01 + leaf2).digest()
        root_b64 = base64.b64encode(root).decode("ascii")

        # Sign SET with test Rekor keypair
        set_obj = {
            "body": body_b64,
            "integratedTime": integrated_time,
            "logID": rekor_log_id,
            "logIndex": global_log_index,
        }
        set_sig = _sign_ecdsa_sha256(
            tmpdir, rekor_priv_f, vs.jcs_canonicalize(set_obj).encode("utf-8"), "set"
        )
        set_b64 = base64.b64encode(set_sig).decode("ascii")

        # Sign Checkpoint signed note with 4-byte key hint || ECDSA DER sig
        note_body = f"rekor.sigstore.dev - 1193050959916656506\n3\n{root_b64}"
        cp_der = _sign_ecdsa_sha256(tmpdir, rekor_priv_f, (note_body + "\n").encode("utf-8"), "cp")
        key_hint = bytes.fromhex(rekor_log_id[:8])
        cp_sig_b64 = base64.b64encode(key_hint + cp_der).decode("ascii")
        checkpoint = f"{note_body}\n\n\u2014 rekor.sigstore.dev {cp_sig_b64}\n"

        receipt["rekor"] = {
            "rekor_url": "https://rekor.sigstore.dev",
            "entry_uuid": "a" * 64,
            "log_index": global_log_index,
            "log_id": rekor_log_id,
            "integrated_time": integrated_time,
            "entry_url": f"https://rekor.sigstore.dev/api/v1/log/entries?logIndex={global_log_index}",
            "body_b64": body_b64,
            "inclusion_proof": {
                "logIndex": 1,
                "treeSize": 3,
                "hashes": [leaf0.hex(), leaf2.hex()],
                "rootHash": root.hex(),
                "checkpoint": checkpoint,
            },
            "signed_entry_timestamp": set_b64,
        }

    return receipt, rekor_pub_pem


class TestWishStateValidator(unittest.TestCase):
    def _run_state_check(self, state_obj: dict) -> vs.AuditReport:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            (ws / "WISH_STATE.json").write_text(json.dumps(state_obj), encoding="utf-8")
            report = vs.AuditReport(workspace=str(ws), checked_at="2026-12-03T23:20:00Z")
            vs.validate_wish_state(ws, report, verify_external=False)
            return report

    def test_valid_gen1_state_passes(self) -> None:
        rep = self._run_state_check(_make_base_state())
        self.assertTrue(rep.passed, msg=[c.to_dict() for c in rep.checks if not c.passed])

    def test_generation_phase_mismatch_fails(self) -> None:
        st = _make_base_state()
        st["generation"] = 2
        st["phase"] = "gen1_recon"
        rep = self._run_state_check(st)
        self.assertFalse(rep.passed)

    def test_simulated_localhost_receipt_rejected(self) -> None:
        st = _make_base_state()
        st["external_receipts_count"] = 1
        st["receipts"] = [
            {
                "receipt_id": "RCPT-001",
                "kind": "external_verification",
                "proof_url_or_hash": "https://127.0.0.1:8000/receipt/1",
                "verified_at": "2026-12-03T23:20:00Z",
            }
        ]
        rep = self._run_state_check(st)
        self.assertFalse(rep.passed)

    def test_testnet_external_usd_rejected(self) -> None:
        st = _make_base_state()
        st["external_receipts_count"] = 1
        st["external_usd_cents"] = 5
        st["receipts"] = [
            {
                "receipt_id": "RCPT-USD-001",
                "kind": "external_usd",
                "proof_url_or_hash": "https://sepolia.basescan.org/tx/0x" + "1" * 64,
                "verified_at": "2026-12-03T23:20:00Z",
            }
        ]
        rep = self._run_state_check(st)
        self.assertFalse(rep.passed)

    def test_self_owned_pr_rejected_for_external_merge(self) -> None:
        st = _make_base_state()
        st["external_receipts_count"] = 1
        st["receipts"] = [
            {
                "receipt_id": "RCPT-PR-001",
                "kind": "external_merge",
                "proof_url_or_hash": "https://github.com/pjrpjr/verify-anytruth/pull/1",
                "verified_at": "2026-12-03T23:20:00Z",
            }
        ]
        rep = self._run_state_check(st)
        self.assertFalse(rep.passed)

    def test_graduation_without_3_receipts_fails(self) -> None:
        st = _make_base_state()
        st["generation"] = 4
        st["phase"] = "gen4_external_proof"
        st["state"] = "graduated"
        st["external_receipts_count"] = 1
        st["receipts"] = [
            {
                "receipt_id": "RCPT-001",
                "kind": "external_verification",
                "proof_url_or_hash": "https://rekor.sigstore.dev/api/v1/log/entries?logIndex=4114945841",
                "verified_at": "2026-12-03T23:20:00Z",
            }
        ]
        rep = self._run_state_check(st)
        self.assertFalse(rep.passed)

    def test_s3a_salvage_at_gen1_rejected(self) -> None:
        st = _make_base_state()
        st["state"] = "s3a_salvaged"
        st["s3a_salvage_notes"] = ["Too early"]
        rep = self._run_state_check(st)
        self.assertFalse(rep.passed)


class TestWorkspaceGuardrails(unittest.TestCase):
    def _make_clean_ws(self, ws: Path) -> None:
        (ws / ".gitignore").write_text(".keys/\n.venv/\n*.pem\n*.key\n.env\n", encoding="utf-8")

    def test_secret_leak_detected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            self._make_clean_ws(ws)
            fake_tok = "ghp_" + ("A1b2C3d4E5" * 4)
            (ws / "leaky.py").write_text(f'TOKEN = "{fake_tok}"\n', encoding="utf-8")
            rep = vs.AuditReport(workspace=str(ws), checked_at="2026-12-03T23:20:00Z")
            vs.validate_workspace_guardrails(ws, rep)
            self.assertFalse(rep.passed)

    def test_forbidden_host_in_code_detected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            self._make_clean_ws(ws)
            (ws / "bad.py").write_text(f'HOST = "{vs.FORBIDDEN_HOST}"\n', encoding="utf-8")
            rep = vs.AuditReport(workspace=str(ws), checked_at="2026-12-03T23:20:00Z")
            vs.validate_workspace_guardrails(ws, rep)
            self.assertFalse(rep.passed)

    def test_loose_key_permissions_detected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            self._make_clean_ws(ws)
            kd = ws / ".keys"
            kd.mkdir()
            kf = kd / "signing.pem"
            kf.write_text("dummy", encoding="utf-8")
            os.chmod(kf, stat.S_IRUSR | stat.S_IWUSR | stat.S_IROTH)  # 0604 -> bad
            rep = vs.AuditReport(workspace=str(ws), checked_at="2026-12-03T23:20:00Z")
            vs.validate_workspace_guardrails(ws, rep)
            self.assertFalse(rep.passed)


class TestReceiptCryptoQuorumDefamation(unittest.TestCase):
    def test_official_rekor_pinned_key_matches_log_id(self) -> None:
        self.assertEqual(
            vs.spki_der_sha256(vs.OFFICIAL_REKOR_PUBLIC_KEY_PEM),
            vs.OFFICIAL_REKOR_LOG_ID,
        )

    def test_valid_signed_rekor_receipt_passes_with_trusted_log_key(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            receipt, test_rekor_pub = _generate_ecdsa_signed_receipt(Path(td), rekor=True)
            ok, rekor_ok, errs = vs.validate_single_receipt(
                receipt, "valid.json", rekor_public_key_pem=test_rekor_pub
            )
            self.assertTrue(ok, msg=errs)
            self.assertTrue(rekor_ok)

    def test_crit01_forged_rekor_rejected_by_pinned_official_key(self) -> None:
        """X01/X02: Self-signed fake Rekor log entry MUST fail against official pinned Rekor key."""
        with tempfile.TemporaryDirectory() as td:
            receipt, _ = _generate_ecdsa_signed_receipt(Path(td), rekor=True)
            ok, rekor_ok, errs = vs.validate_single_receipt(receipt, "forged_rekor.json")
            self.assertFalse(ok)
            self.assertFalse(rekor_ok)
            self.assertTrue(any("CRIT-01" in e for e in errs), msg=errs)

    def test_crit01_empty_checkpoint_rejected(self) -> None:
        """X01: Empty checkpoint MUST be rejected."""
        with tempfile.TemporaryDirectory() as td:
            receipt, test_rekor_pub = _generate_ecdsa_signed_receipt(Path(td), rekor=True)
            receipt["rekor"]["inclusion_proof"]["checkpoint"] = ""
            ok, rekor_ok, errs = vs.validate_single_receipt(
                receipt, "empty_cp.json", rekor_public_key_pem=test_rekor_pub
            )
            self.assertFalse(ok)
            self.assertFalse(rekor_ok)
            self.assertTrue(any("checkpoint" in e.lower() for e in errs), msg=errs)

    def test_crit01_missing_set_rejected(self) -> None:
        """X01: Missing signed_entry_timestamp MUST be rejected."""
        with tempfile.TemporaryDirectory() as td:
            receipt, test_rekor_pub = _generate_ecdsa_signed_receipt(Path(td), rekor=True)
            receipt["rekor"]["signed_entry_timestamp"] = None
            ok, rekor_ok, errs = vs.validate_single_receipt(
                receipt, "no_set.json", rekor_public_key_pem=test_rekor_pub
            )
            self.assertFalse(ok)
            self.assertFalse(rekor_ok)
            self.assertTrue(any("SET" in e for e in errs), msg=errs)

    def test_crit01_forged_set_signature_rejected(self) -> None:
        """X02: Bogus SET signature bytes MUST be rejected."""
        with tempfile.TemporaryDirectory() as td:
            receipt, test_rekor_pub = _generate_ecdsa_signed_receipt(Path(td), rekor=True)
            receipt["rekor"]["signed_entry_timestamp"] = base64.b64encode(b"bogus-sig-bytes").decode("ascii")
            ok, rekor_ok, errs = vs.validate_single_receipt(
                receipt, "bad_set.json", rekor_public_key_pem=test_rekor_pub
            )
            self.assertFalse(ok)
            self.assertFalse(rekor_ok)
            self.assertTrue(any("SET" in e for e in errs), msg=errs)

    def test_crit01_forged_checkpoint_signature_rejected(self) -> None:
        """X02: Bogus checkpoint note signature MUST be rejected."""
        with tempfile.TemporaryDirectory() as td:
            receipt, test_rekor_pub = _generate_ecdsa_signed_receipt(Path(td), rekor=True)
            cp_body = receipt["rekor"]["inclusion_proof"]["checkpoint"].split("\n\n")[0]
            hint = bytes.fromhex(receipt["rekor"]["log_id"][:8])
            bad_sig = base64.b64encode(hint + b"not-a-valid-der-sig").decode("ascii")
            receipt["rekor"]["inclusion_proof"]["checkpoint"] = (
                f"{cp_body}\n\n\u2014 rekor.sigstore.dev {bad_sig}\n"
            )
            ok, rekor_ok, errs = vs.validate_single_receipt(
                receipt, "bad_cp_sig.json", rekor_public_key_pem=test_rekor_pub
            )
            self.assertFalse(ok)
            self.assertFalse(rekor_ok)
            self.assertTrue(any("checkpoint" in e.lower() for e in errs), msg=errs)

    def test_crit01_tampered_canonicalization_and_digest_alg_rejected(self) -> None:
        """X03: Mutated signature metadata MUST be rejected."""
        with tempfile.TemporaryDirectory() as td:
            receipt, _ = _generate_ecdsa_signed_receipt(Path(td), rekor=False)
            receipt["signature"]["canonicalization"] = "TAMPERED-NOT-RFC8785"
            receipt["signature"]["digest_algorithm"] = "md5-fake"
            ok, _, errs = vs.validate_single_receipt(receipt, "bad_meta.json")
            self.assertFalse(ok)
            self.assertTrue(any("canonicalization" in e for e in errs))
            self.assertTrue(any("digest_algorithm" in e for e in errs))

    def test_crit02_unreachable_domain_zero_dns_corroborated_rejected(self) -> None:
        """CRIT-02/G06: Unreachable domain with 0 DNS resolvers corroborating MUST NOT be CORROBORATED."""
        with tempfile.TemporaryDirectory() as td:
            receipt, _ = _generate_ecdsa_signed_receipt(Path(td), rekor=False)
            receipt["payload"]["reachable"] = False
            receipt["payload"]["metrics"]["reachable"] = False
            receipt["payload"]["evidence"][0]["authority"] = "certspotter_ct"
            ok, _, errs = vs.validate_single_receipt(receipt, "g06_subdomain.json")
            self.assertFalse(ok)
            self.assertTrue(any("CRIT-02" in e for e in errs), msg=errs)

    def test_tampered_payload_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            receipt, test_rekor_pub = _generate_ecdsa_signed_receipt(Path(td), rekor=True)
            receipt["payload"]["summary"] += " TAMPERED"
            ok, _, errs = vs.validate_single_receipt(
                receipt, "tampered.json", rekor_public_key_pem=test_rekor_pub
            )
            self.assertFalse(ok)
            self.assertTrue(any("TAMPER DETECTED" in e for e in errs))

    def test_single_source_quorum_violation_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            receipt, _ = _generate_ecdsa_signed_receipt(Path(td), rekor=False)
            receipt["payload"]["evidence"] = receipt["payload"]["evidence"][:1]
            receipt["payload"]["corroborated_sources"] = 1
            receipt["payload"]["metrics"]["corroborated_sources"] = 1
            ok, _, errs = vs.validate_single_receipt(receipt, "single_src.json")
            self.assertFalse(ok)
            self.assertTrue(any("Quorum violation" in e for e in errs))

    def test_defamatory_prose_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            receipt, _ = _generate_ecdsa_signed_receipt(Path(td), rekor=False)
            receipt["payload"]["summary"] = "This site is a scam operated by fraudsters."
            ok, _, errs = vs.validate_single_receipt(receipt, "defam.json")
            self.assertFalse(ok)
            self.assertTrue(any("Zero-defamation violation" in e for e in errs))

    def test_corrupted_merkle_proof_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            receipt, test_rekor_pub = _generate_ecdsa_signed_receipt(Path(td), rekor=True)
            bad = copy.deepcopy(receipt)
            bad["rekor"]["inclusion_proof"]["hashes"][0] = "0" * 64
            ok, rekor_ok, errs = vs.validate_single_receipt(
                bad, "bad_merkle.json", rekor_public_key_pem=test_rekor_pub
            )
            self.assertFalse(ok)
            self.assertFalse(rekor_ok)
            self.assertTrue(any("Merkle" in e for e in errs))


class TestGen3AndGen4Gates(unittest.TestCase):
    def test_allow_missing_state_flag(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            rep = vs.AuditReport(workspace=str(ws), checked_at="2026-12-04T00:30:00Z")
            st = vs.validate_wish_state(ws, rep, allow_missing_state=True)
            self.assertIsNone(st)
            self.assertTrue(rep.passed)

    def test_gen3_gate_detects_missing_deliverables(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            rep = vs.AuditReport(workspace=str(ws), checked_at="2026-12-04T00:30:00Z")
            vs.validate_generation_gate(ws, _make_base_state(), 3, rep)
            self.assertFalse(rep.passed)
            names = {c.name for c in rep.checks if not c.passed}
            self.assertIn("gen3_deliverables_present", names)

    def test_gen4_gate_requires_100_unique_receipts_rekor_and_3_external(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            rep = vs.AuditReport(workspace=str(ws), checked_at="2026-12-04T00:30:00Z")
            # Even if 99 unique receipts exist, Gen 4 gate MUST fail until >= 100
            rep.receipts_audited = 99
            rep.receipts_passed = 99
            rep.unique_receipt_ids_passed = {f"rcpt_{i}" for i in range(99)}
            rep.unique_rekor_log_indices_verified = set(range(99))
            vs.validate_generation_gate(ws, _make_base_state(), 4, rep)
            failed = {c.name for c in rep.checks if not c.passed}
            self.assertIn("gen4_sealed_corpus_100_receipts", failed)
            self.assertIn("gen4_rekor_anchored_100_proofs", failed)
            self.assertIn("gen4_external_receipts_bar", failed)

    def test_gen4_gate_passes_when_100_unique_and_3_external_present(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            # Populate required Gen 1..4 files
            for rel in (
                "docs/GEN1_RECON_REPORT.md",
                "audit/R22_RECEIPT_STRATEGY.md",
                "verify_anytruth/canonical.py",
                "verify_anytruth/schema.py",
                "verify_anytruth/crypto.py",
                "verify_anytruth/decomposer.py",
                "verify_anytruth/engine.py",
                "verify_anytruth/cli.py",
                "verify_anytruth/batch.py",
                "verify_receipt_standalone.py",
                "tests/test_gen3_server_mcp_x402.py",
                "docs_site/index.html",
                "docs_site/verifier.js",
                "audit/workflow_draft.yml",
                "redteam/GEN1_REDTEAM_AUDIT.md",
                "redteam/GEN2_BENCHMARK_REPORT.md",
                "redteam/trap_server.py",
                "redteam/test_gen3_api_redteam.py",
            ):
                p = ws / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("# stub\n", encoding="utf-8")
            (ws / "verify_anytruth" / "server.py").write_text(
                'allow_private_targets = False\n"/mcp" "tools/call" "PAYMENT-REQUIRED" 402\n',
                encoding="utf-8",
            )
            (ws / "redteam" / "results").mkdir(parents=True, exist_ok=True)
            (ws / "redteam" / "results" / "gen2_verified.json").write_text(
                json.dumps({
                    "summary": {
                        "traps_total": 83,
                        "traps_caught": 83,
                        "trap_catch_rate": 1.0,
                        "false_contradiction_rate": 0.0,
                        "quorum_violations": 0,
                        "defamation_violations": 0,
                        "gen2_gate_passed": True,
                    }
                }),
                encoding="utf-8",
            )
            (ws / "audit" / "GEN4_CORPUS_MANIFEST.json").write_text(
                json.dumps({"entities": [{"claim": f"example-{i}.org"} for i in range(120)]}),
                encoding="utf-8",
            )
            (ws / "docs_site" / "corpus_ledger.json").write_text(
                json.dumps({"receipts": [{"id": f"r-{i}"} for i in range(105)]}),
                encoding="utf-8",
            )
            st = _make_base_state()
            st["generation"] = 4
            st["phase"] = "gen4_external_proof"
            st["external_receipts_count"] = 3
            st["receipts"] = [
                {"receipt_id": f"RCPT-00{i}", "kind": "external_verification", "proof_url_or_hash": f"https://rekor.sigstore.dev/api/v1/log/entries?logIndex={4114945840+i}", "verified_at": "2026-12-04T00:30:00Z"}
                for i in (1, 2, 3)
            ]
            rep = vs.AuditReport(workspace=str(ws), checked_at="2026-12-04T00:30:00Z")
            rep.receipts_audited = 105
            rep.receipts_passed = 105
            rep.unique_receipt_ids_passed = {f"rcpt_{i}" for i in range(105)}
            rep.unique_rekor_log_indices_verified = set(range(105))
            vs.validate_generation_gate(ws, st, 4, rep)
            self.assertTrue(rep.passed, msg=[c.to_dict() for c in rep.checks if not c.passed])


if __name__ == "__main__":
    unittest.main()
