"""Canonical Verification Receipt Schema & Zero-Defamation Guard."""

from __future__ import annotations

import re
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

# Strictly neutral primary-record evidence language: ban accusatory, editorial,
# or defamatory labels in ALL generated receipt summaries and contradiction prose.
BANNED_DEFAMATORY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (term, re.compile(rf"\b{re.escape(term)}\b", re.IGNORECASE))
    for term in (
        "scam",
        "scammer",
        "scammers",
        "scamming",
        "fraud",
        "fraudster",
        "fraudsters",
        "fraudulent",
        "criminal",
        "criminals",
        "liar",
        "liars",
        "lying",
        "illegal",
        "illegally",
        "illegitimate",
        "conman",
        "con-artist",
        "ponzi",
        "crook",
        "crooked",
        "thief",
        "thieves",
        "swindler",
        "hoax",
        "hoaxer",
        "malicious actor",
        "cheat",
        "cheater",
        "fake company",
        "corrupt",
        "felon",
        "guilty",
        "deceptive intent",
        "intentional deception",
        "dishonest",
        "untrustworthy",
        "shady",
        "sketchy",
        "bogus",
    )
)


class DefamationGuardError(ValueError):
    """Raised when generated receipt text contains accusatory/defamatory language."""


def find_defamatory_terms(text: str) -> list[str]:
    """Return list of banned accusatory/defamatory terms found in text."""
    hits: list[str] = []
    for term, pattern in BANNED_DEFAMATORY_PATTERNS:
        if pattern.search(text):
            hits.append(term)
    return hits


def validate_neutral_prose(text: str, field_name: str = "text") -> str:
    """Enforce zero-defamation neutral primary-record prose policy."""
    hits = find_defamatory_terms(text)
    if hits:
        raise DefamationGuardError(
            f"Zero-defamation policy violation in {field_name}: "
            f"prohibited term(s) {hits!r}. Report objective primary-record diffs only."
        )
    return text


class VerdictTier(StrEnum):
    CORROBORATED = "CORROBORATED"
    CONTRADICTED = "CONTRADICTED"
    INCONCLUSIVE = "INCONCLUSIVE"
    UNREACHABLE_OR_UNVERIFIED = "UNREACHABLE_OR_UNVERIFIED"
    TRAP_DETECTED = "TRAP_DETECTED"


class ClaimType(StrEnum):
    DOMAIN = "domain"
    URL = "url"
    DOI = "doi"
    CITATION = "citation"
    SEC_CLAIM = "sec_claim"
    PACKAGE = "package"
    COMMIT = "commit"
    VENDOR_PROFILE = "vendor_profile"


FindingType = Literal["corroborates", "contradicts", "neutral", "error"]


class SourceEvidence(BaseModel):
    """Immutable primary-record observation from one authoritative external source."""

    model_config = ConfigDict(extra="forbid")

    authority: str = Field(..., min_length=1)
    url: str = Field(..., min_length=1)
    fetched_at: str = Field(..., min_length=1)
    http_status: int | None = None
    raw_sha256: str = Field(..., pattern=r"^[0-9a-f]{64}$")
    tls_leaf_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    verbatim_excerpt: str = Field(..., max_length=1024)
    finding: FindingType
    latency_ms: float = Field(..., ge=0.0)
    structured: dict[str, Any] = Field(default_factory=dict)


class Contradiction(BaseModel):
    """Objective primary-record discrepancy or deterministic trap observation."""

    model_config = ConfigDict(extra="forbid")

    code: str = Field(..., min_length=1)
    authority: str = Field(..., min_length=1)
    field: str = Field(..., min_length=1)
    claimed: str | None = None
    observed: str = Field(..., min_length=1)
    detail: str = Field(..., min_length=1)
    is_trap: bool = False

    @field_validator("detail", "observed")
    @classmethod
    def _check_neutral(cls, value: str, info: Any) -> str:
        return validate_neutral_prose(value, field_name=f"contradiction.{info.field_name}")


class VerificationMetrics(BaseModel):
    """Strictly separated reachability, corroboration, contradiction, and trap metrics."""

    model_config = ConfigDict(extra="forbid")

    reachable: bool | None = None
    corroborated_sources: int = Field(..., ge=0)
    independent_authorities_queried: int = Field(..., ge=0)
    contradiction_count: int = Field(..., ge=0)
    trap_signals: list[str] = Field(default_factory=list)


class ReceiptPayload(BaseModel):
    """Canonical unsigned Verification Receipt payload serialized via RFC 8785 JCS."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "verify-anytruth/receipt/v1"
    receipt_id: str = Field(..., min_length=8)
    issued_at: str = Field(..., min_length=1)
    input_claim: str = Field(..., min_length=1)
    claim_type: ClaimType
    predicates: list[dict[str, Any]] = Field(default_factory=list)
    reachable: bool | None = None
    corroborated_sources: int = Field(..., ge=0)
    contradictions: list[Contradiction] = Field(default_factory=list)
    verdict_tier: VerdictTier
    metrics: VerificationMetrics
    summary: str = Field(..., min_length=1)
    quorum_rule: str = "min_2_independent_authorities_and_0_contradictions"
    evidence: list[SourceEvidence] = Field(default_factory=list)

    @field_validator("summary")
    @classmethod
    def _check_summary_neutral(cls, value: str) -> str:
        return validate_neutral_prose(value, field_name="payload.summary")


class SignatureBlock(BaseModel):
    """Detached cryptographic signature over RFC 8785 canonical ReceiptPayload."""

    model_config = ConfigDict(extra="forbid")

    canonicalization: str = "RFC-8785"
    digest_algorithm: str = "sha256"
    canonical_sha256: str = Field(..., pattern=r"^[0-9a-f]{64}$")
    signature_algorithm: Literal["ecdsa-p256-sha256", "ed25519"]
    signature_b64: str = Field(..., min_length=16)
    public_key_pem: str = Field(..., min_length=32)
    key_id: str = Field(..., pattern=r"^[0-9a-f]{64}$")


class RekorProof(BaseModel):
    """Immutable Sigstore Rekor transparency log entry & RFC 6962 inclusion proof."""

    model_config = ConfigDict(extra="forbid")

    rekor_url: str = "https://rekor.sigstore.dev"
    entry_uuid: str = Field(..., min_length=1)
    log_index: int = Field(..., ge=0)
    log_id: str = Field(..., min_length=1)
    integrated_time: int = Field(..., ge=0)
    entry_url: str = Field(..., min_length=1)
    body_b64: str = Field(..., min_length=1)
    inclusion_proof: dict[str, Any] = Field(default_factory=dict)
    signed_entry_timestamp: str | None = None


class VerificationReceipt(BaseModel):
    """Complete signed and optionally Rekor-anchored Verification Receipt."""

    model_config = ConfigDict(extra="forbid")

    payload: ReceiptPayload
    signature: SignatureBlock
    rekor: RekorProof | None = None


def lint_receipt_defamation(receipt: VerificationReceipt | dict[str, Any]) -> list[str]:
    """Audit all generated prose fields of a receipt for zero-defamation compliance."""
    if isinstance(receipt, VerificationReceipt):
        payload = receipt.payload
        summary = payload.summary
        contradictions = [
            (c.code, c.detail, c.observed) for c in payload.contradictions
        ]
    else:
        payload_dict = receipt.get("payload", receipt)
        summary = str(payload_dict.get("summary", ""))
        contradictions = [
            (
                str(c.get("code", "")),
                str(c.get("detail", "")),
                str(c.get("observed", "")),
            )
            for c in payload_dict.get("contradictions", [])
        ]

    violations: list[str] = []
    for term in find_defamatory_terms(summary):
        violations.append(f"payload.summary contains prohibited term {term!r}")
    for code, detail, observed in contradictions:
        for term in find_defamatory_terms(detail):
            violations.append(f"contradiction[{code}].detail contains prohibited term {term!r}")
        for term in find_defamatory_terms(observed):
            violations.append(f"contradiction[{code}].observed contains prohibited term {term!r}")
    return violations
