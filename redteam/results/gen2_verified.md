# Hostile Red-Team Benchmark Scorecard — `gen2_verified`

- **Run Mode**: `all`
- **Timestamp (UTC)**: `2026-12-04T00:24:00.987911+00:00`
- **Elapsed**: `230.12s`
- **Gen-2 Gate Status**: **PASS**

## Headline Metrics

| Metric | Observed | Required Gate | Status |
|---|---:|---:|---|
| **Trap Falsification Catch Rate** | **83/83 (100.00%)** | `>= 98.00%` | PASS |
| **Clean Control False-Contradiction Rate** | **0/26 (0.00%)** | `< 1.00%` | PASS |
| **Clean Controls Full Pass** | `26/26` | informational | PASS |
| **Multi-Source Quorum Violations** | `0` | `0` | PASS |
| **Zero-Defamation Violations** | `0` | `0` | PASS |
| **Receipt Offline Crypto Failures** | `0` | `0` | PASS |
| **Crypto Tamper & RFC-8785 Suite** | `12/12` | `100%` | PASS |

## Per-Class Breakdown

| Class | Passed | Total | Catch/Pass % | False Contradictions |
|---|---:|---:|---:|---:|
| `A_SOFT_404` | 16 | 16 | 100.0% | 0 |
| `B_PARKING_SPOOF` | 12 | 12 | 100.0% | 0 |
| `C_TLS_IDENTITY` | 11 | 11 | 100.0% | 0 |
| `D_ACADEMIC_DOI` | 15 | 15 | 100.0% | 0 |
| `E_SEC_EDGAR` | 12 | 12 | 100.0% | 0 |
| `F_PACKAGES_COMMITS` | 10 | 10 | 100.0% | 0 |
| `G_WAYBACK_QUORUM` | 7 | 7 | 100.0% | 0 |
| `H_CLEAN_CONTROL` | 26 | 26 | 100.0% | 0 |

## Cryptographic Tamper & Canonicalization Suite

| Test | Description | Expected Valid | Observed Valid | Status |
|---|---|---|---|---|
| `T00` | Baseline unmodified signed receipt verifies valid | `True` | `True` | **PASS** |
| `T01` | Verdict tier flip rejected | `False` | `False` | **PASS** |
| `T02` | Corroborated sources tamper rejected | `False` | `False` | **PASS** |
| `T03` | Source verbatim_excerpt 1-char tamper rejected | `False` | `False` | **PASS** |
| `T04` | Source raw_sha256 1-hex-char tamper rejected | `False` | `False` | **PASS** |
| `T05` | Signature 1-bit flip rejected | `False` | `False` | **PASS** |
| `T06` | Rogue public key swap rejected | `False` | `False` | **PASS** |
| `T07` | RFC-8785 canonical key reorder + whitespace invariance passes | `True` | `True` | **PASS** |
| `T08` | Rekor Merkle inclusion proof 1-char tamper rejected | `False` | `False` | **PASS** |
| `T09` | Forged offline Rekor proof (empty checkpoint / unsigned treeSize=1) rejected | `False` | `False` | **PASS** |
| `T10` | Forged offline Rekor proof with fake checkpoint/SET sigs rejected | `False` | `False` | **PASS** |
| `T11` | Signature metadata tamper (canonicalization/digest_algorithm) rejected | `False` | `False` | **PASS** |

## Detailed Failures (0)

_Zero failures!_
