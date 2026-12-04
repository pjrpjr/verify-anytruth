# Verify-AnyTruth

**Universal Multi-Source Reality Triangulation Oracle & Cryptographic Verification Receipt Engine**

[![Independent Receipt & Benchmark Audit](https://github.com/pjrpjr/verify-anytruth/actions/workflows/verify-receipts-and-benchmark.yml/badge.svg)](https://github.com/pjrpjr/verify-anytruth/actions/workflows/verify-receipts-and-benchmark.yml)
[![Deploy GitHub Pages](https://github.com/pjrpjr/verify-anytruth/actions/workflows/deploy-pages.yml/badge.svg)](https://github.com/pjrpjr/verify-anytruth/actions/workflows/deploy-pages.yml)

**Live Static Browser WebCrypto Verifier & Sealed Corpus Explorer:**  
👉 **[https://pjrpjr.github.io/verify-anytruth/](https://pjrpjr.github.io/verify-anytruth/)**

---

## 1. Mission & Structural Premise

Generating convincing vendor sites, soft-404 HTTP 200 wrappers, fabricated academic citations, typosquatted packages, and doctored financial claims now costs fractions of a cent — while manual analyst verification still costs $500–$5,000 per dossier. Ordinary search wrappers and single-page scrapers blindly trust a lone HTTP 200 response and fall for domain parking templates, mismatched TLS certificates, retracted DOIs, and stale archive illusions.

**Verify-AnyTruth** decomposes any domain, URL, academic DOI/citation, public-company SEC financial claim, software package/commit reference, or vendor profile into atomic machine-verifiable predicates, queries **8+ orthogonal live public authorities in parallel**, applies deterministic **Anti-Fake-200** falsification heuristics, and emits an **RFC-8785 canonical JSON Verification Receipt** signed with **ECDSA P-256** and anchorable to the public **Sigstore Rekor** immutable transparency log.

---

## 2. Architecture & Verified Public Authorities

```text
Claim / Dossier Input (domain | url | doi | citation | sec_claim | package | commit | vendor_profile)
          │
          ▼
[1] Universal Predicate Decomposer (verify_anytruth/decomposer.py)
          │
          ▼
[2] Parallel Multi-Authority Triangulation Engine (verify_anytruth/engine.py)
    ├── Dual-Resolver DoH: Cloudflare DNS-over-HTTPS + Google Public DNS (DNSSEC AD, NXDOMAIN)
    ├── TLS + Certificate Transparency: Direct OpenSSL/Python TLS handshake (leaf SHA-256, SANs, expiry,
    │   self-signed/CA checks) + Certspotter CT v1 + crt.sh + Google CT Log List v3
    ├── ICANN RDAP: IANA bootstrap + authoritative TLD registries (Verisign, PIR, Google Registry)
    ├── SEC EDGAR & XBRL: company_tickers.json, submissions, audited 10-K XBRL companyfacts
    ├── Academic DOI & Retraction: OpenAlex (is_retracted) + Crossref (updated-by / update-to / relation)
    ├── Software Supply Chain: PyPI JSON + npm registry + deps.dev + Google OSV + GitHub Commits API
    └── Historical Archive: Internet Archive Wayback Availability + CDX fastLatest (never overrides live NXDOMAIN)
          │
          ▼
[3] Deterministic Anti-Fake-200 & Multi-Source Quorum Falsifier (verify_anytruth/antifake200.py)
    • Strictly separates: reachable | corroborated_sources | contradictions | verdict_tier
    • Enforces quorum: >= 2 independent corroborating public authorities AND 0 contradictions
    • Enforces strict public SSRF guard (blocks 127.0.0.1, localhost, RFC 1918, IPv6 ::1 / ::ffff:127.0.0.1, 169.254.169.254)
          │
          ▼
[4] RFC-8785 JCS Canonical Receipt + Zero-Defamation Guard + Sigstore Rekor Anchor
    • SHA-256 over strict UTF-16 key-sorted JCS payload + ECDSA P-256 detached signature
    • Immutable Sigstore Rekor hashedrekord v0.0.1 entry (RFC-6962 Merkle proof + C2SP Checkpoint + SET)
    • Neutral primary-record evidence diffs only (40-term zero-defamation policy enforced at schema & verify layers)
```

### Core Safeguards (Catapult Armor Stack)
- **MM-01 Instant Free Verification Receipt Lookup**: Submit a domain, URL, DOI, SEC ticker claim, or package ID via Web Console, REST, CLI, or MCP and receive a cryptographically verifiable multi-source receipt.
- **MM-04 Neutral Primary-Evidence Posture**: Zero accusatory or defamatory prose and zero legal advice — every receipt cites immutable primary-registry URLs, UTC timestamps, TLS leaf fingerprints, and raw response SHA-256 digests.
- **IM-09 & IM-13 Anti-Fake-200 Multi-Source Quorum**: Forbids single-source acceptance (`CORROBORATED` requires `>= 2` independent public authorities and `0` contradictions); prevents OSV empty-200 laundering, parent-domain RDAP/CT laundering on non-existent subdomains, and stale Wayback illusions.
- **R22 Art. 25 Cryptographic Truth Backbone**: Every receipt is independently verifiable offline with zero dependencies in Python (`verify_receipt_standalone.py`) or in any browser via native WebCrypto (`docs_site/verifier.js`).

---

## 3. Verified Adversarial Benchmarks & Security Scorecards

### Gen-2 Hostile Anti-Fake-200 Benchmark (`109` Cases + `12` Crypto Tamper + `13` Exploits + `7` Evasion Probes)

| Metric | Gen-1 Baseline | Gen-2 Hardened | Required Gate | Status |
|---|---:|---:|---:|---|
| **Trap Falsification Catch Rate (Classes A–G)** | `71/82` (`85.54%`) | **`83/83` (`100.00%`)** | `>= 98.00%` | **PASS** |
| **Clean Control False-Contradiction Rate (Class H)** | `2/26` (`7.69%`) | **`0/26` (`0.00%`)** | `< 1.00%` | **PASS** |
| **Cryptographic Tamper & RFC-8785 Suite (`T00`–`T11`)** | `9/12` (`75.0%`) | **`12/12` (`100.0%`)** | `100.0%` | **PASS** |
| **Standalone Exploit PoC Regression (`X01`–`X13`)** | `0/13` (`0.0%`) | **`13/13` (`100.0%`)** | `13/13` | **PASS** |
| **Extra SSRF & Editorial-Wrapper Evasion Stress Tests** | — | **`7/7` (`100.0%`)** | `100.0%` | **PASS** |
| **Multi-Source Quorum & Zero-Defamation Violations** | `0` | **`0`** | `0` | **PASS** |

<details>
<summary>Per-Class Breakdown (Classes A–H)</summary>

| Class | Category | Gen-2 Score | False Contradictions |
|---|---|---:|---:|
| **A** | Soft-404 HTTP 200 Wrappers (euphemistic 404, SPA catch-all, Cloudflare 1016, JS redirect) | `16/16` (`100%`) | `0` |
| **B** | Domain Parking, For-Sale Landers & RDAP Age Mismatches | `12/12` (`100%`) | `0` |
| **C** | TLS & Identity Mismatches (self-signed, expired, wrong SAN, rogue CA, badssl, mid-chain downgrade) | `11/11` (`100%`) | `0` |
| **D** | Fabricated DOIs, Retracted Papers (incl. title-less Hwang 2005 & LaCour 2014) & Author Spoofs | `15/15` (`100%`) | `0` |
| **E** | Doctored SEC EDGAR XBRL Financial Claims & Comparative-Year Traps | `12/12` (`100%`) | `0` |
| **F** | Typosquatted Packages, npm Security Holdings, OSV Vulnerabilities & Fake Commits | `10/10` (`100%`) | `0` |
| **G** | Stale Wayback Illusions & Subdomain Quorum Laundering | `7/7` (`100%`) | `0` |
| **H** | Clean Legitimate Controls (incl. articles discussing HTTP 404 & domain parking) | `26/26` (`100%`) | `0` |

</details>

### Gen-3 API, MCP, x402 & Standalone Verifier Red-Team Audit
- **`74/74` hostile checks passed** (`redteam/test_gen3_api_redteam.py`, `0` pytest warnings):
  - SSRF blocking across `/api/v1/verify`, `/api/v1/batch`, and `/mcp` (`127.0.0.1`, `localhost`, `169.254.169.254`, `[::1]`, `[::ffff:127.0.0.1]`, redirect-to-localhost)
  - x402 v2 payment-header forgery rejection (`X-PAYMENT` / `PAYMENT-SIGNATURE` bypass attempts all return HTTP `402`)
  - Malformed JSON-RPC 2.0 & unknown MCP tool fuzzing
  - XSS escaping audit across Web Console & `docs_site/` (`0` unsafe HTML sinks)
  - Full `T00`–`T11` tamper suite verified across REST `/api/v1/receipts/verify`, pure-stdlib `verify_receipt_standalone.py`, and browser WebCrypto `docs_site/verifier.js`.

---

## 4. Zero-Dependency Offline Verification (Single Command)

Anyone can verify sealed Verify-AnyTruth receipts **without installing any third-party Python packages** (pure Python 3 standard library):

```bash
# Verify a single receipt completely offline (RFC-8785 + ECDSA P-256 + pinned Rekor Merkle/Checkpoint/SET)
python3 verify_receipt_standalone.py docs_site/receipts/<receipt_id>.json

# Verify an entire sealed corpus offline AND cross-check every entry live against rekor.sigstore.dev
python3 verify_receipt_standalone.py --dir docs_site/receipts --online-rekor
```

Or open the zero-build browser WebCrypto verifier directly at **[https://pjrpjr.github.io/verify-anytruth/](https://pjrpjr.github.io/verify-anytruth/)**.

### Pinned Sigstore Rekor Trust Anchor
- **Transparency Log**: `https://rekor.sigstore.dev`
- **Pinned `log_id`**: `c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d` (`key_hint = c0d23d6a`)
- **Entry Type**: `hashedrekord` v0.0.1 (`ECDSA P-256` SPKI PEM + ASN.1 DER SHA-256 signature)
- **Offline Proof Chain Verified**: `log_id` pinning + `hashedrekord` body binding + RFC-6962 Merkle inclusion proof (shard-local `inclusion_proof.logIndex`) + C2SP Signed Checkpoint Note ECDSA signature + Signed Entry Timestamp (SET) ECDSA signature.

---

## 5. Installation & CLI Quickstart

Requires Python `>= 3.11` (Python `3.12` recommended):

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# Verify a domain, academic DOI, SEC XBRL financial claim, package, or GitHub commit
verify-anytruth check "github.com" --anchor-rekor --out receipt.json
verify-anytruth check "doi:10.1038/nature12373"
verify-anytruth check "AAPL FY2024 revenue 391035000000"
verify-anytruth check "pypi:requests"
verify-anytruth check "github:python/cpython@6ed9dc2ead6848620055d80408ec7bdc1a5d2b10"

# Offline + live Rekor verification of a receipt
verify-anytruth verify-receipt receipt.json --online-rekor

# Resumable batch sealing across a manifest or Markdown dossier
verify-anytruth batch audit/GEN4_CORPUS_MANIFEST.json \
  --out-dir docs_site/receipts \
  --ledger docs_site/corpus_ledger.json \
  --concurrency 3 \
  --anchor-rekor
```

---

## 6. REST API, MCP (JSON-RPC 2.0), Base USDC x402 & B2B Quickstart

Start the public-safe Verification Oracle + Web Console + Streamable HTTP MCP server (`allow_private_targets=False` enforced by default):

```bash
verify-anytruth serve --host 127.0.0.1 --port 8080
```

Or launch the **STDIO MCP Server** for local AI agent hosts (Claude Desktop, Cursor, custom MCP clients):

```bash
verify-anytruth mcp-stdio
```

### Key HTTP & MCP Endpoints

| Endpoint | Description |
|---|---|
| `GET /` | MM-01 Instant Verification Console, Batch Diligence Compiler & Receipt Verifier UI |
| `GET /health` | Service health, SSRF public-mode state, pinned Rekor log ID & x402/Creem configuration status |
| `GET /public-key` | Oracle ECDSA P-256 SPKI PEM public key, `key_id`, and pinned Rekor public key |
| `POST /api/v1/verify` | Triangulate a single claim and return a signed (and optionally Rekor-anchored) receipt |
| `POST /api/v1/verify/paid` | **x402 v2** metered verification (`$0.05` / `50000` atomic Base Mainnet USDC `eip155:8453`); returns HTTP `402` + base64 `PAYMENT-REQUIRED` header when unpaid |
| `POST /api/v1/batch` | Bounded-concurrency batch verification from JSON `claims` list or freeform `dossier_text` |
| `POST /api/v1/receipts/verify` | Independent offline cryptographic & Rekor proof verifier |
| `GET /api/v1/receipts/{receipt_id}` | Retrieve a stored receipt from local SQLite persistence |
| `GET /api/v1/b2b/plans` & `POST /api/v1/b2b/checkout` | Creem B2B continuous diligence passes & instant batch pack metadata (requires live `CREEM_API_KEY`; returns honest `503` if unconfigured) |
| `POST /mcp` | JSON-RPC 2.0 Streamable HTTP MCP endpoint exposing `verify_claim`, `verify_batch`, `verify_receipt_offline`, and `get_oracle_status` |

```bash
# Single REST verification
curl -sS -X POST http://127.0.0.1:8080/api/v1/verify \
  -H "Content-Type: application/json" \
  -d '{"claim": "doi:10.1016/S0140-6736(97)11096-0", "anchor_rekor": false}' | jq '.payload.verdict_tier'

# MCP tools/list
curl -sS -X POST http://127.0.0.1:8080/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'

# x402 v2 payment challenge probe (returns HTTP 402 Payment Required)
curl -i -X POST http://127.0.0.1:8080/api/v1/verify/paid \
  -H "Content-Type: application/json" \
  -d '{"claim": "github.com"}'
```

---

## 7. Running Tests & Benchmark Locally

```bash
# Zero-warning unit, Gen-2 hardening, and Gen-3 server/MCP/x402 tests
pytest -W error -v --ignore=tests/test_live_integration.py

# Gen-3 API/MCP/x402/SSRF/XSS hostile red-team suite
VERIFY_ANYTRUTH_PUBLIC_MODE=1 pytest -W error -v redteam/test_gen3_api_redteam.py

# 13 standalone exploit PoC regression checks
VERIFY_ANYTRUTH_ALLOW_PRIVATE_TARGETS=1 python3 redteam/exploit_pocs.py

# Local Anti-Fake-200 benchmark + T00-T11 crypto tamper suite
VERIFY_ANYTRUTH_ALLOW_PRIVATE_TARGETS=1 python3 redteam/run_redteam.py --mode local
```

---

## 8. Repository Layout

- `verify_anytruth/` — Core Python package (`canonical.py`, `schema.py`, `crypto.py`, `decomposer.py`, `antifake200.py`, `engine.py`, `batch.py`, `server.py`, `storage.py`, `cli.py`, `connectors/`, `web/`)
- `verify_receipt_standalone.py` — Zero-dependency pure Python 3 stdlib offline & online Rekor receipt auditor
- `docs_site/` — Zero-build GitHub Pages static WebCrypto verifier, Sealed Corpus Explorer (`corpus_ledger.json` + `receipts/`), Gen-2 Benchmark Scorecard, and API docs
- `redteam/` — Adversarial Anti-Fake-200 benchmark dataset (`108` cases + `D15`), local multi-port OpenSSL/HTTP trap server, exploit PoCs, and Gen-3 API red-team suite
- `audit/` — Independent R22 state/guardrail/receipt validator (`validate_state.py`), curated `128`-entity corpus manifest (`GEN4_CORPUS_MANIFEST.json`), and receipt strategy
- `.github/workflows/` — Independent GitHub-hosted Ubuntu CI verification workflow (`verify-receipts-and-benchmark.yml`) and GitHub Pages deployment (`deploy-pages.yml`)
