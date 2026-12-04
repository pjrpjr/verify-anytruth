# WISH-V2-M02 (`Verify-AnyTruth`) — R22 Art. 25 External Receipt Strategy, Sister-Armada Recon & Audit Specification

- **Expedition**: `EXP-WISH-V2-M02-CC02F4` (`WISH-V2-M02` / `Verify-AnyTruth`)
- **Armada Layer**: `meta_verb_os` (R22 Art. 25 Armada Truth Backbone)
- **Auditor Role**: `@receipt-verifier` (Independent Auditor, Guardrail Enforcer, External Receipt Strategist)
- **Audit Date (UTC)**: `2026-12-03T23:30:00Z`
- **Fuel Budget Hard Cap**: `$6.00` (Spent to date: `$0.00`)
- **Automated Enforcement Tool**: [`audit/validate_state.py`](validate_state.py) + [`audit/test_validate_state.py`](test_validate_state.py) (15/15 self-tests passing with `-W error`)

---

## 1. R22 Art. 25 Non-Fake Truth Law (What Counts vs. 0-Point Simulation)

Under **R22 Art. 25** and `WAR_ORDER.md` §4, **`external_receipts_count` MUST stay `0` until genuine, externally falsifiable third-party receipts exist.** Any receipt recorded in `WISH_STATE.json` `receipts[]` is mechanically gated by `audit/validate_state.py`.

| Receipt Class | `WISH_STATE.json` `kind` | Counts Toward Proof Bar? | Falsifiable External Verification Standard |
|---|---|---|---|
| **Sigstore Rekor Immutable Batch/Corpus Anchor** (`>= 100` real entities sealed) | `external_verification` | **YES (1+ receipt)** | Live `GET https://rekor.sigstore.dev/api/v1/log/entries?logIndex=...` returns HTTP 200; RFC 6962 Merkle inclusion proof + signed checkpoint match `rootHash`; `hashedrekord` SHA-256 matches publicly hosted canonical receipt/manifest digest & detached ECDSA P-256 signature. |
| **Public GitHub Repo + Independent GitHub Actions CI Run** (offline verifier + Anti-Fake-200 benchmark on clean GitHub-hosted Ubuntu runner) | `external_verification` | **YES (1 receipt)** | Public URL `https://github.com/pjrpjr/<repo>/actions/runs/<run_id>` verified via GitHub REST API with `status == "completed"` and `conclusion == "success"` running on GitHub-hosted runner (third-party compute & independent execution receipt), plus reproducible commit SHA. |
| **Public Live HTTPS Verification Oracle / Static Offline Verifier Portal + Sister-Armada Verification Ledger** | `external_verification` | **YES (1 receipt)** | Live public HTTPS endpoint (`https://pjrpjr.github.io/<repo>/` static offline verifier + canonical receipt corpus AND/OR live `https://<slug>.trycloudflare.com` REST/MCP/x402 `402` challenge endpoint) returning real non-soft-404 HTTP 200/402 verifiable from any external client, backed by Sister-Armada entity receipts anchored to Rekor. |
| **Merged Upstream OSS PR** (e.g., fixing broken citation/schema/security issue on a third-party repo) | `external_merge` | **YES (if merged)** | `https://github.com/<external_owner>/<repo>/pull/<n>` where `<external_owner> != pjrpjr` and GitHub API confirms `merged == true`. |
| **Settled Base Mainnet USDC x402 Call or Live Creem Payment** | `external_usd` | **YES (when unblocked)** | Confirmed Base Mainnet (`eip155:8453`) tx receipt (`status == "0x1"`) to Founder `payTo` from an **external** counterparty OR live Creem settled invoice/webhook. Updates `external_usd_cents > 0`. |
| Localhost / RFC1918 URLs, local `pytest` logs, synthetic trap server passes | *REJECTED* | **0 points** | Strictly internal engineering gates (Gen 1–2); NEVER allowed in `WISH_STATE.json` `receipts[]`. |
| Self-owned `pjrpjr/*` GitHub PRs marked as `external_merge` | *REJECTED* | **0 points** | Mechanically blocked by `validate_state.py`. |
| Base Sepolia (`eip155:84532`) / Solana Devnet x402 test transactions or self-transfers | *REJECTED for `external_usd`* | **0 points (`$0` USD)** | Valid only as protocol wire conformance test (`external_usd_cents` MUST stay `0`). |
| Single-source "verified" claims or unanchored local JSON files | *REJECTED* | **0 points** | Violates IM-09/IM-13 multi-source quorum law (`>= 2` independent authorities & `0` contradictions). |

---

## 2. First-Hand Verified External Channel Feasibility (2026-12-03/04 UTC)

All checks inspected **only** tool paths, environment variable **names** (`os.environ.keys()` — zero values printed), and live public HTTPS responses. Zero secrets were logged or stored.

| Channel | Live Verified Status | First-Hand Observed Evidence | Fuel Cost | Gen 4 Usability |
|---|---|---|---|---|
| **Sigstore Rekor (`rekor.sigstore.dev`)** | **READY** | `GET /api/v1/log` -> `HTTP 200`; `GET /api/v1/log/entries?logIndex=4114945841` -> `HTTP 200` (`treeSize=4116436571`); independent RFC 6962 Merkle proof + checkpoint verified `True` (`rootHash=994696e362325ca0...`) by `audit/validate_state.py`. `hashedrekord` v0.0.1 accepts ECDSA P-256 PKIX PEM + ASN.1 DER SHA-256 signature directly without OIDC/Fulcio. | `$0.00` | **Primary Receipt #1 (`external_verification`)** |
| **GitHub (`gh` CLI, Actions CI, GitHub Pages)** | **READY (with env unset)** | Keyring `gh` login is `pjrpjr` (`repo`, `workflow`, `write:packages`, `user`, `5,000/hr`), **NOTE (per #5)**: invalid shell `GH_TOKEN`/`GITHUB_TOKEN` shadows keyring — always run `env -u GH_TOKEN -u GITHUB_TOKEN gh ...`. `GET /users/pjrpjr/repos` -> `HTTP 200` showing 15+ public repos including 7 active GitHub Pages sites (`pages=True`). | `$0.00` | **Primary Receipt #2 (Actions CI) & Receipt #3 (GitHub Pages Offline Verifier + Corpus)** |
| **Cloudflare Tunnel (`cloudflared`)** | **BLOCKED OVER LOCAL TUN PROXY** | `/opt/homebrew/bin/cloudflared` installed, but `~/.cloudflared/cert.pem` is absent (named tunnels blocked) AND live Quick Tunnel test (per #5) hit UDP/QUIC block + HTTP/2 `context deadline exceeded` during edge registration over local TUN proxy (`198.18.0.0/15`). | `$0.00` | **Blocked on local TUN proxy; rely on GitHub Pages + Actions CI + Rekor for Gen 4 and log always-on host as Human-Root Blocker #65** |
| **x402 Protocol (Base USDC)** | **TESTNET-ONLY / MAINNET BLOCKED** | `GET https://x402.org/facilitator/supported` -> `HTTP 200`: supports **testnets only** (`x402Version: 2`, `eip155:84532` Base Sepolia, Solana Devnet). `GET https://api.cdp.coinbase.com/platform/v2/x402/supported` -> `HTTP 401 Unauthorized`. Zero `X402_*`, `CDP_*`, `BASE_*`, `WALLET_*`, `USDC_*`, `EVM_*` env vars exist. | `$0.00` | **Ship real `x402` v2 `402 PAYMENT-REQUIRED` middleware; log Base Mainnet `payTo` + CDP creds as Human-Root Blocker (`$0` USD until unblocked)** |
| **Creem B2B Payments** | **BLOCKED (No Merchant Key)** | `GET https://api.creem.io/v1/products` -> `HTTP 401 Unauthorized` (`"API Key is missing"`). Zero `CREEM_*` env vars exist. | `$0.00` | **Ship real Creem checkout/webhook adapter gated on `CREEM_API_KEY`; log merchant KYC/key provisioning as Human-Root Blocker** |
| **Other PaaS CLIs** | **ABSENT** | `wrangler`, `vercel`, `netlify`, `flyctl`, `cosign`, `rekor-cli` not installed. `openssl`, `docker`, `git`, `uv`, `python3`, `node`, `npm` installed. | `$0.00` | Use pure-Python + `cryptography`/`openssl` for Rekor & GitHub Pages/Actions + `cloudflared` for deployment. |

> **Operational Proxy Reliability Note (First-Hand Verified)**: Local outbound HTTPS traverses proxy latency where single-attempt Python `urllib` calls occasionally hit `_ssl.c:1129: The handshake operation timed out` or `Connection reset by peer` (observed live on Rekor & CDP probes), whereas bounded retries (`retries >= 2`, `timeout >= 25-30s`) succeeded consistently with `HTTP 200`. Every Gen 1–4 connector, batch sweep, and online verifier MUST implement bounded retries + `>= 25s` timeouts.

---

## 3. Sister-Armada Recon & Live Verification Integration Matrix (READ-ONLY)

All 12 sibling expeditions under `/Users/a1-6/wish-singularity/expeditions/` were inspected strictly **read-only** (zero sibling files modified; zero secret/env/key paths accessed).

### 3.1 Active V2 Armada Titans (7 Sister Expeditions)

| Expedition | Layer | Current State | Discovered Real Verification Targets & Integration Surface | How `WISH-V2-M02` Serves as R22 Truth Backbone |
|---|---|---|---|---|
| **`WISH-V2-M01`** (`Automate-AnyWorkflow`) | `meta_verb_os` | `running` (Gen 1) | Workflow Compiler + MCP/JSON execution engine running `>= 15` cross-app/API/CLI/web workflows with Rekor Execution Receipts. | Expose `verify_claim` / `verify_batch` MCP tool so `M01` runs pre-flight Anti-Fake-200 & TLS/DNS verification before trusting external workflow APIs. |
| **`WISH-I01`** (`Prove-AnyProtocol`) | `meta_verb_os` | `running` (Gen 1) | **`20` real DeFi/crypto OSS GitHub repos** indexed in `recon/top_candidates.json` & `targets_index.json` (e.g., `transmissions11/solmate`, `Vectorized/solady`, `PaulRBerg/prb-math`, `RustCrypto/AEADs`, `DaveGamble/cJSON`, `LayerZero-Labs/LayerZero-v2`). | Sweep all `20` target repos + HEAD commit SHAs + Google OSV vulnerability graph -> emit Rekor-anchored provenance receipts confirming exact upstream commit identity before formal verification. |
| **`WISH-I08`** (`Breed-AnyProtocol`) | `meta_verb_os` | `running` (Gen 1) | **`375` harvested GitHub MCP/OpenAPI repos**, **`4` DOIs**, **`91` public API / GitHub Pages URLs** (`recon/specs/http/*.json` incl. `cloudflare_dns`, `google_dns`, `deps_dev`, `crates_io`, `cve_circl`, `coinbase`, `coingecko`, `arxiv`). Directly combating `60%` broken/fake-200 MCP directories. | Highest-leverage Gen 3/4 sister integration: run `Verify-AnyTruth` Anti-Fake-200 + GitHub/PyPI/npm triangulation across `WISH-I08`'s live MCP/API candidate endpoints and seal verifiable receipts! |
| **`WISH-V2-C01`** (`Recover-AnyMoney`) | `cash_closure` | `running` (Gen 1) | Zero-upload cloud/SaaS vendor overbilling & duplicate invoice recovery (`>= 50,000` AWS/Azure SKUs). | Verify vendor billing domains, RDAP registration age, TLS chains, and official cloud pricing endpoints for vendor-legitimacy pre-checks. |
| **`WISH-V2-C02`** (`Negotiate-AnyPrice`) | `cash_closure` | `running` (Gen 1) | Pricing-floor observatory indexing `>= 100` major B2B SaaS/cloud vendors backed by **SEC EDGAR**, GSA/USASpending, AWS/Azure APIs. | Triangulate B2B public SaaS vendor SEC EDGAR XBRL margins/revenues & public pricing URLs (`Anti-Fake-200`) into signed verification receipts. |
| **`WISH-V2-C03`** (`Close-AnyBounty`) | `cash_closure` | `running` (Gen 1) | Live USD bounty radar indexing `>= 100` Algora/GitHub/IssueHunt/Opire issues + locally cloned target repos. | Verify target GitHub repos, commit SHAs, and PyPI/npm package dependencies (+ OSV vulns) before bounty execution. |
| **`WISH-V2-C04`** (`Arbitrage-AnyPrice`) | `cash_closure` | `running` (Gen 1) | Live cross-market pricing feeds across Polymarket, Kalshi, Manifold, LLM inference APIs, and GPU spot offers. | Verify API endpoint TLS certificates, DNS dual-resolver consistency, and detect fake-200 / stale JSON responses on market data feeds. |

### 3.2 Archived V1 S3A-Salvaged Lineage (5 Read-Only Wish-DNA Entity Corpora)

Per `active_armada_v2_manifest.json`, these 5 V1 expeditions were S3A-salvaged at Gen 1 and retained on disk as read-only Wish-DNA fertilizer. They contain rich lists of **real public external identifiers** ideal for our `>= 100` real-entity Gen 3/4 verification & Rekor-anchoring sweep:

- **`WISH-P02`** (`Replicate-AnyPaper`): **`83` real academic DOIs** (`10.1038/s41467-*`, `10.1002/*`, `10.1007/*`) + **`32` scientific GitHub repos** — immediate source of real academic DOIs to triangulate via OpenAlex + Crossref!
- **`WISH-C01`** (`Compile-AnyIndenture`): Real SEC EDGAR CIKs & indenture filings (e.g., CIK `1411579`).
- **`WISH-C04`** (`Preempt-AnyRule`): `297` live Federal Register `.gov` URLs & regulatory docket endpoints.
- **`WISH-P08`** (`Unbreak-AnyMolecule`): Verified live Rekor entry `logIndex=4114945841` (`HTTP 200`, Merkle proof valid). Notably, its planned URL `https://pjrpjr.github.io/unbreak-anymolecule/data/observatory.json` returned **live `HTTP 404`** (`Site not found · GitHub Pages`) during our probe — a real-world proof of why automated liveness verification beats trusting stale metadata!
- **Live `pjrpjr` Public Deployments**: `15+` live GitHub repos including 7 active GitHub Pages endpoints (`prescan-billing-storefront`, `cds-audit-prescan`, `iso17025-xlsx-prescan`, `t4c-settlement-prescan`, `uflpa-bom-prescan`, `retailrate-4state-demo`, `pqv-preaudit-demo`) available for live TLS/DNS/HTTP/GitHub verification sweeps.

### 3.3 Recommended `>= 100` Real-Entity Gen 3/4 Sealing Corpus Breakdown

To cleanly satisfy `WAR_ORDER.md`'s **`>= 100` real external entities/DOIs/SEC claims sealed into independently replayable SHA-256 + Rekor receipts**:
1. **`30` Real Academic DOIs** (25 clean DOIs drawn from `WISH-P02` + canonical open-access papers + 5 genuine retracted DOIs from OpenAlex/Crossref such as Wakefield `10.1016/S0140-6736(97)11096-0` to demonstrate neutral retraction detection).
2. **`20` Real SEC EDGAR Public Companies & XBRL Financial Claims** (major B2B/tech tickers aligned with `WISH-V2-C02`: AAPL, MSFT, NVDA, AMZN, GOOGL, META, ORCL, CRM, NOW, SNOW, DDOG, CRWD, NET, PANW, ADBE, INTU, IBM, CSCO, AMD, INTC).
3. **`25` Real Software Packages & GitHub Repos/Commits** (10 top OSS packages on PyPI/npm checked against OSV + 15 real DeFi/crypto & MCP GitHub repos drawn from `WISH-I01` & `WISH-I08`).
4. **`25+` Real Domains / Live Public HTTPS Endpoints** (including `WISH-I08` public API substrates, `WISH-V2-C04` market endpoints, major internet infrastructure domains, and live `pjrpjr` GitHub Pages deployments).
- **Total**: `>= 100` real multi-authority entities across all 8+ live public registries, each producing an RFC-8785 signed receipt + canonical corpus Merkle/manifest digest anchored to **live Sigstore Rekor** (plus individual live Rekor anchors for flagship entities across every claim type!).

---

## 4. Mandatory 4-Generation Exit Criteria & Automated Gate Contract

Every generation transition MUST pass `python3 audit/validate_state.py --check-gen <N>` with **0 errors** before updating `WISH_STATE.json`.

### Gen 1 — Real-World Recon & Live Substrate (`generation: 1`, `phase: "gen1_recon"`)
- **Required Deliverables**:
  1. `docs/GEN1_RECON_REPORT.md` & `docs/DEPLOYMENT_RECON.md` with live verified HTTP/TLS/API evidence across all 8+ public registries + live Sigstore Rekor `hashedrekord` v0.0.1 round-trip proof.
  2. `audit/R22_RECEIPT_STRATEGY.md` + `audit/validate_state.py` + passing `audit/test_validate_state.py`.
  3. Core Python package in `verify_anytruth/`: RFC-8785 JCS canonicalizer (`canonical.py` passing RFC 8785 Appendix B vectors), ECDSA P-256/Ed25519 signing + Rekor anchoring (`crypto.py`), strict schema + zero-defamation guard (`schema.py`), universal claim decomposer (`decomposer.py`), all 8+ live registry connectors (`connectors/`), triangulation engine (`engine.py`), SQLite persistence (`storage.py`), and offline verifier CLI (`cli.py`).
  4. Zero-warning test suite passing + `>= 1` live Rekor-anchored real-world verification receipt verified independently by `audit/validate_state.py --receipt <file> --verify-external`.
- **`WISH_STATE.json` Rule**: `external_receipts_count` MUST remain `0` during Gen 1 (internal live substrate tests do not count as Gen 4 external receipts!).

### Gen 2 — Hostile Red-Team & Architecture Rebuild (`generation: 2`, `phase: "gen2_redteam_rebuild"`)
- **Required Deliverables**:
  1. Independent adversarial benchmark suite in `redteam/` (`>= 65` trap cases across Classes A–G + `>= 25` clean legitimate controls in Class H = `>= 90` total cases) with local adversarial HTTP/HTTPS trap server (`redteam/trap_server.py`).
  2. Hostile teardown audit (`redteam/GEN1_REDTEAM_AUDIT.md`) documenting concrete Gen-1 blind spots, false positives/negatives, and architectural flaws.
  3. Genuine Gen-2 architectural hardening of `verify_anytruth/` until benchmark achieves:
     - **Falsification catch rate `>= 98%`** across `>= 60` adversarial trap cases
     - **False-contradiction rate `< 1%`** across clean legitimate controls
     - **Zero-defamation compliance: `100%`** (0 violations across every generated receipt)
     - **Multi-source quorum compliance: `100%`** (0 single-source `CORROBORATED` receipts)
  4. `audit/validate_state.py --check-gen 2` passes with 0 errors.

### Gen 3 — Scale-Up, Real Data & Public Deployment (`generation: 3`, `phase: "gen3_scale_deploy"`)
- **Required Deliverables**:
  1. Live HTTPS Verification Oracle Web Console + REST API + JSON-RPC 2.0 MCP server (`verify_claim`, `verify_batch`, `verify_receipt`) + spec-compliant `x402` v2 (`HTTP 402` + Base64 `PAYMENT-REQUIRED` header for `$0.05`/receipt) & Creem B2B checkout/webhook integration module (cleanly env-gated, zero fake keys).
  2. Single-command offline receipt verification CLI (`verify-anytruth verify-receipt`) + batch vendor/document diligence compiler.
  3. Real-world sweep sealing **`>= 100` genuine external entities** (domains, DOIs, SEC XBRL claims, PyPI/npm packages, GitHub repos/commits, Sister-Armada targets) into canonical RFC-8785 signed receipts + live Sigstore Rekor anchors, all passing `audit/validate_state.py --receipts-dir <dir>` with `0` tamper/quorum/defamation errors.
  4. Public deployment live (GitHub repo + GitHub Pages static offline verifier & corpus ledger + `cloudflared` Quick Tunnel live HTTPS oracle verification).

### Gen 4 — External Receipt Proof & Settlement (`generation: 4`, `phase: "gen4_external_proof"`)
- **Required Deliverables (`>= 3` Genuine External Receipts in `WISH_STATE.json`)**:
  1. **Receipt `RCPT-001` (`external_verification` — Sigstore Rekor Corpus & Flagship Anchors)**: Live public Rekor entry (`https://rekor.sigstore.dev/api/v1/log/entries?logIndex=...`) sealing the canonical `>= 100`-entity Sister-Armada & Multi-Registry Verification Receipt Corpus manifest (`sha256` matches public GitHub artifact; RFC 6962 Merkle proof + checkpoint + detached ECDSA signature independently verified).
  2. **Receipt `RCPT-002` (`external_verification` — Independent GitHub Actions CI Third-Party Execution)**: Public GitHub repository (`https://github.com/pjrpjr/verify-anytruth` or equivalent) running a clean GitHub-hosted Ubuntu Actions workflow (`https://github.com/pjrpjr/<repo>/actions/runs/<run_id>`) that independently verifies all `>= 100` sealed receipts offline (RFC-8785 + ECDSA + RFC 6962 Merkle proofs + zero-defamation lint) AND executes the Anti-Fake-200 benchmark (`>= 98%` catch rate, `< 1%` false contradictions) with `conclusion == "success"`.
  3. **Receipt `RCPT-003` (`external_verification` — Public Deployed Offline Verifier & Sister-Armada Verification Observatory)**: Live public GitHub Pages portal (`https://pjrpjr.github.io/<repo>/` + live verified JSON receipt ledger + browser/CLI offline cryptographic verifier) AND live `cloudflared` HTTPS Oracle + MCP + x402 `402` wire-conformance probe, verified live via `audit/validate_state.py --verify-external`.
  4. *(Optional Bonus Receipt `RCPT-004`)*: Genuine non-spam upstream OSS PR (`external_merge`) or settled mainnet `external_usd` transaction once Founder resolves Human-Root Blockers.
- **Graduation Gate**: `state` transitions to `"graduated"` **ONLY** when `generation == 4`, `external_receipts_count >= 3`, `audit/validate_state.py --check-gen 4 --verify-external` exits `0`, and all honest `human_root_blockers` are cleanly recorded in `WISH_STATE.json`.
- **Honest S3A Salvage Gate**: If an irreducible barrier prevents Gen 4 after genuine Gen 1 + Gen 2 execution, transition `state` to `"s3a_salvaged"` with concrete root causes in `s3a_salvage_notes`; NEVER fabricate receipts.

---

## 5. Honest `human_root_blockers` Register (Founder Distillation Metric #3)

What we **CAN legitimately ship autonomously right now** (`$0.00` fuel):
- Full 8+ live registry multi-authority triangulation engine, RFC-8785 + ECDSA P-256 + live Sigstore Rekor anchoring, `>= 90`-case adversarial Anti-Fake-200 benchmark, `>= 100` real entity & Sister-Armada verification receipts sealed to Rekor, public GitHub repo + GitHub Actions third-party CI verification + GitHub Pages zero-trust offline verifier console, live FastAPI + JSON-RPC 2.0 MCP server + spec-compliant `x402` v2 `402` challenge middleware + Creem checkout/webhook adapter, and live ephemeral `cloudflared` Quick Tunnel HTTPS probing.

What is **genuinely blocked on Founder human-root credentials/custody** (MUST be logged in `WISH_STATE.json` `human_root_blockers[]` — NEVER faked):

| Priority | Blocker Title | Root Cause (First-Hand Verified) & Required Founder Action |
|---|---|---|
| **95** | **Creem Merchant Account, Live API Key (`CREEM_API_KEY`) & Webhook Secret** | `GET https://api.creem.io/v1/products` returned `HTTP 401 ("API Key is missing")` and zero `CREEM_*` env vars exist. Accepting real `$299–$1,499/mo` B2B diligence subscriptions or `$495` batch packs requires Founder merchant KYC/payout onboarding and provisioning `CREEM_API_KEY` + `CREEM_WEBHOOK_SECRET` + product IDs in `0600` local config. |
| **92** | **Base Mainnet (`eip155:8453`) Receiving Wallet (`payTo`) & Coinbase CDP x402 Facilitator Credentials** | Public `https://x402.org/facilitator/supported` only supports **testnets** (`eip155:84532` Base Sepolia, `$0` under R22 Art. 25), `https://api.cdp.coinbase.com/platform/v2/x402/supported` returned `HTTP 401 Unauthorized`, and zero EVM wallets or CDP API keys exist locally. Settling real `$0.05`/receipt Base USDC mainnet payments (`external_usd`) requires Founder's Base mainnet `payTo` address, Coinbase CDP facilitator credentials, and external third-party agent traffic. |
| **65** | **Persistent Custom Domain / Named Cloudflare Tunnel (`~/.cloudflared/cert.pem`) or Always-On Cloud Host** | `~/.cloudflared/cert.pem` is absent and no PaaS CLIs (`wrangler`/`flyctl`/`vercel`) are authenticated; ephemeral `trycloudflare.com` Quick Tunnels terminate when the local process exits, and GitHub Pages only serves static assets. An always-on production HTTPS REST/MCP/x402 Oracle URL (strictly excluding legacy forbidden host) requires Founder Cloudflare origin cert or cloud hosting credentials + DNS record. |

---

## 6. Automated Validator Reference (`audit/validate_state.py`)

Run at every phase gate and after every receipt batch:

```bash
# 1. Standard state + workspace isolation + secret/forbidden-host + local receipt batch audit
python3 /Users/a1-6/wish-singularity/expeditions/WISH-V2-M02/audit/validate_state.py

# 2. Audit a specific signed / Rekor-anchored receipt (offline cryptographic + RFC 6962 Merkle proof)
python3 /Users/a1-6/wish-singularity/expeditions/WISH-V2-M02/audit/validate_state.py --receipt <path/to/receipt.json>

# 3. Full online external verification + Gen-N exit gate check + JSON output
python3 /Users/a1-6/wish-singularity/expeditions/WISH-V2-M02/audit/validate_state.py --check-gen 4 --verify-external --json

# 4. Run validator's own zero-warning regression suite (15 tests covering tamper/quorum/defamation/Merkle/R22 gates)
python3 -W error /Users/a1-6/wish-singularity/expeditions/WISH-V2-M02/audit/test_validate_state.py -v
```

### Summary of 3 Founder Distillation Metrics Tracked by `@receipt-verifier`
1. **Metric 1 — External USD (`external_usd_cents`)**: Currently `0` (`$0.00`); guarded against testnets, self-transfers, and unbacked counts. Unlocks upon Founder resolving Blockers #95 (Creem) and #92 (Base Mainnet x402).
2. **Metric 2 — Emergent Loops (`external_receipts_count`)**: Currently `0` (Gen 1); target `>= 3` independently falsifiable `external_verification` receipts in Gen 4 (Rekor `>= 100`-entity corpus anchor, GitHub Actions independent CI execution, GitHub Pages public offline verifier + Sister-Armada verification ledger).
3. **Metric 3 — Human-Root Blockers (`human_root_blockers[]`)**: 3 cleanly scoped, evidence-backed Founder gates (Creem `95`, Base Mainnet x402/CDP `92`, Persistent Domain/Named Tunnel `65`).
