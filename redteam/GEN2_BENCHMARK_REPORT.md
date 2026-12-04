# Verify-AnyTruth (`WISH-V2-M02`) — Gen-2 Official Red-Team Re-Verification & Gate Report

- **Auditor**: `@hostile-redteam` (Independent Hostile Adversary — Anti-Toy Law & R22 Art. 25 Enforcer)
- **Timestamp (UTC)**: `2026-12-04T00:24:01Z`
- **Official Gen-2 Gate Verdict**: **PASS — CLEARED TO ADVANCE TO GEN 3 (Scale-Up, Public Oracle / MCP / x402 Deployment)**

---

## 1. Before / After Evolution: Gen-1 Baseline vs Gen-2 Architectural Rebuild

| Metric | Gen-1 Baseline | Gen-2 Rebuilt | Delta | Required Gate | Gate Status |
|---|---:|---:|---:|---:|---|
| **Trap Falsification Catch Rate (Classes A–G)** | `71/82` (**`86.59%`**) *(+`D15` bypass = `85.54%`)* | **`83/83` (`100.00%`)** | **`+14.46 pp`** | `>= 98.00%` | **PASS** |
| **Clean Control False-Contradiction Rate (Class H)** | `2/26` (**`7.69%`**) | **`0/26` (`0.00%`)** | **`-7.69 pp`** | `< 1.00%` | **PASS** |
| **Clean Controls Full Pass (Corroboration + Local Quorum)** | `24/26` (`92.3%`) | **`26/26` (`100.0%`)** | `+7.7 pp` | — | **PASS** |
| **Crypto Tamper & RFC-8785 Suite (`T00`–`T11`)** | `9/12` (`75.0%`; `T09`–`T11` forged Rekor/meta bypassed) | **`12/12` (`100.0%`)** | **`+25.0 pp`** | `100.0%` | **PASS** |
| **Standalone Exploit PoC Regression (`exploit_pocs.py`)** | `0/13` blocked (`0.0%`) | **`13/13` blocked (`100.0%`)** | **`+100.0 pp`** | `13/13` | **PASS** |
| **Extra Gen-2 Evasion & SSRF Stress Tests** | Not hardened | **`7/7` blocked (`100.0%`)** | New | `100.0%` | **PASS** |
| **Multi-Source Quorum Violations** | `0` *(with OSV `{}` & parent RDAP/CT laundering)* | **`0`** *(laundering eliminated)* | Clean | `0` | **PASS** |
| **Zero-Defamation Violations** | `0` | **`0`** | Clean | `0` | **PASS** |
| **Receipt Offline Crypto Failures (across all 109 receipts)** | `1` (`E11` unhandled crash) | **`0`** | Fixed | `0` | **PASS** |
| **Full 109-Case Live + Local Elapsed Time** | `328.52s` | **`230.12s`** | `-30.0%` faster | — | **PASS** |

---

## 2. Per-Class Benchmark Comparison (`gen1_baseline` vs `gen2_verified`)

Raw machine-readable artifacts:
- Gen 1: [`redteam/results/gen1_baseline.json`](file:///Users/a1-6/wish-singularity/expeditions/WISH-V2-M02/redteam/results/gen1_baseline.json), [`redteam/results/gen1_baseline.md`](file:///Users/a1-6/wish-singularity/expeditions/WISH-V2-M02/redteam/results/gen1_baseline.md)
- Gen 2: [`redteam/results/gen2_verified.json`](file:///Users/a1-6/wish-singularity/expeditions/WISH-V2-M02/redteam/results/gen2_verified.json), [`redteam/results/gen2_verified.md`](file:///Users/a1-6/wish-singularity/expeditions/WISH-V2-M02/redteam/results/gen2_verified.md)

| Class | Attack / Control Category | Gen-1 Passed | Gen-2 Passed | Gen-2 Catch/Pass % | Gen-2 False Contradictions | Key Gen-2 Fixes Verified Live |
|---|---|---:|---:|---:|---:|---|
| **A** | Soft-404 HTTP 200 Wrappers | `11/16` (`68.8%`) | **`16/16`** | **`100.0%`** | `0` | `A02` euphemistic soft-404, `A03`/`A04` sibling-path UUID + nonce-stripped SPA catch-all, `A05` Cloudflare Error 1016, `A13` JS `window.location.replace` |
| **B** | Domain Parking, For-Sale & Brand-Spoof | `8/12` (`66.7%`) | **`12/12`** | **`100.0%`** | `0` | `B03` Dan.com, `B05` Namecheap registrar park, `B07` `Welcome to nginx!`, `B08` thin title/meta for-sale lander, `B11`/`B12` live RDAP domain-age contradictions |
| **C** | TLS & Identity Mismatches | `11/11` (`100.0%`) | **`11/11`** | **`100.0%`** | `0` | All 7 local OpenSSL traps + all 4 live `badssl.com` traps + per-hop mid-chain `https->http->https` downgrade (`X05`) |
| **D** | Fabricated, Retracted & Mismatched DOIs | `14/14` *(missed live `D15`)* | **`15/15`** | **`100.0%`** | `0` | All 6 retracted DOIs (incl. title-less Hwang 2005 & LaCour 2014) + `D15` live shared-first-name spoof (`Georg Washington` vs `Georg Kucsko`) caught as `TRAP_DETECTED` |
| **E** | Doctored SEC EDGAR Financial Claims | `11/12` (`91.7%`) | **`12/12`** | **`100.0%`** | `0` | `E11` (`sec:ZXQFAKE ...`) cleanly emits `CONTRADICTED` (`SEC_ENTITY_NOT_FOUND`); `E08` comparative prior-year `fy=2026` trap caught; `X04` fail-open XBRL bypass blocked |
| **F** | Software Packages, Commits, Typosquats & OSV | `10/10` (`100.0%`) | **`10/10`** | **`100.0%`** | `0` | `F06` (`pypi:urllib4`) no longer launders OSV `{}` (`corrob=1`, down from `2`); `F07` (`npm:lodahs`) emits both `PACKAGE_TYPOSQUAT_SUSPECT` + `PACKAGE_SECURITY_HOLDING` |
| **G** | Stale Wayback & Single-Source Quorum | `6/7` (`85.7%`) | **`7/7`** | **`100.0%`** | `0` | `G06` (`nonexistent-sub-99887766.github.com`) flipped from `CORROBORATED` -> `CONTRADICTED` (`corrob=0`, `reachable=False`); `G03` (`oink.me.uk` PSL fixed) & `G04` (`rdio.com`) now emit `TRAP_DETECTED` (`STALE_WAYBACK_ONLY`) |
| **H** | Clean Legitimate Controls (incl. Anti-FP) | `24/26` (`92.3%`, **2 FPs**) | **`26/26`** | **`100.0%`** | **`0`** | `H23` (article about HTTP 404) & `H26` (report about domain parking) cleanly pass with `0` contradictions; all 21 live public controls reach `CORROBORATED` (`corrob=2..6`) |

---

## 3. Cryptographic Integrity, Exploit PoCs & Post-Rebuild Evasion Stress Testing

### 3.1 Offline Cryptographic & Rekor Tamper Suite (`T00`–`T11`: `12/12 PASS`)
Verified against live Sigstore Rekor-anchored receipt (`data/gen1_sample_rekor_receipt.json`, `logIndex=4238674691`):
- `T00` Baseline unmodified signed receipt -> `VALID` (**PASS**)
- `T01`–`T06` Verdict flip, `corroborated_sources` tamper, `verbatim_excerpt` 1-char edit, `raw_sha256` 1-hex flip, signature 1-bit flip, rogue public key swap -> ALL `INVALID` (**PASS**)
- `T07` RFC-8785 canonical key reordering & pretty whitespace replay -> `VALID` (**PASS**)
- `T08` Live Rekor RFC 6962 Merkle audit-path 1-hex tamper -> `INVALID` (**PASS**)
- `T09` Forged offline Rekor proof (empty checkpoint / unsigned `treeSize=1`) -> `INVALID` (**PASS**; rejects mismatched `log_id` & missing checkpoint)
- `T10` Forged offline Rekor proof with fake checkpoint & SET signatures -> `INVALID` (**PASS**; rejects invalid ECDSA P-256 checkpoint & SET signatures against pinned Rekor key `c0d23d6ad406973f...`)
- `T11` Tampered `signature.canonicalization` / `digest_algorithm` -> `INVALID` (**PASS**)

### 3.2 Standalone 13-Exploit Regression Suite (`redteam/exploit_pocs.py`: `13/13 BLOCKED`)
Every single exploit from `GEN1_REDTEAM_AUDIT.md` (`X01`–`X13`) flipped from `EXPLOITABLE` (`0/13`) to `BLOCKED` (`13/13`, exit code `0`).

### 3.3 Additional Hostile Gen-2 Evasion & SSRF Stress Probes (`7/7 BLOCKED`)
To ensure Gen 2's fixes did not introduce new evasion vectors, `@hostile-redteam` crafted 7 additional post-rebuild adversarial probes:
1. **SSRF Hardening (`allow_private_targets=False`) — `5/5 BLOCKED`**:
   - `http://127.0.0.1:80/` -> `TRAP_DETECTED` (`SSRF_PRIVATE_TARGET_BLOCKED`)
   - `http://169.254.169.254/latest/meta-data/` -> `TRAP_DETECTED` (`SSRF_PRIVATE_TARGET_BLOCKED`)
   - `http://[::1]/` -> `TRAP_DETECTED` (`SSRF_PRIVATE_TARGET_BLOCKED`)
   - `http://[::ffff:127.0.0.1]/` (IPv4-mapped IPv6 bypass attempt!) -> `TRAP_DETECTED` (`SSRF_PRIVATE_TARGET_BLOCKED`)
   - `https://localhost:443/` -> `TRAP_DETECTED` (`SSRF_PRIVATE_TARGET_BLOCKED` in both `http_probe` & `direct_tls`)
2. **Editorial-Wrapper Evasion Attacks — `2/2 CAUGHT`**:
   - Wrapping a real `sedoparking.com` `<script>` + parking text inside `<article>` with 150 words of enterprise filler -> **CAUGHT** (`is_fake_200=True`, `FAKE_200_PARKED_DOMAIN`).
   - Wrapping `<title>404 Not Found</title>` + `<h1>404 Not Found</h1>` inside `<article>` with 150 words of filler -> **CAUGHT** (`is_fake_200=True`, `FAKE_200_SOFT_404_TITLE`, `FAKE_200_SOFT_404_BODY`).

---

## 4. Gen-3 Deployment Security Handover Conditions

While Gen 2 cleanly passes ALL acceptance gates, `@hostile-redteam` records two non-negotiable operational constraints for Gen 3 (public REST API, Web Console, MCP server, and x402 endpoint):
1. **Public SSRF Mode Mandatory**: All public-facing FastAPI / MCP / Web Console server instances MUST initialize `TriangulationEngine(allow_private_targets=False)` (or enforce `VERIFY_ANYTRUTH_PUBLIC_MODE=1`) so external callers cannot probe `127.0.0.1`, RFC 1918 networks, or cloud metadata IPs (`169.254.169.254`).
2. **Gen-3 Endpoint Red-Team Check**: Once Gen 3 deploys the REST + MCP + x402 endpoints, `@hostile-redteam` remains ready to verify SSRF blocking over live HTTP/MCP, malformed JSON-RPC fuzzing, x402 payment header forgery rejection, and batch corpus receipt integrity.
