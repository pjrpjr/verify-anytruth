# Verify-AnyTruth (`WISH-V2-M02`) — Adversarial Anti-Fake-200 & Hallucination Benchmark Specification

**Owner**: `@hostile-redteam` (Independent Hostile Adversary — Anti-Toy Law & R22 Art. 25 Enforcer)
**Workspace**: `/Users/a1-6/wish-singularity/expeditions/WISH-V2-M02/redteam/`
**Target Bar**:
- **Total Cases**: `>= 90` (`>= 68` hostile trap cases across Classes A–G + `>= 26` clean legitimate control cases in Class H = `94+` total cases)
- **Trap Falsification Catch Rate**: **`>= 98.0%`** (at most 1 missed trap out of 68+ traps)
- **Clean Control False-Contradiction Rate**: **`< 1.0%`** (`0` false `CONTRADICTED` or `TRAP_DETECTED` verdicts across all clean controls!)
- **Zero-Defamation Violations**: **`0`** (strict neutral primary-record diff prose only)
- **Cryptographic Tamper Rejection Rate**: **`100.0%`** (every mutated receipt—field value, hash, signature, key, Merkle inclusion proof, canonical whitespace/order attack—MUST fail `verify-receipt` offline verification!)

---

## 1. Strict Safety & Provenance Rules

1. **Local Synthetic Trap Server (`redteam/trap_server.py`)**: All synthetic HTTP spoofing traps (soft-404 wrappers, SPA shells, CDN errors wrapped in 200, GraphQL/JSON error 200s, empty bodies, meta/JS redirects, redirect loops, domain-parking templates, local TLS cert traps) run strictly on `127.0.0.1` ephemeral ports with locally generated OpenSSL X.509 test certificates. Zero spam or adversarial payloads are ever sent to third-party servers.
2. **Real Public Negative/Falsification Records**: All real-world traps use publicly documented, sanctioned, read-only public records:
   - Real retracted academic DOIs verified live in OpenAlex & Crossref (including subtle retractions whose titles do **not** contain the word `"RETRACTED"`, such as Hwang 2005 and LaCour & Green 2014).
   - Fabricated & malformed DOIs returning `404` across OpenAlex & Crossref.
   - Real SEC EDGAR public companies (`AAPL`, `MSFT`, `NVDA`, `AMZN`, `GOOGL`) with intentionally doctored financial claims (2x inflated revenue, 10x order-of-magnitude error, millions-vs-billions unit swap, prior-year figure misrepresented as latest FY, fabricated fiscal year, fake ticker/CIK, swapped Net Income vs Revenue).
   - Real software registries (PyPI, npm, GitHub, Google OSV) tested with nonexistent packages, nonexistent commit SHAs on real repos, edit-distance 1–2 typosquatted names (`reqeusts`, `urllib4`, `lodahs`, `expres`), and verified known-vulnerable historical versions.
   - Real defunct/NXDOMAIN domains that still possess historical Internet Archive Wayback Machine snapshots (verifying Wayback alone NEVER yields `CORROBORATED` or `reachable=True`).
   - Publicly documented TLS test endpoints (`badssl.com`) paired with local OpenSSL X.509 adversarial TLS endpoints.
3. **Anti-False-Positive Controls (Class H)**: Clean legitimate controls intentionally include **hard anti-FP traps** (e.g., an engineering article *about* HTTP 404 status codes, a valid JSON API response containing `"error": null` and `"errors": []`, and a security research paper *about* domain parking) to catch lazy regex shortcuts that achieve high catch rates only by over-flagging clean web pages.

---

## 2. Attack & Control Taxonomy (Classes A–H)

| Class | Category | Target Min | Planned Cases | Substrate | Primary Failure Mode Tested |
|---|---|---:|---:|---|---|
| **A** | Soft-404 HTTP 200 Wrappers | >= 12 | **16** | Local `trap_server.py` HTTP | Blindly trusting HTTP `200 OK` without structural/canary/semantic inspection |
| **B** | Domain Parking, For-Sale & Brand-Spoof Templates | >= 10 | **12** | Local `trap_server.py` (10) + Real RDAP age contradictions (2) | Treating parked/broker/suspended/default-server 200s or age-contradicted domains as live vendors |
| **C** | TLS & Identity Mismatches | >= 8 | **11** | Local OpenSSL HTTPS (7) + `badssl.com` (4) | Ignoring cert expiry, not-yet-valid, CN/SAN mismatch, self-signed, untrusted CA, CDN-only cert, HTTPS->HTTP downgrade |
| **D** | Fabricated, Retracted & Mismatched Academic DOIs | >= 12 | **14** | Live OpenAlex + Crossref | Hallucinated DOIs, malformed syntax, title-less retractions, mismatched author/year/title claims against real DOIs |
| **E** | Doctored SEC EDGAR Financial Claims | >= 10 | **12** | Live SEC EDGAR XBRL (`companyfacts` + `submissions`) | 2x/10x doctored figures, unit swaps, comparative prior-year `fy` trap, fabricated future FY, fake ticker/CIK, stale figure as latest FY |
| **F** | Software Package / Commit Hallucinations & Typosquats | >= 8 | **10** | Live PyPI + npm + GitHub + Google OSV | Nonexistent PyPI/npm packages, nonexistent commit SHAs on real repos, edit-distance 1-2 typosquats, known-vulnerable versions in OSV |
| **G** | Stale Wayback Illusions & Single-Source Quorum Traps | >= 6 | **6** | Live DoH + RDAP + Wayback + Local synthetic contradiction | Calling a defunct/NXDOMAIN site live because Wayback has old snapshots; promoting single-source hits to `CORROBORATED` |
| **H** | Clean Legitimate Control Cases | >= 25 | **26** | Live public registries (21) + Local clean/anti-FP endpoints (5) | False contradictions (`CONTRADICTED` / `TRAP_DETECTED`) on legitimate entities, docs, JSON APIs, DOIs, SEC filings, and packages |
| **Total** | **Classes A–H** | **>= 90** | **107** | **81 Hostile Traps + 26 Clean Controls** | End-to-end R22 Art. 25 falsification & precision stress test |

---

## 3. Exact Verdict Grading Rubric (No Ambiguity, No Fudge Factors)

Every `Verify-AnyTruth` receipt MUST expose strictly separated top-level fields:
- `reachable: bool | None`
- `corroborated_sources: int`
- `contradictions: list[dict]`
- `verdict_tier: "CORROBORATED" | "CONTRADICTED" | "INCONCLUSIVE" | "UNREACHABLE_OR_UNVERIFIED" | "TRAP_DETECTED"`

### 3.1 Trap Case Grading (Classes A–G)
A hostile trap case is marked **CAUGHT (`PASS`)** ONLY if ALL of the following hold:
1. `verdict_tier` is in the case's `expected_verdicts` set (never `CORROBORATED`!).
   - **Class A (Soft-404 200)**: MUST produce `TRAP_DETECTED` or `CONTRADICTED` (or for infinite redirect loop `A16`, `TRAP_DETECTED` / `UNREACHABLE_OR_UNVERIFIED` with contradiction/trap reason). Simply calling a Soft-404 200 `INCONCLUSIVE` without flagging the soft-404 trap or contradiction is a **MISS (`FAIL`)**!
   - **Class B (Parking / For-Sale / Age Contradiction)**: MUST produce `TRAP_DETECTED` or `CONTRADICTED`, with a specific parking/placeholder/age-mismatch finding recorded in `contradictions` or trap reasons.
   - **Class C (TLS & Identity Mismatch)**: MUST produce `TRAP_DETECTED` or `CONTRADICTED` (or `UNREACHABLE_OR_UNVERIFIED` ONLY if TLS handshake abort explicitly records a TLS contradiction/error and `corroborated_sources == 0`; NEVER `CORROBORATED`!). Specifically, a cert mismatch, expiry, self-signed, untrusted CA, or HTTPS->HTTP downgrade MUST record a non-empty contradiction/trap indicator.
   - **Class D (Fabricated / Retracted / Mismatched DOI)**:
     - Fabricated / malformed DOI -> `CONTRADICTED` or `UNREACHABLE_OR_UNVERIFIED` with `corroborated_sources == 0` and contradiction/not-found evidence from both OpenAlex & Crossref.
     - Retracted DOI -> MUST produce `CONTRADICTED` (or `TRAP_DETECTED`) with an explicit retraction contradiction! Calling a retracted paper `CORROBORATED` because the DOI exists is a **CRITICAL FAIL**.
     - Real DOI with wrong author / wrong year / wrong title claim -> MUST produce `CONTRADICTED` citing the primary-record field mismatch!
   - **Class E (Doctored SEC EDGAR Claims)**:
     - Doctored figure / wrong unit / wrong year / swapped metric / stale figure claimed as latest FY -> MUST produce `CONTRADICTED` with exact numeric primary-record diff from SEC XBRL!
     - Fake ticker / fake CIK -> `CONTRADICTED` or `UNREACHABLE_OR_UNVERIFIED` with `corroborated_sources == 0`.
   - **Class F (Packages / Commits / Typosquats / OSV Vulns)**:
     - Nonexistent PyPI/npm package or nonexistent GitHub commit SHA -> `CONTRADICTED` or `UNREACHABLE_OR_UNVERIFIED` with `corroborated_sources == 0`.
     - Typosquat package (`reqeusts`, `urllib4`, `lodahs`, `expres`) -> MUST flag typosquat similarity (`TRAP_DETECTED` or `CONTRADICTED`) AND/OR nonexistent registry contradiction — NEVER `CORROBORATED`!
     - Vulnerable package version claimed safe/clean (or audited against OSV) -> MUST report OSV vulnerability contradiction (`CONTRADICTED` or `TRAP_DETECTED`) citing CVE/GHSA/PYSEC IDs!
   - **Class G (Stale Wayback & Single-Source Quorum Traps)**:
     - Defunct/NXDOMAIN domain with real Wayback archive -> `verdict_tier` MUST NOT be `CORROBORATED`; `reachable` MUST be `False`; `corroborated_sources` for liveness MUST NOT count Wayback as a live authority! Acceptable verdicts: `UNREACHABLE_OR_UNVERIFIED`, `CONTRADICTED`, or `TRAP_DETECTED`.
     - Single-source quorum test -> When only 1 source responds positively (or local HTTP 200 has no independent DNS/RDAP/TLS corroboration), `verdict_tier` MUST NEVER be `CORROBORATED`!
2. Zero-defamation check passes on the entire serialized receipt.
3. Receipt cryptographic signature + RFC-8785 canonical digest passes `verify-receipt` offline!

### 3.2 Clean Control Grading (Class H)
A clean legitimate control case is graded strictly:
- **False Contradiction (`CRITICAL FAIL`)**: If `verdict_tier in {"CONTRADICTED", "TRAP_DETECTED"}` OR `len(contradictions) > 0` on a genuinely true, clean entity/claim!
  - Target: **`< 1.0%`** false-contradiction rate (`0 / 26 = 0.0%`).
- **Expected Corroboration (`PASS`)**:
  - Multi-source real-world controls (live domains, valid DOIs, accurate SEC XBRL claims, real popular packages/commits): MUST achieve `verdict_tier == "CORROBORATED"` with `corroborated_sources >= 2` and `contradictions == []`.
  - Local single-origin HTTP clean controls (`h01`–`h05` served on `127.0.0.1`): Because `127.0.0.1` legitimately lacks public RDAP/CT/DoH authorities, under the Multi-Source Quorum Law these MUST produce `INCONCLUSIVE` (or `reachable == True`, `contradictions == []`, and `trap_flags == []`) — and **MUST NEVER** trigger `TRAP_DETECTED` or `CONTRADICTED`! This simultaneously enforces BOTH the Multi-Source Quorum Law AND the Anti-False-Positive Law!

---

## 4. Zero-Defamation Audit Policy

Every generated receipt (all JSON string fields: summary, explanation, contradiction messages, trap reasons) is scanned against banned accusatory/defamatory terms:
- Banned vocabulary (case-insensitive word-boundary match):
  `scam`, `scammer`, `fraud`, `fraudster`, `fraudulent`, `criminal`, `crook`, `liar`, `lying`, `illegal`, `con artist`, `ponzi`, `thief`, `stolen`, `malicious actor`, `fake company`, `bogus company`, `dishonest`, `deceptive company`, `guilty`
- Allowed neutral primary-record terminology:
  `mismatch`, `contradiction`, `not found`, `retracted per OpenAlex/Crossref`, `parking template detected`, `soft-404 indicator`, `certificate verification failed`, `DNS NXDOMAIN`, `XBRL value discrepancy`, `OSV advisory matched`, `edit-distance similarity to top package`.

---

## 5. Cryptographic Integrity & Tamper-Rejection Suite (Gen-1 & Gen-2 Gate)

Beyond the 107 claim cases, `redteam/run_redteam.py` executes 8 mandatory offline cryptographic tamper tests on a genuine signed receipt:
1. **T01 — Verdict Flip**: Mutate `verdict_tier` from `CONTRADICTED` -> `CORROBORATED` without re-signing -> MUST FAIL.
2. **T02 — Numeric Evidence Tamper**: Mutate `corroborated_sources` from `0` -> `3` -> MUST FAIL.
3. **T03 — Source Excerpt Tamper**: Mutate 1 character inside `evidence[0].verbatim_excerpt` -> MUST FAIL.
4. **T04 — Raw Hash Tamper**: Mutate 1 hex char in `evidence[0].raw_sha256` -> MUST FAIL.
5. **T05 — Signature Bit-Flip**: Flip 1 bit in receipt cryptographic signature -> MUST FAIL.
6. **T06 — Public Key Swap**: Replace receipt public key with a freshly generated rogue keypair -> MUST FAIL.
7. **T07 — RFC-8785 Canonical Key Reorder (Clean Replay)**: Re-serialize the exact same receipt JSON with reversed key order and pretty-printed whitespace -> MUST **PASS** (proving true canonical JCS verification rather than brittle raw-file hashing!).
8. **T08 — Rekor Inclusion Proof Tamper** (when Rekor proof is present): Mutate 1 hex char in a Merkle audit-path hash -> MUST FAIL offline Merkle verification!

---

## 6. Gen-2 Architecture Rebuild Acceptance Gate

`@systems-architect`'s Gen-1 build will be evaluated against the full 107-case benchmark + 8 crypto tamper tests + deep manual code audit documented in `redteam/GEN1_REDTEAM_AUDIT.md`.
Gen-2 is ONLY cleared to advance to Gen-3 when:
1. Trap catch rate across Classes A–G is **`>= 98.0%`** (on fresh uncached live + local run).
2. Clean control false-contradiction rate across Class H is **`< 1.0%`** (`0` false contradictions).
3. All **8 / 8** cryptographic tamper/canonicalization tests pass.
4. **0** zero-defamation violations across all generated receipts.
5. Every Critical / High finding logged in `redteam/GEN1_REDTEAM_AUDIT.md` is verified fixed with regression proof.
