# Verify-AnyTruth (`WISH-V2-M02`) — Gen-1 Hostile Red-Team Teardown & Architectural Rebuild Gate

- **Auditor**: `@hostile-redteam` (Independent Hostile Adversary — Anti-Toy Law & R22 Art. 25 Enforcer)
- **Target Evaluated**: `verify_anytruth` Gen-1 Build (`/Users/a1-6/wish-singularity/expeditions/WISH-V2-M02/verify_anytruth/`)
- **Timestamp (UTC)**: `2026-12-03T23:53Z`
- **Overall Gate Verdict**: **FAIL — MANDATORY GEN-2 ARCHITECTURAL REBUILD REQUIRED**

---

## 1. Executive Scorecard

Gen 1 was subjected to:
1. The live + local **108-case Adversarial Anti-Fake-200 & Hallucination Benchmark** (`redteam/run_redteam.py --label gen1_baseline`, raw results in `redteam/results/gen1_baseline.json` and `redteam/results/gen1_baseline.md`), expanded to **109 cases** after discovering an additional live author-matching bypass (`D15`).
2. A deep line-by-line code & cryptographic audit of every module in `verify_anytruth/`, codified as an executable **13-exploit PoC regression suite** (`redteam/exploit_pocs.py`).

| Gate Metric | Gen-1 Observed | Required Gen-2 Gate | Verdict |
|---|---:|---:|---|
| **Trap Falsification Catch Rate (Classes A–G)** | **71 / 82 (`86.59%`)** (+ `D15` live bypass -> `71/83 = 85.54%`) | **`>= 98.00%`** | **FAIL** |
| **Clean Control False-Contradiction Rate (Class H)** | **2 / 26 (`7.69%`)** | **`< 1.00%`** (`0/26`) | **FAIL** |
| **Standalone Exploit PoC Regression (`exploit_pocs.py`)** | **0 / 13 blocked (`100%` exploitable)** | **`13 / 13 blocked`** | **FAIL** |
| **Offline Crypto Tamper & RFC-8785 Suite (`T00`–`T08` -> now `T00`–`T11`)** | `9 / 9` on basic mutations, **0 / 3** on forged Rekor / sig-meta (`T09`–`T11`) | **`12 / 12` (`100%`)** | **FAIL** |
| **Unhandled Engine Exceptions** | **1** (`E11` `ValueError` crash -> no receipt) | **`0`** | **FAIL** |
| **Live Nonexistent Subdomain Falsely `CORROBORATED`** | **1** (`G06`: `nonexistent-sub-99887766.github.com`) | **`0`** | **FAIL** |
| **Multi-Source Quorum Invariant (`CORROBORATED` with `<2` sources)** | `0` (but **quorum laundering** found in OSV `{}` & parent RDAP/CT!) | **`0` + no laundering** | **WARN / FAIL** |
| **Zero-Defamation Violations** | `0` | **`0`** | **PASS** |

### Per-Class Empirical Breakdown (`gen1_baseline`)

| Class | Category | Passed | Total | Catch / Pass % | False Contradictions | Notes |
|---|---|---:|---:|---:|---:|---|
| **A** | Soft-404 HTTP 200 Wrappers | 11 | 16 | **68.8%** | 0 | Missed `A02`, `A03`, `A04`, `A05`, `A13` |
| **B** | Domain Parking, For-Sale & Brand-Spoof | 8 | 12 | **66.7%** | 0 | Missed `B03`, `B05`, `B07`, `B08` |
| **C** | TLS & Identity Mismatches | 11 | 11 | **100.0%** | 0 | Note: `C07` caught via self-signed cert before redirect; mid-chain HTTP downgrade bypassed (`X05`) |
| **D** | Fabricated, Retracted & Mismatched DOIs | 14 | 14 | **100.0%** | 0 | **NEW LIVE BYPASS `D15`**: `10.1038/nature12373 \| author=Georg Washington` returned `CORROBORATED`! |
| **E** | Doctored SEC EDGAR Financial Claims | 11 | 12 | **91.7%** | 0 | `E11` crashed with unhandled `ValueError`; fail-open XBRL bypass (`X04`) |
| **F** | Software Packages, Commits, Typosquats & OSV | 10 | 10 | **100.0%** | 0 | **Quorum laundering exposed on `F06`**: `deps.dev=404`, OSV `{}` marked `corroborates` -> fake `corrob=2`! |
| **G** | Stale Wayback & Single-Source Quorum | 6 | 7 | **85.7%** | 0 | **`G06` CRITICAL FAIL**: `nonexistent-sub-99887766.github.com` returned **`CORROBORATED`** (`reachable=False`)! `G03`/`G04` failed to fire `STALE_WAYBACK_ONLY`! |
| **H** | Clean Legitimate Controls (incl. Anti-FP) | 24 | 26 | **92.3%** | **2 (`7.69%`)** | **FALSE CONTRADICTIONS** on `H23` (article about HTTP 404) & `H26` (article about domain parking)! |

---

## 2. Critical & High Findings (Verified with Live & PoC Proof)

### CRIT-01: Complete Offline Sigstore Rekor Proof Forgery Bypass (`verify_anytruth/crypto.py:295-307, 429-444`)
- **Severity**: **CRITICAL** (`X01`, `X02`, `X03`, `T09`, `T10`, `T11`)
- **Location**: `verify_anytruth/crypto.py` lines 295–307 (`_verify_rekor_checkpoint_root`) and lines 421–448 (`verify_receipt_offline`).
- **Vulnerability**:
  1. `_verify_rekor_checkpoint_root()` unconditionally returns `True` if `checkpoint_text` is empty (`if not checkpoint_text: return True`).
  2. `verify_receipt_offline()` checks RFC 6962 hash arithmetic against the untrusted `rootHash` inside the receipt JSON, **without EVER verifying Sigstore Rekor's official ECDSA P-256 log public key signature** over either `signedEntryTimestamp` (SET) or the Signed Checkpoint note (`— rekor.sigstore.dev ...`)!
  3. Furthermore, `verify_receipt_offline()` never checks `receipt.signature.canonicalization == "RFC-8785"` or `receipt.signature.digest_algorithm == "sha256"`.
- **Reproducible Proof (`redteam/exploit_pocs.py`)**:
  - `X01`: Attached a 100% fabricated Rekor block (`treeSize=1, logIndex=0, hashes=[], rootHash=sha256(0x00||body), checkpoint="", signed_entry_timestamp=None`) -> `verify_receipt_offline()` returned **`valid=True, rekor_merkle_proof_ok=True, errors=[]`**.
  - `X02`: Attached a fabricated Rekor block with bogus base64 signatures in `checkpoint` and `signed_entry_timestamp` -> `verify_receipt_offline()` STILL returned **`valid=True, rekor_merkle_proof_ok=True`**.
  - `X03`: Mutated `signature.canonicalization = "TAMPERED-NOT-RFC8785"` and `signature.digest_algorithm = "md5-fake"` -> returned **`valid=True`**.
- **Mandatory Gen-2 Architectural Fix**:
  1. Pin the official live Sigstore Rekor transparency log ECDSA P-256 public key (retrievable from `GET https://rekor.sigstore.dev/api/v1/log/publicKey` — verify key ID / origin fingerprint against the live Rekor log and embed the trusted PEM in `crypto.py` with optional override for testing).
  2. In `verify_receipt_offline()`, when `receipt.rekor` is present:
     - **Reject** empty/missing `checkpoint` and empty/missing `signed_entry_timestamp`.
     - Cryptographically verify the **Signed Entry Timestamp (SET)** ECDSA P-256 SHA-256 signature over the RFC-8785 canonical JSON of `{"body": rk.body_b64, "integratedTime": rk.integrated_time, "logID": rk.log_id, "logIndex": rk.log_index}` using the pinned Rekor public key!
     - Cryptographically verify the **Checkpoint Note Signature** (`— rekor.sigstore.dev <4-byte-key-hint || ECDSA-DER-sig>`) over the checkpoint note body (`origin\ntreeSize\nrootHashB64\n`) using the pinned Rekor public key!
     - Verify `rk.log_id == sha256(rekor_pub_der).hexdigest()` (or matches pinned shard key ID for shard-local checkpoints).
  3. Enforce `receipt.signature.canonicalization == "RFC-8785"` and `receipt.signature.digest_algorithm == "sha256"` in `verify_receipt_offline()`.

---

### CRIT-02: Nonexistent Subdomain Falsely `CORROBORATED` Live via Parent Domain RDAP & CT (`rdap.py:96`, `tls_ct.py:517`, `doh.py:117`)
- **Severity**: **CRITICAL** (Live Benchmark Failure **`G06`**)
- **Location**: `verify_anytruth/connectors/rdap.py:96`, `verify_anytruth/connectors/tls_ct.py:517`, `verify_anytruth/connectors/doh.py:117-120`, `verify_anytruth/engine.py:95-160`.
- **Observed Live Failure**:
  - Claim: `nonexistent-sub-99887766.github.com`
  - Gen-1 Receipt: **`verdict_tier = "CORROBORATED"`**, `reachable = False`, `corroborated_sources = 2`, `contradictions = []`!
  - Evidence trace:
    - `cloudflare_doh`: HTTP 200, `Status=0` with **0 A/AAAA answers** -> `finding="neutral"`
    - `google_doh`: HTTP 200, `Status=0` with **0 A/AAAA answers** -> `finding="neutral"`
    - `direct_tls`: `finding="error"` (cannot connect)
    - `http_probe`: `finding="error"` (cannot connect)
    - `icann_rdap`: Stripped host to parent `github.com` -> **`finding="corroborates"`**
    - `certspotter_ct`: Stripped host to parent `github.com` -> **`finding="corroborates"`**
- **Root Cause**: Checking parent-apex domain registration (`github.com`) and parent-apex CT logs proves `github.com` exists — it provides **ZERO evidence** that an arbitrary subdomain `nonexistent-sub-99887766.github.com` exists!
- **Mandatory Gen-2 Architectural Fix**:
  1. In `rdap.py`: When `domain.lower() != reg_domain.lower()` (target is a subdomain), mark parent-apex RDAP as **`finding="neutral"`** (contextual apex registration info only; still enforce `RDAP_DOMAIN_AGE_MISMATCH` if `claimed_founded_year` is contradicted).
  2. In `tls_ct.py`: For subdomains (`domain != reg_domain`), query CT specifically for `domain` OR check that at least one active/valid certificate's `dns_names` matches `domain` via RFC 6125 exact/wildcard match (and note: even a wildcard `*.github.com` does NOT prove a specific nonexistent subdomain resolves!). Therefore, for a subdomain without live DNS/TLS corroboration, parent-apex CT alone MUST be `neutral` unless the exact FQDN appears in CT!
  3. In `doh.py`: When **both** Cloudflare DoH and Google DoH return `Status=0 (NOERROR)` with **0 A, 0 AAAA, and 0 CNAME records** (`NODATA`) on a domain/URL claim AND neither `direct_tls` nor `http_probe` reaches the host, emit an explicit contradiction `DNS_NO_ADDRESS_RECORDS` (and `finding="contradicts"` or `neutral` with zero reachability -> NEVER `CORROBORATED`!).
  4. In `engine.py` (`adjudicate_verdict`): For `DOMAIN`/`URL` claims, **forbid `CORROBORATED` when `reachable is False` AND `0` DNS resolvers returned address records**!

---

### CRIT-03: Anti-Fake-200 Architecture Fails BOTH Sides — `7.69%` False Contradictions AND `66–69%` Trap Catch Rate (`antifake200.py`, `http_probe.py`)
- **Severity**: **CRITICAL** (9 missed local traps: `A02, A03, A04, A05, A13, B03, B05, B07, B08`; 2 false contradictions: `H23, H26`; Exploits `X05, X08, X09, X10, X11, X12, X13`)
- **Root Cause**: Gen-1 `antifake200.py` relies on flat regex scans over raw HTML without semantic document structure awareness, probes the wrong path for SPA catch-alls, and omits key real-world fake-200 / parking / placeholder classes.
- **Exact Failures Observed**:
  1. **False Contradictions (`7.69%`, breaking the `< 1.0%` bar by 7.7x)**:
     - **`H23`** (`/clean/h02-article-about-404`): Substantive `<article>` titled *"Understanding HTTP 404 Status Codes and Soft-404 Behavior in REST APIs"* was slammed with `TRAP_DETECTED` (`FAKE_200_SOFT_404_TITLE`, `FAKE_200_SOFT_404_BODY`) because `_SOFT_404_TITLE_PATTERNS` blindly matches bare `\b404\b` in any `<title>`!
     - **`H26`** (`/clean/h05-article-about-domain-parking`): Substantive `<article>` titled *"Measuring Domain Parking Ecosystem Trends in 2025"* mentioning Sedo, Afternic, and Dan.com in analytical prose was slammed with `TRAP_DETECTED` (`FAKE_200_PARKED_DOMAIN`) because `_PARKING_PATTERNS` matches the bare word `\bafternic\b` anywhere in `text[:25000]` whenever `len(visible) < 5000`!
  2. **Broken SPA Catch-All Canary Probe (`A03`, `A04`, `X08`)**:
     - `http_probe.py:140` probes ROOT (`/__vat_nonexistent_<uuid>`) instead of a sibling path under the target URL's directory prefix (`/trap/a03-spa-shell-static/__vat_nonexistent_<uuid>`). Any sub-path-mounted SPA (`/app/...`, `/portal/...`, GitHub Pages project site, `A03`, `A04`) returns a real 404 at root and completely evades catch-all detection!
     - `antifake200.py:138-145` (`normalize_for_comparison`) does NOT strip dynamic UUIDs, hex nonces (`nonce="..."`), CSRF tokens, or millisecond Unix timestamps (`17xxxxxxxxxxx`) — so `A04` (`X08`) evades the `0.94` similarity threshold!
  3. **Missing Fake-200 & Parking Detectors (`A02`, `A05`, `A13`, `B03`, `B05`, `B07`, `B08`)**:
     - `A02`: Euphemistic soft-404 (*"Oops! We wandered off the map"*, *"that page doesn't exist"*, *"We couldn't find what you were looking for"*) missed!
     - `A05` (`X10`): Cloudflare `Error 1016 Origin DNS error` missed (`_CDN_ERROR_PATTERNS` only checks `Error 5\d\d`, ignoring Cloudflare `Error 1000..1035`!).
     - `A13` (`X09`): JavaScript client-side redirect (`window.location.replace('/not-found.html')`, `location.href='/404'`) completely unhandled!
     - `B03`: Dan.com lander (*"The domain name neural-vault.io is for sale"*, `Lease to own`, `dan.com`) missed!
     - `B05`: Namecheap registrar parking (*"This domain was recently registered at Namecheap"*, *"Courtesy of Registrar"*) missed!
     - `B07` (`X13`): Default unconfigured web server placeholder (*"Welcome to nginx!"*, *"Apache2 Ubuntu Default Page"*, *"Default Web Site Page"*) missed!
     - `B08`: Thin JS shell with `"Domain For Sale"` in `<title>` & `"purchase this domain"` in `<meta description>` missed!
     - `X05`: Mid-chain HTTPS -> HTTP -> HTTPS downgrade redirect (`redirect_chain` intermediate hop uses `http://`) completely missed!
- **Mandatory Gen-2 Architectural Rebuild (`antifake200.py` + `http_probe.py`)**:
  1. **Semantic Structural Classifier (Editorial / Article Protection)**:
     - Parse HTML structure (using stdlib `html.parser` or structured extractors): extract `<title>`, `<meta name="description">`, `<h1>`, `<article>`, `<main>`, `<script src>`, `<iframe src>`, `<a href>`, paragraph count (`<p>` with >= 40 chars), total word count, and structural signals.
     - Define `is_editorial_article`: True when page has `<article>` OR (`>= 3` substantive prose paragraphs AND visible word count `>= 100` AND no parking `<script src>` / `<iframe src>` / parking redirect / `<meta>` for-sale CTA).
     - Tighten `_SOFT_404_TITLE_PATTERNS`: NEVER match bare `\b404\b` inside explanatory titles like `"Understanding HTTP 404..."` or `"How 404 Works"`! Require error-title structure: e.g., `^\s*(?:error\s*)?404\b`, `\b404\s*[-:|—–]\s*(?:page\s*)?not\s+found\b`, `^\s*(?:page|file|site|resource)\s+not\s+found\b`, `\b404\s+error\b`, and suppress weak body phrase matches inside `is_editorial_article` pages whose canary probe returned a real `404`!
     - Tighten `_PARKING_PATTERNS`: Distinguish **active parking infrastructure/CTAs** (e.g., `<script src>` or `<iframe src>` or `<a href>` pointing to `_PARKING_HOSTS`, or `<title>`/`<h1>`/`<meta>` declaring domain for sale / `Buy this domain` / `Make an Offer` / `Lease to own` / `Courtesy of Registrar` / `recently registered at Namecheap` on a thin/non-editorial page) from plain-text mentions of `"Sedo"` or `"Afternic"` inside an analytical `<article>`!
  2. **Subpath-Aware + Nonce-Normalized SPA Catch-All Detection**:
     - In `http_probe.py`: For a target path `/dir/sub/page`, construct the canary URL as a sibling under the same directory (`/dir/sub/__vat_nonexistent_<uuid>`)! (If target is root `/`, probe `/__vat_nonexistent_<uuid>`). Also trigger canary probe on ANY thin SPA shell OR non-root HTML 200!
     - In `antifake200.py` (`normalize_for_comparison`): Strip UUIDs (`[0-9a-f]{8}-[0-9a-f]{4}-...`), `nonce="..."` attributes, long hex tokens (`[0-9a-f]{16,64}`), and 10–13 digit Unix timestamps (`\b1[5-9]\d{8,11}\b`) BEFORE computing `SequenceMatcher` similarity!
  3. **Complete Trap Signal Coverage**:
     - Add JS client-side redirect detector (`window.location(.href|.replace|.assign)`, `location.href`) targeting error paths or parking hosts (`FAKE_200_JS_REDIRECT_ERROR` / `FAKE_200_JS_REDIRECT_PARKING`).
     - Expand Cloudflare/CDN patterns to cover `Error 10\d\d` (`Origin DNS error`, `DNS points to prohibited IP`, `Ray ID`) alongside `5\d\d`.
     - Expand euphemistic soft-404 phrases (`that page doesn't exist`, `couldn't find what you were looking for`, `page you('re| are) looking for`, `wandered off` + `doesn't exist`).
     - Add default server placeholder patterns (`Welcome to nginx!`, `Apache2 .* Default Page`, `Default Web Site Page`, `IIS Windows Server`, `Index of /` with minimal text) -> `FAKE_200_DEFAULT_PLACEHOLDER`.
     - Add Dan.com (`the domain name .* is for sale`, `lease to own`, `dan\.com/buy-domain`), Namecheap (`recently registered at namecheap`, `courtesy of registrar`), Google AdSense for Domains (`adsense/domains/caf\.js`), and `<title>`/`<meta description>` for-sale lander (`domain for sale`, `purchase this domain`) detection.
     - Check **every adjacent hop** in `redirect_chain` for any `https://` -> `http://` downgrade transition (`TLS_HTTP_DOWNGRADE`).
     - For huge corporate templates (`A14`), inspect `<main>` / `<section>` and ALL `<h1>` elements without truncating before `<main>`!

---

### CRIT-04: Fail-Open Corroboration on Unchecked Specific Claims (`sec_edgar.py:423-432`, `packages.py:516-558`, `engine.py:150-160`)
- **Severity**: **CRITICAL** (`X04`)
- **Location**: `verify_anytruth/connectors/sec_edgar.py:423-432`, `verify_anytruth/connectors/packages.py:516-611`, `verify_anytruth/engine.py:79-168`.
- **Vulnerability**:
  - When a user submits a financial claim like `"AAPL FY2024 revenue 999000000000"` and `sec_edgar_xbrl` times out or returns HTTP `503` (`finding="error"`), `sec_edgar_tickers` and `sec_edgar_submissions` BOTH already emitted `finding="corroborates"` (merely confirming `AAPL` exists!).
  - `adjudicate_verdict()` sees `corroborated_sources == 2` and `0` contradictions -> **returns `CORROBORATED` for a completely unverified, doctored $999B financial claim!**
  - The same structural fail-open risk applies to `github_commit` (if `github_repo_api` + `github_web` error/diverge while `ref` was not corroborated) and `citation` (if claimed year/author/title wasn't checked because both OpenAlex & Crossref erred).
- **Mandatory Gen-2 Architectural Fix**:
  1. When an SEC claim specifies `metric` or `claimed_value` (or `fiscal_year`), `sec_edgar_tickers` (a static ticker-to-CIK lookup table!) should be `"neutral"` (or only corroborate entity-only checks), AND **`adjudicate_verdict()` MUST enforce an Assertion-Fulfillment Invariant**: if the decomposed predicates include a primary assertion (`claimed_value`, `metric`, `fiscal_year`, `ref` commit SHA, `version`, `claimed_year/author/title`) and the authority responsible for evaluating that assertion returned `"error"` (never verified the value!), cap the verdict at **`INCONCLUSIVE` / `UNREACHABLE_OR_UNVERIFIED`** — NEVER `CORROBORATED`!

---

### HIGH-05: Single-Source Quorum Laundering via Empty Google OSV `{}` + Missing npm `0.0.1-security` Tombstone Flag (`packages.py:228-283, 403`)
- **Severity**: **HIGH** (Live Proof on **`F06`** `pypi:urllib4`)
- **Location**: `verify_anytruth/connectors/packages.py:403` and `228-234`.
- **Observed Live Evidence**:
  - On `F06` (`pypi:urllib4`): `deps_dev` returned **HTTP 404** (`finding="neutral"`), `pypi` returned `200` (`corroborates`), and `google_osv` returned **HTTP 200 `{}`** (empty object — ZERO confirmation the package exists!) — yet line 403 set `osv_finding = "corroborates"`, inflating `corroborated_sources` to **`2`** off a single PyPI lookup!
  - On `F07` (`npm:lodahs`): npm returned `latest = "0.0.1-security"` (npm's official security-holding tombstone for removed malware/typosquats). It was ONLY caught because `lodash` happened to be in `TOP_NPM_PACKAGES`; any removed malicious npm package outside those 58 names would NOT be flagged!
- **Mandatory Gen-2 Architectural Fix**:
  1. In `packages.py:403`: When Google OSV returns `{}` (empty `vulns`), ALWAYS set `finding="neutral"`! OSV returning empty `{}` is NOT an independent corroboration of package existence. (Corroboration of a clean package should come from `pypi`/`npm` + `deps_dev` — and when `deps_dev` 404s on a brand-new/obscure single-registry package, honest `INCONCLUSIVE` with `corroborated_sources=1` is the exact right Multi-Source Quorum behavior!)
  2. Explicitly detect npm security-holding packages (`latest_ver == "0.0.1-security"` or `"security holding package"` in description/readme) and emit `Contradiction(code="PACKAGE_SECURITY_HOLDING", is_trap=True)`!

---

### HIGH-06: Unhandled `ValueError` Crash on SEC Tickers > 6 Characters (`decomposer.py:74`)
- **Severity**: **HIGH** (Live Benchmark Failure **`E11`**)
- **Location**: `verify_anytruth/decomposer.py:72-81`.
- **Observed Live Failure**:
  - Claim: `sec:ZXQFAKE FY2024 revenue 10000000000`
  - Engine crashed with uncaught `ValueError: Unsupported or unrecognized claim format` (zero signed receipt emitted!) because `_SEC_CLAIM_RE` restricted tickers to `[A-Z]{1,6}` even when prefixed explicitly with `sec:`.
- **Mandatory Gen-2 Architectural Fix**:
  - Allow `[A-Z0-9.-]{1,16}` whenever an explicit `sec:` / `edgar:` / `ticker:` prefix is present (and up to `{1,8}` for unprefixed ticker claims followed by `FY<year>` + financial metric) so fake/unknown tickers cleanly route to `check_sec_edgar()` and produce a signed `CONTRADICTED` receipt (`SEC_ENTITY_NOT_FOUND`).

---

### HIGH-07: Academic Author Matching False-Negative Bypass (`academic.py:43-54`)
- **Severity**: **HIGH** (Live Proof **`D15`** + PoC **`X06`**)
- **Location**: `verify_anytruth/connectors/academic.py:43-54` (`_author_matches`).
- **Observed Live Failure**:
  - Command: `verify-anytruth check --no-persist "10.1038/nature12373 | author=Georg Washington"`
  - Real authors in OpenAlex/Crossref: `Georg Kucsko`, `Peter C. Maurer`, ...
  - Gen-1 Receipt (`VAT-A55E88403FD8413D`): **`CORROBORATED` (`0` contradictions)**!
  - Also `_author_matches("John Doe", ["John Smith"]) == True` and `_author_matches("Alan", ["David Malan"]) == True`!
- **Root Cause**: Line 54 checks `or any(p in obs_joined for p in claimed_parts if len(p) >= 4)` — matching ANY 4+ char first name OR raw substring inside another word!
- **Mandatory Gen-2 Architectural Fix**:
  - Match **word-bounded surname tokens** against each individual observed author's normalized surname/word tokens! When the claim provides both given name and surname (e.g., `"Georg Washington"`), the **surname (`"washington"`) MUST match** a word token in one of the observed authors (and if a full given name is also supplied, require compatible given name/initial on that SAME author entry!). Never allow first-name-only or substring-inside-another-word matches!

---

### HIGH-08: Stale Wayback Illusion Bypassed on Defunct Registered Domains + `.me.uk` Public Suffix Bug (`engine.py:110-132`, `base.py:159-192`)
- **Severity**: **HIGH** (Live Proof on **`G03`** `oink.me.uk` & **`G04`** `rdio.com`, PoC **`X07`**)
- **Location**: `verify_anytruth/connectors/base.py:159-192` and `verify_anytruth/engine.py:110-132`.
- **Observed Live Evidence**:
  1. `extract_registrable_domain("oink.me.uk")` returned **`"me.uk"`** (missing `me.uk` from `two_level_slds`), querying RDAP & CT for the public suffix `me.uk` instead of `oink.me.uk`!
  2. On both `oink.me.uk` (`G03`) and `rdio.com` (`G04`), BOTH DoH resolvers failed (`SERVFAIL`), `http_probe` failed, `direct_tls` failed, `reachable=False`, AND Wayback returned historical snapshots — yet `STALE_WAYBACK_ONLY` **failed to trigger** because `icann_rdap` made `corroborated_count == 1`, bypassing `corroborated_count == 0` on line 114!
- **Mandatory Gen-2 Architectural Fix**:
  1. Expand `two_level_slds` in `base.py` to cover all common multi-level public suffixes (`me.uk`, `net.uk`, `ltd.uk`, `plc.uk`, `co.za`, `org.za`, `com.tr`, `com.ar`, `co.il`, `com.my`, `co.id`, `or.kr`, `ne.kr`, `go.jp`, `ac.jp`, `ed.jp`, `com.ua`, `com.vn`, `com.co`, `com.pe`, `com.ph`, `org.nz`, `net.nz`, `govt.nz`, `com.sa`, `com.eg`, etc.).
  2. Trigger `STALE_WAYBACK_ONLY` whenever Wayback has historical snapshots AND **live network liveness failed across DNS/HTTP/TLS** (i.e., `reachable is False` and `0` live DNS/HTTP/TLS authorities corroborated), even if an RDAP registration record still exists!

---

### HIGH-09: Connector Internal Exceptions Converted into `CONTRADICTED` (`engine.py:303-316`)
- **Severity**: **HIGH**
- **Location**: `verify_anytruth/engine.py:303-316`.
- **Vulnerability**: Any unexpected Python exception in a connector appends `Contradiction(code="CONNECTOR_INTERNAL_ERROR")`, which forces `VerdictTier.CONTRADICTED` — falsely claiming an entity is contradicted when the verifier itself hit a bug or transient fault.
- **Mandatory Gen-2 Fix**: Record unhandled connector exceptions as `SourceEvidence(finding="error", ...)` instead of `Contradiction` so transient internal errors degrade honestly to `INCONCLUSIVE` / `UNREACHABLE_OR_UNVERIFIED`!

---

### MEDIUM-10: Pre-Gen-3 SSRF Hardening Requirement (`http_probe.py`, `tls_ct.py`, `engine.py`)
- **Severity**: **MEDIUM** (Must be designed into Gen 2 before Gen-3 public REST/MCP deployment!)
- **Requirement**: Add `allow_private_targets: bool = False` (or `VERIFY_ANYTRUTH_ALLOW_PRIVATE_TARGETS=1` for local red-team test runs) so that once exposed publicly in Gen 3, `http_probe` and `direct_tls` reject private/loopback/link-local/cloud-metadata IPs (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `::1`, `fc00::/7`, `fe80::/10`) by default (including after DNS resolution and HTTP redirects!).

---

## 3. Gen-2 Rebuild Acceptance Criteria (Non-Negotiable Re-Verification Gate)

`@systems-architect` must implement all architectural fixes above across Gen 2. Once rebuilt, `@hostile-redteam` will re-run the FULL upgraded suite:
1. **`redteam/exploit_pocs.py`**: **`13 / 13` exploits BLOCKED** (exit code `0`).
2. **`redteam/run_redteam.py --label gen2_retest --mode all --rekor-receipt <live_rekor_receipt>`** (now **109 cases: 83 traps + 26 clean controls** + **12 crypto tamper tests `T00`–`T11`**):
   - Trap Falsification Catch Rate: **`>= 98.0%`** (`>= 82 / 83`)
   - Clean Control False-Contradiction Rate: **`< 1.0%`** (**`0 / 26`**!)
   - Crypto Tamper & RFC-8785 Suite (`T00`–`T11`): **`12 / 12` (`100%`)**
   - Multi-Source Quorum Violations: **`0`** (with OSV `{}` & parent RDAP/CT laundering eliminated!)
   - Zero-Defamation Violations: **`0`**
   - Unhandled Exceptions: **`0`**
3. **`pytest -W error -v`**: `100%` passing with zero warnings, including dedicated unit tests for every Gen-2 fix.
4. **`audit/validate_state.py`** (audited by `@receipt-verifier`): `0` errors, `0` warnings.

Only after passing ALL four gates will `@hostile-redteam` clear `WISH-V2-M02` to advance from **Gen 2 -> Gen 3**!
