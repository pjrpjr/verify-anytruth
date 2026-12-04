# WISH-V2-M02 (`Verify-AnyTruth`) — Gen 1 Real-World Substrate Recon Report

- **Expedition**: `EXP-WISH-V2-M02-CC02F4` (`WISH-V2-M02` / `Verify-AnyTruth`)
- **Author**: `@recon-archaeologist`
- **Probe Window**: `2026-12-03T23:08Z` – `2026-12-03T23:27Z` (UTC)
- **Scope**: Live HTTP/TLS/API verification of all 8 public truth substrates + Sigstore Rekor live anchoring & cryptographic proof verification. Zero mocks; every status code, header, JSON shape, latency, and failure mode below was observed directly against live public endpoints.

---

## Executive Summary & Critical Engineering Traps Uncovered

Before diving into per-substrate specs, `@systems-architect` and `@hostile-redteam` MUST account for **8 live production traps** discovered during this recon:

1. **Outbound Proxy & Fake-IP Pool (`127.0.0.1:7890` / `198.18.0.0/15`)**:
   - This host routes outbound traffic via `HTTP_PROXY`/`HTTPS_PROXY=http://127.0.0.1:7890` and resolves external DNS locally into a Clash/Mihomo fake-IP pool (`github.com -> 198.18.1.99`).
   - Raw `socket.create_connection((host, 443))` bypasses the proxy and **times out on TLS handshake**.
   - **Mandatory Design**: Direct TLS inspection (`ssl` and `openssl s_client`) MUST detect `HTTPS_PROXY`/`HTTP_PROXY` and tunnel via HTTP `CONNECT host:443 HTTP/1.1` (or `openssl s_client -proxy host:port`) when a proxy is configured, while using direct TCP sockets when no proxy is configured (e.g., GitHub Actions runners).
   - Enable `Accept-Encoding: gzip` + connection pooling + 2–3 retries with exponential backoff (25–35s timeout) on all HTTP clients.
2. **`crt.sh` Unreliability (5/5 HTTP 502 Bad Gateway)**:
   - Every live query to `https://crt.sh/` (`github.com`, `example.com`, `iana.org`, with/without `exclude=expired` & `deduplicate=Y`) returned **HTTP 502 Bad Gateway** from nginx after 12.7s–36.6s.
   - **Mandatory Design**: Wire **Certspotter CT API v1** (`https://api.certspotter.com/v1/issuances`, live HTTP 200, 100 req/hr free unauthenticated) + **Google CT Log List v3** + **direct TLS handshake** as primary CT/TLS authorities, treating `crt.sh` as best-effort with graceful fallback (never failing verification solely on a `crt.sh` 502).
3. **Sigstore Rekor `hashedrekord` v0.0.1 Requires ECDSA P-256 (NOT Ed25519) for SHA-256 + Uses `spec.signature.content` + Sharded `logIndex`**:
   - Submitting Ed25519 with `algorithm: "sha256"` returns **HTTP 400**: `unsupported hash algorithm: "SHA-256" not in [SHA-512]`.
   - The signature field name is **`spec.signature.content`** (using `spec.signature.signature` returns HTTP 400 `X509 signature has not been initialized`).
   - **ECDSA P-256 (`secp256r1`, X.509 SPKI PEM + ASN.1 DER SHA-256 signature)** succeeded live (`HTTP 201 Created`, global `logIndex=4238222007`, shard-local `inclusionProof.logIndex=4116317745`) and passed all 4 cryptographic checks (RFC 6962 Merkle proof, checkpoint root match, checkpoint ECDSA signature, and SET ECDSA signature).
   - **Sharding gotcha**: Top-level `logIndex` (`4238222007`) is the **global virtual index** across active + inactive shards; Merkle proof verification MUST use **`verification.inclusionProof.logIndex`** (`4116317745`) against `treeSize` (`4116317793`)!
4. **SEC EDGAR XBRL `fp == "FY"` Footnote & Comparative-Year Traps**:
   - Apple (`CIK0000320193`) stopped populating `us-gaap:Revenues` after FY2018; FY2019–FY2026 revenue lives in **`us-gaap:RevenueFromContractWithCustomerExcludingAssessedTax`**.
   - Entries with `form == "10-K"` and `fp == "FY"` STILL contain 90-day quarterly footnote disclosures (`start=2017-07-02, end=2017-09-30`) AND 3-year comparative prior-year rows all stamped with the filing's `fy` (e.g., `fy=2026` contains FY2024, FY2025, and FY2026!).
   - **Mandatory Filter**: Flow metrics MUST enforce duration `340 <= (end - start).days <= 380`, select target fiscal year by `end` date (not `fy`), and deduplicate identical periods by latest `filed` date.
5. **Crossref Retraction Direction (`updated-by` vs `update-to`)**:
   - A **retracted original paper** (`10.1016/S0140-6736(97)11096-0`) carries **`message["updated-by"]`** (containing `type: "retraction"`, `source: "retraction-watch"`), NOT `update-to`!
   - The **retraction notice itself** (`10.1016/s0140-6736(10)60175-4`) carries **`message["update-to"]`** pointing back at the original DOI.
   - Checking only `update-to` produces 100% false negatives on retracted papers!
6. **Verisign RDAP Uppercase & Empty-Body 404**:
   - Verisign returns uppercase `ldhName` (`"GITHUB.COM"`) and uppercase nameservers, while PIR returns lowercase (`"wikipedia.org"`).
   - Verisign returns **HTTP 404 with a 0-byte empty body** (non-JSON) for unregistered domains. Never unconditionally `json.loads()` on RDAP 404s.
7. **GitHub Unauthenticated 60 req/hr Exhaustion & HTTP 422 on Fake Commit SHA**:
   - Unauthenticated GitHub API requests share proxy exit-IP quota (60/hr) and hit **HTTP 403 (`X-RateLimit-Remaining: 0`)** immediately; authenticated requests receive **5,000 req/hr**.
   - A non-existent commit SHA returns **HTTP 422 Unprocessable Entity** (NOT 404!).
8. **Wayback CDX `limit=-3` Timeout Without `fastLatest=true` & OSV Empty-200 Trap**:
   - `limit=-3` on popular domains times out scanning the full CDX index; adding **`&fastLatest=true`** returns the 3 latest captures cleanly.
   - Google OSV returns **HTTP 200 `{}`** for completely fabricated/nonexistent packages (`definitely-fake-pkg-...`), meaning OSV **cannot** verify package existence—it MUST be paired with PyPI/npm registry existence checks (which return HTTP 404).

---

## Substrate 1: Dual-Resolver DNS-over-HTTPS (Cloudflare + Google)

### Endpoints & Required Headers

| Resolver | URL Template | Required Headers |
|---|---|---|
| Cloudflare DoH | `https://cloudflare-dns.com/dns-query?name={domain}&type={rrtype}[&do=true]` | `Accept: application/dns-json` |
| Google Public DNS | `https://dns.google/resolve?name={domain}&type={rrtype}[&do=true]` | `Accept: application/json` |

### Live Probe Matrix

| Probe | HTTP | Latency | `Status` | `AD` (DNSSEC) | Key Fields Observed |
|---|---:|---:|---:|:---:|---|
| Cloudflare `github.com` (`A`) | 200 | 13,406 ms (1st attempt timed out at 15s) | `0` (NOERROR) | `false` | `Answer: [{"name":"github.com","type":1,"TTL":39,"data":"140.82.114.3"}]` |
| Cloudflare `github.com` (`AAAA`) | 200 | 7,703 ms | `0` (NOERROR) | `false` | No `Answer`; `Authority` has SOA (`type: 6`) for `github.com` (NODATA) |
| Cloudflare `github.com` (`TXT`) | 200 | 3,448 ms | `0` (NOERROR) | `false` | `Answer` contains TXT verification records (`type: 16`, quoted strings) |
| Cloudflare `ietf.org` (`A`, `do=true`) | 200 | 1,599 ms | `0` (NOERROR) | **`true`** | `Answer` has A records (`104.16.44.99`, `104.16.45.99`) + RRSIG (`type: 46`) |
| Cloudflare `nonexistent-verify-anytruth-20261204.com` (`A`) | 200 | 2,802 ms | **`3`** (NXDOMAIN) | `false` | No `Answer`; `Authority` has `com` SOA (`a.gtld-servers.net. nstld.verisign-grs.com.`) |
| Google `github.com` (`A`) | 200 | 9,456 ms | `0` (NOERROR) | `false` | `Answer: [{"name":"github.com.","type":1,"TTL":60,"data":"140.82.114.3"}]`, `Comment` field present |
| Google `ietf.org` (`A`, `do=true`) | 200 | 8,980 ms | `0` (NOERROR) | **`true`** | `Answer` has A records + RRSIG (`type: 46`), `Question[0].name == "ietf.org."` |
| Google `nonexistent-verify-anytruth-20261204.com` (`A`) | 200 | 19,105 ms | **`3`** (NXDOMAIN) | `false` | No `Answer`; `Authority` has `com.` SOA (`type: 6`) |

### Exact JSON Shape Differences & Normalization Rules
- **Trailing dot**: Google DNS appends a root trailing dot to `Question[].name`, `Answer[].name`, and `Authority[].name` (`"github.com."`), whereas Cloudflare omits it (`"github.com"`). Always `.rstrip(".").lower()`.
- **RRSIG filtering**: When `do=true` is sent, `Answer` includes `type: 46` (RRSIG) records alongside `type: 1` (A). Filter `Answer` records by exact numeric RR type (`1`=A, `28`=AAAA, `5`=CNAME, `15`=MX, `16`=TXT, `2`=NS).
- **DNS Status Codes**:
  - `0` = `NOERROR` (note: NOERROR with empty `Answer` and SOA in `Authority` means `NODATA`, e.g., IPv4-only domain queried for AAAA).
  - `2` = `SERVFAIL` (treat as resolver/DNSSEC failure, not NXDOMAIN).
  - `3` = `NXDOMAIN` (authoritative non-existence).
- **Dual-Resolver Quorum Rule**: Require BOTH Cloudflare and Google to agree on `Status == 0` with non-empty `A`/`AAAA`/`CNAME` records (or both agree on `Status == 3` for NXDOMAIN contradiction). Disagreement (e.g., split-horizon or transient SERVFAIL) triggers `inconclusive`/retry rather than false contradiction.

---

## Substrate 2: Certificate Transparency (CT) + Direct OpenSSL / Python TLS Inspection

### 2A. Certificate Transparency APIs

| Endpoint | Live Result | Latency | Payload / Rate-Limit Observations |
|---|---|---:|---|
| `https://crt.sh/?q=github.com&output=json` | **HTTP 502 Bad Gateway** | 23,032 ms | `text/html` (150 B, `Server: nginx`). Repeated across 5 distinct queries (`github.com`, `example.com`, `exclude=expired&deduplicate=Y`, `Identity=github.com`, `iana.org`): **5/5 returned HTTP 502** (12.7s–36.6s). |
| `https://api.certspotter.com/v1/issuances?domain=github.com&include_subdomains=false&expand=dns_names&expand=issuer` | **HTTP 200 OK** | 22,307 ms (attempt 2) | `application/json`, 6,166 B, 9 CT issuance objects. Headers: `X-Ratelimit-Limit: 100`, `X-Ratelimit-Remaining: 99`. Fields: `id`, `tbs_sha256`, `cert_sha256`, `dns_names[]`, `pubkey_sha256`, `issuer.{friendly_name, pubkey_sha256}`. |
| `https://www.gstatic.com/ct/log_list/v3/log_list.json` | **HTTP 200 OK** | 4,490 ms | `application/json`, 69,850 B. `version: "99.0"`, **11 CT operators**, **26 CT logs**. Each log entry has `name`, `description`, `log_id` (base64 SHA-256 of log public key), `key` (base64 DER SPKI), `url`, `mmd` (`86400`), `state` (`usable`/`readonly`/`qualified`). |

### 2B. Direct Python `ssl` & `openssl s_client` TLS Handshake Inspection

- **Local Environment Finding**: Direct `socket.create_connection(("github.com", 443))` resolves to fake-IP `198.18.1.99` and times out (`TimeoutError: _ssl.c:1129`). Tunneling through `HTTPS_PROXY` (`127.0.0.1:7890`) via `CONNECT github.com:443 HTTP/1.1` then wrapping with `ssl.create_default_context()` (SNI + hostname verification enabled) succeeded cleanly:
  - **Latency**: `2,172.0 ms`
  - **Protocol / Cipher**: `TLSv1.3` / `('TLS_AES_128_GCM_SHA256', 'TLSv1.3', 128)`
  - **Leaf SHA-256 Fingerprint**: `7dc4d85cf1e310971225bc9a9257679043a243d70a3cc2a91cc5d389892c2776`
  - **Subject**: `CN=github.com`
  - **Issuer**: `C=GB, O=Sectigo Limited, CN=Sectigo Public Server Authentication CA DV E36`
  - **Serial**: `3E1D6026B4B0AEA279DCA2EFBBCED82B`
  - **Validity**: `notBefore = Oct 30 00:00:00 2026 GMT`, `notAfter = Jan 27 23:59:59 2027 GMT`
  - **SANs**: `DNS:github.com`, `DNS:www.github.com`
  - **AIA / OCSP**: `http://ocsp.sectigo.com`, `http://crt.sectigo.com/SectigoPublicServerAuthenticationCADVE36.crt`
- **`openssl s_client` Cross-Check** (`OpenSSL 4.1.0`):
  - Command: `openssl s_client -proxy 127.0.0.1:7890 -connect github.com:443 -servername github.com -verify_return_error`
  - Exit code: **`0`**, `Verify return code: 0 (ok)`, `Peer signature type: ecdsa_secp256r1_sha256`, matching Subject/Issuer/TLSv1.3 cipher identically.
- **Anti-Spoof Inspection Design**:
  1. Perform standard verified handshake (`CERT_REQUIRED` + `check_hostname=True`).
  2. If `ssl.SSLCertVerificationError` occurs (expired, self-signed, hostname mismatch), **capture the failure reason AND optionally reconnect with `CERT_NONE` strictly to extract the untrusted leaf DER fingerprint, SANs, and expiry dates** for neutral forensic evidence in the receipt (marking `tls_verified: false` and recording exact `verify_error`, e.g., `CERTIFICATE_VERIFY_FAILED: Hostname mismatch`).

---

## Substrate 3: ICANN RDAP (IANA Bootstrap + Verisign + PIR)

### Live Probe Matrix

| Endpoint | HTTP | Latency | Key Observations |
|---|---:|---:|---|
| `https://data.iana.org/rdap/dns.json` | 200 | 18,493 ms | 71,504 B, `version: "1.0"`, `publication: "2026-12-02T20:00:03Z"`, **594 TLD service groups**. Maps e.g. `com -> https://rdap.verisign.com/com/v1/`, `net -> https://rdap.verisign.com/net/v1/`, `org -> https://rdap.publicinterestregistry.org/rdap/`, `app/dev -> https://pubapi.registry.google/rdap/`. Cache locally for 24h! |
| `https://rdap.verisign.com/com/v1/domain/github.com` | 200 | 11,285 ms (attempt 2; 1st had proxy reset) | `ldhName: "GITHUB.COM"` (**uppercase**), `handle: "1264983250_DOMAIN_COM-VRSN"`, `registration: "2007-10-09T18:20:50Z"`, `expiration: "2028-10-09T18:20:50Z"`, `last changed: "2026-09-07T09:22:52Z"`, `secureDNS.delegationSigned: false`, Registrar `MarkMonitor Inc.` (IANA ID `292`), 8 nameservers. |
| `https://rdap.publicinterestregistry.org/rdap/domain/wikipedia.org` | 200 | 11,181 ms | `ldhName: "wikipedia.org"` (**lowercase**), `handle: null`, `registration: "2001-01-13T00:12:14.754Z"`, `expiration: "2027-01-13T00:12:14Z"`, `transfer: "2012-03-09T16:33:50.754Z"`, `last changed: "2026-08-12T08:47:19.41Z"`, Registrar `MarkMonitor Inc.` (IANA ID `292`). |
| `https://rdap.verisign.com/com/v1/domain/nonexistent-verify-anytruth-20261204.com` | **404** | 8,128 ms | **Empty body (`0` bytes, non-JSON!)**. |

### RDAP Parsing Rules
- **Header**: Send `Accept: application/rdap+json`.
- **Bootstrap URL Construction**: Take matched service base URL `u`, ensure trailing `/`, construct `f"{u.rstrip('/')}/domain/{domain.lower()}"`.
- **Event Extraction**: Iterate `data.get("events", [])` matching `eventAction.lower()`:
  - `"registration"` -> domain creation date (compute `domain_age_days` for newly-registered phishing/spoof heuristics).
  - `"expiration"` -> domain expiry date.
  - `"last changed"` / `"transfer"` -> recent ownership churn indicator.
  - Note timestamp format variance: both integer seconds (`2007-10-09T18:20:50Z`) and fractional seconds (`2001-01-13T00:12:14.754Z`, `2026-08-12T08:47:19.41Z`). Use `datetime.fromisoformat(s.replace("Z", "+00:00"))`.
- **Registrar Extraction**: Find entity in `entities[]` where `"registrar"` in `roles`; extract `fn` from `vcardArray[1]` (`[item[3] for item in vcard if item[0] == "fn"]`) and `publicIds` where `type == "IANA Registrar ID"`.
- **404 Handling**: Treat HTTP 404 (with or without JSON body) as authoritative `domain_registered = False` for TLDs backed by an IANA RDAP server.

---

## Substrate 4: SEC EDGAR Submissions & XBRL CompanyFacts

### Required Headers & Rate Limits
- **Mandatory `User-Agent`**: SEC blocks generic user-agents (`python-urllib/3` -> **HTTP 403** in 9.96s). Must supply descriptive identity + contact email, e.g. `Verify-AnyTruth/0.1 (contact@domain.tld)`.
- **Mandatory `Accept-Encoding: gzip`**: Without gzip, Apple's `companyfacts` is `3,859,564` bytes (~3.86 MB); with gzip it compresses **14x** to `277,466` bytes (277 KB)!
- **Rate Limit**: SEC enforces max **10 requests/second** per IP/User-Agent (HTTP 429/403 temporary block if exceeded). Enforce a client-side token bucket (`<= 5 req/s`).

### Live Verified Responses (Apple Inc., CIK `0000320193`)

1. **`https://www.sec.gov/files/company_tickers.json`** — HTTP 200 (`792,263` B, `10,348` issuers):
   ```json
   {
     "0": {"cik_str": 320193, "ticker": "AAPL", "title": "Apple Inc."},
     "1": {"cik_str": 1045810, "ticker": "NVDA", "title": "NVIDIA CORP"}
   }
   ```
   - Normalize CIK to 10 digits with leading zeros: `f"CIK{int(cik_str):010d}"`. Cache locally (refresh daily).

2. **`https://data.sec.gov/submissions/CIK0000320193.json`** — HTTP 200 (`28,374` B gzip / `163,569` B raw):
   - Metadata: `name: "Apple Inc."`, `cik: "0000320193"`, `tickers: ["AAPL"]`, `exchanges: ["Nasdaq"]`, `sic: "3571"`, `fiscalYearEnd: "0925"`, `ein: "942404110"`.
   - Parallel arrays in `filings.recent`: `form`, `accessionNumber`, `filingDate`, `reportDate`, `primaryDocument`.
   - Recent live 10-K filings verified:
     - FY2026: `0000320193-26-000026`, filed `2026-11-03`, period end `2026-09-26` (`aapl-20260926.htm`)
     - FY2025: `0000320193-25-000079`, filed `2025-10-31`, period end `2025-09-27` (`aapl-20250927.htm`)
     - FY2024: `0000320193-24-000123`, filed `2024-11-01`, period end `2024-09-28` (`aapl-20240928.htm`)

3. **`https://data.sec.gov/api/xbrl/companyfacts/CIK0000320193.json`** — HTTP 200 (`277,466` B gzip / `3,859,564` B raw):
   - Taxonomies: `["dei", "us-gaap", "ffd"]` (`512` `us-gaap` tags for AAPL).
   - Live audited values extracted for Apple Inc.:

| Metric | Primary `us-gaap` Tag (Fallback Chain) | Type | FY2024 (`2024-09-28`) | FY2025 (`2025-09-27`) | FY2026 (`2026-09-26`) |
|---|---|---|---:|---:|---:|
| Revenue | `RevenueFromContractWithCustomerExcludingAssessedTax` -> `Revenues` -> `RevenueFromContractWithCustomerIncludingAssessedTax` -> `SalesRevenueNet` | Duration | `$391,035,000,000` | `$416,161,000,000` | `$478,834,000,000` |
| Net Income | `NetIncomeLoss` -> `ProfitLoss` | Duration | `$93,736,000,000` | `$112,010,000,000` | `$132,175,000,000` |
| Total Assets | `Assets` | Instant | `$364,980,000,000` | `$359,241,000,000` | `$404,548,000,000` |
| Cash & Equiv. | `CashAndCashEquivalentsAtCarryingValue` | Instant | `$29,943,000,000` | `$35,934,000,000` | `$36,305,000,000` |

### Mandatory XBRL FY/10-K Filtering Algorithm
1. **Form Filter**: Keep `form in ("10-K", "10-K/A", "20-F")` (for foreign private issuers, also inspect `ifrs-full` taxonomy).
2. **Duration vs Instant Filter**:
   - **Flow metrics** (`Revenues`, `RevenueFromContractWithCustomerExcludingAssessedTax`, `NetIncomeLoss`): Require BOTH `start` and `end` present AND `340 <= (date(end) - date(start)).days <= 380`. This eliminates the 90-day quarterly footnote rows inside 10-Ks that carry `form="10-K", fp="FY"` (proven live in Apple's FY2018 `Revenues`!).
   - **Balance-sheet instant metrics** (`Assets`, `CashAndCashEquivalentsAtCarryingValue`): Require `start is None` and `end` present.
3. **Target Fiscal Year Selection (NEVER filter by `item["fy"]`!)**:
   - `item["fy"]` is the **filing's** fiscal year, so the FY2026 10-K stamps `fy=2026` on FY2024, FY2025, and FY2026 comparative rows alike.
   - Instead, map each row to its **period fiscal year** using `end` date (specifically, if `frame` matches `^CY(\d{4})$`, or by matching `end` month/day near `fiscalYearEnd` where fiscal year = `end.year`, handling January fiscal-year-ends like Walmart/Nvidia carefully via `fp == "FY"` and the `end` date's filing `fy` on the non-comparative row where `end` matches the filing's `reportDate`).
4. **Restatement Deduplication**: Group filtered rows by `(start, end)` (or `end` for instant), and pick the row with the **latest `filed` date** (preferring `10-K/A` over `10-K` on equal dates).

---

## Substrate 5: Academic DOI & Retraction Triangulation (OpenAlex + Crossref)

### Live Probe Matrix

| Case (DOI) | OpenAlex (`api.openalex.org/works/https://doi.org/{doi}`) | Crossref (`api.crossref.org/works/{doi}`) |
|---|---|---|
| **Valid Paper** (`10.1038/nature12373`) | **HTTP 200** (10.7s). `id: "https://openalex.org/W2159974629"`, `title: "Nanometre-scale thermometry in a living cell"`, `publication_year: 2013`, `type: "article"`, **`is_retracted: false`**, `cited_by_count: 2203`, `journal: "Nature"`. | **HTTP 200** (28.9s). `type: "journal-article"`, `publisher: "Springer Science and Business Media LLC"`, `issued: [[2013, 7, 31]]`, `is-referenced-by-count: 1883`, no `updated-by`, no `update-to`, `relation: {}`. |
| **Retracted Paper** (`10.1016/S0140-6736(97)11096-0`, Wakefield 1998) | **HTTP 200** (12.0s). `id: "https://openalex.org/W2117847125"`, `title: "RETRACTED: Ileal-lymphoid-nodular hyperplasia..."`, **`is_retracted: true`**, `cited_by_count: 3549`, `journal: "The Lancet"`. | **HTTP 200** (12.3s). `title[0]` starts with `"RETRACTED: ..."`; **`message["updated-by"]`** contains 2 objects including `{"DOI": "10.1016/s0140-6736(10)60175-4", "type": "retraction", "label": "Retraction", "source": "retraction-watch", "updated": {"date-time": "2010-02-06T00:00:00Z"}}`. |
| **Retraction Notice** (`10.1016/s0140-6736(10)60175-4`) | *(not primary target)* | **HTTP 200**. **`message["update-to"]`** contains `{"DOI": "10.1016/s0140-6736(97)11096-0", "type": "retraction", "label": "Retraction", "source": "retraction-watch"}`, `updated-by: null`. |
| **Fabricated DOI** (`10.9999/fake-hallucinated-doi-2026`) | **HTTP 404** (4.7s). JSON: `{"error": "Not Found", "message": "Work https://doi.org/10.9999/fake-hallucinated-doi-2026 not found"}`. | **HTTP 404** (8.0s). **Plain text** (NOT JSON!): `"Resource not found."` (19 bytes). |

### Rate Limits, Polite Pool & Retraction Detection Rules
- **Headers**: Pass `User-Agent: Verify-AnyTruth/0.1 (mailto:contact@domain.tld)` to enter both OpenAlex and Crossref Polite Pools.
  - **OpenAlex headers observed**: `X-RateLimit-Limit: 1000`, `X-RateLimit-Remaining: 721`, `X-RateLimit-Cost-USD: 0`, `X-RateLimit-Credits-Used: 0` (direct single-DOI lookups are zero-cost).
  - **Crossref headers observed**: `x-rate-limit-limit: 10`, `x-rate-limit-interval: 1s`.
- **Deterministic Retraction Predicate** (mark `is_retracted = True` if ANY hold):
  1. OpenAlex `work.get("is_retracted") is True`.
  2. Crossref `any(u.get("type", "").lower() in ("retraction", "withdrawal") or "retract" in u.get("label", "").lower() for u in msg.get("updated-by", []))`.
  3. Crossref `any(u.get("type", "").lower() in ("retraction", "withdrawal") for u in msg.get("update-to", []))` (flags when the cited DOI IS itself a retraction notice rather than primary research!).
  4. Crossref `relation` contains `"is-retracted-by"` or `"is-withdrawn-by"`.
  5. Secondary warning flag (corroborate, don't solely convict on title alone): `title.upper().startswith("RETRACTED")` or `"WITHDRAWN:"`.
- **DOI Normalization**: Strip `https://doi.org/`, `http://dx.doi.org/`, `doi:` prefixes, URL-encode safely when constructing Crossref path (note: parentheses like `(97)` work raw in both APIs, slashes stay literal in DOI prefix/suffix).

---

## Substrate 6: Software Packages (PyPI, npm), Google OSV & GitHub Commits

### Live Probe Matrix

| Substrate / Endpoint | Test Case | HTTP | Latency | Size (wire/raw) | Key JSON Shape & Quirks |
|---|---|---:|---:|---:|---|
| **Google OSV** (`POST https://api.osv.dev/v1/query`) | `PyPI` `requests@2.25.0` | 200 | 27,241 ms | — | `vulns`: **8** (`GHSA-9hjg-9r4m-mvj7`, `GHSA-9wx4-h78v-vm56`, `PYSEC-2023-74`, ...) |
| Google OSV | `PyPI` `requests@2.32.3` | 200 | 6,754 ms | — | `vulns`: **4** (`GHSA-9hjg-9r4m-mvj7`, `GHSA-gc5v-m9x4-r6x2`, `PYSEC-2026-1872`, `PYSEC-2026-2275`) |
| Google OSV | `npm` `lodash@4.17.15` | 200 | 17,514 ms | 27,426 B | `vulns`: **5** (each has `id`, `aliases[]` [CVEs], `summary`, `severity[]` [CVSS_V3], `modified`) |
| Google OSV | `PyPI` nonexistent pkg | **200** | 9,579 ms | 2 B (`{}`) | **TRAP**: Returns HTTP 200 `{}` (0 vulns) for fake packages! Never use OSV to prove existence. |
| **PyPI JSON** (`GET https://pypi.org/pypi/{pkg}/json`) | `requests` | 200 | 26,300 ms | 43 KB / 193 KB | `info.{name, version: "2.34.2", yanked: false, author}`, `releases` (163 versions), `urls[0].{filename, digests.sha256, upload_time_iso_8601}`. (Tip: use `/pypi/{pkg}/{ver}/json` for small single-version payloads!) |
| PyPI JSON | nonexistent pkg | **404** | 4,623 ms | 24 B | `{"message": "Not Found"}` |
| **npm Registry** (`GET https://registry.npmjs.org/{pkg}/latest`) | `express/latest` | 200 | 35,084 ms | 3,837 B | `name: "express"`, `version: "5.3.0"`, `dist.{shasum, tarball, integrity (sha512 SRI), signatures[], attestations.url}`! |
| npm Registry (abbreviated) | `express` (`Accept: application/vnd.npm.install-v1+json`) | 200 | 44,104 ms | 68 KB / 343 KB | `dist-tags: {"latest-4":"4.22.3","latest":"5.3.0"}`, `versions` (290 keys), `modified`. Always prefer abbreviated header or `/{pkg}/{version}` over full multi-MB packument! |
| npm Registry | nonexistent pkg | **404** | 11,636 ms | 21 B | `{"error":"Not found"}` |
| **GitHub API** (`GET https://api.github.com/repos/{o}/{r}/commits/{ref}`) | `python/cpython` `main` (unauth) | **403** | 3,503 ms | — | `X-RateLimit-Limit: 60`, **`X-RateLimit-Remaining: 0`** (shared proxy IP exhausted!). |
| GitHub API (authenticated) | `python/cpython` `main` | **200** | < 2s | — | `X-RateLimit-Limit: 5000`, `Remaining: 4958`. Returns `sha: "6ed9dc2e..."`, `commit.author`, `commit.committer`, `commit.verification.{verified: true, reason: "valid", signature, verified_at}`, `html_url`. |
| GitHub API | `python/cpython` fake 40-zero SHA | **422** | 13,543 ms | 174 B | **TRAP**: Returns **HTTP 422** (not 404!): `{"message":"No commit found for SHA: 0000...","status":"422"}`. (Non-existent repo returns 404; non-existent commit on valid repo returns 422!) |

---

## Substrate 7: Internet Archive Wayback Machine

### Live Probe Matrix

| Endpoint | HTTP | Latency | Exact Response / Operational Notes |
|---|---:|---:|---|
| `https://archive.org/wayback/available?url=github.com` | 200 | 5,739 ms | `{"url":"github.com","archived_snapshots":{"closest":{"status":"200","available":true,"url":"http://web.archive.org/web/20261203075548/https://github.com/","timestamp":"20261203075548"}}}` |
| `https://archive.org/wayback/available?url=nonexistent-verify-anytruth-20261204.com` | 200 | 15,100 ms | `{"url":"nonexistent-verify-anytruth-20261204.com","archived_snapshots":{}}` |
| `https://web.archive.org/cdx/search/cdx?url=github.com&output=json&limit=3&fl=timestamp,original,statuscode,digest` | 200 | 1,945 ms | Returns header row + 3 **oldest** captures (`20080514210148`, `20080618201317`, `20080705211438`), useful for domain first-seen age triangulation! |
| `https://web.archive.org/cdx/search/cdx?url=github.com&output=json&limit=-3&fl=timestamp,original,statuscode,digest` | **TIMEOUT** | 27,348 ms | Read timeout scanning full multi-million-row CDX index! **DO NOT USE `limit=-N` without `fastLatest=true`!** |
| `https://web.archive.org/cdx/search/cdx?url=github.com&output=json&limit=-3&fastLatest=true&fl=timestamp,original,statuscode,digest` | **200** | 19,386 ms | Returns header row + 3 **latest** captures (`20261203121432` [200], `20261203121432` [301], `20261203124540` [200]). |

### Anti-Fake-200 Rule for Wayback
- Wayback Machine is a **historical corroboration & age signal**, NEVER a live liveness proof.
- If live Dual-DoH reports `NXDOMAIN` or live RDAP reports `404` while Wayback returns an old snapshot, the engine MUST classify this as a **Stale Wayback / Defunct Domain** (contradiction against a "currently live" claim), NOT corroborated!
- Keep Wayback timeout bounded (12–15s) and non-blocking (degrade gracefully if `web.archive.org` throttles or stalls).

---

## Substrate 8: Sigstore Rekor LIVE Transparency Log Anchoring

### 8A. Log State & Verification Key (`2026-12-03T23:17Z`)
- **`GET https://rekor.sigstore.dev/api/v1/log`** -> **HTTP 200**:
  - Active shard `treeID`: `1193050959916656506`, `treeSize`: `4,116,247,251`, `rootHash`: `6b8aebc0c58d0eda22a3a3b774c4e9f7b799f363ba18d45f48caa5bdbb594372`
  - Two `inactiveShards`: `3904496407287907110` (`treeSize: 4,163,431`) and `2605736670972794746` (`treeSize: 117,740,831`) -> combined inactive offset = **`121,904,262`**.
- **`GET https://rekor.sigstore.dev/api/v1/log/publicKey`** -> **HTTP 200**:
  - ECDSA P-256 SPKI PEM (`logID`: `c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d`, 4-byte checkpoint key hint: `c0d23d6a`):
    ```
    -----BEGIN PUBLIC KEY-----
    MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwr
    kBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw==
    -----END PUBLIC KEY-----
    ```

### 8B. Key Algorithm & Payload Schema Verification (LIVE Tests)

| Test Case | Payload `spec.signature` Key | Key Algorithm | Hash Alg | Live Rekor Response |
|---|---|---|---|---|
| Wrong JSON field | `"signature"` (instead of `"content"`) | ECDSA P-256 / Ed25519 | `sha256` | **HTTP 400**: `"error processing entry: verifying signature: X509 signature has not been initialized"` |
| Ed25519 signing full payload | `"content"` | Ed25519 (RFC 8032 SPKI PEM) | `sha256` | **HTTP 400**: `"error processing entry: verifying signature: unsupported hash algorithm: \"SHA-256\" not in [SHA-512]"` |
| Ed25519 signing raw 32-byte digest | `"content"` | Ed25519 (RFC 8032 SPKI PEM) | `sha256` | **HTTP 400**: `"error processing entry: verifying signature: unsupported hash algorithm: \"SHA-256\" not in [SHA-512]"` |
| **ECDSA P-256 (`secp256r1`)** | **`"content"`** | **ECDSA P-256 X.509 SPKI PEM + ASN.1 DER SHA-256 sig** | **`sha256`** | **HTTP 201 Created** (10.39s) — **FULL SUCCESS!** |

### 8C. Exact Verified `hashedrekord` v0.0.1 POST Payload
```json
{
  "apiVersion": "0.0.1",
  "kind": "hashedrekord",
  "spec": {
    "data": {
      "hash": {
        "algorithm": "sha256",
        "value": "<lowercase-64-hex-sha256-of-canonical-receipt-bytes>"
      }
    },
    "signature": {
      "content": "<base64(ASN.1-DER-ECDSA-P256-SHA256-signature-over-canonical-receipt-bytes)>",
      "publicKey": {
        "content": "<base64(PEM-encoded-X509-SPKI-ECDSA-P256-public-key)>"
      }
    }
  }
}
```
> **Architecture Note**: Because `Verify-AnyTruth` receipts are SHA-256 hashed and anchored to Rekor `hashedrekord` v0.0.1, our receipt signing key SHOULD be **ECDSA P-256 (`secp256r1`)** (or dual-signed Ed25519 + ECDSA P-256 if Ed25519 local signing is desired alongside Rekor SHA-256 anchoring). Note also that pure-Python stdlib P-256 verification takes ~40 lines with zero third-party dependencies, enabling a 100% dependency-free single-file offline receipt verifier!

### 8D. Live Anchored Proof & Independent Mathematical Verification

- **Anchored Test SHA-256**: `166ec3c346d84f44b6bfb34f86c1c81ab1d5e2cc43cb45b76dced009ab797a64`
- **Rekor Entry UUID**: `108e9186e8c5677a5d672874ad7331b58976bd99709e513debab0fd6c0e564e500ce231345c5f8bf`
- **Global `logIndex`**: `4238222007` (`GET https://rekor.sigstore.dev/api/v1/log/entries?logIndex=4238222007` -> **HTTP 200**, 3,041 B)
- **UUID Retrieval**: `GET https://rekor.sigstore.dev/api/v1/log/entries/108e9186e8c5677a5d672874ad7331b58976bd99709e513debab0fd6c0e564e500ce231345c5f8bf` -> **HTTP 200**, 3,108 B
- **`integratedTime`**: `1796340077` (`2026-12-03T23:21:17Z`)
- **Offline Cryptographic Verification Results (all 4 independently verified `True`)**:
  1. **RFC 6962 Merkle Inclusion Proof**: Leaf `SHA256(0x00 || base64_decode(body))` folded across 19 sibling hashes at shard-local `inclusionProof.logIndex = 4116317745` (`treeSize = 4116317793`) reproduces exact `rootHash = 7f5352c6aa25040817ebb1f3809a7abbe3e36530def8a641d3aeb06f37ea11b8` (**VERIFIED `True`**).
  2. **Checkpoint Root Consistency**: Base64-decoded line 3 of `inclusionProof.checkpoint` (`f1NSxqolBAgX67HzgJp6u+PjZTDe+KZB066wbzfqEbg=`) equals `rootHash` (**VERIFIED `True`**).
  3. **Signed Checkpoint ECDSA P-256 Signature**: Verified note body (`origin\ntreeSize\nb64Root\n`) against Rekor public key (`key_hint = c0d23d6a`) (**VERIFIED `True`**).
  4. **Signed Entry Timestamp (SET) ECDSA P-256 Signature**: Verified `verification.signedEntryTimestamp` over canonical JSON `{"body":...,"integratedTime":...,"logID":...,"logIndex":...}` (sorted keys, compact separators) against Rekor public key (**VERIFIED `True`**).
- **Duplicate Submission Quirk**: Submitting the exact same `(hash, signature, publicKey)` twice returns **HTTP 409 Conflict** with the existing entry `Location` header; handle 409 by fetching the existing entry cleanly.
