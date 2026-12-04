# WISH-V2-M02 (`Verify-AnyTruth`) — Gen 1 Deployment, GitHub & Runtime Recon

- **Expedition**: `EXP-WISH-V2-M02-CC02F4` (`WISH-V2-M02` / `Verify-AnyTruth`)
- **Author**: `@recon-archaeologist`
- **Probe Window**: `2026-12-03T23:08Z` – `2026-12-03T23:32Z` (UTC)
- **Compliance**: Zero secrets, tokens, or cookies inspected or printed; legacy off-limits infrastructure untouched; zero writes outside `/Users/a1-6/wish-singularity/expeditions/WISH-V2-M02/docs/`.

---

## 1. GitHub CLI Authentication & Public Repository Capability

### Critical Environment Gotcha (`GH_TOKEN` Shadowing)
- Running plain `gh auth status` **FAILS** because an invalid `GH_TOKEN` environment variable is exported in the default shell, overriding the valid macOS keyring login:
  ```text
  github.com
    X Failed to log in to github.com using token (GH_TOKEN)
    - Active account: true
    - The token in GH_TOKEN is invalid.

    ✓ Logged in to github.com account pjrpjr (keyring)
    - Active account: false
  ```
- **Verified Fix**: Prefix all `gh` commands with **`env -u GH_TOKEN -u GITHUB_TOKEN gh ...`**.

### Verified Account & Scopes (Zero Secrets Printed)
- **Authenticated Account**: `pjrpjr` (GitHub User ID `127869239`, `type: "User"`, `public_repos: 28`, `two_factor_authentication: true`)
- **Protocol**: `https` (macOS keyring credential store)
- **Verified Scopes**: `repo`, `workflow`, `write:packages`, `gist`, `project`, `admin:repo_hook`, `read/write` scopes sufficient for:
  1. Creating and pushing a public repository (e.g., `pjrpjr/verify-anytruth`) for the Verification Oracle, offline verifier CLI, and Anti-Fake-200 benchmark (`env -u GH_TOKEN -u GITHUB_TOKEN gh repo create ... --public`).
  2. Triggering **GitHub Actions CI** workflows on clean GitHub-hosted Ubuntu runners (third-party independent execution receipt!).
  3. Publishing **GitHub Pages** (`https://pjrpjr.github.io/verify-anytruth/`) for a permanent `$0.00` public HTTPS static Offline Receipt Verifier Web Console + Rekor receipt explorer.
- **Verified Authenticated API Quota**: `5,000` requests/hour (`remaining: 4,958`, `used: 42`). Contrast with unauthenticated GitHub REST calls from this host's proxy IP, which immediately hit **HTTP 403 (`X-RateLimit-Limit: 60`, `X-RateLimit-Remaining: 0`)**.
- **Runtime Note for `Verify-AnyTruth` GitHub Connector**: Do NOT use the invalid shell `GH_TOKEN` env var! Either allow explicit opt-in `VERIFY_GITHUB_TOKEN` (distinct env var) or obtain token cleanly in runtime only when explicitly configured; fail gracefully to `rate_limited_unauthenticated` rather than crashing when 403 occurs.

---

## 2. Public HTTPS Exposure (`cloudflared` Quick Tunnel & Alternatives)

### Local Network Topology Discovered
- Shell proxy environment:
  - `HTTP_PROXY` / `HTTPS_PROXY` = `http://127.0.0.1:7890`
  - `ALL_PROXY` = `socks5://127.0.0.1:7890`
  - `NO_PROXY` = `localhost,127.0.0.1,::1,.local`
- Local DNS resolves external hostnames to the Clash/Mihomo fake-IP TUN pool (`198.18.0.0/15`, e.g., `github.com -> 198.18.1.99`, Cloudflare edge -> `198.18.0.32`).
- Installed deployment/runtime CLIs on host:
  - `cloudflared` `2026.11.2` (`/opt/homebrew/bin/cloudflared`)
  - `git` (`/opt/homebrew/bin/git`), `gh` (`/opt/homebrew/bin/gh`), `openssl` `4.1.0` (`/opt/homebrew/bin/openssl`), `curl` (`/usr/bin/curl`), `dig` (`/usr/bin/dig`), `jq` (`/usr/bin/jq`)
  - `node` / `npx` (`/Users/a1-6/.local/node24/bin/`), `docker` (`/opt/homebrew/bin/docker`)
  - **Not installed**: `wrangler`, `vercel`, `flyctl`, `ngrok`, `tailscale`, `bore`.

### Live `cloudflared tunnel --url http://127.0.0.1:PORT` Probe Results (5 Live Runs)

| Mode Tested | URL Acquired? | Edge Connectivity Precheck | Tunnel Registration | Public HTTPS Result |
|---|---|---|---|---|
| Default env + `--protocol http2` (Run 1) | No (`api.trycloudflare.com` 15s timeout) | N/A | No | N/A |
| Default env + `--protocol http2` (Run 2) | Yes (`pas-proposed-reuters-reduced.trycloudflare.com` in 9.56s) | N/A | **No** (`registered=False`) | **HTTP 530** (tunnel not registered) |
| No proxy env + default QUIC (`--edge-ip-version 4`) | Yes (`anticipated-mentioned-filename-referral.trycloudflare.com` in 10.2s) | **UDP/QUIC FAIL** (`region1` & `region2`); **TCP/HTTP2 PASS** (`region1` & `region2`) | **No** (QUIC dial timeout) | N/A |
| No proxy env + `--protocol http2` (`--edge-ip-version 4`, 3-attempt loop) | 1/3 acquired (`flush-extent-describes-duke.trycloudflare.com` in 7.7s); 2/3 hit 15s `api.trycloudflare.com` timeout | TCP/HTTP2 reachable | **Failed**: `Register tunnel error from server side error="context deadline exceeded"` (at 30s over `198.18.0.32`) | Not reachable |

### Honest Deployment Feasibility Assessment
1. **Unreliable from local Mac behind `127.0.0.1:7890` / `198.18.0.0/15` TUN**:
   - `cloudflared` quick tunnels face two concrete friction points on this host: (a) UDP port 7844 (QUIC) is completely blocked through the local TUN proxy, and (b) even with `--protocol http2`, the 15s `api.trycloudflare.com` registration call and 30s HTTP/2 edge registration frequently hit `context deadline exceeded` under proxy jitter.
   - **Actionable Recommendation**:
     - **Immediate / Guaranteed Public Channels (Zero Blockers)**:
       1. **Public GitHub Repo (`pjrpjr/verify-anytruth`)**: Publish core engine, Anti-Fake-200 benchmark, real Rekor-anchored receipts corpus (>= 100 entities), and zero-dependency offline verifier CLI.
       2. **GitHub Actions CI**: Run automated verification + benchmark + offline Rekor receipt replay on GitHub-hosted Ubuntu runners (unrestricted direct internet, zero proxy timeouts, public immutable CI logs!).
       3. **GitHub Pages (`https://pjrpjr.github.io/verify-anytruth/`)**: Static public HTTPS Offline Receipt Verifier Web UI + Rekor Proof Inspector + Anti-Fake-200 interactive benchmark report.
       4. **Sigstore Rekor Public Transparency Log (`https://rekor.sigstore.dev`)**: Verified **HTTP 201 Created** live anchoring from this host; every receipt is permanently, publicly, and independently retrievable over HTTPS by any third party via `https://rekor.sigstore.dev/api/v1/log/entries?logIndex=<N>`.
     - **Live Hosted HTTPS REST/MCP Oracle Endpoint**:
       - Retry `cloudflared --protocol http2` with no-proxy during Gen 3 when the local proxy isn't under burst load (since `TCP Connectivity region1/region2 PASS` did succeed!), **OR** log a clear **Human-Root Blocker** if a permanent hosted serverless runtime (Cloudflare Workers / Fly.io / Render / Railway API token or custom domain DNS) is required for 24/7 SLA public HTTPS REST/MCP hosting without local TUN proxy jitter.
       - Keep all legacy off-limits infrastructure completely untouched.

---

## 3. Python Runtime, `uv` & `.venv` Plan for `/Users/a1-6/wish-singularity/expeditions/WISH-V2-M02/.venv`

### Observed Host Python Environment
- Default `python3` in `$PATH`: **`Python 3.15.2`** (`/opt/homebrew/opt/python@3.15/bin/python3.15`, Clang 21.0.0, macOS arm64).
- Third-party packages installed in system `python3`: **NONE** (`cryptography`, `httpx`, `fastapi`, `uvicorn`, `pydantic`, `mcp`, `aiohttp`, `pytest`, `nacl` are all NOT installed).
- **`uv` version**: `uv 0.9.27` (`/Users/a1-6/.local/bin/uv`).
- **Pre-installed local CPython interpreters discovered via `uv python list --only-installed`**:
  - `3.12.12` (`/opt/homebrew/bin/python3.12` and `~/.local/share/uv/python/...`) — **RECOMMENDED**
  - `3.13.11` (`~/.local/share/uv/python/...`)
  - `3.11.14` (`~/.local/share/uv/python/...`)
  - `3.10.19` (`~/.local/share/uv/python/...`)
  - `3.14.8` (`/opt/homebrew/bin/python3.14`)
  - `3.15.2` (`/opt/homebrew/bin/python3.15`) — **AVOID for `.venv`** (missing prebuilt binary wheels for compiled deps like `pydantic-core` and `cryptography`!)
  - `3.9.6` (`/usr/bin/python3`)

### Recommended `.venv` Setup for `@systems-architect`
Pin `.venv` strictly to **Python 3.12** (`3.12.12`) for guaranteed arm64 macOS + Ubuntu CI wheel compatibility across `cryptography`, `pydantic`, `fastapi`, `uvicorn`, `httpx`, and `mcp`:

```bash
uv venv /Users/a1-6/wish-singularity/expeditions/WISH-V2-M02/.venv --python 3.12
uv pip install --python /Users/a1-6/wish-singularity/expeditions/WISH-V2-M02/.venv/bin/python \
  "httpx[http2]>=0.27" \
  "fastapi>=0.115" \
  "uvicorn[standard]>=0.32" \
  "pydantic>=2.9" \
  "cryptography>=43.0" \
  "mcp>=1.2" \
  "pytest>=8.3" \
  "pytest-asyncio>=0.24"
```

### Zero-Dependency Offline Verifier Advantage
- During live recon, we proved that **pure Python 3 stdlib** (zero pip packages!) can execute:
  1. RFC-8785 / deterministic canonical JSON serialization + SHA-256 digest verification
  2. NIST P-256 (`secp256r1`) ECDSA DER signature verification (against both receipt signing key and Rekor log public key)
  3. RFC 6962 / Trillian Merkle inclusion proof recomputation (using `inclusionProof.logIndex`, NOT global `logIndex`)
  4. Signed Checkpoint note + Signed Entry Timestamp (SET) verification
- **Recommendation**: Keep `verify_receipt.py` (the standalone offline CLI verifier) **100% Python stdlib-only** so any external developer, auditor, or CI runner can run `python3 verify_receipt.py receipt.json` with zero `pip install` friction!
