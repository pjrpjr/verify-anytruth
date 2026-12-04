/**
 * Verify-AnyTruth Static UI Controller
 *
 * Security Invariant: Strict safe DOM construction only — all dynamic values from
 * JSON receipts, ledgers, or user input are rendered exclusively via
 * `document.createElement` + `textContent` with validated http(s) URLs.
 */

(function () {
  "use strict";

  const V = window.VerifyAnyTruthVerifier;

  const BENCHMARK_ROWS = [
    [
      "A",
      "Soft-404 HTTP 200 Wrappers",
      "11/16 (68.8%)",
      "16/16",
      "100.0%",
      "0",
      "Euphemistic soft-404, sibling-path UUID + nonce-stripped SPA catch-all, Cloudflare 1016, JS redirect",
    ],
    [
      "B",
      "Domain Parking, For-Sale & Brand-Spoof",
      "8/12 (66.7%)",
      "12/12",
      "100.0%",
      "0",
      "Dan.com, Namecheap registrar park, Welcome to nginx, thin meta lander, live RDAP age contradictions",
    ],
    [
      "C",
      "TLS & Identity Mismatches",
      "11/11 (100.0%)",
      "11/11",
      "100.0%",
      "0",
      "7 local OpenSSL traps + 4 live badssl.com traps + mid-chain https->http->https downgrade",
    ],
    [
      "D",
      "Fabricated, Retracted & Mismatched DOIs",
      "14/14 (missed D15)",
      "15/15",
      "100.0%",
      "0",
      "6 retracted DOIs (incl. title-less Hwang 2005 & LaCour 2014) + shared-first-name author spoof",
    ],
    [
      "E",
      "Doctored SEC EDGAR Financial Claims",
      "11/12 (91.7%)",
      "12/12",
      "100.0%",
      "0",
      "Non-existent ticker CONTRADICTED, comparative prior-year fy=2026 trap, fail-open XBRL blocked",
    ],
    [
      "F",
      "Software Packages, Commits, Typosquats & OSV",
      "10/10 (100.0%)",
      "10/10",
      "100.0%",
      "0",
      "Eliminated OSV {} quorum laundering; typosquat + npm 0.0.1-security holding detection",
    ],
    [
      "G",
      "Stale Wayback & Single-Source Quorum",
      "6/7 (85.7%)",
      "7/7",
      "100.0%",
      "0",
      "Subdomain NXDOMAIN no longer laundered via parent RDAP/CT; defunct Wayback domains flagged STALE_WAYBACK_ONLY",
    ],
    [
      "H",
      "Clean Legitimate Controls (incl. Anti-FP)",
      "24/26 (92.3%, 2 FP)",
      "26/26",
      "100.0%",
      "0",
      "Articles discussing HTTP 404 / domain parking pass with 0 FP; all 21 live public controls CORROBORATED",
    ],
  ];

  // --- Safe DOM Helpers ---

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function safeExternalLink(url, label) {
    const str = String(url || "");
    if (!/^https?:\/\//i.test(str)) {
      return el("span", "mono", label || str);
    }
    const a = document.createElement("a");
    a.href = str;
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    a.className = "mono";
    a.textContent = label || str;
    return a;
  }

  function statusTag(ok, passLabel, failLabel, naLabel) {
    if (ok === null || ok === undefined) {
      return el("span", "status-tag tag-na", naLabel || "N/A");
    }
    return el(
      "span",
      ok ? "status-tag tag-pass" : "status-tag tag-fail",
      ok ? passLabel || "PASS" : failLabel || "FAIL"
    );
  }

  function verdictBadge(verdict) {
    const v = String(verdict || "UNKNOWN");
    const allowed = new Set([
      "CORROBORATED",
      "CONTRADICTED",
      "TRAP_DETECTED",
      "INCONCLUSIVE",
      "UNREACHABLE_OR_UNVERIFIED",
    ]);
    const cls = allowed.has(v) ? `status-tag tag-${v}` : "status-tag tag-na";
    return el("span", cls, v);
  }

  // --- Tab Switching ---

  const tabBtns = Array.from(document.querySelectorAll(".tab-btn"));
  const panels = {
    verifier: document.getElementById("panel-verifier"),
    corpus: document.getElementById("panel-corpus"),
    benchmark: document.getElementById("panel-benchmark"),
    docs: document.getElementById("panel-docs"),
  };

  function activateTab(tabName) {
    for (const btn of tabBtns) {
      const isTarget = btn.dataset.tab === tabName;
      btn.classList.toggle("active", isTarget);
      btn.setAttribute("aria-selected", isTarget ? "true" : "false");
    }
    for (const [name, panel] of Object.entries(panels)) {
      if (panel) panel.classList.toggle("active", name === tabName);
    }
  }

  for (const btn of tabBtns) {
    btn.addEventListener("click", () => activateTab(btn.dataset.tab));
  }

  // --- Verifier UI ---

  const receiptInput = document.getElementById("receipt-input");
  const verifyOutput = document.getElementById("verify-output");
  const onlineOutput = document.getElementById("online-rekor-output");
  const inspectorOutput = document.getElementById("receipt-inspector");

  function parseReceiptTextarea() {
    const raw = receiptInput.value.trim();
    if (!raw) {
      throw new Error("Paste a Verification Receipt JSON or click 'Load Sample Rekor Receipt'.");
    }
    return JSON.parse(raw);
  }

  function renderVerificationResult(result, receipt) {
    clearNode(verifyOutput);
    clearNode(inspectorOutput);

    const banner = el("div", `verdict-banner ${result.valid ? "ok" : "fail"}`);
    const left = el("div");
    left.appendChild(
      el(
        "div",
        "verdict-title",
        result.valid
          ? "CRYPTOGRAPHICALLY VALID (OFFLINE WEBCRYPTO VERIFIED)"
          : "VERIFICATION FAILED — TAMPERED OR INVALID RECEIPT"
      )
    );
    left.appendChild(
      el(
        "div",
        "muted mono",
        `RFC-8785 SHA-256: ${result.computed_canonical_sha256 || "n/a"}`
      )
    );
    banner.appendChild(left);
    banner.appendChild(statusTag(result.valid, "VALID", "INVALID"));
    verifyOutput.appendChild(banner);

    const checks = [
      ["Signature Metadata (RFC-8785 / sha256)", result.metadata_ok],
      ["RFC-8785 Canonical SHA-256 Digest", result.canonical_hash_ok],
      ["SPKI Public Key key_id Fingerprint", result.key_id_ok],
      ["Receipt Cryptographic Signature", result.signature_ok],
      ["Zero-Defamation Neutral Prose Policy", result.defamation_ok],
      ["Pinned Rekor log_id (c0d23d6a...)", result.rekor_log_id_ok],
      ["Rekor hashedrekord Body Binding", result.rekor_body_binding_ok],
      ["Rekor RFC-6962 Merkle Inclusion Proof", result.rekor_merkle_raw_ok],
      ["Rekor C2SP Signed Checkpoint Note", result.rekor_checkpoint_sig_ok],
      ["Rekor Signed Entry Timestamp (SET)", result.rekor_set_sig_ok],
    ];

    const grid = el("div", "check-grid");
    for (const [label, ok] of checks) {
      const item = el("div", "check-item");
      item.appendChild(el("span", null, label));
      item.appendChild(statusTag(ok, "PASS", "FAIL", "NOT ANCHORED"));
      grid.appendChild(item);
    }
    verifyOutput.appendChild(grid);

    if (result.errors && result.errors.length > 0) {
      const errBox = el("div", "card");
      errBox.style.borderColor = "rgba(239, 68, 68, 0.5)";
      errBox.appendChild(el("h3", null, `Verification Errors (${result.errors.length})`));
      const ul = el("ul", "error-list");
      for (const msg of result.errors) {
        ul.appendChild(el("li", null, msg));
      }
      errBox.appendChild(ul);
      verifyOutput.appendChild(errBox);
    }

    if (receipt && receipt.payload && typeof receipt.payload === "object") {
      renderReceiptInspector(receipt);
    }
  }

  function renderReceiptInspector(receipt) {
    const p = receipt.payload || {};
    const rk = receipt.rekor || null;

    const wrap = el("div");
    wrap.appendChild(el("h3", null, "Receipt Primary-Record Summary"));

    const kv = el("div", "kv-list");
    const addKv = (k, vNodeOrText) => {
      kv.appendChild(el("div", "kv-k", k));
      const vWrap = el("div", "kv-v");
      if (vNodeOrText instanceof Node) {
        vWrap.appendChild(vNodeOrText);
      } else {
        vWrap.textContent = String(vNodeOrText ?? "—");
      }
      kv.appendChild(vWrap);
    };

    addKv("Receipt ID", el("span", "mono", p.receipt_id || "—"));
    addKv("Issued At (UTC)", el("span", "mono", p.issued_at || "—"));
    addKv("Input Claim", p.input_claim || "—");
    addKv("Claim Type", el("span", "mono", p.claim_type || "—"));
    addKv("Verdict Tier", verdictBadge(p.verdict_tier));
    addKv(
      "Separated Metrics",
      `reachable=${String(p.reachable)} | corroborated_sources=${String(p.corroborated_sources)} | contradictions=${String(
        Array.isArray(p.contradictions) ? p.contradictions.length : 0
      )}`
    );
    addKv("Summary", p.summary || "—");
    if (rk) {
      addKv("Rekor Log Index", el("span", "mono", `${rk.log_index} (shard leaf: ${rk.inclusion_proof ? rk.inclusion_proof.logIndex : "?"})`));
      addKv("Rekor Entry URL", safeExternalLink(rk.entry_url, rk.entry_url));
    }
    wrap.appendChild(kv);

    // Contradictions table (if any)
    if (Array.isArray(p.contradictions) && p.contradictions.length > 0) {
      wrap.appendChild(el("h3", null, `Objective Contradictions / Traps (${p.contradictions.length})`));
      const tw = el("div", "table-wrap");
      const tbl = el("table");
      const thead = el("thead");
      const htr = el("tr");
      for (const h of ["Code", "Authority", "Field", "Claimed", "Observed", "Detail"]) {
        htr.appendChild(el("th", null, h));
      }
      thead.appendChild(htr);
      tbl.appendChild(thead);
      const tbody = el("tbody");
      for (const c of p.contradictions) {
        const tr = el("tr");
        tr.appendChild(el("td", "mono", c.code || ""));
        tr.appendChild(el("td", "mono", c.authority || ""));
        tr.appendChild(el("td", "mono", c.field || ""));
        tr.appendChild(el("td", null, c.claimed ?? "—"));
        tr.appendChild(el("td", null, c.observed || ""));
        tr.appendChild(el("td", null, c.detail || ""));
        tbody.appendChild(tr);
      }
      tbl.appendChild(tbody);
      tw.appendChild(tbl);
      wrap.appendChild(tw);
    }

    // Evidence table
    if (Array.isArray(p.evidence) && p.evidence.length > 0) {
      wrap.appendChild(el("h3", null, `Primary-Record Authorities Queried (${p.evidence.length})`));
      const tw = el("div", "table-wrap");
      const tbl = el("table");
      const thead = el("thead");
      const htr = el("tr");
      for (const h of ["Authority", "Finding", "HTTP", "Raw SHA-256 (prefix)", "Verbatim Excerpt"]) {
        htr.appendChild(el("th", null, h));
      }
      thead.appendChild(htr);
      tbl.appendChild(thead);
      const tbody = el("tbody");
      for (const ev of p.evidence) {
        const tr = el("tr");
        tr.appendChild(el("td", "mono", ev.authority || ""));
        const findTd = el("td");
        const f = String(ev.finding || "");
        const fCls =
          f === "corroborates"
            ? "status-tag tag-pass"
            : f === "contradicts"
            ? "status-tag tag-fail"
            : "status-tag tag-na";
        findTd.appendChild(el("span", fCls, f));
        tr.appendChild(findTd);
        tr.appendChild(el("td", "mono", ev.http_status === null || ev.http_status === undefined ? "—" : String(ev.http_status)));
        tr.appendChild(el("td", "mono", String(ev.raw_sha256 || "").slice(0, 16) + "..."));
        tr.appendChild(el("td", null, ev.verbatim_excerpt || ""));
        tbody.appendChild(tr);
      }
      tbl.appendChild(tbody);
      tw.appendChild(tbl);
      wrap.appendChild(tw);
    }

    inspectorOutput.appendChild(wrap);
  }

  async function runOfflineVerify() {
    clearNode(onlineOutput);
    try {
      const receipt = parseReceiptTextarea();
      const res = await V.verifyReceiptOffline(receipt);
      renderVerificationResult(res, receipt);
    } catch (err) {
      clearNode(verifyOutput);
      clearNode(inspectorOutput);
      const banner = el("div", "verdict-banner fail");
      banner.appendChild(el("div", "verdict-title", `Parse / Verification Error: ${err.message}`));
      verifyOutput.appendChild(banner);
    }
  }

  async function runOnlineRekorCheck() {
    clearNode(onlineOutput);
    const btn = document.getElementById("btn-verify-online");
    btn.disabled = true;
    try {
      const receipt = parseReceiptTextarea();
      const offlineRes = await V.verifyReceiptOffline(receipt);
      renderVerificationResult(offlineRes, receipt);

      const pending = el("div", "verdict-banner");
      pending.appendChild(el("div", "muted", "Querying live Sigstore Rekor API (rekor.sigstore.dev)..."));
      onlineOutput.appendChild(pending);

      const live = await V.verifyRekorOnline(receipt);
      clearNode(onlineOutput);
      const box = el("div", `verdict-banner ${live.ok ? "ok" : "fail"}`);
      const left = el("div");
      left.appendChild(
        el(
          "div",
          "verdict-title",
          live.ok ? "LIVE SIGSTORE REKOR CROSS-CHECK CONFIRMED" : "LIVE REKOR CROSS-CHECK FAILED"
        )
      );
      left.appendChild(el("div", "muted", live.detail || ""));
      if (live.url) {
        left.appendChild(safeExternalLink(live.url, live.url));
      }
      box.appendChild(left);
      box.appendChild(statusTag(live.ok, "LIVE MATCH", "MISMATCH"));
      onlineOutput.appendChild(box);
    } catch (err) {
      clearNode(onlineOutput);
      const box = el("div", "verdict-banner fail");
      box.appendChild(el("div", "verdict-title", `Error: ${err.message}`));
      onlineOutput.appendChild(box);
    } finally {
      btn.disabled = false;
    }
  }

  async function loadReceiptFileIntoVerifier(path) {
    try {
      const resp = await fetch(path, { cache: "no-store" });
      if (!resp.ok) {
        throw new Error(`HTTP ${resp.status} loading ${path}`);
      }
      const text = await resp.text();
      receiptInput.value = text;
      activateTab("verifier");
      await runOfflineVerify();
    } catch (err) {
      clearNode(verifyOutput);
      const box = el("div", "verdict-banner fail");
      box.appendChild(el("div", "verdict-title", `Failed to load receipt: ${err.message}`));
      verifyOutput.appendChild(box);
    }
  }

  document.getElementById("btn-verify-offline").addEventListener("click", runOfflineVerify);
  document.getElementById("btn-verify-online").addEventListener("click", runOnlineRekorCheck);
  document.getElementById("btn-clear").addEventListener("click", () => {
    receiptInput.value = "";
    clearNode(verifyOutput);
    clearNode(onlineOutput);
    clearNode(inspectorOutput);
  });
  document.getElementById("file-upload").addEventListener("change", (ev) => {
    const file = ev.target.files && ev.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.addEventListener("load", async () => {
      receiptInput.value = String(reader.result || "");
      await runOfflineVerify();
    });
    reader.readAsText(file);
  });

  // --- Corpus Explorer ---

  let corpusEntries = [];

  function normalizeLedgerEntry(raw) {
    const id = raw.receipt_id || raw.id || raw.entity_id || "unknown";
    const claim = raw.claim || raw.input_claim || "";
    const category = raw.category || raw.claim_type || "general";
    const verdict = raw.verdict_tier || raw.verdict || "UNKNOWN";
    const corrob =
      raw.corroborated_sources !== undefined ? raw.corroborated_sources : "—";
    const contra =
      raw.contradiction_count !== undefined
        ? raw.contradiction_count
        : Array.isArray(raw.contradictions)
        ? raw.contradictions.length
        : "—";
    const rekorIdx =
      raw.rekor_log_index !== undefined && raw.rekor_log_index !== null
        ? raw.rekor_log_index
        : raw.log_index !== undefined && raw.log_index !== null
        ? raw.log_index
        : null;
    const receiptPath =
      raw.receipt_file ||
      raw.receipt_path ||
      raw.file ||
      `./receipts/${encodeURIComponent(String(id))}.json`;
    const normalizedPath = receiptPath.startsWith("./") || receiptPath.startsWith("http")
      ? receiptPath
      : `./${receiptPath.replace(/^\/+/, "")}`;

    return {
      id: String(id),
      manifest_id: raw.entity_id || raw.manifest_id || "",
      source_expedition: raw.source_expedition || "",
      claim: String(claim),
      category: String(category),
      verdict: String(verdict),
      corrob,
      contra,
      rekorIdx,
      receiptPath: normalizedPath,
    };
  }

  function renderCorpusKpis(entries) {
    const kpiWrap = document.getElementById("corpus-kpis");
    clearNode(kpiWrap);
    const total = entries.length;
    const anchored = entries.filter((e) => e.rekorIdx !== null).length;
    const corrob = entries.filter((e) => e.verdict === "CORROBORATED").length;
    const flagged = entries.filter(
      (e) => e.verdict === "CONTRADICTED" || e.verdict === "TRAP_DETECTED"
    ).length;

    const items = [
      ["Total Sealed Receipts", String(total), "Loaded from ./corpus_ledger.json"],
      ["Rekor-Anchored Receipts", String(anchored), "Immutable Sigstore logIndex proofs"],
      ["Corroborated (>= 2 Auth)", String(corrob), "Multi-authority consensus"],
      ["Contradicted / Traps", String(flagged), "Retractions, OSV vulns, fake-200"],
    ];

    for (const [label, val, sub] of items) {
      const box = el("div", "kpi");
      box.appendChild(el("div", "kpi-label", label));
      box.appendChild(el("div", "kpi-val", val));
      box.appendChild(el("div", "kpi-sub", sub));
      kpiWrap.appendChild(box);
    }
  }

  function getFilteredCorpus() {
    const q = document.getElementById("corpus-search").value.trim().toLowerCase();
    const cat = document.getElementById("filter-category").value;
    const verd = document.getElementById("filter-verdict").value;
    return corpusEntries.filter((e) => {
      if (cat && e.category !== cat) return false;
      if (verd && e.verdict !== verd) return false;
      if (q) {
        const hay = `${e.id} ${e.manifest_id} ${e.claim} ${e.category} ${e.source_expedition} ${
          e.rekorIdx ?? ""
        }`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function renderCorpusTable() {
    const tbody = document.getElementById("corpus-tbody");
    const status = document.getElementById("corpus-status");
    clearNode(tbody);

    const visible = getFilteredCorpus();
    status.textContent = `Showing ${visible.length} of ${corpusEntries.length} sealed receipts.`;

    if (!visible.length) {
      const tr = el("tr");
      const td = el("td", "muted", "No receipts match the current filter.");
      td.colSpan = 7;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    for (const item of visible) {
      const tr = el("tr");
      tr.dataset.receiptId = item.id;

      const idTd = el("td");
      idTd.appendChild(el("div", "mono", item.id));
      if (item.manifest_id || item.source_expedition) {
        idTd.appendChild(
          el("div", "muted", [item.manifest_id, item.source_expedition].filter(Boolean).join(" · "))
        );
      }
      tr.appendChild(idTd);

      tr.appendChild(el("td", "mono", item.category));
      tr.appendChild(el("td", "mono", item.claim));

      const vTd = el("td");
      vTd.appendChild(verdictBadge(item.verdict));
      tr.appendChild(vTd);

      tr.appendChild(el("td", "mono", `${item.corrob} auth / ${item.contra} contra`));

      const rkTd = el("td");
      if (item.rekorIdx !== null) {
        const url = `https://rekor.sigstore.dev/api/v1/log/entries?logIndex=${encodeURIComponent(
          String(item.rekorIdx)
        )}`;
        rkTd.appendChild(safeExternalLink(url, String(item.rekorIdx)));
      } else {
        rkTd.appendChild(el("span", "muted", "—"));
      }
      tr.appendChild(rkTd);

      const actTd = el("td");
      const btn = el("button", "btn btn-secondary btn-sm", "Verify in Browser");
      btn.type = "button";
      btn.addEventListener("click", () => loadReceiptFileIntoVerifier(item.receiptPath));
      actTd.appendChild(btn);

      const badgeSlot = el("span");
      badgeSlot.style.marginLeft = "6px";
      badgeSlot.className = "row-verify-badge";
      actTd.appendChild(badgeSlot);

      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
  }

  async function batchVerifyVisible() {
    const btn = document.getElementById("btn-verify-visible");
    const status = document.getElementById("corpus-status");
    const visible = getFilteredCorpus();
    if (!visible.length) return;

    btn.disabled = true;
    let passed = 0;
    let failed = 0;
    const rows = Array.from(document.querySelectorAll("#corpus-tbody tr"));

    for (let i = 0; i < visible.length; i++) {
      const item = visible[i];
      status.textContent = `Verifying ${i + 1}/${visible.length}: ${item.id} (WebCrypto + Rekor)...`;
      const row = rows[i];
      const slot = row ? row.querySelector(".row-verify-badge") : null;
      try {
        const resp = await fetch(item.receiptPath, { cache: "no-store" });
        if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
        const receipt = await resp.json();
        const res = await V.verifyReceiptOffline(receipt);
        if (res.valid) passed++;
        else failed++;
        if (slot) {
          clearNode(slot);
          slot.appendChild(statusTag(res.valid, "OK", "FAIL"));
        }
      } catch {
        failed++;
        if (slot) {
          clearNode(slot);
          slot.appendChild(statusTag(false, "OK", "ERR"));
        }
      }
    }
    status.textContent = `Batch WebCrypto Offline Verification Complete: ${passed}/${visible.length} VALID, ${failed} FAILED.`;
    btn.disabled = false;
  }

  async function loadCorpusLedger() {
    const status = document.getElementById("corpus-status");
    try {
      const resp = await fetch("./corpus_ledger.json", { cache: "no-store" });
      if (!resp.ok) {
        throw new Error(`HTTP ${resp.status}`);
      }
      const data = await resp.json();
      const rawList = Array.isArray(data)
        ? data
        : data.entries || data.receipts || data.items || [];
      corpusEntries = rawList.map(normalizeLedgerEntry);

      // Populate category dropdown
      const catSel = document.getElementById("filter-category");
      const cats = Array.from(new Set(corpusEntries.map((e) => e.category))).sort();
      for (const c of cats) {
        const opt = el("option", null, c);
        opt.value = c;
        catSel.appendChild(opt);
      }

      renderCorpusKpis(corpusEntries);
      renderCorpusTable();
    } catch (err) {
      status.textContent = `Could not load ./corpus_ledger.json (${err.message}). You can still paste or upload any receipt JSON in the Verifier tab.`;
    }
  }

  document.getElementById("corpus-search").addEventListener("input", renderCorpusTable);
  document.getElementById("filter-category").addEventListener("change", renderCorpusTable);
  document.getElementById("filter-verdict").addEventListener("change", renderCorpusTable);
  document.getElementById("btn-verify-visible").addEventListener("click", batchVerifyVisible);

  document.getElementById("btn-load-sample").addEventListener("click", () => {
    const samplePath =
      corpusEntries.length > 0
        ? corpusEntries[0].receiptPath
        : "./receipts/VAT-75B201898A214760.json";
    loadReceiptFileIntoVerifier(samplePath);
  });

  // --- Render Gen-2 Benchmark Scorecard ---

  function renderBenchmarkTable() {
    const tbody = document.getElementById("benchmark-tbody");
    clearNode(tbody);
    for (const row of BENCHMARK_ROWS) {
      const tr = el("tr");
      row.forEach((cell, idx) => {
        const td = el("td", idx === 0 || idx === 4 ? "mono" : null, cell);
        if (idx === 4) td.style.color = "#86efac";
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    }
  }

  // --- Boot ---
  renderBenchmarkTable();
  loadCorpusLedger();
})();
