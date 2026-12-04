/**
 * Verify-AnyTruth — Zero-Dependency Browser & Node.js WebCrypto Offline Verifier
 *
 * Implements 100% cryptographic parity with `verify_anytruth/crypto.py`:
 *  1. Strict RFC-8785 JSON Canonicalization Scheme (JCS) + SHA-256
 *  2. Strict signature metadata validation (RFC-8785 / sha256)
 *  3. Zero-defamation neutral-prose audit (exact 40-term word-boundary linter)
 *  4. SubjectPublicKeyInfo (SPKI) key_id SHA-256 fingerprint & ECDSA P-256 / Ed25519 signature verification
 *  5. Pinned Sigstore Rekor ECDSA P-256 offline verification:
 *     - log_id == SHA-256(pinned Rekor SPKI DER)
 *     - hashedrekord body binding to receipt canonical_sha256, signature_b64, public_key_pem
 *     - RFC 6962 Merkle Tree inclusion proof at shard-local inclusion_proof.logIndex
 *     - C2SP Signed Note Checkpoint root/treeSize binding + ECDSA P-256 signature verification
 *     - Signed Entry Timestamp (SET) ECDSA P-256 signature verification over canonical Rekor metadata
 *  6. Optional live online Rekor API cross-check (`https://rekor.sigstore.dev/api/v1/log/entries?logIndex=...`)
 *
 * Works natively in modern browsers (window.crypto.subtle) AND Node.js >= 20 (globalThis.crypto.subtle).
 */

const SIGSTORE_REKOR_PUBLIC_KEY_PEM = [
  "-----BEGIN PUBLIC KEY-----",
  "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwr",
  "kBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw==",
  "-----END PUBLIC KEY-----",
].join("\n") + "\n";

const SIGSTORE_REKOR_LOG_ID =
  "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d";

const BANNED_DEFAMATORY_TERMS = [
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
];

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

const BANNED_DEFAMATORY_PATTERNS = BANNED_DEFAMATORY_TERMS.map((term) => ({
  term,
  regex: new RegExp(`\\b${escapeRegExp(term)}\\b`, "i"),
}));

function getSubtle() {
  const c = globalThis.crypto;
  if (!c || !c.subtle) {
    throw new Error(
      "WebCrypto API (crypto.subtle) is unavailable. Serve over HTTPS or localhost."
    );
  }
  return c.subtle;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

// --- Byte & Encoding Helpers ---

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function base64ToBytes(b64) {
  if (typeof b64 !== "string") {
    throw new Error("Expected base64 string");
  }
  const cleaned = b64.replace(/\s+/g, "");
  if (cleaned.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(cleaned)) {
    throw new Error("Invalid base64 encoding");
  }
  if (typeof atob === "function") {
    const bin = atob(cleaned);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }
  return new Uint8Array(Buffer.from(cleaned, "base64"));
}

function pemToDerBytes(pem) {
  if (typeof pem !== "string") {
    throw new Error("PEM public key must be a string");
  }
  const lines = pem
    .trim()
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("-----"));
  if (!lines.length) {
    throw new Error("Empty PEM public key");
  }
  return base64ToBytes(lines.join(""));
}

function concatBytes(...arrays) {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

async function sha256Bytes(bytes) {
  const buf = await getSubtle().digest("SHA-256", bytes);
  return new Uint8Array(buf);
}

async function sha256Hex(bytes) {
  return bytesToHex(await sha256Bytes(bytes));
}

// --- RFC 8785 JSON Canonicalization Scheme (JCS) ---

function hasLoneSurrogate(str) {
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= str.length) return true;
      const next = str.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) return true;
      i++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

function serializeJcsString(str) {
  if (hasLoneSurrogate(str)) {
    throw new Error("Lone surrogate is not valid in RFC 8785 JCS");
  }
  return JSON.stringify(str);
}

function serializeJcsNumber(num) {
  if (!Number.isFinite(num)) {
    throw new Error(`Non-finite IEEE-754 number not permitted in JCS: ${num}`);
  }
  if (num === 0) return "0";
  // ECMAScript Number::toString matches RFC 8785 §3.2.2.3 verbatim.
  return String(num);
}

function canonicalizeJCS(value) {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "number") return serializeJcsNumber(value);
  if (t === "string") return serializeJcsString(value);
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalizeJCS(item)).join(",") + "]";
  }
  if (t === "object") {
    // RFC 8785 §3.2.3: sort property names by UTF-16 code units
    const keys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const parts = [];
    for (const k of keys) {
      if (value[k] === undefined) continue;
      parts.push(`${serializeJcsString(k)}:${canonicalizeJCS(value[k])}`);
    }
    return "{" + parts.join(",") + "}";
  }
  throw new Error(`Unsupported value type for RFC 8785 JCS: ${t}`);
}

function canonicalizeBytesJCS(obj) {
  return textEncoder.encode(canonicalizeJCS(obj));
}

async function canonicalSha256(obj) {
  return sha256Hex(canonicalizeBytesJCS(obj));
}

// --- ASN.1 DER ECDSA Signature -> IEEE P1363 (r || s) for WebCrypto ---

function readDerLength(bytes, offset) {
  if (offset >= bytes.length) {
    throw new Error("Truncated DER length");
  }
  const first = bytes[offset];
  if ((first & 0x80) === 0) {
    return { length: first, nextOffset: offset + 1 };
  }
  const numBytes = first & 0x7f;
  if (numBytes === 0 || numBytes > 4 || offset + 1 + numBytes > bytes.length) {
    throw new Error("Invalid DER length encoding");
  }
  let len = 0;
  for (let i = 0; i < numBytes; i++) {
    len = (len << 8) | bytes[offset + 1 + i];
  }
  return { length: len, nextOffset: offset + 1 + numBytes };
}

function readDerPositiveInteger(bytes, offset, coordLen) {
  if (offset >= bytes.length || bytes[offset] !== 0x02) {
    throw new Error("Expected ASN.1 INTEGER tag (0x02)");
  }
  const { length, nextOffset } = readDerLength(bytes, offset + 1);
  if (length <= 0 || nextOffset + length > bytes.length) {
    throw new Error("Invalid ASN.1 INTEGER length");
  }
  let slice = bytes.subarray(nextOffset, nextOffset + length);
  // Reject negative integers in DER
  if ((slice[0] & 0x80) !== 0) {
    throw new Error("ECDSA DER integer cannot be negative");
  }
  // Reject non-canonical leading zero padding
  if (slice.length > 1 && slice[0] === 0x00 && (slice[1] & 0x80) === 0) {
    throw new Error("Non-canonical leading zero in ASN.1 INTEGER");
  }
  if (slice[0] === 0x00) {
    slice = slice.subarray(1);
  }
  if (slice.length > coordLen) {
    throw new Error(`ECDSA coordinate exceeds ${coordLen} bytes`);
  }
  const padded = new Uint8Array(coordLen);
  padded.set(slice, coordLen - slice.length);
  return { value: padded, nextOffset: nextOffset + length };
}

function derEcdsaToP1363(derBytes, coordLen = 32) {
  if (derBytes.length < 8 || derBytes[0] !== 0x30) {
    throw new Error("Invalid ASN.1 SEQUENCE header for ECDSA signature");
  }
  const seq = readDerLength(derBytes, 1);
  if (seq.nextOffset + seq.length !== derBytes.length) {
    throw new Error("ASN.1 SEQUENCE length mismatch or trailing bytes in ECDSA signature");
  }
  const r = readDerPositiveInteger(derBytes, seq.nextOffset, coordLen);
  const s = readDerPositiveInteger(derBytes, r.nextOffset, coordLen);
  if (s.nextOffset !== derBytes.length) {
    throw new Error("Unexpected trailing data after ECDSA (r, s) integers");
  }
  return concatBytes(r.value, s.value);
}

// --- WebCrypto Key Import & Signature Verification ---

async function importEcdsaP256PublicKey(spkiDer) {
  return getSubtle().importKey(
    "spki",
    spkiDer,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"]
  );
}

async function importEd25519PublicKey(spkiDer) {
  return getSubtle().importKey("spki", spkiDer, { name: "Ed25519" }, false, ["verify"]);
}

async function verifyEcdsaP256Der(pubKey, derSigBytes, messageBytes) {
  const p1363Sig = derEcdsaToP1363(derSigBytes, 32);
  return getSubtle().verify(
    { name: "ECDSA", hash: { name: "SHA-256" } },
    pubKey,
    p1363Sig,
    messageBytes
  );
}

// --- Zero-Defamation Linter ---

function findDefamatoryTerms(text) {
  if (typeof text !== "string" || !text) return [];
  const hits = [];
  for (const { term, regex } of BANNED_DEFAMATORY_PATTERNS) {
    if (regex.test(text)) hits.push(term);
  }
  return hits;
}

function lintReceiptDefamation(receipt) {
  const payload = receipt && typeof receipt.payload === "object" ? receipt.payload : receipt || {};
  const summary = typeof payload.summary === "string" ? payload.summary : "";
  const contradictions = Array.isArray(payload.contradictions) ? payload.contradictions : [];
  const violations = [];

  for (const term of findDefamatoryTerms(summary)) {
    violations.push(`payload.summary contains prohibited term '${term}'`);
  }
  for (const c of contradictions) {
    if (!c || typeof c !== "object") continue;
    const code = String(c.code || "");
    for (const term of findDefamatoryTerms(String(c.detail || ""))) {
      violations.push(`contradiction[${code}].detail contains prohibited term '${term}'`);
    }
    for (const term of findDefamatoryTerms(String(c.observed || ""))) {
      violations.push(`contradiction[${code}].observed contains prohibited term '${term}'`);
    }
  }
  return violations;
}

// --- RFC 6962 / Trillian Merkle Inclusion Proof ---

async function verifyRfc6962InclusionProof({
  leafHash,
  leafIndex,
  treeSize,
  proofHashes,
  expectedRoot,
}) {
  if (
    !Number.isInteger(leafIndex) ||
    !Number.isInteger(treeSize) ||
    leafIndex < 0 ||
    treeSize <= 0 ||
    leafIndex >= treeSize
  ) {
    return false;
  }

  let fn = BigInt(leafIndex);
  let sn = BigInt(treeSize - 1);
  let current = leafHash;
  const nodePrefix = new Uint8Array([0x01]);

  for (const sibling of proofHashes) {
    if (sn === 0n) return false;
    if ((fn & 1n) === 1n || fn === sn) {
      current = await sha256Bytes(concatBytes(nodePrefix, sibling, current));
      while ((fn & 1n) === 0n && fn !== 0n) {
        fn >>= 1n;
        sn >>= 1n;
      }
    } else {
      current = await sha256Bytes(concatBytes(nodePrefix, current, sibling));
    }
    fn >>= 1n;
    sn >>= 1n;
  }

  return sn === 0n && bytesEqual(current, expectedRoot);
}

// --- C2SP Signed Note Checkpoint & Rekor SET Verification ---

async function verifyRekorSignedCheckpoint(
  checkpointText,
  { expectedTreeSize, expectedRootHex, rekorPubKey, expectedKeyHint }
) {
  if (typeof checkpointText !== "string" || !checkpointText.trim()) {
    return { ok: false, detail: "Rekor inclusion_proof.checkpoint is missing or empty" };
  }
  const sepIdx = checkpointText.indexOf("\n\n");
  if (sepIdx === -1) {
    return {
      ok: false,
      detail: "Rekor checkpoint missing C2SP note signature separator ('\\n\\n')",
    };
  }
  const noteBodyRaw = checkpointText.slice(0, sepIdx);
  const sigBlock = checkpointText.slice(sepIdx + 2);
  const bodyLines = noteBodyRaw.split(/\r?\n/);
  if (bodyLines.length < 3) {
    return { ok: false, detail: "Rekor checkpoint note body has fewer than 3 lines" };
  }

  let ckptSize;
  let ckptRootHex;
  try {
    ckptSize = Number(bodyLines[1].trim());
    if (!Number.isInteger(ckptSize) || ckptSize <= 0) {
      throw new Error("Invalid checkpoint treeSize");
    }
    ckptRootHex = bytesToHex(base64ToBytes(bodyLines[2].trim()));
  } catch (err) {
    return { ok: false, detail: `Rekor checkpoint parse error: ${err.message}` };
  }

  if (ckptSize !== expectedTreeSize || ckptRootHex.toLowerCase() !== expectedRootHex.toLowerCase()) {
    return {
      ok: false,
      detail: `Rekor checkpoint disagrees with inclusion_proof (ckptSize=${ckptSize} vs ${expectedTreeSize})`,
    };
  }

  const signedPayload = textEncoder.encode(noteBodyRaw + "\n");
  const sigLines = sigBlock
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.startsWith("\u2014 "));

  if (!sigLines.length) {
    return { ok: false, detail: "Rekor checkpoint contains no signed note signature line" };
  }

  for (const line of sigLines) {
    const parts = line.slice(2).trim().split(/\s+/);
    if (parts.length < 2) continue;
    const b64Sig = parts[parts.length - 1];
    let rawSig;
    try {
      rawSig = base64ToBytes(b64Sig);
    } catch {
      continue;
    }
    if (rawSig.length <= 4) continue;
    const keyHint = rawSig.subarray(0, 4);
    const derSig = rawSig.subarray(4);
    if (!bytesEqual(keyHint, expectedKeyHint)) continue;

    try {
      const ok = await verifyEcdsaP256Der(rekorPubKey, derSig, signedPayload);
      if (ok) return { ok: true, detail: "Verified against pinned Rekor ECDSA P-256 key" };
      return {
        ok: false,
        detail: "Rekor checkpoint ECDSA P-256 signature failed cryptographic verification",
      };
    } catch (err) {
      return {
        ok: false,
        detail: `Rekor checkpoint signature decode/verify failed: ${err.message}`,
      };
    }
  }

  return {
    ok: false,
    detail: "Rekor checkpoint contains no valid signature matching pinned Rekor key hint",
  };
}

async function verifyRekorSignedEntryTimestamp(rk, rekorPubKey) {
  if (typeof rk.signed_entry_timestamp !== "string" || !rk.signed_entry_timestamp.trim()) {
    return { ok: false, detail: "Rekor signed_entry_timestamp (SET) is missing or empty" };
  }
  let setSigBytes;
  try {
    setSigBytes = base64ToBytes(rk.signed_entry_timestamp);
  } catch (err) {
    return { ok: false, detail: `Rekor SET base64 decode failed: ${err.message}` };
  }
  const setPayloadObj = {
    body: rk.body_b64,
    integratedTime: rk.integrated_time,
    logID: rk.log_id,
    logIndex: rk.log_index,
  };
  const setPayloadBytes = canonicalizeBytesJCS(setPayloadObj);
  try {
    const ok = await verifyEcdsaP256Der(rekorPubKey, setSigBytes, setPayloadBytes);
    if (ok) return { ok: true, detail: "Verified against pinned Rekor ECDSA P-256 key" };
    return {
      ok: false,
      detail: "Rekor Signed Entry Timestamp (SET) ECDSA P-256 signature verification failed",
    };
  } catch (err) {
    return { ok: false, detail: `Rekor SET verification error: ${err.message}` };
  }
}

// --- Full Offline Receipt Verification ---

async function verifyReceiptOffline(receipt, options = {}) {
  const errors = [];
  if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
    return {
      valid: false,
      metadata_ok: false,
      canonical_hash_ok: false,
      signature_ok: false,
      key_id_ok: false,
      defamation_ok: false,
      rekor_present: false,
      rekor_log_id_ok: null,
      rekor_body_binding_ok: null,
      rekor_merkle_proof_ok: null,
      rekor_checkpoint_sig_ok: null,
      rekor_set_sig_ok: null,
      computed_canonical_sha256: "",
      errors: ["Receipt must be a JSON object with 'payload' and 'signature' fields"],
    };
  }

  const payload = receipt.payload;
  const sig = receipt.signature;
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    errors.push("Missing or invalid 'payload' object");
  }
  if (!sig || typeof sig !== "object" || Array.isArray(sig)) {
    errors.push("Missing or invalid 'signature' object");
  }
  if (errors.length) {
    return {
      valid: false,
      metadata_ok: false,
      canonical_hash_ok: false,
      signature_ok: false,
      key_id_ok: false,
      defamation_ok: false,
      rekor_present: false,
      rekor_log_id_ok: null,
      rekor_body_binding_ok: null,
      rekor_merkle_proof_ok: null,
      rekor_checkpoint_sig_ok: null,
      rekor_set_sig_ok: null,
      computed_canonical_sha256: "",
      errors,
    };
  }

  // 0. Strict signature metadata validation (blocks T11 downgrade/tampering)
  let metadataOk = true;
  if (sig.canonicalization !== "RFC-8785") {
    metadataOk = false;
    errors.push(
      `Unsupported or tampered signature.canonicalization=${JSON.stringify(sig.canonicalization)} (expected 'RFC-8785')`
    );
  }
  if (sig.digest_algorithm !== "sha256") {
    metadataOk = false;
    errors.push(
      `Unsupported or tampered signature.digest_algorithm=${JSON.stringify(sig.digest_algorithm)} (expected 'sha256')`
    );
  }

  // 1. Zero-defamation audit
  const defamViolations = lintReceiptDefamation(receipt);
  const defamationOk = defamViolations.length === 0;
  errors.push(...defamViolations);

  // 2. RFC-8785 JCS Canonical SHA-256
  let canonBytes = new Uint8Array(0);
  let computedSha = "";
  let canonicalHashOk = false;
  try {
    canonBytes = canonicalizeBytesJCS(payload);
    computedSha = await sha256Hex(canonBytes);
    canonicalHashOk =
      typeof sig.canonical_sha256 === "string" &&
      computedSha === sig.canonical_sha256.toLowerCase();
    if (!canonicalHashOk) {
      errors.push(
        `Canonical SHA-256 mismatch: computed=${computedSha} vs declared=${sig.canonical_sha256}`
      );
    }
  } catch (err) {
    errors.push(`RFC-8785 canonicalization error: ${err.message}`);
  }

  // 3. Public key SPKI, key_id fingerprint & cryptographic signature verification
  let keyIdOk = false;
  let signatureOk = false;
  try {
    const spkiDer = pemToDerBytes(sig.public_key_pem);
    const expectedKeyId = await sha256Hex(spkiDer);
    keyIdOk = typeof sig.key_id === "string" && expectedKeyId === sig.key_id.toLowerCase();
    if (!keyIdOk) {
      errors.push(
        `Public key fingerprint mismatch: computed=${expectedKeyId} vs declared=${sig.key_id}`
      );
    }

    const sigBytes = base64ToBytes(sig.signature_b64);
    if (sig.signature_algorithm === "ecdsa-p256-sha256") {
      const pubKey = await importEcdsaP256PublicKey(spkiDer);
      signatureOk = await verifyEcdsaP256Der(pubKey, sigBytes, canonBytes);
      if (!signatureOk) {
        errors.push("ECDSA P-256 signature verification failed (invalid signature for payload)");
      }
    } else if (sig.signature_algorithm === "ed25519") {
      const pubKey = await importEd25519PublicKey(spkiDer);
      signatureOk = await getSubtle().verify("Ed25519", pubKey, sigBytes, canonBytes);
      if (!signatureOk) {
        errors.push("Ed25519 signature verification failed (invalid signature for payload)");
      }
    } else {
      errors.push(`Unsupported signature algorithm: ${String(sig.signature_algorithm)}`);
    }
  } catch (err) {
    errors.push(`Signature verification error: ${err.message}`);
  }

  // 4. Offline Sigstore Rekor full 5-part cryptographic verification
  const rekorPresent = receipt.rekor !== null && receipt.rekor !== undefined;
  let rekorLogIdOk = null;
  let rekorBodyOk = null;
  let rekorMerkleRawOk = null;
  let rekorCkptSigOk = null;
  let rekorSetSigOk = null;
  let rekorMerkleOk = null;

  if (rekorPresent) {
    const rk = receipt.rekor;
    try {
      const pinnedPem = options.rekorPublicKeyPem || SIGSTORE_REKOR_PUBLIC_KEY_PEM;
      const rkPubDer = pemToDerBytes(pinnedPem);
      const rkPubKey = await importEcdsaP256PublicKey(rkPubDer);
      const expectedRekorLogId = await sha256Hex(rkPubDer);
      const expectedKeyHint = hexToBytes(expectedRekorLogId).subarray(0, 4);

      rekorLogIdOk =
        typeof rk.log_id === "string" && rk.log_id.toLowerCase() === expectedRekorLogId;
      if (!rekorLogIdOk) {
        errors.push(
          `Rekor log_id=${JSON.stringify(rk.log_id)} does not match pinned Sigstore Rekor key ID '${expectedRekorLogId}'`
        );
      }

      const rawEntryBytes = base64ToBytes(rk.body_b64);
      const entryObj = JSON.parse(textDecoder.decode(rawEntryBytes));
      const spec = entryObj && typeof entryObj.spec === "object" ? entryObj.spec : {};
      const rkHash = spec.data && spec.data.hash ? spec.data.hash.value : null;
      const rkSig = spec.signature ? spec.signature.content : null;
      const rkPubB64 =
        spec.signature && spec.signature.publicKey ? spec.signature.publicKey.content : null;
      const rkPubPemStr = rkPubB64 ? textDecoder.decode(base64ToBytes(rkPubB64)) : "";

      rekorBodyOk = Boolean(
        rekorLogIdOk &&
          entryObj.kind === "hashedrekord" &&
          rkHash === sig.canonical_sha256 &&
          rkSig === sig.signature_b64 &&
          rkPubPemStr.trim() === String(sig.public_key_pem || "").trim()
      );
      if (!rekorBodyOk && rekorLogIdOk) {
        errors.push(
          "Rekor entry body does not match receipt canonical_sha256 / signature / public_key_pem"
        );
      }

      // RFC 6962 leaf hash: SHA-256(0x00 || rawEntryBytes)
      const leafHash = await sha256Bytes(concatBytes(new Uint8Array([0x00]), rawEntryBytes));
      const ip = rk.inclusion_proof && typeof rk.inclusion_proof === "object" ? rk.inclusion_proof : {};
      const treeSize = Number(ip.treeSize);
      const shardLeafIndex = Number(ip.logIndex);
      const rootHex = String(ip.rootHash || "").toLowerCase();
      const proofHashes = Array.isArray(ip.hashes) ? ip.hashes.map((h) => hexToBytes(h)) : [];

      rekorMerkleRawOk = await verifyRfc6962InclusionProof({
        leafHash,
        leafIndex: shardLeafIndex,
        treeSize,
        proofHashes,
        expectedRoot: hexToBytes(rootHex),
      });
      if (!rekorMerkleRawOk) {
        errors.push("Rekor RFC 6962 Merkle inclusion proof failed verification against rootHash");
      }

      const ckptRes = await verifyRekorSignedCheckpoint(String(ip.checkpoint || ""), {
        expectedTreeSize: treeSize,
        expectedRootHex: rootHex,
        rekorPubKey: rkPubKey,
        expectedKeyHint,
      });
      rekorCkptSigOk = ckptRes.ok;
      if (!ckptRes.ok) errors.push(ckptRes.detail);

      const setRes = await verifyRekorSignedEntryTimestamp(rk, rkPubKey);
      rekorSetSigOk = setRes.ok;
      if (!setRes.ok) errors.push(setRes.detail);

      rekorMerkleOk = Boolean(rekorMerkleRawOk && rekorCkptSigOk && rekorSetSigOk && rekorLogIdOk);
    } catch (err) {
      rekorLogIdOk = Boolean(rekorLogIdOk);
      rekorBodyOk = false;
      rekorMerkleRawOk = false;
      rekorCkptSigOk = false;
      rekorSetSigOk = false;
      rekorMerkleOk = false;
      errors.push(`Rekor offline verification error: ${err.message}`);
    }
  }

  const valid = Boolean(
    metadataOk &&
      canonicalHashOk &&
      signatureOk &&
      keyIdOk &&
      defamationOk &&
      (!rekorPresent ||
        (rekorLogIdOk && rekorBodyOk && rekorMerkleOk && rekorCkptSigOk && rekorSetSigOk))
  );

  return {
    valid,
    metadata_ok: metadataOk,
    canonical_hash_ok: canonicalHashOk,
    signature_ok: signatureOk,
    key_id_ok: keyIdOk,
    defamation_ok: defamationOk,
    rekor_present: rekorPresent,
    rekor_log_id_ok: rekorLogIdOk,
    rekor_body_binding_ok: rekorBodyOk,
    rekor_merkle_raw_ok: rekorMerkleRawOk,
    rekor_merkle_proof_ok: rekorMerkleOk,
    rekor_checkpoint_sig_ok: rekorCkptSigOk,
    rekor_set_sig_ok: rekorSetSigOk,
    computed_canonical_sha256: computedSha,
    errors,
  };
}

// --- Live Online Rekor Cross-Check ---

async function verifyRekorOnline(receipt) {
  if (!receipt || !receipt.rekor) {
    return { ok: false, detail: "Receipt has no Sigstore Rekor proof to query online." };
  }
  const rk = receipt.rekor;
  const idx = rk.log_index;
  if (!Number.isInteger(idx) || idx < 0) {
    return { ok: false, detail: "Invalid Rekor log_index in receipt." };
  }
  const base = "https://rekor.sigstore.dev";
  const url = `${base}/api/v1/log/entries?logIndex=${encodeURIComponent(String(idx))}`;
  try {
    const resp = await fetch(url, {
      method: "GET",
      headers: { Accept: "application/json" },
    });
    if (!resp.ok) {
      return { ok: false, detail: `Live Rekor API returned HTTP ${resp.status}`, url };
    }
    const data = await resp.json();
    const keys = Object.keys(data || {});
    if (!keys.length) {
      return { ok: false, detail: "Empty response from live Rekor API", url };
    }
    const liveUuid = keys[0];
    const liveEntry = data[liveUuid];
    if (liveEntry.body !== rk.body_b64) {
      return { ok: false, detail: "Live Rekor body differs from stored receipt body_b64", url };
    }
    if (Number(liveEntry.logIndex) !== Number(rk.log_index)) {
      return { ok: false, detail: "Live Rekor logIndex mismatch", url };
    }
    if (Number(liveEntry.integratedTime) !== Number(rk.integrated_time)) {
      return { ok: false, detail: "Live Rekor integratedTime mismatch", url };
    }
    if (String(liveEntry.logID || "").toLowerCase() !== String(rk.log_id || "").toLowerCase()) {
      return { ok: false, detail: "Live Rekor logID mismatch", url };
    }
    return {
      ok: true,
      url,
      uuid: liveUuid,
      log_index: Number(liveEntry.logIndex),
      integrated_time: Number(liveEntry.integratedTime),
      detail: `Confirmed live on rekor.sigstore.dev: logIndex=${liveEntry.logIndex}, uuid=${liveUuid}`,
    };
  } catch (err) {
    return {
      ok: false,
      url,
      detail: `Network/CORS error querying live Rekor API: ${err.message}`,
    };
  }
}

const VerifyAnyTruthVerifier = {
  SIGSTORE_REKOR_PUBLIC_KEY_PEM,
  SIGSTORE_REKOR_LOG_ID,
  canonicalizeJCS,
  canonicalizeBytesJCS,
  canonicalSha256,
  derEcdsaToP1363,
  lintReceiptDefamation,
  verifyRfc6962InclusionProof,
  verifyReceiptOffline,
  verifyRekorOnline,
};

if (typeof globalThis !== "undefined") {
  globalThis.VerifyAnyTruthVerifier = VerifyAnyTruthVerifier;
}
if (typeof module !== "undefined" && module.exports) {
  module.exports = VerifyAnyTruthVerifier;
}
