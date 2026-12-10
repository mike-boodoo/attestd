// attestd edge verifier — a Cloudflare Worker (module syntax).
//
// The Worker sits where Cloudflare already terminates TLS. It forwards each
// request to the origin with a fresh nonce, then refuses to return the
// response unless the enclave's receipt verifies:
//
//   1. the receipt's key is an enclave registered in the transparency log;
//   2. that enclave's quote is signed by a trusted vendor root, is not a debug
//      TEE, has TCB >= MIN_TCB, is younger than MAX_QUOTE_AGE_S, binds the key,
//      and its measurement is published in the log;
//   3. the receipt signature verifies over the exact claim bytes;
//   4. method, path, status, both body hashes and the nonce match.
//
// Fail closed: any failure is a 502 naming the reason, the same reason names
// the Go gate uses. Verified responses carry X-Attestation: verified and the
// attested measurement.
//
// env: ORIGIN (https://origin.example.com), LOG_URL, VENDOR_PUB (comma-separated
// hex ed25519 roots — sim backend; a real deployment verifies AMD/Intel chains
// in the log service and the Worker checks the log's signed verdict instead),
// MIN_TCB (default 3), MAX_QUOTE_AGE_S (default 86400).
//
// Quote signatures cover Go's json.Marshal of the body. JSON.stringify of the
// parsed object reproduces those bytes because Go emits fields in declaration
// order and the values are ints, bools and hex strings.

const enc = new TextEncoder();

const hexToBytes = (h) => Uint8Array.from(h.match(/../g) || [], (b) => parseInt(b, 16));
const bytesToHex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const b64ToBytes = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const b64urlToBytes = (s) => b64ToBytes(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));
const sha256Hex = async (b) => bytesToHex(await crypto.subtle.digest("SHA-256", b));

class Rejection extends Error {
  constructor(reason, detail) {
    super(`${reason}: ${detail}`);
    this.reason = reason;
  }
}
const reject = (reason, detail) => { throw new Rejection(reason, detail); };

// Checks one enclave log entry against policy; returns the quote body.
async function checkEnclave(entry, trust) {
  let q;
  try {
    q = JSON.parse(new TextDecoder().decode(b64ToBytes(entry.quote)));
  } catch (e) {
    reject("bad_signature", "undecodable quote");
  }
  if (!trust.vendorRoots.includes(q.signer)) reject("bad_signature", "quote not signed by a trusted vendor root");
  const vkey = await crypto.subtle.importKey("raw", hexToBytes(q.signer), { name: "Ed25519" }, false, ["verify"]);
  const ok = await crypto.subtle.verify({ name: "Ed25519" }, vkey, b64ToBytes(q.sig), enc.encode(JSON.stringify(q.body)));
  if (!ok) reject("bad_signature", "vendor signature invalid");
  const b = q.body;
  if (b.report_data !== entry.spki_hash) reject("key_mismatch", "quote does not bind this key");
  if (b.debug) reject("debug_tee", "debug TEE: host can read memory");
  if (b.tcb < trust.minTcb) reject("stale_tcb", `tcb ${b.tcb} < min ${trust.minTcb}`);
  if (trust.maxQuoteAge > 0 && trust.now - b.issued_at > trust.maxQuoteAge) reject("expired", "enclave quote too old");
  if (!trust.measurements.has(b.mr_image)) reject("unknown_measurement", `mr_image ${b.mr_image.slice(0, 12)}… not published`);
  return b;
}

// verifyReceipt(header, expect, trust) → {claims, body}; throws Rejection.
//   expect: {method, path, status, reqBody: Uint8Array, respBody: Uint8Array, nonce}
//   trust:  {enclaves: Map(spki → enclave entry), measurements: Set, vendorRoots: [hex],
//            minTcb, maxQuoteAge, now (unix seconds)}
export async function verifyReceipt(header, expect, trust) {
  if (!header) reject("no_receipt", "response carries no Attestd-Receipt header");
  const [p, s] = header.trim().split(".");
  let payload, sig, c;
  try {
    payload = b64urlToBytes(p);
    sig = b64urlToBytes(s);
    c = JSON.parse(new TextDecoder().decode(payload));
  } catch (e) {
    reject("bad_receipt", "undecodable receipt");
  }
  if (sig.length !== 64) reject("bad_receipt", "want 64-byte r||s");
  const entry = trust.enclaves.get(c.spki_hash);
  if (!entry) reject("unknown_enclave", `spki ${String(c.spki_hash).slice(0, 12)}… not registered`);
  const body = await checkEnclave(entry, trust);
  const der = hexToBytes(entry.pubkey);
  if ((await sha256Hex(der)) !== c.spki_hash) reject("bad_receipt", "registered key does not hash to spki_hash");
  const key = await crypto.subtle.importKey("spki", der, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  if (!(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, sig, payload))) {
    reject("bad_receipt", "signature does not verify under the enclave key");
  }
  if (Math.abs(trust.now - c.time) > 300) reject("expired", "receipt time off by more than 5m");
  if (expect.method && c.method !== expect.method) reject("receipt_mismatch", "method");
  if (expect.path && c.path !== expect.path) reject("receipt_mismatch", "path");
  if (expect.status && c.status !== expect.status) reject("receipt_mismatch", "status");
  if (c.req_hash !== (await sha256Hex(expect.reqBody))) reject("receipt_mismatch", "request body differs from what the enclave received");
  if (c.resp_hash !== (await sha256Hex(expect.respBody))) reject("receipt_mismatch", "response body differs from what the enclave sent");
  if (expect.nonce && c.nonce !== expect.nonce) reject("receipt_mismatch", "nonce not echoed: replayed or substituted response");
  return { claims: c, body };
}

// Trust state from the transparency log, cached per isolate for 30s.
let cache = { at: 0, enclaves: null, measurements: null };

export async function loadTrust(env, now = Math.floor(Date.now() / 1000)) {
  if (!cache.enclaves || now - cache.at > 30) {
    const get = async (kind) => {
      const r = await fetch(`${env.LOG_URL}/v1/entries?kind=${kind}`);
      if (!r.ok) throw new Rejection("log_unavailable", `log answered ${r.status}`);
      return (await r.json()) || [];
    };
    const [encs, meas] = await Promise.all([get("enclave"), get("measurement")]);
    cache = {
      at: now,
      enclaves: new Map(encs.map((e) => [e.data.spki_hash, e.data])),
      measurements: new Set(meas.map((m) => m.data.mr_image)),
    };
  }
  return {
    enclaves: cache.enclaves,
    measurements: cache.measurements,
    vendorRoots: String(env.VENDOR_PUB || "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean),
    minTcb: Number(env.MIN_TCB ?? 3),
    maxQuoteAge: Number(env.MAX_QUOTE_AGE_S ?? 86400),
    now,
  };
}

export function resetCache() { cache = { at: 0, enclaves: null, measurements: null }; }

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname + url.search;
    const reqBody = new Uint8Array(["GET", "HEAD"].includes(request.method) ? new ArrayBuffer(0) : await request.arrayBuffer());
    const nonce = bytesToHex(crypto.getRandomValues(new Uint8Array(16)));
    const headers = new Headers(request.headers);
    headers.set("Attestd-Nonce", nonce);
    headers.delete("Attestd-Receipt");
    const upstream = await fetch(env.ORIGIN.replace(/\/$/, "") + path, {
      method: request.method,
      headers,
      body: reqBody.length ? reqBody : undefined,
      redirect: "manual",
    });
    const respBody = new Uint8Array(await upstream.arrayBuffer());
    try {
      const trust = await loadTrust(env);
      const { body } = await verifyReceipt(upstream.headers.get("Attestd-Receipt"),
        { method: request.method, path, status: upstream.status, reqBody, respBody, nonce }, trust);
      const out = new Headers(upstream.headers);
      out.set("X-Attestation", "verified");
      out.set("X-Attested-MR-Image", body.mr_image);
      out.set("X-Attested-TCB", String(body.tcb));
      return new Response(respBody, { status: upstream.status, headers: out });
    } catch (e) {
      const reason = e instanceof Rejection ? e.reason : "verifier_error";
      return new Response(`attestation gate: ${reason}\n`, { status: 502, headers: { "X-Attestation": "rejected", "X-Attestation-Reason": reason } });
    }
  },
};
