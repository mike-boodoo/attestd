// End-to-end test of the Worker against live Go servers. Run by
// internal/receipt's TestWorker (go test), which starts a log, an attested
// origin, a tampering proxy and a plain origin, then passes their URLs here:
//   node worker.test.mjs '{"log":..,"origin":..,"tamper":..,"plain":..,"vendor_pub":..}'
import assert from "node:assert/strict";
import worker, { resetCache } from "./worker.js";

const cfg = JSON.parse(process.argv[2]);
const env = (over = {}) => ({ LOG_URL: cfg.log, ORIGIN: cfg.origin, VENDOR_PUB: cfg.vendor_pub, MIN_TCB: "3", ...over });
const call = (e) => worker.fetch(new Request("https://edge.example/act?x=1", { method: "POST", body: "gm" }), e);

const cases = [
  ["verified through the edge", env(), 201, "verified", null],
  ["origin response rewritten", env({ ORIGIN: cfg.tamper }), 502, "rejected", "receipt_mismatch"],
  ["origin without attestd", env({ ORIGIN: cfg.plain }), 502, "rejected", "no_receipt"],
  ["untrusted vendor root", env({ VENDOR_PUB: "00".repeat(32) }), 502, "rejected", "bad_signature"],
  ["platform below min TCB", env({ MIN_TCB: "9" }), 502, "rejected", "stale_tcb"],
];

let failed = 0;
for (const [name, e, status, att, reason] of cases) {
  resetCache();
  try {
    const r = await call(e);
    const text = await r.text();
    assert.equal(r.status, status, text);
    assert.equal(r.headers.get("X-Attestation"), att);
    if (reason) assert.equal(r.headers.get("X-Attestation-Reason"), reason);
    else {
      assert.equal(text, "enclave saw: gm");
      assert.match(r.headers.get("X-Attested-MR-Image"), /^[0-9a-f]{64}$/);
    }
    console.log(`ok   ${name}`);
  } catch (err) {
    failed++;
    console.log(`FAIL ${name}: ${err.message}`);
  }
}
process.exit(failed ? 1 : 0);
