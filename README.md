# attestd

Attestation at the platform layer, plus a feedback loop that tells you whether it is working.

A domain served by `attestd app` commits to a code hash: the TLS key is generated inside the TEE, its hash is quoted, and the quote rides in the certificate (RA-TLS). Everything above it (an X bot, an agent that runs code) is an ordinary signature from that key, written to a transparency log.

## Pieces

| command | role |
|---|---|
| `log` | Append-only Merkle log (RFC 9162 hashing, signed tree heads). Stores `measurement` entries (builder-published, token-gated), `enclave` entries (quote + key), and `action` entries (signature checked against a registered enclave). |
| `publish` | A builder publishes the expected measurement from a reproducible build. The gate rejects any measurement that isn't in the log. |
| `app` | The workload that would run inside the confidential VM. It serves RA-TLS, and `POST /act` does prompt → model → destination → signed action in the log. |
| `gate` | Formal-style proxy that is fail-closed for `attest:true` routes. It records every verification and request and serves a dashboard at `/_gate/`, with JSON at `/_gate/api/stats`. |
| `canary` | Starts one server per failure mode (forged vendor, debug TEE, stale TCB, unpublished image, replayed quote, stale quote, plain TLS) plus a good one. The gate must reject each bad one for the exact reason and accept the good one. |
| `reconcile` | Compares the destination's records with the attested actions. Each artifact ends up as **attested**, **bypass** (the credential was used outside the enclave), **orphan** (claimed but missing) or **invalid** (broken chain). |

## Feedback signals

- **Coverage:** attested requests ÷ all requests through the gate.
- **Rejections by reason:** a stable enum shared by policy, gate and canaries.
- **Canary health:** a verifier that never says no is unverified.
- **Reconcile:** `bypass > 0` means the completeness claim is false.
- **Alerts** fire on unattested routes, failing or stale canaries, bypass, and invalid chains.

## Run

```
./demo.sh        # needs Go ≥1.22, curl, python3
go test ./...
```

## Sim vs real

Only `simTEE.Quote` and `quote.SimVerifier` are simulated. To go real, replace them:

- **Quote:** dstack's `GetQuote` on `/var/run/dstack.sock`, `go-tdx-guest`, or `go-sev-guest`.
- **Verifier:** verify Intel DCAP or AMD VCEK chains and map them to `quote.Body` (RTMR3/compose-hash → `MRImage`, TEE_TCB_SVN → `TCB`, REPORTDATA → `ReportData`).
- **Canaries on hardware:** forged, replayed, stale, unpublished and plain-TLS evidence can be made without the vendor key. Debug and stale-TCB canaries need a real debug or unpatched canary VM.
- **Real egress:** `app --real` uses `ANTHROPIC_API_KEY` and `X_USER_TOKEN` (X API v2 `POST /2/tweets`). It is untested here. Provision both secrets inside the TEE only, otherwise reconcile will (correctly) report bypasses.

## Known gaps

- There are no log consistency proofs between tree heads yet (`TODO` in reconcile).
- The log recomputes the tree on each read (O(n)). Move to Tessera/Trillian at scale.
- The private OID `1.3.6.1.4.1.59999.1.1` is a placeholder.
- The attestation proves *which code* acted. It doesn't prove the human didn't choose the prompt. `prompt_hash` is logged so that claim can be judged.
