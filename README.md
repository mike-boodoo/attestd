# attestd

Attestation at the platform layer, plus a feedback loop that tells you whether it is working.

A domain served by `attestd app` commits to a code hash: the TLS key is generated inside the TEE, its hash is quoted, and the quote rides in the certificate (RA-TLS). Everything above it (an X bot, an agent that runs code) is an ordinary signature from that key, written to a transparency log.

## Quick start

You need Go 1.22 or newer. Everything runs on your machine with simulated hardware; nothing is sent anywhere.

```
./demo-review.sh   # the code-review bot example (start here)
./demo.sh          # the X-bot example, with the gate, canaries and reconcile (also needs curl, python3)
./demo-platform.sh # the platform layers: key broker, admission, edge receipts, metered billing, token receipts
go test ./...      # all tests (the edge Worker test also needs node)
```

## Example: an attested code-review bot

A bot reviews pull requests and posts **LGTM** or **changes requested**. The attestation lets anyone check that a given comment:

- was written by the published reviewer build, inside a TEE, and not typed by a person holding the bot's token;
- is about one exact diff at one exact commit;
- was produced from the published instructions plus that diff;
- has not been edited since it was signed.

### Try it

```
./demo-review.sh
```

It starts a log and the reviewer, then:

1. reviews a diff with a disabled TLS check and a hard-coded key → **changes requested**;
2. reviews the fixed diff → **LGTM**;
3. verifies the LGTM comment and writes `review-demo/attestation.json`;
4. shows that the same comment fails to verify against a different diff;
5. posts a fake "LGTM" by hand with the bot's token, and shows that it fails to verify and that `reconcile` reports it as a **bypass**.

To see a finished attestation without running anything, open [`examples/code-review-attestation.json`](examples/code-review-attestation.json). It was made from [`examples/code-review.diff`](examples/code-review.diff).

### Use it step by step

These are the same steps `demo-review.sh` runs. `log` and `app` keep running, so start them in their own terminals (or add `&`). You need two files: `reviewer-compose.yml`, any file that describes the reviewer build (its hash is the measurement), and `pr.diff`, a unified diff such as `git diff main...HEAD > pr.diff`. To use the demo's files, copy `examples/code-review.diff` to `pr.diff`.

```
go build -o bin/attestd ./cmd/attestd
export BUILDER_TOKEN=builder-secret

# 1. A stand-in hardware key (sim only) and the transparency log.
export VENDOR_PUB=$(bin/attestd vendor-keygen --out vendor.key)
bin/attestd log --addr 127.0.0.1:7000      # prints "log pubkey <hex>"
export LOG_PUB=<hex printed by the log>

# 2. Publish the reviewer build. The measurement is the hash of this file.
bin/attestd publish --image reviewer-compose.yml --name attestd-reviewer --source git:<commit>

# 3. Start the reviewer ("inside the TEE").
bin/attestd app --addr 127.0.0.1:8443 --vendor-key vendor.key --image reviewer-compose.yml --platform github.jsonl

# 4. Ask for a review. The diff is sent only after the app proves its build.
bin/attestd review --app https://127.0.0.1:8443 --repo acme/payments --pr 42 --head-sha <40-hex commit> --diff pr.diff
#    → verdict=LGTM comment_id=<id> ...

# 5. Anyone verifies that comment.
bin/attestd verify-review --repo acme/payments --pr 42 --comment <id> --head-sha <40-hex commit> \
  --diff pr.diff --platform github.jsonl --out attestation.json

# 6. Check every comment on the repo against the log.
bin/attestd reconcile --platform github.jsonl --dest git:github.com/acme/payments -v
```

`verify-review` prints one line per check and ends with `ATTESTED: …` (exit 0) or `NOT ATTESTED: …` (exit 1):

| check | passes when |
|---|---|
| `action_logged` | the log has an action signed for this comment id |
| `tree_head_signed` | the log's tree head is signed by `LOG_PUB` |
| `chain` | the action is signed by an enclave key, that key's quote is signed by the vendor and passes policy (not debug, TCB high enough), the build is published, and the inclusion proof checks |
| `commit` | the signature is for this PR number and head commit |
| `diff` | the signature is for this exact diff |
| `prompt` | the model was given the published instructions plus this diff |
| `comment` | the comment text is exactly what was signed |
| `verdict` | the comment states LGTM or changes requested |

### With real GitHub and a real model (untested)

`bin/attestd app --real` uses `ANTHROPIC_API_KEY` for the review and `GITHUB_TOKEN` to post the comment. Provision both secrets only inside the TEE. Then:

```
gh pr diff 42 --repo acme/payments > pr.diff
HEAD=$(gh api repos/acme/payments/pulls/42 --jq .head.sha)
bin/attestd review --app https://<your-app> --repo acme/payments --pr 42 --head-sha $HEAD --diff pr.diff

# To verify, fetch the comment as GitHub shows it.
gh api repos/acme/payments/issues/comments/<id> --jq .body > comment.md
bin/attestd verify-review --log https://<your-log> --repo acme/payments --pr 42 --comment <id> \
  --head-sha $HEAD --diff pr.diff --body comment.md
```

The diff hash covers exact bytes, so the verifier needs the same diff file the reviewer got. Fetching it the same way on both sides (`gh pr diff` at the same head commit) gives the same bytes.

### What it does not prove

- That the review is *right*. It proves which code wrote it and what that code saw.
- That the model behind `model_host` behaved. With `--real`, the model runs outside the TEE; only its host is recorded.
- That the comment wasn't deleted. Reconcile reports a deleted comment as an **orphan**.

## Pieces

| command | role |
|---|---|
| `log` | Append-only Merkle log (RFC 9162 hashing, signed tree heads). Stores `measurement` entries (builder-published, token-gated), `enclave` entries (quote + key), and `action` entries (signature checked against a registered enclave). |
| `publish` | A builder publishes the expected measurement from a reproducible build. The gate rejects any measurement that isn't in the log. |
| `app` | The workload that would run inside the confidential VM. It serves RA-TLS, and `POST /act` does prompt → model → destination → signed action in the log. |
| `gate` | Formal-style proxy that is fail-closed for `attest:true` routes. It records every verification and request and serves a dashboard at `/_gate/`, with JSON at `/_gate/api/stats`. |
| `canary` | Starts one server per failure mode (forged vendor, debug TEE, stale TCB, unpublished image, replayed quote, stale quote, plain TLS) plus a good one. The gate must reject each bad one for the exact reason and accept the good one. |
| `review` / `verify-review` | Ask the attested reviewer to review a PR diff, and check a review comment's attestation. `POST /review` on the app does diff → reviewer model → PR comment → signed action. |
| `kbs` | Key broker: releases a secret over mTLS only to an RA-TLS workload that passes policy and that the secret's rule allows. |
| `admit` | Kubernetes validating webhook: confidential runtime class, digest-pinned images, published initdata. |
| `curl` / `edge` | Verify a response's receipt through any edge / stand in for a TLS-terminating CDN (`--tamper` to misbehave). |
| `bill` | Rebuild usage from signed, chained statements and token receipts in the log; check an invoice against it. |
| `verify-usage` | Check one model call's token receipt against the log and, optionally, your own prompt, output and upstream usage JSON. |
| `reconcile` | Compares the destination's records with the attested actions. Each artifact ends up as **attested**, **bypass** (the credential was used outside the enclave), **orphan** (claimed but missing) or **invalid** (broken chain). |

## Platform layers: an attested Render

A platform like Render runs many tenants on shared Kubernetes nodes behind a CDN that terminates TLS. Attestation has to sit at the right layer for that to mean anything. A node quote says nothing about one tenant's container, and RA-TLS stops at the edge. These four pieces cover the layers the RA-TLS core above doesn't:

| layer | piece | what it proves | what it doesn't |
|---|---|---|---|
| pod sandbox | `kbs` key broker | secrets (model key, X token, GitHub token) reach only a workload whose quote passes policy **and** whose measurement the secret's rule names | that the workload uses them well |
| control plane | `admit` webhook + `deploy/k8s` | a pod gets scheduled only in its own confidential VM (Kata + CoCo), with digest-pinned images and initdata whose hash is published | what actually ran; the broker and receipts check that at run time, against the same hash |
| edge | receipts, `edge/worker.js`, gate `"receipt": true` | a response came unmodified from the attested enclave, for this request and this nonce, through any TLS-terminating edge | confidentiality: the edge can read traffic, it just can't change or forge it |
| billing | `--meter-every`, `bill` | every billed unit is covered by a usage statement the measured code signed, in an unbroken chain | that the meter counts the right things; it must be in the published image, or the tenant could under-count |
| tokens | token receipts, `verify-usage`, `bill --count-source` | each model call's input, reasoning and output tokens, the model, and the prompt and output hashes were signed by the measured code, in an unbroken chain | that the count is true when the model runs outside the TEE: then the receipt proves a faithful relay, not a correct count |

### Key broker

```
attestd kbs --rules secrets.json            # prints "broker pin <hex>"
attestd app ... --kbs https://broker:7443 --kbs-pin <hex> --real
```

`secrets.json` maps each secret to the measurements allowed to read it: `{"GITHUB_TOKEN": {"from_env": "GITHUB_TOKEN", "allow": ["<mr_image>"]}}`. The workload's RA-TLS certificate is its mTLS client certificate, so the handshake proves it holds the quoted key, and an unattested caller never reaches a handler. With `--kbs` set, the app has no env fallback. Every grant and refusal goes to the broker's audit log. Run the broker where the platform operator has no access (the tenant's own account), or none of this holds.

### Admission

`attestd admit` is a validating webhook (`failurePolicy: Fail`) for namespaces labelled `attestd.dev/enforce=true`. It denies `not_confidential_runtime`, `image_not_pinned`, `no_initdata` and `unknown_measurement`. The measurement is sha256 of the initdata annotation's exact bytes. CoCo binds that digest into the hardware report (HOSTDATA on SEV-SNP, MRCONFIGID on TDX), so the webhook at deploy time and the broker at run time check the same value. `deploy/k8s/` has the webhook, an agent deployment and the broker. These manifests are **untested on a cluster**.

### Edge receipts

Every app response carries `Attestd-Receipt: base64url(claims).base64url(r||s)`, signed by the key the quote binds. The claims cover method, path, status, request and response body hashes, the caller's nonce, and the time. Three verifiers ship:

- `attestd curl URL`: one request, prints `ATTESTED` or `NOT ATTESTED: <reason>`.
- the gate, with `{"prefix": "/bot/", "upstream": "https://edge…", "receipt": true}`: fails closed with 502 and records coverage, as RA-TLS routes do.
- `edge/worker.js`: a Cloudflare Worker doing the same check where Cloudflare already terminates TLS. `go test ./internal/receipt` runs it under node against live Go servers. Deploy with `wrangler deploy` (`edge/wrangler.toml`).

`attestd edge [--tamper]` stands in for the CDN in the demo. It shows that RA-TLS can't be checked through an edge, and that receipts catch one rewriting a single word.

### Metering

`app --meter-every 1m` counts requests, bytes, handler time and model calls. Each period, it signs a statement with the enclave key and appends it to the log (`usage` entries). The statements form a hash chain. The log only accepts statements signed by a registered enclave, and `bill` re-checks every signature and link:

```
attestd bill --prices prices.json --invoice invoice.json   # exit 1: OVERCHARGED
```

Counting stops at the first `chain_gap`, `chain_fork`, `chain_break` or `bad_signature`, and the break is reported. Usage the provider can't back with signed statements can't be billed.

### Token receipts

Every model call the app makes gets a signed receipt, on by default (`--token-receipts=false` turns it off):

```
Sign_enclave( H(prompt) ‖ H(output) ‖ H(reasoning) ‖ N_in ‖ N_cache ‖ N_reason ‖ N_out ‖ model ‖ count_source ‖ seq ‖ prev )
```

The app returns the receipt in the `inference` field of `/act` and `/review` responses and appends it to the log (`inference` entries). Each enclave's receipts form a hash chain like usage statements, so dropping one to hide a call, or to dodge a charge, breaks the chain. Hidden reasoning is never returned. The receipt carries only its hash and token count, so you can see how many reasoning tokens you paid for without seeing the reasoning itself.

```
curl -sk -X POST https://<app>/act -d '{"prompt":"..."}' > act.json
attestd verify-usage --receipt act.json --prompt prompt.txt --output output.txt
attestd bill --prices prices.json --count-source in_enclave --invoice invoice.json
```

`bill` keys token counters per model (`output_tokens/claude-sonnet-5-5`), so `prices.json` can price each model separately. Raising any count in a receipt breaks its signature, and `bill` stops counting at the first bad receipt, as it does for usage statements.

**How much a receipt proves depends on `count_source`:**

| `count_source` | when | what the signature proves |
|---|---|---|
| `in_enclave` | the model runs inside the measured image (`egress.Local`, the sim model) | the published code counted these tokens. The count is as good as the published counter. In production, the counter must be the serving model's own tokenizer, in the image. |
| `upstream_reported` | the model is a remote API (`--real`: the Anthropic Messages API) | the measured code passed on the provider's `usage` block unchanged. `upstream_usage_hash` pins its exact bytes. It does **not** prove the provider counted honestly. |

Use `bill --count-source in_enclave` to pay only for counts the measured code made itself. A model that reports no usage gets no receipt and the call fails: a receipt saying "0 tokens" would be a false statement. The Anthropic API includes extended-thinking tokens in `output_tokens` and reports no separate count, so relayed receipts show `reasoning_tokens: 0`.

What receipts don't settle:

- **Which weights ran.** The quote covers the image. Weights loaded at runtime are covered only if the measured loader checks them against a published hash, and `attestd` does not do that yet.
- **Why the tokens were spent.** A receipt proves how many tokens one call used, not why an agent made fourteen calls instead of one. `prompt_hash` lets you check that the prompt was the one you sent; it doesn't show a hidden system prompt you never saw.

## Feedback signals

- **Coverage:** attested requests ÷ all requests through the gate.
- **Rejections by reason:** a stable enum shared by policy, gate and canaries.
- **Canary health:** a verifier that never says no is unverified.
- **Reconcile:** `bypass > 0` means the completeness claim is false.
- **Alerts** fire on unattested routes, failing or stale canaries, bypass, and invalid chains.

## Sim vs real

Only `simTEE.Quote` and `quote.SimVerifier` are simulated. To go real, replace them:

- **Quote:** dstack's `GetQuote` on `/var/run/dstack.sock`, `go-tdx-guest`, or `go-sev-guest`.
- **Verifier:** verify Intel DCAP or AMD VCEK chains and map them to `quote.Body` (RTMR3/compose-hash → `MRImage`, TEE_TCB_SVN → `TCB`, REPORTDATA → `ReportData`).
- **Canaries on hardware:** forged, replayed, stale, unpublished and plain-TLS evidence can be made without the vendor key. Debug and stale-TCB canaries need a real debug or unpatched canary VM.
- **Pod sandbox:** run the app as a Kata + Confidential Containers pod (`deploy/k8s/agent.yaml`). Map the initdata digest from HOSTDATA/MRCONFIGID to `MRImage` in the real verifier.
- **Edge Worker:** it checks sim vendor signatures itself. With real hardware, verify the AMD/Intel chains server-side and have the Worker check a signed verdict, or run a DCAP/VCEK verifier in WASM.
- **Real egress:** `app --real` uses `ANTHROPIC_API_KEY`, `X_USER_TOKEN` (X API v2 `POST /2/tweets`) and `GITHUB_TOKEN` (`POST /repos/{o}/{r}/issues/{n}/comments`). It is untested here. Provision these secrets inside the TEE only, otherwise reconcile will (correctly) report bypasses.

## Known gaps

- There are no log consistency proofs between tree heads yet (`TODO` in reconcile).
- The log recomputes the tree on each read (O(n)). Move to Tessera/Trillian at scale.
- The private OID `1.3.6.1.4.1.59999.1.1` is a placeholder.
- `verify-review` needs the live log; the bundle it writes is a record, not yet something you can recheck offline.
- The broker's TLS key is generated on each start, so its pin changes on restart. Give it a persistent key before production use.
- The receipt middleware buffers whole responses, so it doesn't support streaming. Streaming would need per-chunk receipts or a trailer.
- Token receipts for remote models (`upstream_reported`) attest the relay, not the count. Closing that gap needs the model, or at least its tokenizer and sampler, inside the TEE, or receipts signed by the provider's own attested serving stack.
- The sim tokenizer (`egress.CountTokens`) splits on words and punctuation. It stands in for a real model tokenizer.
- Metering trusts the measured meter to count honestly. A wrong counter is a reproducible bug in published code, not a hidden markup, but it is still wrong.
- The attestation proves *which code* acted. It doesn't prove the human didn't choose the prompt. `prompt_hash` is logged so that claim can be judged.
