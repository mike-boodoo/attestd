# attestd

Attestation at the platform layer, plus a feedback loop that tells you whether it is working.

A domain served by `attestd app` commits to a code hash: the TLS key is generated inside the TEE, its hash is quoted, and the quote rides in the certificate (RA-TLS). Everything above it (an X bot, an agent that runs code) is an ordinary signature from that key, written to a transparency log.

## Quick start

You need Go 1.22 or newer. Everything runs on your machine with simulated hardware; nothing is sent anywhere.

```
./demo-review.sh   # the code-review bot example (start here)
./demo.sh          # the X-bot example, with the gate, canaries and reconcile (also needs curl, python3)
go test ./...      # all tests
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
| `reconcile` | Compares the destination's records with the attested actions. Each artifact ends up as **attested**, **bypass** (the credential was used outside the enclave), **orphan** (claimed but missing) or **invalid** (broken chain). |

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
- **Real egress:** `app --real` uses `ANTHROPIC_API_KEY`, `X_USER_TOKEN` (X API v2 `POST /2/tweets`) and `GITHUB_TOKEN` (`POST /repos/{o}/{r}/issues/{n}/comments`). It is untested here. Provision these secrets inside the TEE only, otherwise reconcile will (correctly) report bypasses.

## Known gaps

- There are no log consistency proofs between tree heads yet (`TODO` in reconcile).
- The log recomputes the tree on each read (O(n)). Move to Tessera/Trillian at scale.
- The private OID `1.3.6.1.4.1.59999.1.1` is a placeholder.
- `verify-review` needs the live log; the bundle it writes is a record, not yet something you can recheck offline.
- The attestation proves *which code* acted. It doesn't prove the human didn't choose the prompt. `prompt_hash` is logged so that claim can be judged.
