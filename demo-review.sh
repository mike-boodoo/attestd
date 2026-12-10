#!/usr/bin/env bash
# Attested code-review bot, end to end on localhost (sim TEE, sim GitHub).
#
#   ./demo-review.sh            needs Go ≥1.22
#
# Leaves everything it made in ./review-demo/ — open attestation.json there.
set -euo pipefail
cd "$(dirname "$0")"
go build -o bin/attestd ./cmd/attestd
A=$PWD/bin/attestd
W=$PWD/review-demo; rm -rf "$W"; mkdir -p "$W"; cd "$W"
trap 'kill $(jobs -p) 2>/dev/null' EXIT
export BUILDER_TOKEN=builder-secret
LOG=http://127.0.0.1:7200 APP=https://127.0.0.1:8643
REPO=acme/payments PR=42 HEAD=3f9c2a1e5b7d4c6a8e0f1b2d3c4a5e6f7a8b9c0d

step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }

step "1. Keys: a stand-in hardware root, and a transparency log"
export VENDOR_PUB=$($A vendor-keygen --out vendor.key)
$A log --addr 127.0.0.1:7200 --file tlog.jsonl --key tlog.key >log.out 2>&1 &
sleep 0.5
export LOG_PUB=$(grep -o 'log pubkey [0-9a-f]*' log.out | awk '{print $3}')
echo "vendor root $VENDOR_PUB"; echo "log key     $LOG_PUB"

step "2. The builder publishes the reviewer build's measurement"
cat > reviewer-compose.yml <<'YML'
services:
  reviewer:
    image: ghcr.io/mike-boodoo/attestd-reviewer@sha256:2222222222222222222222222222222222222222222222222222222222222222
YML
MR=$($A publish --log $LOG --image reviewer-compose.yml --name attestd-reviewer --source git:attestd@v0.2.0)
echo "mr_image $MR"

step "3. The reviewer starts inside the TEE and registers its key"
$A app --addr 127.0.0.1:8643 --log $LOG --vendor-key vendor.key --image reviewer-compose.yml \
  --platform github.jsonl >app.out 2>&1 &
sleep 0.5; cat app.out

step "4. A PR with a problem: the reviewer requests changes"
cat > bad.diff <<'DIFF'
diff --git a/client.go b/client.go
--- a/client.go
+++ b/client.go
@@ -10,3 +10,5 @@ func newClient() *http.Client {
 	tr := &http.Transport{}
+	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
+	apiKey := "sk_live_51Hc0ffee"
 	return &http.Client{Transport: tr}
 }
DIFF
$A review --app $APP --log $LOG --repo $REPO --pr $PR --head-sha $HEAD --diff bad.diff

step "5. The fixed PR: the reviewer says LGTM"
HEAD2=8e1d0c4b2a6f9e3d7c5b1a0f2e4d6c8b0a9f7e5d
cat > good.diff <<'DIFF'
diff --git a/client.go b/client.go
--- a/client.go
+++ b/client.go
@@ -10,3 +10,5 @@ func newClient() *http.Client {
 	tr := &http.Transport{}
+	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS13}
+	apiKey := os.Getenv("PAYMENTS_API_KEY")
 	return &http.Client{Transport: tr}
 }
DIFF
OUT=$($A review --app $APP --log $LOG --repo $REPO --pr $PR --head-sha $HEAD2 --diff good.diff)
echo "$OUT"
CID=$(echo "$OUT" | head -1 | sed 's/.*comment_id=\([0-9]*\).*/\1/')

step "6. Anyone verifies the LGTM comment $CID (writes attestation.json)"
$A verify-review --log $LOG --repo $REPO --pr $PR --comment $CID --head-sha $HEAD2 \
  --diff good.diff --platform github.jsonl --out attestation.json

step "7. Tampering fails: same comment, but claimed for the bad diff"
$A verify-review --log $LOG --repo $REPO --pr $PR --comment $CID --head-sha $HEAD2 \
  --diff bad.diff --platform github.jsonl || true

step "8. Someone uses the bot's token by hand to post an LGTM"
FAKE=$($A native-post --platform github.jsonl --repo $REPO --text "**attestd review: ✅ LGTM**")
echo "posted comment $FAKE"
$A verify-review --log $LOG --repo $REPO --pr $PR --comment $FAKE --head-sha $HEAD2 \
  --diff good.diff --platform github.jsonl || true
echo; echo "reconcile (GitHub's comments vs. the log):"
$A reconcile --log $LOG --platform github.jsonl --dest git:github.com/$REPO -v || echo "(bypass detected)"

step "Done. Look at review-demo/attestation.json"
