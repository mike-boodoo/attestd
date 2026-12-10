#!/usr/bin/env bash
# End-to-end demo: log → publish → attested app → gate → traffic → canaries →
# a bypass post → reconcile. Everything runs on localhost with the sim backend.
set -euo pipefail
cd "$(dirname "$0")"
go build -o bin/attestd ./cmd/attestd
A=./bin/attestd
W=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$W"' EXIT
export BUILDER_TOKEN=builder-secret

cat > "$W/docker-compose.yml" <<'EOF'
services:
  agent:
    image: ghcr.io/mike-boodoo/x-agent@sha256:1111111111111111111111111111111111111111111111111111111111111111
EOF

echo "== keys"
export VENDOR_PUB=$($A vendor-keygen --out "$W/vendor.key")
echo "vendor root  $VENDOR_PUB"

echo "== transparency log"
$A log --addr 127.0.0.1:7000 --file "$W/tlog.jsonl" --key "$W/tlog.key" >"$W/log.out" 2>&1 &
sleep 0.5
export LOG_PUB=$(grep -o 'log pubkey [0-9a-f]*' "$W/log.out" | awk '{print $3}')

echo "== builder publishes the expected measurement"
MR=$($A publish --log http://127.0.0.1:7000 --image "$W/docker-compose.yml" --name x-agent --source git:abc123)
echo "mr_image     $MR"

echo "== attested app (would run inside the CVM)"
$A app --addr 127.0.0.1:8443 --vendor-key "$W/vendor.key" --image "$W/docker-compose.yml" \
  --tcb 5 --platform "$W/platform.jsonl" >"$W/app.out" 2>&1 &
$A app --addr 127.0.0.1:8444 --vendor-key "$W/vendor.key" --image "$W/docker-compose.yml" \
  --tcb 1 --platform "$W/platform.jsonl" >"$W/app2.out" 2>&1 &   # same image, unpatched host
sleep 0.5

echo "== gate"
cat > "$W/routes.json" <<'EOF'
[{"prefix":"/bot/","upstream":"https://127.0.0.1:8443","attest":true},
 {"prefix":"/stale/","upstream":"https://127.0.0.1:8444","attest":true},
 {"prefix":"/legacy/","upstream":"http://127.0.0.1:7000","attest":false}]
EOF
$A gate --addr 127.0.0.1:8080 --routes "$W/routes.json" --events "$W/events.jsonl" --min-tcb 3 >"$W/gate.out" 2>&1 &
sleep 0.5

echo "== traffic through the gate"
curl -s -D - http://127.0.0.1:8080/bot/hello | grep -Ei '^x-attest|hello'
for p in "gm" "ship it" "attest everything"; do
  curl -s -X POST http://127.0.0.1:8080/bot/act -d "{\"prompt\":\"$p\"}"
done
curl -s -o /dev/null http://127.0.0.1:8080/legacy/v1/sth   # one unattested request
echo -n "unpatched host → "; curl -s http://127.0.0.1:8080/stale/hello

echo "== canaries"
$A canary --gate http://127.0.0.1:8080 --vendor-key "$W/vendor.key" --good-mr "$MR" --min-tcb 3

echo "== reconcile (clean)"
$A reconcile --platform "$W/platform.jsonl" --gate http://127.0.0.1:8080 -v || true

echo "== someone posts with the credential outside the enclave"
$A native-post --platform "$W/platform.jsonl" >/dev/null
$A reconcile --platform "$W/platform.jsonl" --gate http://127.0.0.1:8080 -v || echo "(exit $? — bypass detected)"

echo "== gate stats"
curl -s http://127.0.0.1:8080/_gate/api/stats | python3 -m json.tool
curl -s http://127.0.0.1:8080/_gate/ > "${DASH_OUT:-/dev/null}"
