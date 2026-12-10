#!/usr/bin/env bash
# The platform layers end to end, on localhost with the sim backend:
#   1. key broker   — secrets only to attested workloads with an allowed measurement
#   2. admission    — only confidential, digest-pinned pods with published initdata
#   3. receipts     — attestation that survives a TLS-terminating edge (and catches a tampering one)
#   4. metering     — signed usage statements, and an invoice checked against them
#   5. token receipts — a signed receipt per model call (tokens in/reasoning/out, model), checked by the caller
# Needs go, curl and python3.
set -euo pipefail
cd "$(dirname "$0")"
go build -o bin/attestd ./cmd/attestd
A=./bin/attestd
W=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$W"' EXIT
export BUILDER_TOKEN=builder-secret
step() { printf '\n== %s\n' "$*"; }
wait_for() { for _ in $(seq 50); do grep -q "$2" "$1" 2>/dev/null && return; sleep 0.1; done; cat "$1"; exit 1; }

printf 'services:\n  agent:\n    image: ghcr.io/mike-boodoo/x-agent@sha256:%064d\n' 1 > "$W/agent.yml"
printf 'services:\n  other:\n    image: ghcr.io/mike-boodoo/other@sha256:%064d\n' 2 > "$W/other.yml"

step "log, vendor root, published builds"
export VENDOR_PUB=$($A vendor-keygen --out "$W/vendor.key")
$A log --addr 127.0.0.1:7000 --file "$W/tlog.jsonl" --key "$W/tlog.key" >"$W/log.out" 2>&1 &
wait_for "$W/log.out" "listening"
MR=$($A publish --image "$W/agent.yml" --name x-agent --source git:abc123)
OTHER=$($A publish --image "$W/other.yml" --name other --source git:def456)
echo "x-agent mr=$MR"
echo "other   mr=$OTHER (published, but not allowed the secret)"

step "1. key broker"
cat > "$W/secrets.json" <<EOF
{"DEMO_TOKEN": {"value": "s3cret-only-for-x-agent", "allow": ["$MR"]}}
EOF
$A kbs --addr 127.0.0.1:7443 --rules "$W/secrets.json" --events "$W/kbs.jsonl" >"$W/kbs.out" 2>&1 &
wait_for "$W/kbs.out" "broker pin"
PIN=$(grep -o 'broker pin [0-9a-f]*' "$W/kbs.out" | awk '{print $3}')
echo "broker pin $PIN"

$A app --addr 127.0.0.1:8443 --vendor-key "$W/vendor.key" --image "$W/agent.yml" --platform "$W/platform.jsonl" \
  --kbs https://127.0.0.1:7443 --kbs-pin "$PIN" --kbs-fetch DEMO_TOKEN --meter-every 1h >"$W/app.out" 2>&1 &
wait_for "$W/app.out" "RA-TLS listening"
grep -o 'fetched .*' "$W/app.out"

echo "other image asks for the same secret:"
$A app --addr 127.0.0.1:8445 --vendor-key "$W/vendor.key" --image "$W/other.yml" --platform "$W/platform.jsonl" \
  --kbs https://127.0.0.1:7443 --kbs-pin "$PIN" --kbs-fetch DEMO_TOKEN >"$W/other.out" 2>&1 || true
grep -o 'secret DEMO_TOKEN.*' "$W/other.out"
echo "debug TEE of the right image asks:"
$A app --addr 127.0.0.1:8446 --vendor-key "$W/vendor.key" --image "$W/agent.yml" --debug --platform "$W/platform.jsonl" \
  --kbs https://127.0.0.1:7443 --kbs-pin "$PIN" --kbs-fetch DEMO_TOKEN >"$W/debug.out" 2>&1 || true
grep -o 'secret DEMO_TOKEN.*' "$W/debug.out"
echo "  (the workload only learns the handshake failed; the reason is in the broker's audit)"
echo "broker audit:"; grep -oE '(ok|not_allowed|debug_tee) secret=[^ ]+( at handshake\))?' "$W/kbs.out" | sed 's/^/  /'

step "2. admission webhook"
cat > "$W/initdata.toml" <<'EOF'
version = "0.1.0"
algorithm = "sha256"
[data]
"policy.rego" = "package agent_policy"
EOF
INIT=$($A publish --image "$W/initdata.toml" --name x-agent-initdata --source git:abc123)
$A admit --http --addr 127.0.0.1:8442 --events "$W/admit.jsonl" >"$W/admit.out" 2>&1 &
wait_for "$W/admit.out" "admission webhook"
review() { # $1 runtimeClass  $2 image  $3 initdata file
  python3 - "$@" <<'PY'
import json, sys
rc, img, init = sys.argv[1], sys.argv[2], open(sys.argv[3]).read()
pod = {"metadata": {"name": "x-agent", "namespace": "agents",
                    "annotations": {"io.katacontainers.config.hypervisor.cc_init_data": init}},
       "spec": {"containers": [{"name": "agent", "image": img}]}}
if rc: pod["spec"]["runtimeClassName"] = rc
print(json.dumps({"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview",
  "request": {"uid": "1", "kind": {"kind": "Pod"}, "operation": "CREATE", "namespace": "agents", "object": pod}}))
PY
}
PINNED="ghcr.io/mike-boodoo/x-agent@sha256:$(printf '%064d' 1)"
cp "$W/initdata.toml" "$W/edited.toml"; echo 'debug = true' >> "$W/edited.toml"
for c in "kata-qemu-snp|$PINNED|$W/initdata.toml|confidential, pinned, published" \
         "|$PINNED|$W/initdata.toml|plain runc pod" \
         "kata-qemu-snp|ghcr.io/mike-boodoo/x-agent:latest|$W/initdata.toml|image by tag" \
         "kata-qemu-snp|$PINNED|$W/edited.toml|initdata edited after publish"; do
  IFS='|' read -r rc img init label <<<"$c"
  printf '%-32s → ' "$label"
  review "$rc" "$img" "$init" | curl -s -X POST --data-binary @- http://127.0.0.1:8442/validate \
    | python3 -c 'import json,sys; r=json.load(sys.stdin)["response"]; print("ALLOWED" if r["allowed"] else "DENIED  " + r["status"]["reason"])'
done

step "3. receipts through a TLS-terminating edge"
$A edge --addr 127.0.0.1:8081 --upstream https://127.0.0.1:8443 >"$W/edge.out" 2>&1 &
$A edge --addr 127.0.0.1:8082 --upstream https://127.0.0.1:8443 --tamper >"$W/edge2.out" 2>&1 &
wait_for "$W/edge.out" "edge"; wait_for "$W/edge2.out" "edge"
echo "honest edge:"
$A curl -d '{"prompt":"gm"}' http://127.0.0.1:8081/act
$A curl http://127.0.0.1:8081/hello
echo "tampering edge (rewrites one word):"
$A curl http://127.0.0.1:8082/hello 2>/dev/null || echo "(exit $?)"
echo "gate in receipt mode, upstream behind the honest edge:"
cat > "$W/routes.json" <<'EOF'
[{"prefix":"/bot/","upstream":"http://127.0.0.1:8081","receipt":true},
 {"prefix":"/bad/","upstream":"http://127.0.0.1:8082","receipt":true}]
EOF
$A gate --addr 127.0.0.1:8080 --routes "$W/routes.json" --events "$W/events.jsonl" >"$W/gate.out" 2>&1 &
wait_for "$W/gate.out" "gate listening"
curl -s -D - -o /dev/null http://127.0.0.1:8080/bot/hello | grep -i '^x-attest' | tr -d '\r'
echo -n "via tampering edge → "; curl -s http://127.0.0.1:8080/bad/hello
for p in "ship it" "attest everything"; do
  curl -s -o /dev/null -X POST http://127.0.0.1:8080/bot/act -d "{\"prompt\":\"$p\"}"
done

step "4. metering and the bill"
curl -sk -X POST https://127.0.0.1:8443/meter/flush; echo
cat > "$W/prices.json" <<'EOF'
{"requests": 0.01, "handler_ms": 0.001, "model_calls": 0.05, "resp_bytes": 0.00001,
 "input_tokens/sim-model-1": 0.001, "reasoning_tokens/sim-model-1": 0.004, "output_tokens/sim-model-1": 0.004}
EOF
$A bill --prices "$W/prices.json"
$A bill --prices "$W/prices.json" --json | python3 -c '
import json, sys
c = json.load(sys.stdin)["report"]["lines"]
att = {l["counter"]: l["attested"] for l in c}
json.dump({"counters": att}, open(sys.argv[1], "w"))
att["requests"] = att["requests"] * 3
json.dump({"counters": att}, open(sys.argv[2], "w"))' "$W/honest.json" "$W/inflated.json"
echo "-- honest invoice"
$A bill --prices "$W/prices.json" --invoice "$W/honest.json" | tail -1
echo "-- invoice with 3x the requests"
$A bill --prices "$W/prices.json" --invoice "$W/inflated.json" | tail -2 || echo "(exit $?)"

step "5. per-call token receipts"
curl -sk -X POST https://127.0.0.1:8443/act -d '{"prompt":"summarise the incident"}' > "$W/act.json"
python3 - "$W/act.json" "$W/prompt.txt" "$W/output.txt" <<'PY2'
import json, sys
r = json.load(open(sys.argv[1]))
n = r["inference"]["receipt"]
print(f'receipt seq={n["seq"]} model={n["model"]} in={n["input_tokens"]} reasoning={n["reasoning_tokens"]} out={n["output_tokens"]} source={n["count_source"]}')
print(f'  reasoning text: not in the response; reasoning_hash={n["reasoning_hash"][:16]}…')
open(sys.argv[2], "w").write("summarise the incident")
open(sys.argv[3], "w").write(r["text"])
PY2
echo "-- caller checks the receipt against its own prompt and output"
$A verify-usage --receipt "$W/act.json" --prompt "$W/prompt.txt" --output "$W/output.txt"
echo "-- the same receipt with reasoning_tokens raised 10x"
python3 -c '
import json, sys
r = json.load(open(sys.argv[1])); n = r["inference"]["receipt"]; n["reasoning_tokens"] *= 10
json.dump(r, open(sys.argv[2], "w"))' "$W/act.json" "$W/padded.json"
$A verify-usage --receipt "$W/padded.json" | tail -1 || echo "(exit $?)"
echo "-- --count-source sets which counts a bill accepts. Accepting only relayed counts (the sim has none):"
$A bill --prices "$W/prices.json" --count-source upstream_reported | grep -E 'not billed|tokens' | head -4
