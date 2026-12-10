package admit

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mike-boodoo/attestd/internal/policy"
	"github.com/mike-boodoo/attestd/internal/quote"
)

const initdata = "version = \"0.1.0\"\nalgorithm = \"sha256\"\n[data]\n\"policy.rego\" = \"package agent_policy\"\n"

var digest = "ghcr.io/mike-boodoo/x-agent@sha256:" + strings.Repeat("1", 64)

func cfg() Config {
	return Config{
		RuntimeClasses: []string{"kata-qemu-snp", "kata-qemu-tdx"},
		Allow:          policy.StaticAllowlist{quote.HashHex([]byte(initdata)): true},
	}
}

func pod(mut func(map[string]any)) json.RawMessage {
	p := map[string]any{
		"metadata": map[string]any{
			"name": "agent", "namespace": "agents",
			"annotations": map[string]any{DefaultInitDataAnnotation: initdata},
		},
		"spec": map[string]any{
			"runtimeClassName": "kata-qemu-snp",
			"containers":       []any{map[string]any{"name": "agent", "image": digest}},
		},
	}
	if mut != nil {
		mut(p)
	}
	b, _ := json.Marshal(p)
	return b
}

func spec(p map[string]any) map[string]any { return p["spec"].(map[string]any) }

func review(t *testing.T, h http.Handler, kind string, obj json.RawMessage) Response {
	t.Helper()
	in, _ := json.Marshal(map[string]any{
		"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview",
		"request": map[string]any{"uid": "u-1", "kind": map[string]any{"group": "", "version": "v1", "kind": kind},
			"operation": "CREATE", "namespace": "agents", "object": obj},
	})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/", bytes.NewReader(in)))
	var out Review
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Response == nil {
		t.Fatalf("bad reply %d %s", rec.Code, rec.Body)
	}
	if out.Response.UID != "u-1" {
		t.Fatalf("uid not echoed: %+v", out.Response)
	}
	return *out.Response
}

func TestAdmission(t *testing.T) {
	cases := []struct {
		name string
		obj  json.RawMessage
		want policy.Reason
	}{
		{"confidential, pinned, published", pod(nil), policy.OK},
		{"runc pod", pod(func(p map[string]any) { delete(spec(p), "runtimeClassName") }), NotConfidential},
		{"wrong runtime class", pod(func(p map[string]any) { spec(p)["runtimeClassName"] = "kata-qemu" }), NotConfidential},
		{"tag not digest", pod(func(p map[string]any) {
			spec(p)["containers"] = []any{map[string]any{"name": "agent", "image": "ghcr.io/mike-boodoo/x-agent:latest"}}
		}), ImageNotPinned},
		{"unpinned init container", pod(func(p map[string]any) {
			spec(p)["initContainers"] = []any{map[string]any{"name": "setup", "image": "busybox"}}
		}), ImageNotPinned},
		{"no initdata", pod(func(p map[string]any) {
			p["metadata"].(map[string]any)["annotations"] = map[string]any{}
		}), NoInitData},
		{"initdata edited after publish", pod(func(p map[string]any) {
			p["metadata"].(map[string]any)["annotations"] = map[string]any{DefaultInitDataAnnotation: initdata + "# debug\n"}
		}), policy.UnknownMeasurement},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var got []Decision
			cf := cfg()
			cf.OnDecision = func(d Decision) { got = append(got, d) }
			resp := review(t, cf.Handler(), "Pod", c.obj)
			if resp.Allowed != (c.want == policy.OK) {
				t.Fatalf("allowed=%v want reason %s (%+v)", resp.Allowed, c.want, resp.Status)
			}
			if len(got) != 1 || got[0].Reason != c.want {
				t.Fatalf("decision %+v, want %s", got, c.want)
			}
			if c.want != policy.OK && (resp.Status == nil || resp.Status.Reason != string(c.want)) {
				t.Fatalf("status %+v", resp.Status)
			}
		})
	}
}

func TestNonPodPassesThrough(t *testing.T) {
	resp := review(t, cfg().Handler(), "ConfigMap", json.RawMessage(`{"metadata":{"name":"x"}}`))
	if !resp.Allowed {
		t.Fatal("non-pod objects are out of scope and must be allowed")
	}
}
