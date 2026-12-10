package meter

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mike-boodoo/attestd/internal/egress"
	"github.com/mike-boodoo/attestd/internal/ratls"
	"github.com/mike-boodoo/attestd/internal/tlog"
)

func (r *rig) ledger(t *testing.T) *Ledger {
	t.Helper()
	l := NewLedger(r.m.key, r.m.spki)
	l.Post = func(n tlog.Inference) (int64, error) { return r.lc.Append("/v1/inference", n) }
	return l
}

func (r *rig) inference(t *testing.T) []tlog.Indexed {
	t.Helper()
	e, err := r.lc.Entries("inference")
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func (r *rig) auditTokens(entries []tlog.Indexed, sources map[string]bool) TokenAccount {
	return AuditInference(entries, map[string]tlog.Enclave{r.enc.SPKIHash: r.enc}, r.v, r.p, time.Time{}, time.Time{}, sources)[0]
}

func simCall(t *testing.T, prompt string) egress.Completion {
	t.Helper()
	c, err := egress.Call(context.Background(), egress.SimModel{}, prompt)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestLedgerSignsChainsAndBills(t *testing.T) {
	r := newRig(t)
	l := r.ledger(t)
	var want [3]uint64 // in, reasoning, out
	for _, p := range []string{"gm", "ship it today", "attest everything"} {
		c := simCall(t, p)
		n, idx, err := l.Record(p, c)
		if err != nil || idx < 0 {
			t.Fatal(err)
		}
		if n.ReasoningTokens == 0 || n.ReasoningHash == "" || n.CountSource != tlog.CountInEnclave {
			t.Fatalf("receipt %+v", n)
		}
		if strings.Contains(string(n.SigningBytes()), "consider tone") {
			t.Fatal("receipt leaks the hidden reasoning")
		}
		want[0] += n.InputTokens
		want[1] += n.ReasoningTokens
		want[2] += n.OutputTokens
		checks, err := VerifyInference(r.lc, r.v, r.p, n, []byte(p), []byte(c.Text), nil)
		if err != nil {
			t.Fatalf("verify: %v %+v", err, checks)
		}
	}
	a := r.auditTokens(r.inference(t), nil)
	if len(a.Problems) != 0 || a.Receipts != 3 {
		t.Fatalf("%+v", a)
	}
	m := "/sim-model-1"
	if a.Counters[InputTokens+m] != want[0] || a.Counters[ReasoningTokens+m] != want[1] || a.Counters[OutputTokens+m] != want[2] {
		t.Fatalf("counters %v, want %v", a.Counters, want)
	}
}

func TestVerifyInferenceRejects(t *testing.T) {
	r := newRig(t)
	l := r.ledger(t)
	c := simCall(t, "gm")
	n, _, err := l.Record("gm", c)
	if err != nil {
		t.Fatal(err)
	}
	inflated := n
	inflated.OutputTokens *= 10
	unlogged := n
	unlogged.Seq = 7
	cases := []struct {
		name           string
		n              tlog.Inference
		prompt, output string
		want           string
	}{
		{"inflated count", inflated, "", "", "signature"},
		{"other prompt", n, "gn", "", "prompt"},
		{"other output", n, "", "AGENT SAYS: GN", "output"},
		{"never logged", unlogged, "", "", "signature"}, // seq is signed too
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var p, o []byte
			if c.prompt != "" {
				p = []byte(c.prompt)
			}
			if c.output != "" {
				o = []byte(c.output)
			}
			if _, err := VerifyInference(r.lc, r.v, r.p, c.n, p, o, nil); err == nil || !strings.HasPrefix(err.Error(), c.want) {
				t.Fatalf("want %s failure, got %v", c.want, err)
			}
		})
	}
}

func TestAuditInferenceCatchesDamage(t *testing.T) {
	r := newRig(t)
	l := r.ledger(t)
	for _, p := range []string{"a", "b", "c"} {
		if _, _, err := l.Record(p, simCall(t, p)); err != nil {
			t.Fatal(err)
		}
	}
	good := r.inference(t)
	var first, second tlog.Inference
	json.Unmarshal(good[0].Data, &first)
	json.Unmarshal(good[1].Data, &second)
	inflate := append([]tlog.Indexed(nil), good...)
	var mid tlog.Inference
	json.Unmarshal(inflate[1].Data, &mid)
	mid.OutputTokens = 1_000_000
	inflate[1].Data, _ = json.Marshal(mid)
	cases := []struct {
		name    string
		entries []tlog.Indexed
		want    string
		counted uint64 // output tokens from the verified prefix only
	}{
		{"dropped receipt", []tlog.Indexed{good[0], good[2]}, "chain_gap", first.OutputTokens},
		{"duplicated receipt", []tlog.Indexed{good[0], good[1], good[1], good[2]}, "chain_fork", first.OutputTokens + second.OutputTokens},
		{"inflated tokens", inflate, "bad_signature", first.OutputTokens},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := r.auditTokens(c.entries, nil)
			if len(a.Problems) == 0 || !strings.HasPrefix(a.Problems[0], c.want) {
				t.Fatalf("want %s, got %v", c.want, a.Problems)
			}
			if got := a.Counters[OutputTokens+"/sim-model-1"]; got != c.counted {
				t.Fatalf("counted %d output tokens, want %d (verified prefix only)", got, c.counted)
			}
		})
	}
}

func TestCountSourceFilterAndRefusals(t *testing.T) {
	r := newRig(t)
	l := r.ledger(t)
	if _, _, err := l.Record("gm", simCall(t, "gm")); err != nil {
		t.Fatal(err)
	}
	relayed := egress.Completion{Text: "hi", Host: "api.example", Model: "remote-1", Usage: egress.TokenUsage{
		Input: 10, Output: 5, Source: tlog.CountUpstreamReported, UpstreamRaw: []byte(`{"input_tokens":10,"output_tokens":5}`),
	}}
	n, _, err := l.Record("hello", relayed)
	if err != nil || n.UpstreamUsageHash == "" {
		t.Fatalf("%v %+v", err, n)
	}
	if _, err := VerifyInference(r.lc, r.v, r.p, n, nil, nil, []byte(`{"input_tokens":10,"output_tokens":50}`)); err == nil {
		t.Fatal("accepted upstream usage JSON that differs from what was relayed")
	}
	a := r.auditTokens(r.inference(t), map[string]bool{tlog.CountInEnclave: true})
	if a.Skipped[tlog.CountUpstreamReported] != 1 || a.Counters[InputTokens+"/remote-1"] != 0 || a.Counters[InputTokens+"/sim-model-1"] == 0 {
		t.Fatalf("source filter: %+v", a)
	}

	// A model that reports no usage gets no receipt: "0 tokens" would be false.
	uncounted := egress.Completion{Text: "x", Usage: egress.TokenUsage{Source: "uncounted"}}
	if _, _, err := l.Record("p", uncounted); err == nil {
		t.Fatal("signed a receipt for a call nobody counted")
	}

	// The log takes receipts only from registered enclaves.
	other, _, _ := ratls.NewKeyAndHash()
	forged := NewLedger(other, r.m.spki)
	forged.Post = func(n tlog.Inference) (int64, error) { return r.lc.Append("/v1/inference", n) }
	if _, _, err := forged.Record("gm", simCall(t, "gm")); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("log accepted a forged receipt: %v", err)
	}
}

func TestLedgerQueuesWhileLogDown(t *testing.T) {
	r := newRig(t)
	l := r.ledger(t)
	real := l.Post
	down := true
	l.Post = func(n tlog.Inference) (int64, error) {
		if down {
			return 0, errors.New("log unreachable")
		}
		return real(n)
	}
	n0, _, err := l.Record("a", simCall(t, "a"))
	if err == nil || n0.Sig == nil {
		t.Fatalf("want a signed, queued receipt and an error; got %v", err)
	}
	down = false
	if _, _, err := l.Record("b", simCall(t, "b")); err != nil {
		t.Fatal(err)
	}
	if a := r.auditTokens(r.inference(t), nil); a.Receipts != 2 || len(a.Problems) != 0 {
		t.Fatalf("%+v", a)
	}
}
