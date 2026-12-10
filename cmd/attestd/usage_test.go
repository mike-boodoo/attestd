package main

import (
	"bytes"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mike-boodoo/attestd/internal/egress"
	"github.com/mike-boodoo/attestd/internal/meter"
	"github.com/mike-boodoo/attestd/internal/quote"
	"github.com/mike-boodoo/attestd/internal/ratls"
	"github.com/mike-boodoo/attestd/internal/review"
	"github.com/mike-boodoo/attestd/internal/tlog"
)

// The app signs a token receipt for each model call; the caller checks it
// with nothing but the response, its own prompt and the log.
func TestActReturnsVerifiableTokenReceipt(t *testing.T) {
	f := newFixture(t)
	f.publish(t, "agent v1")
	tee := simTEE{vendor: f.vendor, mr: quote.HashHex([]byte("agent v1")), tcb: 5}
	id, err := ratls.Issue(tee.Quote, []string{"localhost"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	spki, _ := x509.MarshalPKIXPublicKey(&id.Key.PublicKey)
	if err := f.lc.Post("/v1/enclave", tlog.Enclave{SPKIHash: id.SPKIHash, PubKey: hex.EncodeToString(spki), Quote: id.Quote}); err != nil {
		t.Fatal(err)
	}
	a := &agent{mr: tee.mr, id: id, lc: f.lc, model: egress.SimModel{}, sink: &egress.SimPlatform{Path: f.platform},
		reviewer: egress.Local{M: review.SimReviewer{}, Name: "sim-reviewer-1"}, comments: egress.SimGitHub{Path: f.platform}}
	a.ledger = meter.NewLedger(id.Key, id.SPKIHash)
	a.ledger.Post = func(n tlog.Inference) (int64, error) { return f.lc.Append("/v1/inference", n) }
	srv := httptest.NewServer(a.routes())
	defer srv.Close()

	resp, err := http.Post(srv.URL+"/act", "application/json", bytes.NewReader([]byte(`{"prompt":"ship it"}`)))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("%d %s", resp.StatusCode, raw)
	}
	var out struct {
		Text      string `json:"text"`
		Inference struct {
			Logged bool `json:"logged"`
		} `json:"inference"`
	}
	json.Unmarshal(raw, &out)
	n, err := parseReceipt(raw)
	if err != nil || !out.Inference.Logged {
		t.Fatalf("%v logged=%v", err, out.Inference.Logged)
	}
	if n.Model != "sim-model-1" || n.ReasoningTokens == 0 || n.CountSource != tlog.CountInEnclave {
		t.Fatalf("%+v", n)
	}
	if _, err := meter.VerifyInference(f.lc, f.v, f.p, n, []byte("ship it"), []byte(out.Text), nil); err != nil {
		t.Fatal(err)
	}

	// A review goes through the in-enclave counter too.
	b, _ := json.Marshal(review.Request{Repo: testRepo, PR: 1, HeadSHA: testSHA, Diff: goodDiff})
	resp, err = http.Post(srv.URL+"/review", "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	r2, err := parseReceipt(raw)
	if err != nil || r2.Seq != 1 || r2.Prev != n.Hash() || r2.Model != "sim-reviewer-1" {
		t.Fatalf("second receipt does not chain: %v %+v", err, r2)
	}
}
