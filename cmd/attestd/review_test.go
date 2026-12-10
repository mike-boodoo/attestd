package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mike-boodoo/attestd/internal/egress"
	"github.com/mike-boodoo/attestd/internal/policy"
	"github.com/mike-boodoo/attestd/internal/quote"
	"github.com/mike-boodoo/attestd/internal/ratls"
	"github.com/mike-boodoo/attestd/internal/review"
	"github.com/mike-boodoo/attestd/internal/tlog"
)

const (
	testRepo = "acme/payments"
	testSHA  = "8e1d0c4b2a6f9e3d7c5b1a0f2e4d6c8b0a9f7e5d"
	goodDiff = "--- a/c.go\n+++ b/c.go\n@@ -1,1 +1,2 @@\n x := 1\n+y := 2\n"
	badDiff  = "--- a/c.go\n+++ b/c.go\n@@ -1,1 +1,2 @@\n x := 1\n+tok := \"hunter2\"\n"
)

type fixture struct {
	lc       tlog.Client
	logPub   string
	vendor   ed25519.PrivateKey
	platform string
	v        quote.Verifier
	p        policy.Policy
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	vpub, vk, _ := ed25519.GenerateKey(nil)
	lpub, lk, _ := ed25519.GenerateKey(nil)
	l, err := tlog.Open(filepath.Join(dir, "tlog.jsonl"), lk)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(l.Handler("tok"))
	t.Cleanup(srv.Close)
	lc := tlog.Client{Base: srv.URL}
	return &fixture{
		lc: lc, logPub: hex.EncodeToString(lpub), vendor: vk,
		platform: filepath.Join(dir, "github.jsonl"),
		v:        quote.SimVerifier{Roots: []ed25519.PublicKey{vpub}},
		p:        policy.Policy{MinTCB: 3, Allow: &tlog.Allowlist{C: lc}},
	}
}

func (f *fixture) publish(t *testing.T, image string) string {
	mr := quote.HashHex([]byte(image))
	if err := (tlog.Client{Base: f.lc.Base, Token: "tok"}).Post("/v1/measurement",
		tlog.Measurement{MRImage: mr, Name: "attestd-reviewer", Source: "git:test"}); err != nil {
		t.Fatal(err)
	}
	return mr
}

// startAgent boots a reviewer "inside a TEE" for image and returns its URL.
func (f *fixture) startAgent(t *testing.T, image string, reviewer egress.Model) string {
	t.Helper()
	tee := simTEE{vendor: f.vendor, mr: quote.HashHex([]byte(image)), tcb: 5}
	id, err := ratls.Issue(tee.Quote, []string{"localhost"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	spki, _ := x509.MarshalPKIXPublicKey(&id.Key.PublicKey)
	if err := f.lc.Post("/v1/enclave", tlog.Enclave{SPKIHash: id.SPKIHash, PubKey: hex.EncodeToString(spki), Quote: id.Quote}); err != nil {
		t.Fatal(err)
	}
	a := &agent{mr: tee.mr, id: id, lc: f.lc, reviewer: reviewer, comments: egress.SimGitHub{Path: f.platform}}
	srv := httptest.NewServer(a.routes())
	t.Cleanup(srv.Close)
	return srv.URL
}

type reviewResp struct {
	CommentID string         `json:"comment_id"`
	Verdict   review.Verdict `json:"verdict"`
	Body      string         `json:"body"`
}

func postReview(t *testing.T, url string, req review.Request) (int, reviewResp) {
	t.Helper()
	b, _ := json.Marshal(req)
	resp, err := http.Post(url+"/review", "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out reviewResp
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func (f *fixture) verify(req review.Request, comment, body string) (*ReviewAttestation, error) {
	return verifyReview(f.lc, f.v, f.p, verifyInput{req: req, commentID: comment, body: body, logPub: f.logPub})
}

func failed(ra *ReviewAttestation) []string {
	var out []string
	for _, c := range ra.Checks {
		if !c.OK {
			out = append(out, c.Name)
		}
	}
	return out
}

func TestReviewAttestation(t *testing.T) {
	f := newFixture(t)
	f.publish(t, "reviewer v1")
	url := f.startAgent(t, "reviewer v1", review.SimReviewer{})
	req := review.Request{Repo: testRepo, PR: 42, HeadSHA: testSHA, Diff: goodDiff}

	code, res := postReview(t, url, req)
	if code != 200 || res.Verdict != review.LGTM {
		t.Fatalf("review: %d %+v", code, res)
	}
	posted, ok := egress.FindRecord(f.platform, egress.GitDest(testRepo), res.CommentID)
	if !ok || posted.Text != res.Body {
		t.Fatal("comment not on the (sim) PR as returned")
	}

	t.Run("attested", func(t *testing.T) {
		ra, err := f.verify(req, res.CommentID, posted.Text)
		if err != nil {
			t.Fatalf("%v %v", err, failed(ra))
		}
		c := ra.Claims
		if c.Verdict != "LGTM" || c.Reviewer.Name != "attestd-reviewer" || c.Reviewer.Source != "git:test" ||
			c.TEE.TCB != 5 || c.TEE.Debug || c.DiffHash != req.DiffHash() || ra.Statement == "" {
			t.Fatalf("claims: %+v", c)
		}
		if !ra.Evidence.Proof.Verify() || ra.Evidence.Action.Subject != "pull/42@"+testSHA {
			t.Fatal("evidence incomplete")
		}
	})

	cases := []struct {
		name    string
		req     func(review.Request) review.Request
		comment string
		body    string
		logPub  string
		want    string
	}{
		{name: "other diff", req: func(r review.Request) review.Request { r.Diff = badDiff; return r }, want: "diff"},
		{name: "other commit", req: func(r review.Request) review.Request { r.HeadSHA = strings.Repeat("1", 40); return r }, want: "commit"},
		{name: "other PR", req: func(r review.Request) review.Request { r.PR = 43; return r }, want: "commit"},
		{name: "edited comment", body: strings.Replace(res.Body, "LGTM", "LGTM!", 1), want: "comment"},
		{name: "wrong log key", logPub: hex.EncodeToString(make([]byte, 32)), want: "tree_head_signed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := req
			if c.req != nil {
				r = c.req(req)
			}
			body := posted.Text
			if c.body != "" {
				body = c.body
			}
			in := verifyInput{req: r, commentID: res.CommentID, body: body, logPub: f.logPub}
			if c.logPub != "" {
				in.logPub = c.logPub
			}
			ra, err := verifyReview(f.lc, f.v, f.p, in)
			if err == nil {
				t.Fatal("verified, want failure")
			}
			if got := failed(ra); len(got) == 0 || got[0] != c.want {
				t.Fatalf("first failing check %v, want %s", got, c.want)
			}
		})
	}

	t.Run("hand-posted with the bot token", func(t *testing.T) {
		id, _ := egress.SimGitHub{Path: f.platform}.Write(testRepo, res.Body, "human-native-client")
		ra, err := f.verify(req, id, res.Body)
		if err == nil || failed(ra)[0] != "action_logged" {
			t.Fatalf("copied comment verified: %v", err)
		}
	})
}

func TestReviewUnpublishedBuild(t *testing.T) {
	f := newFixture(t)
	f.publish(t, "reviewer v1")
	// Same hardware, but a build nobody published: it can sign and log, yet
	// the verifier must reject the chain.
	url := f.startAgent(t, "reviewer v1 + backdoor", review.SimReviewer{})
	req := review.Request{Repo: testRepo, PR: 7, HeadSHA: testSHA, Diff: goodDiff}
	code, res := postReview(t, url, req)
	if code != 200 {
		t.Fatalf("review: %d", code)
	}
	ra, err := f.verify(req, res.CommentID, res.Body)
	if err == nil || failed(ra)[0] != "chain" || !strings.Contains(ra.Checks[2].Detail, string(policy.UnknownMeasurement)) {
		t.Fatalf("unpublished build verified: %v %+v", err, ra.Checks)
	}
}

type fixedModel string

func (m fixedModel) Complete(context.Context, string) (string, string, error) {
	return string(m), "fixed", nil
}

func TestReviewFailsClosed(t *testing.T) {
	f := newFixture(t)
	f.publish(t, "v1")
	url := f.startAgent(t, "v1", fixedModel("Sure, looks fine to me."))
	if code, _ := postReview(t, url, review.Request{Repo: testRepo, PR: 1, HeadSHA: testSHA, Diff: goodDiff}); code != 502 {
		t.Fatalf("unparseable model answer: got %d, want 502", code)
	}
	if code, _ := postReview(t, url, review.Request{Repo: "nope", PR: 1, HeadSHA: testSHA, Diff: goodDiff}); code != 400 {
		t.Fatalf("bad request: got %d, want 400", code)
	}
	if _, err := os.Stat(f.platform); !os.IsNotExist(err) {
		t.Fatal("something was posted to the PR")
	}
}
