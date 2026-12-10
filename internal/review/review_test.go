package review

import (
	"context"
	"strings"
	"testing"
)

const sha = "8e1d0c4b2a6f9e3d7c5b1a0f2e4d6c8b0a9f7e5d"

const badDiff = `diff --git a/client.go b/client.go
--- a/client.go
+++ b/client.go
@@ -10,3 +10,6 @@ func newClient() *http.Client {
 	tr := &http.Transport{}
-	old := 1
+	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
+	apiKey := "sk_live_51Hc0ffee"
+	exec.Command("sh", "-c", userInput)
 	return &http.Client{Transport: tr}
`

const goodDiff = `--- a/client.go
+++ b/client.go
@@ -10,2 +10,3 @@
 	tr := &http.Transport{}
+	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS13}
 	return &http.Client{Transport: tr}
`

func TestValidate(t *testing.T) {
	ok := Request{Repo: "acme/payments", PR: 42, HeadSHA: sha, Diff: goodDiff}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*Request){
		"repo":  func(r *Request) { r.Repo = "acme" },
		"pr":    func(r *Request) { r.PR = 0 },
		"sha":   func(r *Request) { r.HeadSHA = "abc" },
		"upper": func(r *Request) { r.HeadSHA = strings.ToUpper(sha) },
		"diff":  func(r *Request) { r.Diff = "  \n" },
	} {
		r := ok
		mut(&r)
		if r.Validate() == nil {
			t.Errorf("%s: invalid request accepted", name)
		}
	}
}

func TestPromptBindsEverything(t *testing.T) {
	r := Request{Repo: "acme/payments", PR: 42, HeadSHA: sha, Diff: goodDiff}
	p := Prompt(r)
	if p != Prompt(r) {
		t.Fatal("prompt not deterministic")
	}
	if !strings.HasPrefix(p, Instructions) || !strings.Contains(p, goodDiff) {
		t.Fatal("prompt must start with the fixed instructions and contain the diff verbatim")
	}
	for _, mut := range []func(*Request){
		func(r *Request) { r.Repo = "acme/other" },
		func(r *Request) { r.PR = 43 },
		func(r *Request) { r.HeadSHA = strings.Repeat("0", 40) },
		func(r *Request) { r.Diff += " " },
	} {
		r2 := r
		mut(&r2)
		if Prompt(r2) == p {
			t.Fatalf("prompt ignores a field: %+v", r2)
		}
	}
	if r.Subject() != "pull/42@"+sha {
		t.Fatal(r.Subject())
	}
}

func TestParse(t *testing.T) {
	cases := []struct {
		in      string
		want    Verdict
		n       int
		wantErr bool
	}{
		{"LGTM", LGTM, 0, false},
		{"  LGTM \n", LGTM, 0, false},
		{"CHANGES_REQUESTED\n- a.go:1: bad\n- b.go:2: worse", ChangesRequested, 2, false},
		{"Looks good to me!", "", 0, true},        // free text never approves
		{"LGTM\n- a.go:1: but this", "", 0, true}, // contradictory
		{"CHANGES_REQUESTED", "", 0, true},        // no reason given
		{"lgtm", "", 0, true},                     // exact token only
		{"", "", 0, true},
	}
	for _, c := range cases {
		v, f, err := Parse(c.in)
		if (err != nil) != c.wantErr || v != c.want || len(f) != c.n {
			t.Errorf("Parse(%q) = %q, %d findings, err %v", c.in, v, len(f), err)
		}
	}
}

func TestSimReviewer(t *testing.T) {
	ctx := context.Background()
	text, _, err := SimReviewer{}.Complete(ctx, Prompt(Request{Repo: "a/b", PR: 1, HeadSHA: sha, Diff: badDiff}))
	if err != nil {
		t.Fatal(err)
	}
	v, f, err := Parse(text)
	if err != nil || v != ChangesRequested {
		t.Fatalf("bad diff: %q %v", text, err)
	}
	want := []string{
		"client.go:11: disables TLS certificate verification",
		"client.go:12: hard-coded credential",
		"client.go:13: runs a shell command; possible command injection",
	}
	if strings.Join(f, "|") != strings.Join(want, "|") {
		t.Fatalf("findings\n got %q\nwant %q", f, want)
	}
	text, _, _ = SimReviewer{}.Complete(ctx, Prompt(Request{Repo: "a/b", PR: 1, HeadSHA: sha, Diff: goodDiff}))
	if v, _, err := Parse(text); err != nil || v != LGTM {
		t.Fatalf("good diff: %q %v", text, err)
	}
}

func TestRenderRoundTrip(t *testing.T) {
	r := Request{Repo: "a/b", PR: 1, HeadSHA: sha, Diff: goodDiff}
	mr, spki := strings.Repeat("a", 64), strings.Repeat("b", 64)
	for _, c := range []struct {
		v Verdict
		f []string
	}{{LGTM, nil}, {ChangesRequested, []string{"x.go:1: bad"}}} {
		body := Render(r, c.v, c.f, mr, spki)
		if got, ok := VerdictOf(body); !ok || got != c.v {
			t.Fatalf("VerdictOf(Render(%s)) = %s", c.v, got)
		}
		for _, f := range c.f {
			if !strings.Contains(body, f) {
				t.Fatalf("finding %q missing from body", f)
			}
		}
	}
	if _, ok := VerdictOf("LGTM"); ok {
		t.Fatal("a bare LGTM is not a rendered review")
	}
}
