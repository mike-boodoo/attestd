package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/mike-boodoo/attestd/internal/egress"
	"github.com/mike-boodoo/attestd/internal/policy"
	"github.com/mike-boodoo/attestd/internal/quote"
	"github.com/mike-boodoo/attestd/internal/ratls"
	"github.com/mike-boodoo/attestd/internal/review"
	"github.com/mike-boodoo/attestd/internal/tlog"
)

// runReview asks the attested reviewer to review a diff. The connection is
// RA-TLS: the diff is only sent once the app has proved which build it runs.
func runReview(args []string) {
	fs := flag.NewFlagSet("review", flag.ExitOnError)
	app := fs.String("app", "https://127.0.0.1:8443", "attested app URL")
	repo := fs.String("repo", "", "owner/name")
	pr := fs.Int("pr", 0, "pull request number")
	head := fs.String("head-sha", "", "40-hex head commit of the PR")
	diffFile := fs.String("diff", "", "unified diff file (e.g. git diff main...HEAD > pr.diff)")
	pf := addPolicyFlags(fs)
	fs.Parse(args)
	diff, err := os.ReadFile(*diffFile)
	must(err)
	req := review.Request{Repo: *repo, PR: *pr, HeadSHA: *head, Diff: string(diff)}
	must(req.Validate())

	v, p := pf.build()
	var seen ratls.Result
	c := &http.Client{Timeout: 2 * time.Minute, Transport: &http.Transport{
		TLSClientConfig: ratls.ClientConfig(v, p, func(r ratls.Result) { seen = r }),
	}}
	b, _ := json.Marshal(req)
	resp, err := c.Post(strings.TrimRight(*app, "/")+"/review", "application/json", bytes.NewReader(b))
	if err != nil {
		log.Fatalf("refused to send the diff: app did not prove its build (%s): %v", policy.ReasonOf(seen.Err), err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		log.Fatalf("%s: %s", resp.Status, strings.TrimSpace(string(out)))
	}
	log.Printf("app attested: mr_image=%s… tcb=%d (diff sent only after this check)", seen.Body.MRImage[:12], seen.Body.TCB)
	var res struct {
		CommentID string `json:"comment_id"`
		Verdict   string `json:"verdict"`
		LogIndex  int64  `json:"log_index"`
		Body      string `json:"body"`
	}
	must(json.Unmarshal(out, &res))
	fmt.Printf("verdict=%s comment_id=%s log_index=%d\n\n%s", res.Verdict, res.CommentID, res.LogIndex, res.Body)
}

// ReviewAttestation is the self-contained proof for one review comment:
// the claims a reader cares about, the log entries that back them, and the
// result of every check. Anyone with the three public keys can recheck it.
type ReviewAttestation struct {
	Statement string `json:"statement"`
	Claims    struct {
		Repo      string `json:"repo"`
		PR        int    `json:"pr"`
		HeadSHA   string `json:"head_sha"`
		CommentID string `json:"comment_id"`
		Verdict   string `json:"verdict"`
		DiffHash  string `json:"diff_sha256"`
		Reviewer  struct {
			Name    string `json:"name"`
			Source  string `json:"source"`
			MRImage string `json:"mr_image"`
		} `json:"reviewer_build"`
		TEE struct {
			Platform string `json:"platform"`
			TCB      uint32 `json:"tcb"`
			Debug    bool   `json:"debug"`
		} `json:"tee"`
		ModelHost string `json:"model_host"`
		SignedAt  int64  `json:"signed_at"`
	} `json:"claims"`
	Evidence struct {
		ActionIndex      int64            `json:"action_index"`
		Action           tlog.Action      `json:"action"`
		Enclave          tlog.Enclave     `json:"enclave"`
		MeasurementIndex int64            `json:"measurement_index"`
		Measurement      tlog.Measurement `json:"measurement"`
		Proof            tlog.Proof       `json:"inclusion_proof"`
		STH              tlog.STH         `json:"signed_tree_head"`
	} `json:"evidence"`
	Checks []Check `json:"checks"`
}

type Check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

type verifyInput struct {
	req       review.Request
	commentID string
	body      string // the comment as the destination shows it
	logPub    string // hex; empty skips the tree-head signature check
}

func verifyReview(lc tlog.Client, v quote.Verifier, p policy.Policy, in verifyInput) (*ReviewAttestation, error) {
	ra := &ReviewAttestation{}
	ok := true
	check := func(name string, pass bool, detail string, a ...any) bool {
		ra.Checks = append(ra.Checks, Check{name, pass, fmt.Sprintf(detail, a...)})
		ok = ok && pass
		return pass
	}
	fail := func() (*ReviewAttestation, error) {
		return ra, fmt.Errorf("attestation does not hold (%s)", firstFailure(ra.Checks))
	}
	dest := egress.GitDest(in.req.Repo)

	// 1. A signed action for this exact comment exists in the log.
	acts, err := lc.Entries("action")
	if err != nil {
		return nil, err
	}
	var it tlog.Indexed
	var a tlog.Action
	found := false
	for _, e := range acts {
		var x tlog.Action
		if json.Unmarshal(e.Data, &x) == nil && x.Dest == dest && x.ArtifactID == in.commentID {
			it, a, found = e, x, true
		}
	}
	msg := "signed action for %s comment %s is in the log"
	if !found {
		msg = "no signed action for %s comment %s in the log: the attested reviewer did not post it"
	}
	if !check("action_logged", found, msg, dest, in.commentID) {
		return fail()
	}
	ra.Evidence.ActionIndex, ra.Evidence.Action = it.Index, a

	// 2. The log's tree head is signed by the log key.
	sth, err := lc.STH()
	if err != nil {
		return nil, err
	}
	ra.Evidence.STH = sth
	if in.logPub == "" {
		check("tree_head_signed", true, "skipped: no --log-pub given")
	} else {
		pk, err := hex.DecodeString(in.logPub)
		check("tree_head_signed", err == nil && tlog.VerifySTH(ed25519.PublicKey(pk), sth), "tree head size %d root %s… signed by log key", sth.Size, sth.Root[:12])
	}

	// 3. Full chain: action sig → enclave key → vendor-signed quote that
	//    passes policy → published measurement → inclusion proof.
	enclaves := map[string]tlog.Enclave{}
	ents, err := lc.Entries("enclave")
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		var en tlog.Enclave
		if json.Unmarshal(e.Data, &en) == nil {
			enclaves[en.SPKIHash] = en
		}
	}
	why := checkChain(lc, sth, it, a, enclaves, v, p)
	check("chain", why == "", "action signature, TEE quote, published build and inclusion proof %s", orFail(why))
	en := enclaves[a.SPKIHash]
	ra.Evidence.Enclave = en
	body, _ := p.Evaluate(v, en.Quote, en.SPKIHash, time.Now())
	ra.Claims.TEE.Platform, ra.Claims.TEE.TCB, ra.Claims.TEE.Debug = body.Platform, body.TCB, body.Debug
	ra.Claims.Reviewer.MRImage = body.MRImage
	if ms, err := lc.Entries("measurement"); err == nil {
		for _, e := range ms {
			var m tlog.Measurement
			if json.Unmarshal(e.Data, &m) == nil && m.MRImage == body.MRImage {
				ra.Evidence.MeasurementIndex, ra.Evidence.Measurement = e.Index, m
				ra.Claims.Reviewer.Name, ra.Claims.Reviewer.Source = m.Name, m.Source
			}
		}
	}
	if pr, err := lc.Proof(it.Index); err == nil {
		ra.Evidence.Proof = pr
	}

	// 4. The signed action is about what the reader thinks it is about.
	same := func(name string, signed, got, okMsg, badMsg string) {
		if signed == got {
			check(name, true, okMsg)
		} else {
			check(name, false, "%s: signed %s, got %s", badMsg, short(signed), short(got))
		}
	}
	same("commit", a.Subject, in.req.Subject(), "review covers "+in.req.Subject(), "review was for a different PR or commit")
	same("diff", a.InputHash, in.req.DiffHash(), "your diff is the one the reviewer judged (sha256 "+short(a.InputHash)+")", "your diff is not the one the reviewer judged")
	same("prompt", a.PromptHash, quote.HashHex([]byte(review.Prompt(in.req))), "model got the published instructions plus this diff", "model prompt does not match the published instructions plus this diff")
	same("comment", a.ResponseHash, quote.HashHex([]byte(in.body)), "comment text is byte-for-byte what the enclave signed", "comment text was changed after signing")
	verdict, vok := review.VerdictOf(in.body)
	if vok {
		check("verdict", true, "comment states %s", verdict)
	} else {
		check("verdict", false, "comment has no recognisable verdict line")
	}

	c := &ra.Claims
	c.Repo, c.PR, c.HeadSHA, c.CommentID, c.Verdict = in.req.Repo, in.req.PR, in.req.HeadSHA, in.commentID, string(verdict)
	c.DiffHash, c.ModelHost, c.SignedAt = in.req.DiffHash(), a.ModelHost, a.Time
	if !ok {
		return fail()
	}
	ra.Statement = fmt.Sprintf("Comment %s on github.com/%s/pull/%d (verdict %s) was written by reviewer build %q (%s, mr_image %s…) "+
		"running in a %s TEE (tcb %d, debug=%v), after reviewing exactly the diff with sha256 %s… at commit %s. "+
		"Nobody outside that build could have produced the signature.",
		in.commentID, c.Repo, c.PR, verdict, c.Reviewer.Name, c.Reviewer.Source, c.Reviewer.MRImage[:12],
		c.TEE.Platform, c.TEE.TCB, c.TEE.Debug, c.DiffHash[:12], c.HeadSHA[:12])
	return ra, nil
}

func short(h string) string {
	if len(h) > 12 {
		return h[:12] + "…"
	}
	return h
}

func orFail(why string) string {
	if why == "" {
		return "verify"
	}
	return "FAIL: " + why
}

func firstFailure(cs []Check) string {
	for _, c := range cs {
		if !c.OK {
			return c.Name + ": " + c.Detail
		}
	}
	return ""
}

func runVerifyReview(args []string) {
	fs := flag.NewFlagSet("verify-review", flag.ExitOnError)
	repo := fs.String("repo", "", "owner/name")
	pr := fs.Int("pr", 0, "pull request number")
	comment := fs.String("comment", "", "comment id")
	head := fs.String("head-sha", "", "40-hex head commit the review claims to cover")
	diffFile := fs.String("diff", "", "the PR's unified diff")
	bodyFile := fs.String("body", "", "the comment text as GitHub shows it (gh api repos/O/R/issues/comments/ID --jq .body)")
	platform := fs.String("platform", "", "SIM: read the comment from this destination file instead of --body")
	out := fs.String("out", "", "write the attestation bundle (JSON) here")
	logPub := fs.String("log-pub", os.Getenv("LOG_PUB"), "hex ed25519 key of the log")
	pf := addPolicyFlags(fs)
	fs.Parse(args)

	diff, err := os.ReadFile(*diffFile)
	must(err)
	in := verifyInput{req: review.Request{Repo: *repo, PR: *pr, HeadSHA: *head, Diff: string(diff)}, commentID: *comment, logPub: *logPub}
	must(in.req.Validate())
	switch {
	case *bodyFile != "":
		b, err := os.ReadFile(*bodyFile)
		must(err)
		in.body = string(b)
	case *platform != "":
		r, ok := egress.FindRecord(*platform, egress.GitDest(*repo), *comment)
		if !ok {
			log.Fatalf("comment %s not found on %s", *comment, egress.GitDest(*repo))
		}
		in.body = r.Text
	default:
		log.Fatal("need --body (or --platform in sim)")
	}

	v, p := pf.build()
	p.MaxAge = 0 // a review stays valid after the quote ages
	ra, verr := verifyReview(tlog.Client{Base: *pf.logURL}, v, p, in)
	if ra == nil {
		log.Fatal(verr)
	}
	for _, c := range ra.Checks {
		mark := "✓"
		if !c.OK {
			mark = "✗"
		}
		fmt.Printf("  %s %-16s %s\n", mark, c.Name, c.Detail)
	}
	if *out != "" {
		b, _ := json.MarshalIndent(ra, "", "  ")
		must(os.WriteFile(*out, append(b, '\n'), 0o644))
		fmt.Printf("bundle written to %s\n", *out)
	}
	if verr != nil {
		fmt.Println("\nNOT ATTESTED:", verr)
		os.Exit(1)
	}
	fmt.Println("\nATTESTED:", ra.Statement)
}
