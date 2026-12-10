// Package review is the attested code reviewer: the exact prompt the model
// sees, how its answer is parsed, and the comment that gets posted.
//
// Everything here is part of the measured build. That is the point: a
// verifier who has the diff can rebuild the prompt byte for byte and check it
// against the prompt_hash the enclave signed, so "the bot reviewed this diff
// under these instructions" is checkable, not a claim.
package review

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/mike-boodoo/attestd/internal/quote"
)

// Request is what the reviewer is asked to judge.
type Request struct {
	Repo    string `json:"repo"`     // "owner/name"
	PR      int    `json:"pr"`       // pull request number
	HeadSHA string `json:"head_sha"` // 40-hex commit the diff ends at
	Diff    string `json:"diff"`     // unified diff (git diff base...head)
}

var (
	repoRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	shaRe  = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

func (r Request) Validate() error {
	switch {
	case !repoRe.MatchString(r.Repo):
		return errors.New("repo must be owner/name")
	case r.PR <= 0:
		return errors.New("pr must be a positive number")
	case !shaRe.MatchString(r.HeadSHA):
		return errors.New("head_sha must be a 40-character lowercase hex commit")
	case strings.TrimSpace(r.Diff) == "":
		return errors.New("diff is empty")
	}
	return nil
}

// Subject names the reviewed object in the signed action: "pull/42@<sha>".
func (r Request) Subject() string { return fmt.Sprintf("pull/%d@%s", r.PR, r.HeadSHA) }

// DiffHash is the signed input_hash.
func (r Request) DiffHash() string { return quote.HashHex([]byte(r.Diff)) }

// Instructions are fixed in the build; changing them changes mr_image.
const Instructions = `You are an automated code reviewer. Review the unified diff below for bugs and security problems.
Reply in exactly this format:
- First line: LGTM or CHANGES_REQUESTED (nothing else on the line).
- Then zero or more findings, one per line, as: - path:line: message
Only report problems in added lines.`

// Prompt is the exact model input. Its sha256 is the signed prompt_hash.
func Prompt(r Request) string {
	return fmt.Sprintf("%s\n\nRepository: %s\nPull request: #%d\nHead commit: %s\n\n<diff>\n%s\n</diff>\n",
		Instructions, r.Repo, r.PR, r.HeadSHA, r.Diff)
}

type Verdict string

const (
	LGTM             Verdict = "LGTM"
	ChangesRequested Verdict = "CHANGES_REQUESTED"
)

// Parse reads the model's answer. Anything that is not a clear verdict is an
// error, and the app posts nothing: a reviewer must never approve by accident.
func Parse(text string) (Verdict, []string, error) {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	v := Verdict(strings.TrimSpace(lines[0]))
	if v != LGTM && v != ChangesRequested {
		return "", nil, fmt.Errorf("model answer does not start with LGTM or CHANGES_REQUESTED: %q", lines[0])
	}
	var findings []string
	for _, l := range lines[1:] {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, "- ") {
			findings = append(findings, strings.TrimPrefix(l, "- "))
		}
	}
	if v == LGTM && len(findings) > 0 {
		return "", nil, errors.New("model said LGTM but listed findings")
	}
	if v == ChangesRequested && len(findings) == 0 {
		return "", nil, errors.New("model requested changes without findings")
	}
	return v, findings, nil
}

// Render is the exact comment body posted to the PR. Its sha256 is the signed
// response_hash, so anyone can hash the comment as GitHub shows it and compare.
func Render(r Request, v Verdict, findings []string, mrImage, spki string) string {
	var b strings.Builder
	if v == LGTM {
		b.WriteString("**attestd review: ✅ LGTM**\n")
	} else {
		b.WriteString("**attestd review: ❌ changes requested**\n\n")
		for _, f := range findings {
			b.WriteString("- " + f + "\n")
		}
	}
	fmt.Fprintf(&b, "\n<sub>Attested reviewer. Reviewed commit `%s`, build `%s`, key `%s`. "+
		"Check it: `attestd verify-review --repo %s --pr %d --comment <this comment's id> --head-sha %s --diff <diff file>`</sub>\n",
		r.HeadSHA[:12], mrImage[:12], spki[:12], r.Repo, r.PR, r.HeadSHA)
	return b.String()
}

// ---- simulated reviewer ----

// SimReviewer is a deterministic stand-in for the model so the demo runs
// offline. It knows three rules and checks only added lines.
type SimReviewer struct{}

var rules = []struct {
	re  *regexp.Regexp
	msg string
}{
	{regexp.MustCompile(`InsecureSkipVerify:\s*true`), "disables TLS certificate verification"},
	{regexp.MustCompile(`(?i)(api_?key|secret|password|token)\s*:?=\s*"[^"]+"`), "hard-coded credential"},
	{regexp.MustCompile(`exec\.Command\("(ba)?sh",\s*"-c"`), "runs a shell command; possible command injection"},
}

var hunkRe = regexp.MustCompile(`^@@ -\d+(?:,\d+)? \+(\d+)`)

func (SimReviewer) Complete(_ context.Context, prompt string) (string, string, error) {
	start, end := strings.Index(prompt, "<diff>\n"), strings.LastIndex(prompt, "\n</diff>")
	if start < 0 || end < start {
		return "", "", errors.New("sim reviewer: no diff in prompt")
	}
	var findings []string
	file, line := "", 0
	for _, l := range strings.Split(prompt[start+len("<diff>\n"):end], "\n") {
		switch {
		case strings.HasPrefix(l, "+++ "):
			file = strings.TrimPrefix(strings.TrimPrefix(l, "+++ "), "b/")
		case strings.HasPrefix(l, "@@"):
			if m := hunkRe.FindStringSubmatch(l); m != nil {
				line, _ = strconv.Atoi(m[1])
			}
		case strings.HasPrefix(l, "+"):
			for _, r := range rules {
				if r.re.MatchString(l) {
					findings = append(findings, fmt.Sprintf("- %s:%d: %s", file, line, r.msg))
				}
			}
			line++
		case strings.HasPrefix(l, "-"):
		default:
			line++
		}
	}
	if len(findings) == 0 {
		return string(LGTM), "sim-reviewer.local", nil
	}
	return string(ChangesRequested) + "\n" + strings.Join(findings, "\n"), "sim-reviewer.local", nil
}

// VerdictOf reads the verdict back from a rendered comment body.
func VerdictOf(body string) (Verdict, bool) {
	first, _, _ := strings.Cut(body, "\n")
	switch {
	case strings.HasPrefix(first, "**attestd review: ✅ LGTM**"):
		return LGTM, true
	case strings.HasPrefix(first, "**attestd review: ❌ changes requested**"):
		return ChangesRequested, true
	}
	return "", false
}
