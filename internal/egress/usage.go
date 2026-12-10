package egress

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"

	"github.com/mike-boodoo/attestd/internal/tlog"
)

// Completion is one model call with what the counter could see of it.
type Completion struct {
	Text      string // visible output
	Reasoning string // hidden reasoning, if the counter saw it; never returned to callers
	Host      string
	Model     string
	Usage     TokenUsage
}

// TokenUsage is a call's token counts and where they came from.
type TokenUsage struct {
	Input, CacheRead, CacheWrite, Reasoning, Output uint64
	Source                                          string // tlog.CountInEnclave or tlog.CountUpstreamReported
	UpstreamRaw                                     []byte // usage JSON exactly as upstream sent it (upstream_reported only)
}

// UsageModel is a Model that reports token usage for each call.
type UsageModel interface {
	CompleteUsage(ctx context.Context, prompt string) (Completion, error)
}

// Call runs prompt through m. A model that can't report usage is an error,
// not a zero: a receipt saying "0 tokens" would be a false statement. Wrap a
// model that runs inside the measured boundary in Local to count it here.
func Call(ctx context.Context, m Model, prompt string) (Completion, error) {
	if um, ok := m.(UsageModel); ok {
		return um.CompleteUsage(ctx, prompt)
	}
	text, host, err := m.Complete(ctx, prompt)
	if err != nil {
		return Completion{}, err
	}
	return Completion{Text: text, Host: host, Model: "unknown", Usage: TokenUsage{Source: "uncounted"}}, nil
}

// Local wraps a model that runs inside the measured image. The measured code
// counts input and output with CountTokens, so the receipt's source is
// in_enclave. Do not wrap a remote model in Local: that would claim a count
// this code never observed.
type Local struct {
	M    Model
	Name string // model id for receipts
}

func (l Local) Complete(ctx context.Context, p string) (string, string, error) {
	return l.M.Complete(ctx, p)
}

func (l Local) CompleteUsage(ctx context.Context, p string) (Completion, error) {
	if um, ok := l.M.(UsageModel); ok {
		c, err := um.CompleteUsage(ctx, p)
		if err == nil && c.Model == "" {
			c.Model = l.Name
		}
		return c, err
	}
	text, host, err := l.M.Complete(ctx, p)
	if err != nil {
		return Completion{}, err
	}
	return Completion{Text: text, Host: host, Model: l.Name, Usage: TokenUsage{
		Input: CountTokens(p), Output: CountTokens(text), Source: tlog.CountInEnclave,
	}}, nil
}

var tokRe = regexp.MustCompile(`[\p{L}\p{N}_]+|[^\s\p{L}\p{N}_]`)

// CountTokens is the sim tokenizer: one token per word or punctuation mark.
// A real in-enclave counter must be the serving model's own tokenizer, in
// the published image, so anyone can rerun it on the same text.
func CountTokens(s string) uint64 { return uint64(len(tokRe.FindAllStringIndex(s, -1))) }

func sha(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// CompleteUsage makes SimModel a model that "runs in the enclave" and thinks
// before it answers. The reasoning is hidden: receipts carry only its hash
// and its token count, the N_reason a caller can't see but still pays for.
func (SimModel) CompleteUsage(ctx context.Context, p string) (Completion, error) {
	text, host, _ := SimModel{}.Complete(ctx, p)
	reasoning := "the user wrote " + p + ". " + strings.Repeat("consider tone, length and audience. ", 1+len(p)%4) + "answer in capitals."
	return Completion{Text: text, Reasoning: reasoning, Host: host, Model: "sim-model-1", Usage: TokenUsage{
		Input: CountTokens(p), Reasoning: CountTokens(reasoning), Output: CountTokens(text), Source: tlog.CountInEnclave,
	}}, nil
}
