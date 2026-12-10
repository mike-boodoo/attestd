// Package egress holds the two outbound legs of an agent action: the model
// call and the side effect. In production both credentials (model API key,
// X OAuth token) are provisioned only inside the TEE — e.g. dstack's per-app
// KMS-derived keys — so every effect on the destination is one this code made.
package egress

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/mike-boodoo/attestd/internal/tlog"
)

type Model interface {
	Complete(ctx context.Context, prompt string) (text, host string, err error)
}

type Sink interface {
	Dest() string
	Publish(ctx context.Context, text string) (artifactID string, err error)
}

// ---- simulated ----

type SimModel struct{}

func (SimModel) Complete(_ context.Context, p string) (string, string, error) {
	return "agent says: " + strings.ToUpper(p), "sim-model.local", nil
}

// SimPlatform stands in for X: it keeps its own record of every post, which
// is what reconciliation later compares against the attested log. Anyone can
// write to it (the "native credential" path) — that is the bypass to detect.
type SimPlatform struct {
	Path     string
	DestName string // defaults to "x.com"
}

// recordMu serialises appends to sim platform files across all sim sinks.
var recordMu sync.Mutex

type PlatformRecord struct {
	ArtifactID string `json:"artifact_id"`
	Dest       string `json:"dest"`
	Text       string `json:"text"`
	Time       int64  `json:"time"`
	Client     string `json:"client"`
}

func (s *SimPlatform) Dest() string {
	if s.DestName != "" {
		return s.DestName
	}
	return "x.com"
}

func (s *SimPlatform) Publish(_ context.Context, text string) (string, error) {
	return s.Write(text, "attested-app")
}

func (s *SimPlatform) Write(text, client string) (string, error) {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	id := hex.EncodeToString(b)
	return id, appendRecord(s.Path, PlatformRecord{id, s.Dest(), text, time.Now().Unix(), client})
}

func appendRecord(path string, r PlatformRecord) error {
	rec, _ := json.Marshal(r)
	recordMu.Lock()
	defer recordMu.Unlock()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(rec, '\n'))
	return err
}

// FindRecord returns the destination's copy of an artifact (sim only).
func FindRecord(path, dest, id string) (PlatformRecord, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return PlatformRecord{}, false
	}
	for _, line := range bytes.Split(b, []byte("\n")) {
		var r PlatformRecord
		if json.Unmarshal(line, &r) == nil && r.Dest == dest && r.ArtifactID == id {
			return r, true
		}
	}
	return PlatformRecord{}, false
}

// ---- pull-request comments ----

// CommentSink posts a comment on a pull request and returns the comment id.
type CommentSink interface {
	Comment(ctx context.Context, repo string, pr int, body string) (id string, err error)
}

// GitDest is the action destination for a repository, e.g. "git:github.com/o/r".
func GitDest(repo string) string { return "git:github.com/" + repo }

// SimGitHub stands in for GitHub: comments go to the same JSONL file as
// SimPlatform, under dest "git:github.com/<repo>", so reconcile works unchanged.
type SimGitHub struct{ Path string }

func (s SimGitHub) Comment(_ context.Context, repo string, pr int, body string) (string, error) {
	return s.Write(repo, body, "attested-reviewer")
}

// Write adds a comment as any client; "human-native-client" is the bypass path.
func (s SimGitHub) Write(repo, body, client string) (string, error) {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	id := fmt.Sprint(1_000_000_000 + uint64(b[0])<<24 | uint64(b[1])<<16 | uint64(b[2])<<8 | uint64(b[3]))
	return id, appendRecord(s.Path, PlatformRecord{id, GitDest(repo), body, time.Now().Unix(), client})
}

// ---- real backends (not exercised by the demo; need credentials) ----

// AnthropicModel calls the Messages API. Key comes from ANTHROPIC_API_KEY inside the TEE.
type AnthropicModel struct {
	Key, Model string
	MaxTokens  int    // default 280 (a post); use more for reviews
	API        string // default https://api.anthropic.com
	HTTP       *http.Client
}

func (m AnthropicModel) Complete(ctx context.Context, prompt string) (string, string, error) {
	c, err := m.CompleteUsage(ctx, prompt)
	return c.Text, c.Host, err
}

// CompleteUsage relays the usage block the API returned. The model runs
// outside the TEE, so the counts are upstream_reported: the receipt proves
// this measured code passed them on unchanged (UpstreamRaw is hashed into
// it), not that they are right. Extended thinking, if enabled, is billed
// inside output_tokens; the API reports no separate reasoning count.
func (m AnthropicModel) CompleteUsage(ctx context.Context, prompt string) (Completion, error) {
	maxTok := m.MaxTokens
	if maxTok == 0 {
		maxTok = 280
	}
	api := m.API
	if api == "" {
		api = "https://api.anthropic.com"
	}
	body, _ := json.Marshal(map[string]any{
		"model": m.Model, "max_tokens": maxTok,
		"messages": []map[string]string{{"role": "user", "content": prompt}},
	})
	req, _ := http.NewRequestWithContext(ctx, "POST", api+"/v1/messages", bytes.NewReader(body))
	req.Header.Set("x-api-key", m.Key)
	req.Header.Set("anthropic-version", "2023-06-01")
	req.Header.Set("content-type", "application/json")
	resp, err := client(m.HTTP).Do(req)
	if err != nil {
		return Completion{}, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return Completion{}, fmt.Errorf("anthropic: %s: %s", resp.Status, raw)
	}
	var out struct {
		Model   string                        `json:"model"`
		Content []struct{ Type, Text string } `json:"content"`
		Usage   json.RawMessage               `json:"usage"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return Completion{}, err
	}
	var u struct {
		Input      uint64 `json:"input_tokens"`
		Output     uint64 `json:"output_tokens"`
		CacheRead  uint64 `json:"cache_read_input_tokens"`
		CacheWrite uint64 `json:"cache_creation_input_tokens"`
	}
	if len(out.Usage) == 0 || json.Unmarshal(out.Usage, &u) != nil {
		return Completion{}, fmt.Errorf("anthropic: response has no usage block")
	}
	var sb strings.Builder
	for _, c := range out.Content {
		if c.Type == "text" {
			sb.WriteString(c.Text)
		}
	}
	host := strings.TrimPrefix(strings.TrimPrefix(api, "https://"), "http://")
	model := out.Model
	if model == "" {
		model = m.Model
	}
	return Completion{Text: sb.String(), Host: host, Model: model, Usage: TokenUsage{
		Input: u.Input, CacheRead: u.CacheRead, CacheWrite: u.CacheWrite, Output: u.Output,
		Source: tlog.CountUpstreamReported, UpstreamRaw: []byte(out.Usage),
	}}, nil
}

// XSink posts via X API v2 with an OAuth 2.0 user-context token (tweet.write).
type XSink struct {
	Token string
	HTTP  *http.Client
}

func (XSink) Dest() string { return "x.com" }

func (x XSink) Publish(ctx context.Context, text string) (string, error) {
	body, _ := json.Marshal(map[string]string{"text": text})
	req, _ := http.NewRequestWithContext(ctx, "POST", "https://api.x.com/2/tweets", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+x.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client(x.HTTP).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode/100 != 2 {
		return "", fmt.Errorf("x: %s: %s", resp.Status, raw)
	}
	var out struct {
		Data struct{ ID string } `json:"data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.Data.ID == "" {
		return "", fmt.Errorf("x: unexpected response %s", raw)
	}
	return out.Data.ID, nil
}

// GitHubSink posts an issue comment on a PR via the REST API. The token
// (GITHUB_TOKEN, scoped to pull requests / issues: write) lives only in the TEE.
type GitHubSink struct {
	Token string
	API   string // default https://api.github.com
	HTTP  *http.Client
}

func (g GitHubSink) Comment(ctx context.Context, repo string, pr int, body string) (string, error) {
	api := g.API
	if api == "" {
		api = "https://api.github.com"
	}
	b, _ := json.Marshal(map[string]string{"body": body})
	url := fmt.Sprintf("%s/repos/%s/issues/%d/comments", api, repo, pr)
	req, _ := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+g.Token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	resp, err := client(g.HTTP).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode/100 != 2 {
		return "", fmt.Errorf("github: %s: %s", resp.Status, raw)
	}
	var out struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.ID == 0 {
		return "", fmt.Errorf("github: unexpected response %s", raw)
	}
	return fmt.Sprint(out.ID), nil
}

func client(c *http.Client) *http.Client {
	if c != nil {
		return c
	}
	return &http.Client{Timeout: 30 * time.Second}
}
