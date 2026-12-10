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
	Path string
	mu   sync.Mutex
}

type PlatformRecord struct {
	ArtifactID string `json:"artifact_id"`
	Dest       string `json:"dest"`
	Text       string `json:"text"`
	Time       int64  `json:"time"`
	Client     string `json:"client"`
}

func (s *SimPlatform) Dest() string { return "x.com" }

func (s *SimPlatform) Publish(_ context.Context, text string) (string, error) {
	return s.Write(text, "attested-app")
}

func (s *SimPlatform) Write(text, client string) (string, error) {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	id := hex.EncodeToString(b)
	rec, _ := json.Marshal(PlatformRecord{id, "x.com", text, time.Now().Unix(), client})
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.OpenFile(s.Path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return "", err
	}
	defer f.Close()
	_, err = f.Write(append(rec, '\n'))
	return id, err
}

// ---- real backends (not exercised by the demo; need credentials) ----

// AnthropicModel calls the Messages API. Key comes from ANTHROPIC_API_KEY inside the TEE.
type AnthropicModel struct {
	Key, Model string
	HTTP       *http.Client
}

func (m AnthropicModel) Complete(ctx context.Context, prompt string) (string, string, error) {
	body, _ := json.Marshal(map[string]any{
		"model": m.Model, "max_tokens": 280,
		"messages": []map[string]string{{"role": "user", "content": prompt}},
	})
	req, _ := http.NewRequestWithContext(ctx, "POST", "https://api.anthropic.com/v1/messages", bytes.NewReader(body))
	req.Header.Set("x-api-key", m.Key)
	req.Header.Set("anthropic-version", "2023-06-01")
	req.Header.Set("content-type", "application/json")
	resp, err := client(m.HTTP).Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return "", "", fmt.Errorf("anthropic: %s: %s", resp.Status, raw)
	}
	var out struct {
		Content []struct{ Type, Text string } `json:"content"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", "", err
	}
	var sb strings.Builder
	for _, c := range out.Content {
		if c.Type == "text" {
			sb.WriteString(c.Text)
		}
	}
	return sb.String(), "api.anthropic.com", nil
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

func client(c *http.Client) *http.Client {
	if c != nil {
		return c
	}
	return &http.Client{Timeout: 30 * time.Second}
}
