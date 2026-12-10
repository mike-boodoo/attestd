package egress

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mike-boodoo/attestd/internal/tlog"
)

func TestAnthropicRelaysUsageExactly(t *testing.T) {
	usage := `{"input_tokens":120,"cache_creation_input_tokens":0,"cache_read_input_tokens":40,"output_tokens":75}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/messages" || r.Header.Get("x-api-key") != "k" {
			http.Error(w, "bad request", 400)
			return
		}
		w.Write([]byte(`{"model":"claude-sonnet-5-5","content":[{"type":"text","text":"LGTM"}],"usage":` + usage + `}`))
	}))
	defer srv.Close()
	c, err := Call(context.Background(), AnthropicModel{Key: "k", Model: "claude-sonnet-5-5", API: srv.URL}, "review this")
	if err != nil {
		t.Fatal(err)
	}
	u := c.Usage
	if c.Text != "LGTM" || c.Model != "claude-sonnet-5-5" || u.Input != 120 || u.CacheRead != 40 || u.Output != 75 || u.Reasoning != 0 {
		t.Fatalf("%+v", c)
	}
	if u.Source != tlog.CountUpstreamReported || string(u.UpstreamRaw) != usage {
		t.Fatalf("source %q raw %s", u.Source, u.UpstreamRaw)
	}
}

func TestAnthropicWithoutUsageIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"content":[{"type":"text","text":"hi"}]}`))
	}))
	defer srv.Close()
	if _, err := (AnthropicModel{API: srv.URL}).CompleteUsage(context.Background(), "p"); err == nil {
		t.Fatal("a response with no usage must not become a zero-token receipt")
	}
}

type plain struct{}

func (plain) Complete(context.Context, string) (string, string, error) { return "a, b.", "h", nil }

func TestLocalCountsAndPlainIsUncounted(t *testing.T) {
	c, _ := Call(context.Background(), Local{M: plain{}, Name: "m"}, "one two")
	if c.Usage.Source != tlog.CountInEnclave || c.Usage.Input != 2 || c.Usage.Output != 4 || c.Model != "m" {
		t.Fatalf("%+v", c)
	}
	if c, _ := Call(context.Background(), plain{}, "x"); c.Usage.Source != "uncounted" {
		t.Fatalf("a remote model without usage was labelled %q", c.Usage.Source)
	}
}
