package receipt

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

// TestWorker runs edge/worker.js under node against live Go servers, so the
// JavaScript verifier is checked against receipts the Go signer really makes.
func TestWorker(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	w := newWorld(t)
	origin := w.enclave(t, "good", false, true, echo)

	// An edge in front of the origin that rewrites the body in transit.
	u, _ := url.Parse(origin.URL)
	rp := httputil.NewSingleHostReverseProxy(u)
	rp.ModifyResponse = func(r *http.Response) error {
		b, _ := io.ReadAll(r.Body)
		b = []byte(strings.Replace(string(b), "gm", "gn", 1))
		r.Body = io.NopCloser(strings.NewReader(string(b)))
		r.ContentLength = int64(len(b))
		r.Header.Set("Content-Length", strconv.Itoa(len(b)))
		return nil
	}
	tamper := httptest.NewServer(rp)
	defer tamper.Close()
	plain := httptest.NewServer(echo)
	defer plain.Close()

	cfg, _ := json.Marshal(map[string]string{
		"log": w.lc.Base, "origin": origin.URL, "tamper": tamper.URL, "plain": plain.URL, "vendor_pub": w.vpub,
	})
	cmd := exec.Command(node, "worker.test.mjs", string(cfg))
	cmd.Dir = "../../edge"
	out, err := cmd.CombinedOutput()
	t.Logf("\n%s", out)
	if err != nil {
		t.Fatalf("worker test failed: %v", err)
	}
}
