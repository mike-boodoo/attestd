package receipt

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mike-boodoo/attestd/internal/policy"
	"github.com/mike-boodoo/attestd/internal/quote"
	"github.com/mike-boodoo/attestd/internal/ratls"
	"github.com/mike-boodoo/attestd/internal/tlog"
)

type world struct {
	vendor ed25519.PrivateKey
	vpub   string
	lc     tlog.Client
	vf     Verifier
}

func newWorld(t *testing.T) *world {
	t.Helper()
	vpub, vk, _ := ed25519.GenerateKey(nil)
	_, lk, _ := ed25519.GenerateKey(nil)
	l, err := tlog.Open(filepath.Join(t.TempDir(), "tlog.jsonl"), lk)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(l.Handler("tok"))
	t.Cleanup(srv.Close)
	lc := tlog.Client{Base: srv.URL}
	if err := (tlog.Client{Base: srv.URL, Token: "tok"}).Post("/v1/measurement", tlog.Measurement{MRImage: quote.HashHex([]byte("good")), Name: "x"}); err != nil {
		t.Fatal(err)
	}
	return &world{vendor: vk, vpub: hex.EncodeToString(vpub), lc: lc, vf: Verifier{
		V:      quote.SimVerifier{Roots: []ed25519.PublicKey{vpub}},
		P:      policy.Policy{MinTCB: 3, Allow: &tlog.Allowlist{C: lc}},
		Lookup: LogLookup(lc),
	}}
}

// enclave boots a registered workload serving h behind the receipt middleware.
func (w *world) enclave(t *testing.T, image string, debug, register bool, h http.Handler) *httptest.Server {
	t.Helper()
	id, err := ratls.Issue(func(rd string) ([]byte, error) {
		return quote.SignSim(w.vendor, quote.Body{Platform: "sim", TCB: 5, Debug: debug,
			MRImage: quote.HashHex([]byte(image)), ReportData: rd, IssuedAt: time.Now().Unix()}).Marshal(), nil
	}, []string{"localhost"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if register {
		spki, _ := x509.MarshalPKIXPublicKey(&id.Key.PublicKey)
		if err := w.lc.Post("/v1/enclave", tlog.Enclave{SPKIHash: id.SPKIHash, PubKey: hex.EncodeToString(spki), Quote: id.Quote}); err != nil {
			t.Fatal(err)
		}
	}
	srv := httptest.NewServer(Middleware(id.Key, id.SPKIHash, h))
	t.Cleanup(srv.Close)
	return srv
}

var echo = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusCreated)
	w.Write([]byte("enclave saw: " + string(b)))
})

// call does one request through an optional tampering "edge" and verifies.
func (w *world) call(t *testing.T, base string, nonce string, tamper func(*http.Response, []byte) []byte) error {
	t.Helper()
	req, _ := http.NewRequest("POST", base+"/act?x=1", strings.NewReader("gm"))
	if nonce != "" {
		req.Header.Set(NonceHeader, nonce)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if tamper != nil {
		body = tamper(resp, body)
	}
	_, _, err = w.vf.Verify(resp.Header.Get(Header), Expect{
		Method: "POST", Path: "/act?x=1", Status: resp.StatusCode,
		ReqBody: []byte("gm"), RespBody: body, Nonce: nonce,
	})
	return err
}

func TestReceipts(t *testing.T) {
	w := newWorld(t)
	good := w.enclave(t, "good", false, true, echo)
	cases := []struct {
		name   string
		srv    *httptest.Server
		nonce  string
		tamper func(*http.Response, []byte) []byte
		want   policy.Reason
	}{
		{"untouched", good, NewNonce(), nil, policy.OK},
		{"edge rewrites body", good, NewNonce(), func(_ *http.Response, b []byte) []byte {
			return []byte(strings.Replace(string(b), "enclave", "edge", 1))
		}, Mismatch},
		{"edge strips receipt", good, "", func(r *http.Response, b []byte) []byte { r.Header.Del(Header); return b }, NoReceipt},
		{"unregistered enclave", w.enclave(t, "good", false, false, echo), "", nil, UnknownEnclave},
		{"debug enclave", w.enclave(t, "good", true, true, echo), "", nil, policy.Debug},
		{"unpublished image", w.enclave(t, "rogue", false, true, echo), "", nil, policy.UnknownMeasurement},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := w.call(t, c.srv.URL, c.nonce, c.tamper)
			if got := policy.ReasonOf(err); got != c.want {
				t.Fatalf("want %s, got %s (%v)", c.want, got, err)
			}
		})
	}
}

func TestStaleReceipt(t *testing.T) {
	w := newWorld(t)
	srv := w.enclave(t, "good", false, true, echo)
	w.vf.Now = func() time.Time { return time.Now().Add(time.Hour) }
	if got := policy.ReasonOf(w.call(t, srv.URL, "", nil)); got != policy.Expired {
		t.Fatalf("want expired, got %s", got)
	}
}

// A response recorded earlier (for another nonce) and replayed by the edge.
func TestReplayedResponse(t *testing.T) {
	w := newWorld(t)
	srv := w.enclave(t, "good", false, true, echo)
	req, _ := http.NewRequest("POST", srv.URL+"/act?x=1", strings.NewReader("gm"))
	req.Header.Set(NonceHeader, "old")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	_, _, err = w.vf.Verify(resp.Header.Get(Header), Expect{Method: "POST", Path: "/act?x=1", Status: resp.StatusCode,
		ReqBody: []byte("gm"), RespBody: body, Nonce: "fresh"})
	if got := policy.ReasonOf(err); got != Mismatch {
		t.Fatalf("want %s, got %s (%v)", Mismatch, got, err)
	}
}
