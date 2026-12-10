package kbs

import (
	"context"
	"crypto/ed25519"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mike-boodoo/attestd/internal/policy"
	"github.com/mike-boodoo/attestd/internal/quote"
	"github.com/mike-boodoo/attestd/internal/ratls"
)

type fx struct {
	vendor ed25519.PrivateKey
	srv    *httptest.Server
	pin    string
	mu     sync.Mutex
	log    []Release
}

func (f *fx) releases() []Release {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Release(nil), f.log...)
}

const (
	imgA = "agent-a"
	imgB = "agent-b" // published but not allowed to read the secret
)

func setup(t *testing.T) *fx {
	t.Helper()
	vpub, vk, _ := ed25519.GenerateKey(nil)
	f := &fx{vendor: vk}
	s := &Server{
		V: quote.SimVerifier{Roots: []ed25519.PublicKey{vpub}},
		P: policy.Policy{MinTCB: 3, Allow: policy.StaticAllowlist{quote.HashHex([]byte(imgA)): true, quote.HashHex([]byte(imgB)): true}},
		Rules: map[string]Rule{
			"GITHUB_TOKEN": {Value: "ghp_secret", Allow: []string{quote.HashHex([]byte(imgA))}},
		},
		OnRelease: func(r Release) { f.mu.Lock(); f.log = append(f.log, r); f.mu.Unlock() },
	}
	cert, pin, err := BrokerIdentity([]string{"localhost"})
	if err != nil {
		t.Fatal(err)
	}
	f.pin = pin
	f.srv = httptest.NewUnstartedServer(s.Handler())
	f.srv.TLS = s.TLSConfig(cert)
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fx) workload(t *testing.T, image string, tcb uint32, debug bool) *ratls.Identity {
	t.Helper()
	id, err := ratls.Issue(func(rd string) ([]byte, error) {
		return quote.SignSim(f.vendor, quote.Body{Platform: "sim", TCB: tcb, Debug: debug,
			MRImage: quote.HashHex([]byte(image)), ReportData: rd, IssuedAt: time.Now().Unix()}).Marshal(), nil
	}, []string{"localhost"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestReleaseToAllowedMeasurement(t *testing.T) {
	f := setup(t)
	c := Client{URL: f.srv.URL, ID: f.workload(t, imgA, 5, false), PinSPKI: f.pin}
	v, err := c.Get(context.Background(), "GITHUB_TOKEN")
	if err != nil || v != "ghp_secret" {
		t.Fatalf("got %q, %v", v, err)
	}
	if r := f.releases(); len(r) != 1 || r[0].Reason != policy.OK {
		t.Fatalf("audit: %+v", r)
	}
}

func TestRefusals(t *testing.T) {
	f := setup(t)
	cases := []struct {
		name   string
		id     *ratls.Identity
		secret string
		want   policy.Reason
	}{
		{"other published image", f.workload(t, imgB, 5, false), "GITHUB_TOKEN", NotAllowed},
		{"unknown secret", f.workload(t, imgA, 5, false), "NOPE", NotAllowed},
		{"debug tee", f.workload(t, imgA, 5, true), "GITHUB_TOKEN", policy.Debug},
		{"stale tcb", f.workload(t, imgA, 1, false), "GITHUB_TOKEN", policy.StaleTCB},
		{"unpublished image", f.workload(t, "rogue", 5, false), "GITHUB_TOKEN", policy.UnknownMeasurement},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			before := len(f.releases())
			v, err := Client{URL: f.srv.URL, ID: c.id, PinSPKI: f.pin}.Get(context.Background(), c.secret)
			if err == nil || v != "" {
				t.Fatalf("released %q", v)
			}
			r := f.releases()
			if len(r) != before+1 || r[len(r)-1].Reason != c.want {
				t.Fatalf("want audit reason %s, got %+v", c.want, r[before:])
			}
		})
	}
}

func TestClientRequiresMatchingPin(t *testing.T) {
	f := setup(t)
	id := f.workload(t, imgA, 5, false)
	if _, err := (Client{URL: f.srv.URL, ID: id}).Get(context.Background(), "GITHUB_TOKEN"); err == nil {
		t.Fatal("unpinned client should refuse")
	}
	_, err := Client{URL: f.srv.URL, ID: id, PinSPKI: strings.Repeat("0", 64)}.Get(context.Background(), "GITHUB_TOKEN")
	if err == nil || !strings.Contains(err.Error(), "pin") {
		t.Fatalf("wrong pin: %v", err)
	}
	if len(f.releases()) != 0 {
		t.Fatal("broker should never have seen a request")
	}
}
