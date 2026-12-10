package meter

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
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

type rig struct {
	lc  tlog.Client
	v   quote.Verifier
	p   policy.Policy
	m   *Meter
	enc tlog.Enclave
}

func newRig(t *testing.T) *rig {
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
	mr := quote.HashHex([]byte("agent"))
	if err := (tlog.Client{Base: srv.URL, Token: "tok"}).Post("/v1/measurement", tlog.Measurement{MRImage: mr}); err != nil {
		t.Fatal(err)
	}
	id, err := ratls.Issue(func(rd string) ([]byte, error) {
		return quote.SignSim(vk, quote.Body{Platform: "sim", TCB: 5, MRImage: mr, ReportData: rd, IssuedAt: time.Now().Unix()}).Marshal(), nil
	}, []string{"localhost"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&id.Key.PublicKey)
	enc := tlog.Enclave{SPKIHash: id.SPKIHash, PubKey: hex.EncodeToString(der), Quote: id.Quote}
	if err := lc.Post("/v1/enclave", enc); err != nil {
		t.Fatal(err)
	}
	m := New(id.Key, id.SPKIHash)
	m.Post = func(u tlog.Usage) error { return lc.Post("/v1/usage", u) }
	return &rig{lc: lc, m: m, enc: enc,
		v: quote.SimVerifier{Roots: []ed25519.PublicKey{vpub}},
		p: policy.Policy{MinTCB: 3, Allow: &tlog.Allowlist{C: lc}}}
}

func (r *rig) audit(t *testing.T, usage []tlog.Indexed) []Account {
	t.Helper()
	return Audit(usage, map[string]tlog.Enclave{r.enc.SPKIHash: r.enc}, r.v, r.p, time.Time{}, time.Time{})
}

func (r *rig) logged(t *testing.T) []tlog.Indexed {
	t.Helper()
	u, err := r.lc.Entries("usage")
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestMiddlewareCountsAndChains(t *testing.T) {
	r := newRig(t)
	h := r.m.Middleware(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		w.Write([]byte(strings.ToUpper(string(b))))
	}))
	srv := httptest.NewServer(h)
	defer srv.Close()
	for period := 0; period < 3; period++ {
		for i := 0; i < 2; i++ {
			resp, err := http.Post(srv.URL, "text/plain", strings.NewReader("hello"))
			if err != nil {
				t.Fatal(err)
			}
			io.ReadAll(resp.Body)
			resp.Body.Close()
		}
		if _, err := r.m.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.m.Flush(); err != nil { // empty period: no statement
		t.Fatal(err)
	}
	logged := r.logged(t)
	if len(logged) != 3 {
		t.Fatalf("want 3 statements, got %d", len(logged))
	}
	accts := r.audit(t, logged)
	if len(accts) != 1 || len(accts[0].Problems) != 0 || accts[0].Statements != 3 {
		t.Fatalf("audit: %+v", accts)
	}
	c := accts[0].Counters
	if c[Requests] != 6 || c[ReqBytes] != 30 || c[RespBytes] != 30 {
		t.Fatalf("counters %v", c)
	}
}

func TestLogRejectsForeignSignature(t *testing.T) {
	r := newRig(t)
	other, _, _ := ratls.NewKeyAndHash()
	forged := New(other, r.enc.SPKIHash) // claims to be the enclave, signs with another key
	forged.Add(Requests, 1_000_000)
	forged.Post = func(u tlog.Usage) error { return r.lc.Post("/v1/usage", u) }
	if _, err := forged.Flush(); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("log accepted a forged statement: %v", err)
	}
}

func TestPendingStatementsKeepOrder(t *testing.T) {
	r := newRig(t)
	real := r.m.Post
	down := true
	r.m.Post = func(u tlog.Usage) error {
		if down {
			return errors.New("log unreachable")
		}
		return real(u)
	}
	r.m.Add(Requests, 1)
	if _, err := r.m.Flush(); err == nil {
		t.Fatal("expected post failure")
	}
	r.m.Add(Requests, 2)
	down = false
	posted, err := r.m.Flush()
	if err != nil || len(posted) != 2 || posted[0].Seq != 0 || posted[1].Seq != 1 {
		t.Fatalf("posted %+v err %v", posted, err)
	}
	if a := r.audit(t, r.logged(t)); a[0].Counters[Requests] != 3 || len(a[0].Problems) != 0 {
		t.Fatalf("audit %+v", a)
	}
}

// Chain damage is checked on entries as a malicious log or store might serve them.
func TestAuditCatchesChainDamage(t *testing.T) {
	r := newRig(t)
	for i := 0; i < 3; i++ {
		r.m.Add(Requests, 10)
		if _, err := r.m.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	good := r.logged(t)
	mutate := func(i int, f func(*tlog.Usage)) []tlog.Indexed {
		out := append([]tlog.Indexed(nil), good...)
		var u tlog.Usage
		json.Unmarshal(out[i].Data, &u)
		f(&u)
		out[i].Data, _ = json.Marshal(u)
		return out
	}
	cases := []struct {
		name    string
		entries []tlog.Indexed
		want    string
		counted uint64
	}{
		{"dropped statement", []tlog.Indexed{good[0], good[2]}, "chain_gap", 10},
		{"duplicated statement", []tlog.Indexed{good[0], good[1], good[1], good[2]}, "chain_fork", 20},
		{"inflated counter", mutate(1, func(u *tlog.Usage) { u.Counters[Requests] = 10_000 }), "bad_signature", 10},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := r.audit(t, c.entries)[0]
			if len(a.Problems) == 0 || !strings.HasPrefix(a.Problems[0], c.want) {
				t.Fatalf("want %s, got %v", c.want, a.Problems)
			}
			if a.Counters[Requests] != c.counted {
				t.Fatalf("counted %d requests, want %d (only the verified prefix)", a.Counters[Requests], c.counted)
			}
		})
	}
}

func TestCompare(t *testing.T) {
	att := map[string]uint64{Requests: 1000, HandlerMS: 50_000}
	prices := Prices{Requests: 0.001, HandlerMS: 0.0001}
	if r := Compare(att, prices, Invoice{Counters: map[string]uint64{Requests: 1000, HandlerMS: 50_000}}); r.Overcharged || r.AttestedTotal != 6 {
		t.Fatalf("honest invoice flagged: %+v", r)
	}
	if r := Compare(att, prices, Invoice{Counters: map[string]uint64{Requests: 1200, HandlerMS: 50_000}}); !r.Overcharged {
		t.Fatal("inflated counter not flagged")
	}
	if r := Compare(att, prices, Invoice{Total: 9.50}); !r.Overcharged {
		t.Fatal("inflated total not flagged")
	}
	if r := Compare(att, prices, Invoice{Total: 5.99}); r.Overcharged {
		t.Fatal("under-billing is not an overcharge")
	}
}
