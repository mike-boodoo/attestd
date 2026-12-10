// Package kbs is a key broker: it releases a secret only to a workload whose
// attestation passes policy AND whose measurement the secret's rule allows.
//
// This is the pod-sandbox layer from the platform design. On a shared
// Kubernetes node, node-level attestation says nothing about one tenant's
// container. With Kata + Confidential Containers each pod is its own
// confidential VM, and the broker hands credentials (model API key, X token,
// GitHub token) to that VM only. Nobody else — not the platform operator, not
// a person holding a kubeconfig — ever sees them, which is what makes
// reconcile's "bypass" result meaningful.
//
// Transport: mutual TLS. The workload presents its RA-TLS certificate as the
// client certificate, so the handshake both proves it holds the key bound in
// the quote and gives freshness (the key signs this handshake now). The
// broker's own certificate is pinned by the client.
//
// In CoCo terms this plays the role of Trustee/KBS; the protocol is simpler
// (no RCAR challenge) because the RA-TLS handshake already supplies the nonce.
package kbs

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/mike-boodoo/attestd/internal/policy"
	"github.com/mike-boodoo/attestd/internal/quote"
	"github.com/mike-boodoo/attestd/internal/ratls"
)

// NotAllowed is the reason for a release refused by the secret's rule even
// though the workload's attestation itself passed.
const NotAllowed policy.Reason = "not_allowed"

// Rule says where a secret's value comes from and which measurements get it.
type Rule struct {
	FromEnv string   `json:"from_env,omitempty"` // read from the broker's environment
	Value   string   `json:"value,omitempty"`    // literal (demo only)
	Allow   []string `json:"allow"`              // mr_image values that may receive it
}

// LoadRules reads {"NAME": Rule, ...} from a JSON file.
func LoadRules(path string) (map[string]Rule, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rules map[string]Rule
	if err := json.Unmarshal(b, &rules); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return rules, nil
}

// Release is recorded for every request, granted or not.
type Release struct {
	Name    string
	MRImage string
	SPKI    string
	Reason  policy.Reason // policy.OK when granted
	Detail  string
}

type Server struct {
	V         quote.Verifier
	P         policy.Policy
	Rules     map[string]Rule
	OnRelease func(Release) // optional audit hook
}

// TLSConfig requires a client certificate and runs full attestation policy on
// it during the handshake: an unattested workload never reaches a handler.
func (s *Server) TLSConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAnyClientCert,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return &policy.Rejection{Reason: policy.NoEvidence, Detail: "no client certificate"}
			}
			r := ratls.VerifyCert(cs.PeerCertificates[0], s.V, s.P)
			if r.Err != nil {
				s.record(Release{SPKI: r.SPKIHash, MRImage: r.Body.MRImage, Reason: policy.ReasonOf(r.Err), Detail: r.Err.Error()})
			}
			return r.Err
		},
	}
}

// Handler serves GET /v1/secret/{name}. It must sit behind TLSConfig.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/secret/{name}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, string(policy.NoEvidence), http.StatusUnauthorized)
			return
		}
		leaf := r.TLS.PeerCertificates[0]
		// The handshake already ran policy; this only recovers the claims.
		body, err := s.V.Verify(ratls.ExtractQuote(leaf))
		rel := Release{Name: name, MRImage: body.MRImage, SPKI: ratls.SPKIHash(leaf)}
		if err != nil {
			rel.Reason, rel.Detail = policy.BadSignature, err.Error()
			s.record(rel)
			http.Error(w, string(rel.Reason), http.StatusForbidden)
			return
		}
		rule, ok := s.Rules[name]
		if !ok || !slices.Contains(rule.Allow, body.MRImage) {
			rel.Reason, rel.Detail = NotAllowed, fmt.Sprintf("secret %q not released to mr_image %.12s…", name, body.MRImage)
			s.record(rel)
			http.Error(w, string(NotAllowed), http.StatusForbidden)
			return
		}
		val := rule.Value
		if rule.FromEnv != "" {
			val = os.Getenv(rule.FromEnv)
		}
		if val == "" {
			rel.Reason, rel.Detail = "empty_secret", "rule has no value"
			s.record(rel)
			http.Error(w, "secret has no value on the broker", http.StatusNotFound)
			return
		}
		rel.Reason = policy.OK
		s.record(rel)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(map[string]string{"name": name, "value": val})
	})
	return mux
}

func (s *Server) record(r Release) {
	if s.OnRelease != nil {
		s.OnRelease(r)
	}
}

// Client fetches secrets from inside the attested workload.
type Client struct {
	URL     string          // https://broker:port
	ID      *ratls.Identity // the workload's RA-TLS identity, used as client cert
	PinSPKI string          // hex sha256 of the broker's SPKI; required
	Timeout time.Duration   // default 10s
	HTTP    *http.Client    // optional override (tests)
}

func (c Client) httpClient() (*http.Client, error) {
	if c.HTTP != nil {
		return c.HTTP, nil
	}
	if c.PinSPKI == "" {
		return nil, errors.New("kbs: broker pin required (refusing to send attestation to an unpinned broker)")
	}
	to := c.Timeout
	if to == 0 {
		to = 10 * time.Second
	}
	pin := strings.ToLower(c.PinSPKI)
	cfg := &tls.Config{
		Certificates:       []tls.Certificate{c.ID.Cert},
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, //nolint:gosec // trust is the pin, checked below
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("kbs: broker sent no certificate")
			}
			if got := ratls.SPKIHash(cs.PeerCertificates[0]); got != pin {
				return fmt.Errorf("kbs: broker key %.12s… does not match pin %.12s…", got, pin)
			}
			return nil
		},
	}
	return &http.Client{Timeout: to, Transport: &http.Transport{TLSClientConfig: cfg}}, nil
}

// Get fetches one secret.
func (c Client) Get(ctx context.Context, name string) (string, error) {
	hc, err := c.httpClient()
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, "GET", strings.TrimSuffix(c.URL, "/")+"/v1/secret/"+name, nil)
	if err != nil {
		return "", err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("kbs: %s: %s", name, strings.TrimSpace(string(b)))
	}
	var out struct{ Value string }
	if err := json.Unmarshal(b, &out); err != nil {
		return "", err
	}
	return out.Value, nil
}

// BrokerIdentity makes the broker's own (unattested) TLS identity and returns
// the pin workloads must be configured with.
func BrokerIdentity(hosts []string) (tls.Certificate, string, error) {
	id, err := ratls.IssueWithQuote(nil, hosts)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	leaf, err := x509.ParseCertificate(id.Cert.Certificate[0])
	if err != nil {
		return tls.Certificate{}, "", err
	}
	return id.Cert, ratls.SPKIHash(leaf), nil
}
