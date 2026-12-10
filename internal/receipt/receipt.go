// Package receipt makes attestation survive a TLS-terminating edge.
//
// RA-TLS binds the quote to the TLS key, so it only works when the client's
// TLS session ends inside the enclave. Put Cloudflare (or any CDN, load
// balancer or ingress) in front and the client sees the edge's certificate:
// the attestation is gone. Receipts move the proof up a layer. The enclave
// signs every response with the same key its quote binds, and the signature
// travels in a header the edge passes through untouched:
//
//	Attestd-Receipt: base64url(claims JSON) "." base64url(P-256 r||s)
//
// The claims bind method, path, status, sha256 of request and response body,
// the caller's nonce, and the time. A verifier anywhere — the gate, a
// Cloudflare Worker (edge/worker.js), a browser — looks the key up in the
// transparency log, checks the enclave's quote against policy, and checks the
// signature over the exact claim bytes (no re-serialisation, so JavaScript
// verifiers agree with Go byte for byte).
//
// What it gives up versus RA-TLS: confidentiality. The edge can read the
// traffic; it just can't change it or forge it without the verifier noticing.
package receipt

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/mike-boodoo/attestd/internal/policy"
	"github.com/mike-boodoo/attestd/internal/quote"
	"github.com/mike-boodoo/attestd/internal/tlog"
)

const (
	Header      = "Attestd-Receipt"
	NonceHeader = "Attestd-Nonce"
	MaxBody     = 32 << 20
)

// Rejection reasons, alongside the policy reasons for the enclave's quote.
const (
	NoReceipt      policy.Reason = "no_receipt"
	BadReceipt     policy.Reason = "bad_receipt"
	Mismatch       policy.Reason = "receipt_mismatch"
	UnknownEnclave policy.Reason = "unknown_enclave"
)

type Claims struct {
	V        int    `json:"v"`
	SPKIHash string `json:"spki_hash"`
	Method   string `json:"method"`
	Path     string `json:"path"` // request URI as the enclave saw it
	Status   int    `json:"status"`
	ReqHash  string `json:"req_hash"`
	RespHash string `json:"resp_hash"`
	Nonce    string `json:"nonce,omitempty"`
	Time     int64  `json:"time"`
}

var b64 = base64.RawURLEncoding

// Sign returns the header value for claims, signed with key (P-256).
func Sign(key *ecdsa.PrivateKey, c Claims) (string, error) {
	payload, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	d := sha256.Sum256(payload)
	r, s, err := ecdsa.Sign(rand.Reader, key, d[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64) // IEEE P1363 r||s, what WebCrypto verifies
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return b64.EncodeToString(payload) + "." + b64.EncodeToString(sig), nil
}

// Parse splits a header value. It does not check the signature.
func Parse(h string) (Claims, []byte, []byte, error) {
	p, s, ok := strings.Cut(strings.TrimSpace(h), ".")
	if !ok {
		return Claims{}, nil, nil, errors.New("want <payload>.<sig>")
	}
	payload, err := b64.DecodeString(p)
	if err != nil {
		return Claims{}, nil, nil, fmt.Errorf("payload: %w", err)
	}
	sig, err := b64.DecodeString(s)
	if err != nil || len(sig) != 64 {
		return Claims{}, nil, nil, errors.New("sig: want 64-byte r||s")
	}
	var c Claims
	if err := json.Unmarshal(payload, &c); err != nil {
		return Claims{}, nil, nil, fmt.Errorf("claims: %w", err)
	}
	return c, payload, sig, nil
}

// Middleware signs every response next produces. It buffers the body (up to
// MaxBody), so it is not for streaming responses.
func Middleware(key *ecdsa.PrivateKey, spkiHash string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqBody, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
		if err != nil || len(reqBody) > MaxBody {
			http.Error(w, "request body too large or unreadable", http.StatusRequestEntityTooLarge)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(reqBody))
		bw := &bufWriter{h: w.Header(), status: http.StatusOK}
		next.ServeHTTP(bw, r)
		c := Claims{
			V: 1, SPKIHash: spkiHash, Method: r.Method, Path: r.URL.RequestURI(), Status: bw.status,
			ReqHash: quote.HashHex(reqBody), RespHash: quote.HashHex(bw.buf.Bytes()),
			Nonce: r.Header.Get(NonceHeader), Time: time.Now().Unix(),
		}
		if h, err := Sign(key, c); err == nil {
			w.Header().Set(Header, h)
		}
		w.WriteHeader(bw.status)
		_, _ = w.Write(bw.buf.Bytes())
	})
}

type bufWriter struct {
	h      http.Header
	buf    bytes.Buffer
	status int
	wrote  bool
}

func (b *bufWriter) Header() http.Header { return b.h }
func (b *bufWriter) WriteHeader(s int) {
	if !b.wrote {
		b.status, b.wrote = s, true
	}
}
func (b *bufWriter) Write(p []byte) (int, error) { b.wrote = true; return b.buf.Write(p) }

// Expect is what the verifier saw on its side of the edge.
type Expect struct {
	Method, Path string
	Status       int
	ReqBody      []byte
	RespBody     []byte
	Nonce        string // required if the verifier sent one
}

// Lookup finds a registered enclave by SPKI hash.
type Lookup func(spki string) (tlog.Enclave, error)

// LogLookup caches enclaves found in the transparency log. Misses are not
// cached, so a freshly registered enclave is found on the next request.
func LogLookup(c tlog.Client) Lookup {
	var mu sync.Mutex
	cache := map[string]tlog.Enclave{}
	return func(spki string) (tlog.Enclave, error) {
		mu.Lock()
		e, ok := cache[spki]
		mu.Unlock()
		if ok {
			return e, nil
		}
		e, err := c.Enclave(spki)
		if err == nil {
			mu.Lock()
			cache[spki] = e
			mu.Unlock()
		}
		return e, err
	}
}

type Verifier struct {
	V       quote.Verifier
	P       policy.Policy
	Lookup  Lookup
	MaxSkew time.Duration // receipt time vs now; default 5m
	Now     func() time.Time
}

func rej(r policy.Reason, f string, a ...any) error {
	return &policy.Rejection{Reason: r, Detail: fmt.Sprintf(f, a...)}
}

// Verify checks a header value against what the caller observed. It returns
// the enclave's attested claims on success; errors are *policy.Rejection.
func (vf Verifier) Verify(header string, e Expect) (Claims, quote.Body, error) {
	if strings.TrimSpace(header) == "" {
		return Claims{}, quote.Body{}, rej(NoReceipt, "response carries no %s header", Header)
	}
	c, payload, sig, err := Parse(header)
	if err != nil {
		return c, quote.Body{}, rej(BadReceipt, "%v", err)
	}
	enc, err := vf.Lookup(c.SPKIHash)
	if err != nil {
		return c, quote.Body{}, rej(UnknownEnclave, "spki %.12s… not registered: %v", c.SPKIHash, err)
	}
	now := time.Now
	if vf.Now != nil {
		now = vf.Now
	}
	// The enclave's own evidence must still pass policy (vendor, debug, TCB,
	// age, published measurement) — the same checks RA-TLS would have run.
	body, err := vf.P.Evaluate(vf.V, enc.Quote, enc.SPKIHash, now())
	if err != nil {
		return c, body, err
	}
	der, err := hex.DecodeString(enc.PubKey)
	if err != nil || quote.HashHex(der) != c.SPKIHash {
		return c, body, rej(BadReceipt, "registered key does not hash to spki_hash")
	}
	pk, err := x509.ParsePKIXPublicKey(der)
	ec, ok := pk.(*ecdsa.PublicKey)
	if err != nil || !ok {
		return c, body, rej(BadReceipt, "registered key is not ECDSA")
	}
	d := sha256.Sum256(payload)
	if !ecdsa.Verify(ec, d[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return c, body, rej(BadReceipt, "signature does not verify under the enclave key")
	}
	skew := vf.MaxSkew
	if skew == 0 {
		skew = 5 * time.Minute
	}
	if dt := now().Sub(time.Unix(c.Time, 0)); dt > skew || dt < -skew {
		return c, body, rej(policy.Expired, "receipt time off by %s", dt.Round(time.Second))
	}
	switch {
	case e.Method != "" && c.Method != e.Method:
		return c, body, rej(Mismatch, "method %s, receipt says %s", e.Method, c.Method)
	case e.Path != "" && c.Path != e.Path:
		return c, body, rej(Mismatch, "path %s, receipt says %s", e.Path, c.Path)
	case e.Status != 0 && c.Status != e.Status:
		return c, body, rej(Mismatch, "status %d, receipt says %d", e.Status, c.Status)
	case c.ReqHash != quote.HashHex(e.ReqBody):
		return c, body, rej(Mismatch, "request body differs from what the enclave received")
	case c.RespHash != quote.HashHex(e.RespBody):
		return c, body, rej(Mismatch, "response body differs from what the enclave sent")
	case e.Nonce != "" && c.Nonce != e.Nonce:
		return c, body, rej(Mismatch, "nonce not echoed: replayed or substituted response")
	}
	return c, body, nil
}

// NewNonce returns 16 random bytes as hex.
func NewNonce() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
