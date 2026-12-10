package tlog

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mike-boodoo/attestd/internal/quote"
)

// Handler serves the log over HTTP.
//
//	POST /v1/measurement   (Bearer builderToken)  Measurement
//	POST /v1/enclave                               Enclave   — ReportData must match PubKey
//	POST /v1/action                                Action    — Sig must verify under a registered enclave
//	POST /v1/usage                                 Usage     — Sig must verify under a registered enclave
//	POST /v1/inference                             Inference — Sig must verify under a registered enclave
//	GET  /v1/entries?kind=
//	GET  /v1/sth
//	GET  /v1/proof?index=
func (l *Log) Handler(builderToken string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/measurement", func(w http.ResponseWriter, r *http.Request) {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if builderToken == "" || subtle.ConstantTimeCompare([]byte(got), []byte(builderToken)) != 1 {
			http.Error(w, "builder token required", http.StatusUnauthorized)
			return
		}
		var m Measurement
		if err := json.NewDecoder(r.Body).Decode(&m); err != nil || len(m.MRImage) != 64 {
			http.Error(w, "bad measurement", http.StatusBadRequest)
			return
		}
		l.appendAndReply(w, "measurement", m)
	})
	mux.HandleFunc("POST /v1/enclave", func(w http.ResponseWriter, r *http.Request) {
		var e Enclave
		if err := json.NewDecoder(r.Body).Decode(&e); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		der, err := hex.DecodeString(e.PubKey)
		if err != nil || quote.HashHex(der) != e.SPKIHash {
			http.Error(w, "pubkey does not hash to spki_hash", http.StatusBadRequest)
			return
		}
		var q quote.Quote
		if json.Unmarshal(e.Quote, &q) != nil || q.Body.ReportData != e.SPKIHash {
			http.Error(w, "quote does not bind spki_hash", http.StatusBadRequest)
			return
		}
		l.appendAndReply(w, "enclave", e)
	})
	mux.HandleFunc("POST /v1/action", func(w http.ResponseWriter, r *http.Request) {
		var a Action
		if err := json.NewDecoder(r.Body).Decode(&a); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		enc, ok := l.FindEnclave(a.SPKIHash)
		if !ok {
			http.Error(w, "unknown enclave", http.StatusForbidden)
			return
		}
		if err := VerifyActionSig(enc, a); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		l.appendAndReply(w, "action", a)
	})
	mux.HandleFunc("POST /v1/usage", func(w http.ResponseWriter, r *http.Request) {
		var u Usage
		if err := json.NewDecoder(r.Body).Decode(&u); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		enc, ok := l.FindEnclave(u.SPKIHash)
		if !ok {
			http.Error(w, "unknown enclave", http.StatusForbidden)
			return
		}
		if err := VerifyEnclaveSig(enc, u.SigningBytes(), u.Sig); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		l.appendAndReply(w, "usage", u)
	})
	mux.HandleFunc("POST /v1/inference", func(w http.ResponseWriter, r *http.Request) {
		var n Inference
		if err := json.NewDecoder(r.Body).Decode(&n); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if n.CountSource != CountInEnclave && n.CountSource != CountUpstreamReported {
			http.Error(w, "unknown count_source", http.StatusBadRequest)
			return
		}
		enc, ok := l.FindEnclave(n.SPKIHash)
		if !ok {
			http.Error(w, "unknown enclave", http.StatusForbidden)
			return
		}
		if err := VerifyEnclaveSig(enc, n.SigningBytes(), n.Sig); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		l.appendAndReply(w, "inference", n)
	})
	mux.HandleFunc("GET /v1/entries", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, l.List(r.URL.Query().Get("kind")))
	})
	mux.HandleFunc("GET /v1/sth", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, l.STH()) })
	mux.HandleFunc("GET /v1/proof", func(w http.ResponseWriter, r *http.Request) {
		i, _ := strconv.ParseInt(r.URL.Query().Get("index"), 10, 64)
		p, err := l.Prove(i)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		writeJSON(w, p)
	})
	return mux
}

func (l *Log) appendAndReply(w http.ResponseWriter, kind string, v any) {
	i, err := l.Append(kind, v)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"index": i, "sth": l.STH()})
}

func (l *Log) FindEnclave(spki string) (Enclave, bool) {
	for _, it := range l.List("enclave") {
		var e Enclave
		if json.Unmarshal(it.Data, &e) == nil && e.SPKIHash == spki {
			return e, true
		}
	}
	return Enclave{}, false
}

func VerifyActionSig(e Enclave, a Action) error {
	if err := VerifyEnclaveSig(e, a.SigningBytes(), a.Sig); err != nil {
		return fmt.Errorf("action signature invalid")
	}
	return nil
}

// VerifyEnclaveSig checks an ECDSA ASN.1 signature over sha256(msg) under the
// enclave's registered key.
func VerifyEnclaveSig(e Enclave, msg, sig []byte) error {
	der, err := hex.DecodeString(e.PubKey)
	if err != nil {
		return err
	}
	pk, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return err
	}
	ec, ok := pk.(*ecdsa.PublicKey)
	if !ok {
		return fmt.Errorf("enclave key is not ECDSA")
	}
	d := sha256.Sum256(msg)
	if !ecdsa.VerifyASN1(ec, d[:], sig) {
		return fmt.Errorf("signature invalid")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// ---- client ----

type Client struct {
	Base  string
	Token string
	HTTP  *http.Client
}

func (c Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 10 * time.Second}
}

func (c Client) Post(path string, v any) error {
	_, err := c.Append(path, v)
	return err
}

// Append posts an entry and returns its index in the log.
func (c Client) Append(path string, v any) (int64, error) {
	b, _ := json.Marshal(v)
	req, _ := http.NewRequest("POST", c.Base+path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.http().Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	msg, _ := io.ReadAll(resp.Body)
	if resp.StatusCode/100 != 2 {
		return 0, fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}
	var out struct {
		Index int64 `json:"index"`
	}
	_ = json.Unmarshal(msg, &out)
	return out.Index, nil
}

func (c Client) Entries(kind string) ([]Indexed, error) {
	resp, err := c.http().Get(c.Base + "/v1/entries?kind=" + kind)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out []Indexed
	return out, json.NewDecoder(resp.Body).Decode(&out)
}

// Enclave finds a registered enclave by SPKI hash.
func (c Client) Enclave(spki string) (Enclave, error) {
	ents, err := c.Entries("enclave")
	if err != nil {
		return Enclave{}, err
	}
	for _, it := range ents {
		var e Enclave
		if json.Unmarshal(it.Data, &e) == nil && e.SPKIHash == spki {
			return e, nil
		}
	}
	return Enclave{}, fmt.Errorf("no enclave with spki %.12s… in log", spki)
}

func (c Client) Proof(i int64) (Proof, error) {
	resp, err := c.http().Get(fmt.Sprintf("%s/v1/proof?index=%d", c.Base, i))
	if err != nil {
		return Proof{}, err
	}
	defer resp.Body.Close()
	var p Proof
	return p, json.NewDecoder(resp.Body).Decode(&p)
}

// Allowlist caches published measurements and implements policy.Allowlist.
type Allowlist struct {
	C   Client
	TTL time.Duration

	mu   sync.Mutex
	set  map[string]bool
	when time.Time
}

func (a *Allowlist) Allowed(mr string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.set == nil || time.Since(a.when) > a.TTL {
		if ents, err := a.C.Entries("measurement"); err == nil {
			s := map[string]bool{}
			for _, e := range ents {
				var m Measurement
				if json.Unmarshal(e.Data, &m) == nil {
					s[m.MRImage] = true
				}
			}
			a.set, a.when = s, time.Now()
		}
	}
	return a.set[mr]
}

func (c Client) STH() (STH, error) {
	resp, err := c.http().Get(c.Base + "/v1/sth")
	if err != nil {
		return STH{}, err
	}
	defer resp.Body.Close()
	var s STH
	return s, json.NewDecoder(resp.Body).Decode(&s)
}
