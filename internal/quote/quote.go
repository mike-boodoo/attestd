// Package quote defines the attestation evidence format and the Verifier
// interface that every hardware backend implements.
//
// The Sim backend uses an ed25519 "vendor root" in place of Intel/AMD/NVIDIA
// certificate chains so the whole pipeline can run on a laptop. A real backend
// (TDX via go-tdx-guest, SEV-SNP via go-sev-guest, dstack's /var/run/dstack.sock)
// only has to produce the same Body after checking the vendor chain.
package quote

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

// Body is the attested claim set. Field names follow TDX loosely:
// MRImage ~ RTMR3/compose-hash, TCB ~ TEE_TCB_SVN, ReportData ~ REPORTDATA.
type Body struct {
	Platform   string `json:"platform"`    // "sim", "tdx", "sev-snp", ...
	TCB        uint32 `json:"tcb"`         // security version of firmware/microcode
	Debug      bool   `json:"debug"`       // debug TEEs are readable by the host
	MRImage    string `json:"mr_image"`    // hex sha256 of the app image/config
	ReportData string `json:"report_data"` // hex sha256 of the bound public key (SPKI DER)
	IssuedAt   int64  `json:"issued_at"`   // unix seconds
}

// Quote is Body plus the vendor signature over its canonical encoding.
type Quote struct {
	Body   Body   `json:"body"`
	Signer string `json:"signer"` // hex ed25519 pubkey of the vendor root (sim only)
	Sig    []byte `json:"sig"`
}

func (b Body) canonical() []byte {
	// encoding/json emits struct fields in declaration order: stable enough.
	out, _ := json.Marshal(b)
	return out
}

// SignSim produces a quote signed by a simulated vendor root.
func SignSim(vendor ed25519.PrivateKey, b Body) Quote {
	return Quote{
		Body:   b,
		Signer: hex.EncodeToString(vendor.Public().(ed25519.PublicKey)),
		Sig:    ed25519.Sign(vendor, b.canonical()),
	}
}

func (q Quote) Marshal() []byte { out, _ := json.Marshal(q); return out }

// Verifier checks hardware evidence and returns the claims inside it.
// It says nothing about whether those claims are acceptable: that is Policy.
type Verifier interface {
	Verify(raw []byte) (Body, error)
}

var ErrBadSignature = errors.New("bad_signature")

// SimVerifier trusts a fixed set of ed25519 vendor roots.
type SimVerifier struct{ Roots []ed25519.PublicKey }

func (v SimVerifier) Verify(raw []byte) (Body, error) {
	var q Quote
	if err := json.Unmarshal(raw, &q); err != nil {
		return Body{}, fmt.Errorf("%w: decode: %v", ErrBadSignature, err)
	}
	for _, r := range v.Roots {
		if hex.EncodeToString(r) == q.Signer && ed25519.Verify(r, q.Body.canonical(), q.Sig) {
			return q.Body, nil
		}
	}
	return Body{}, ErrBadSignature
}

// HashHex is sha256 as lowercase hex; used for ReportData and measurements.
func HashHex(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// --- vendor key files (sim only) ---

func WriteVendorKey(path string) (ed25519.PublicKey, error) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(hex.EncodeToString(priv)), 0o600); err != nil {
		return nil, err
	}
	return pub, nil
}

func ReadVendorKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k, err := hex.DecodeString(string(b))
	if err != nil || len(k) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("bad vendor key file %s", path)
	}
	return ed25519.PrivateKey(k), nil
}
