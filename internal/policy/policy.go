// Package policy decides whether verified claims are acceptable.
// Every rejection carries a stable Reason so the gate can count them,
// which is what makes the feedback loop (dashboard, canaries) possible.
package policy

import (
	"fmt"
	"time"

	"github.com/mike-boodoo/attestd/internal/quote"
)

type Reason string

const (
	OK                 Reason = "ok"
	BadSignature       Reason = "bad_signature"
	Debug              Reason = "debug_tee"
	StaleTCB           Reason = "stale_tcb"
	UnknownMeasurement Reason = "unknown_measurement"
	KeyMismatch        Reason = "key_mismatch"
	Expired            Reason = "expired"
	NoEvidence         Reason = "no_evidence"
	Unattested         Reason = "unattested_route"
)

// AllReject lists every rejection reason; canaries must cover each one.
var AllReject = []Reason{BadSignature, Debug, StaleTCB, UnknownMeasurement, KeyMismatch, Expired, NoEvidence}

type Rejection struct {
	Reason Reason
	Detail string
}

func (r *Rejection) Error() string { return fmt.Sprintf("%s: %s", r.Reason, r.Detail) }

func reject(r Reason, f string, a ...any) error { return &Rejection{r, fmt.Sprintf(f, a...)} }

// ReasonOf maps any error to a Reason (OK for nil).
func ReasonOf(err error) Reason {
	if err == nil {
		return OK
	}
	if r, ok := err.(*Rejection); ok {
		return r.Reason
	}
	return BadSignature
}

// Allowlist answers "was this measurement published?" — backed by the transparency log.
type Allowlist interface {
	Allowed(mrImage string) bool
}

type StaticAllowlist map[string]bool

func (s StaticAllowlist) Allowed(m string) bool { return s[m] }

type Policy struct {
	MinTCB     uint32
	AllowDebug bool
	MaxAge     time.Duration // 0 = no limit
	Allow      Allowlist
}

// Evaluate runs hardware verification, then the policy checks, in a fixed order.
// spkiHash is the hash of the key actually presented on the wire.
func (p Policy) Evaluate(v quote.Verifier, raw []byte, spkiHash string, now time.Time) (quote.Body, error) {
	if len(raw) == 0 {
		return quote.Body{}, reject(NoEvidence, "peer presented no quote")
	}
	b, err := v.Verify(raw)
	if err != nil {
		return b, reject(BadSignature, "%v", err)
	}
	if b.ReportData != spkiHash {
		return b, reject(KeyMismatch, "quote binds %s…, wire key is %s…", short(b.ReportData), short(spkiHash))
	}
	if b.Debug && !p.AllowDebug {
		return b, reject(Debug, "debug TEE: host can read memory")
	}
	if b.TCB < p.MinTCB {
		return b, reject(StaleTCB, "tcb %d < min %d", b.TCB, p.MinTCB)
	}
	if p.MaxAge > 0 && now.Sub(time.Unix(b.IssuedAt, 0)) > p.MaxAge {
		return b, reject(Expired, "quote issued %s ago", now.Sub(time.Unix(b.IssuedAt, 0)).Round(time.Second))
	}
	if p.Allow == nil || !p.Allow.Allowed(b.MRImage) {
		return b, reject(UnknownMeasurement, "mr_image %s… not in transparency log", short(b.MRImage))
	}
	return b, nil
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
