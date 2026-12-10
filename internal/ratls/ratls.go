// Package ratls binds attestation to TLS: the server key is generated inside
// the TEE, its SPKI hash goes into the quote's ReportData, and the quote rides
// in an X.509 extension. Any client that completes the handshake and checks
// the extension knows which code holds the private key. No CA is involved;
// the domain becomes a commitment to a measurement.
package ratls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"time"

	"github.com/mike-boodoo/attestd/internal/policy"
	"github.com/mike-boodoo/attestd/internal/quote"
)

// OIDQuote is a placeholder private-arc OID. Swap for your PEN, or for the
// Intel/Gramine RA-TLS OIDs if you need interop with those verifiers.
var OIDQuote = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 59999, 1, 1}

// QuoteFunc asks the TEE for a quote over reportData (hex sha256 of SPKI).
type QuoteFunc func(reportData string) ([]byte, error)

type Identity struct {
	Cert     tls.Certificate
	Key      *ecdsa.PrivateKey
	SPKIHash string
	Quote    []byte
}

// Issue creates a fresh key, gets it quoted, and self-signs a cert carrying the quote.
func Issue(qf QuoteFunc, hosts []string, ttl time.Duration) (*Identity, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	h := quote.HashHex(spki)
	q, err := qf(h)
	if err != nil {
		return nil, err
	}
	return issueWith(key, q, h, hosts, ttl)
}

// IssueWithQuote lets canaries attach arbitrary (possibly wrong) evidence to a fresh key.
func IssueWithQuote(q []byte, hosts []string) (*Identity, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	spki, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	return issueWith(key, q, quote.HashHex(spki), hosts, time.Hour)
}

// NewKeyAndHash is for canaries that need the SPKI hash before building a quote.
func NewKeyAndHash() (*ecdsa.PrivateKey, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	spki, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	return key, quote.HashHex(spki), nil
}

func IssueForKey(key *ecdsa.PrivateKey, q []byte, hosts []string) (*Identity, error) {
	spki, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	return issueWith(key, q, quote.HashHex(spki), hosts, time.Hour)
}

func issueWith(key *ecdsa.PrivateKey, q []byte, h string, hosts []string, ttl time.Duration) (*Identity, error) {
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "attested:" + h[:16]},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(ttl),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     hosts,
	}
	if len(q) > 0 {
		tmpl.ExtraExtensions = []pkix.Extension{{Id: OIDQuote, Value: q}}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return &Identity{
		Cert:     tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
		Key:      key,
		SPKIHash: h,
		Quote:    q,
	}, nil
}

func ExtractQuote(c *x509.Certificate) []byte {
	for _, e := range c.Extensions {
		if e.Id.Equal(OIDQuote) {
			return e.Value
		}
	}
	return nil
}

func SPKIHash(c *x509.Certificate) string { return quote.HashHex(c.RawSubjectPublicKeyInfo) }

// Result is what the gate records for every verification, pass or fail.
type Result struct {
	Body     quote.Body
	SPKIHash string
	Err      error
}

// VerifyCert runs the full check against a presented leaf certificate.
func VerifyCert(c *x509.Certificate, v quote.Verifier, p policy.Policy) Result {
	h := SPKIHash(c)
	b, err := p.Evaluate(v, ExtractQuote(c), h, time.Now())
	return Result{Body: b, SPKIHash: h, Err: err}
}

// ClientConfig returns a fail-closed TLS config: the handshake aborts unless
// the peer's attestation passes. onResult is called for every attempt.
func ClientConfig(v quote.Verifier, p policy.Policy, onResult func(Result)) *tls.Config {
	return &tls.Config{
		// Chain-of-trust is the attestation, not a CA; VerifyConnection does the work.
		InsecureSkipVerify: true, //nolint:gosec
		MinVersion:         tls.VersionTLS13,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				err := errors.New("no peer certificate")
				if onResult != nil {
					onResult(Result{Err: err})
				}
				return err
			}
			r := VerifyCert(cs.PeerCertificates[0], v, p)
			if onResult != nil {
				onResult(r)
			}
			return r.Err
		},
	}
}
