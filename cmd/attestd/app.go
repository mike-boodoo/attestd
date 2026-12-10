package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/mike-boodoo/attestd/internal/egress"
	"github.com/mike-boodoo/attestd/internal/quote"
	"github.com/mike-boodoo/attestd/internal/ratls"
	"github.com/mike-boodoo/attestd/internal/tlog"
)

// runApp is the workload that would run inside the confidential VM.
// Everything that would come from hardware is isolated in simTEE.
func runApp(args []string) {
	fs := flag.NewFlagSet("app", flag.ExitOnError)
	addr := fs.String("addr", ":8443", "")
	vendorKey := fs.String("vendor-key", "vendor.key", "SIM ONLY: stands in for the CPU's attestation key")
	image := fs.String("image", "", "file whose hash is this app's measurement (e.g. docker-compose.yml)")
	tcb := fs.Uint("tcb", 5, "SIM: platform TCB version")
	debug := fs.Bool("debug", false, "SIM: run as a debug TEE")
	logURL := fs.String("log", "http://127.0.0.1:7000", "")
	platform := fs.String("platform", "platform.jsonl", "sim destination (stands in for X)")
	real := fs.Bool("real", false, "use Anthropic + X APIs (needs ANTHROPIC_API_KEY, X_USER_TOKEN)")
	model := fs.String("model", "claude-sonnet-5-5", "")
	fs.Parse(args)

	img, err := os.ReadFile(*image)
	must(err)
	vk, err := quote.ReadVendorKey(*vendorKey)
	must(err)
	tee := simTEE{vendor: vk, mr: quote.HashHex(img), tcb: uint32(*tcb), debug: *debug}

	id, err := ratls.Issue(tee.Quote, []string{"localhost"}, 24*time.Hour)
	must(err)
	spki, _ := x509.MarshalPKIXPublicKey(&id.Key.PublicKey)
	lc := tlog.Client{Base: *logURL}
	must(lc.Post("/v1/enclave", tlog.Enclave{SPKIHash: id.SPKIHash, PubKey: hex.EncodeToString(spki), Quote: id.Quote}))
	log.Printf("mr_image=%s… spki=%s… registered in log", tee.mr[:12], id.SPKIHash[:12])

	var m egress.Model = egress.SimModel{}
	var sink egress.Sink = &egress.SimPlatform{Path: *platform}
	if *real {
		m = egress.AnthropicModel{Key: os.Getenv("ANTHROPIC_API_KEY"), Model: *model}
		sink = egress.XSink{Token: os.Getenv("X_USER_TOKEN")}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /hello", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"hello": "from inside the enclave", "mr_image": tee.mr, "spki": id.SPKIHash})
	})
	// POST /act {"prompt": "..."} → model → destination → signed action in log.
	mux.HandleFunc("POST /act", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Prompt string }
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Prompt == "" {
			http.Error(w, "need prompt", 400)
			return
		}
		text, host, err := m.Complete(r.Context(), in.Prompt)
		if err != nil {
			http.Error(w, err.Error(), 502)
			return
		}
		artifact, err := sink.Publish(r.Context(), text)
		if err != nil {
			http.Error(w, err.Error(), 502)
			return
		}
		a := tlog.Action{
			Dest: sink.Dest(), ArtifactID: artifact,
			PromptHash: quote.HashHex([]byte(in.Prompt)), ResponseHash: quote.HashHex([]byte(text)),
			ModelHost: host, SPKIHash: id.SPKIHash, Time: time.Now().Unix(),
		}
		a.Sig = signAction(id.Key, a)
		if err := lc.Post("/v1/action", a); err != nil {
			// The effect happened but is unlogged: reconcile will flag it as bypass.
			http.Error(w, "published but log append failed: "+err.Error(), 500)
			return
		}
		writeJSON(w, map[string]any{"artifact_id": artifact, "text": text, "prompt_hash": a.PromptHash})
	})

	srv := &http.Server{
		Addr:              *addr,
		Handler:           mux,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{id.Cert}, MinVersion: tls.VersionTLS13},
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("RA-TLS listening %s", *addr)
	must(srv.ListenAndServeTLS("", ""))
}

func signAction(k *ecdsa.PrivateKey, a tlog.Action) []byte {
	d := sha256.Sum256(a.SigningBytes())
	sig, err := ecdsa.SignASN1(rand.Reader, k, d[:])
	must(err)
	return sig
}

// simTEE fakes the hardware quote. Replace Quote with:
//   - dstack: POST /GetQuote on /var/run/dstack.sock with report_data
//   - raw TDX: github.com/google/go-tdx-guest/client.GetQuote
//   - SEV-SNP: github.com/google/go-sev-guest/client.GetQuoteProvider
type simTEE struct {
	vendor ed25519.PrivateKey
	mr     string
	tcb    uint32
	debug  bool
}

func (t simTEE) Quote(reportData string) ([]byte, error) {
	q := quote.SignSim(t.vendor, quote.Body{
		Platform: "sim", TCB: t.tcb, Debug: t.debug, MRImage: t.mr,
		ReportData: reportData, IssuedAt: time.Now().Unix(),
	})
	return q.Marshal(), nil
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func listen(addr string, h http.Handler) error {
	srv := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second}
	return srv.ListenAndServe()
}
