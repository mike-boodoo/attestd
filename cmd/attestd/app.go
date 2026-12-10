package main

import (
	"context"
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
	"strings"
	"time"

	"github.com/mike-boodoo/attestd/internal/egress"
	"github.com/mike-boodoo/attestd/internal/kbs"
	"github.com/mike-boodoo/attestd/internal/meter"
	"github.com/mike-boodoo/attestd/internal/quote"
	"github.com/mike-boodoo/attestd/internal/ratls"
	"github.com/mike-boodoo/attestd/internal/receipt"
	"github.com/mike-boodoo/attestd/internal/review"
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
	platform := fs.String("platform", "platform.jsonl", "sim destination file (stands in for X and GitHub)")
	real := fs.Bool("real", false, "use Anthropic, X and GitHub APIs (needs ANTHROPIC_API_KEY, X_USER_TOKEN, GITHUB_TOKEN)")
	model := fs.String("model", "claude-sonnet-5-5", "")
	kbsURL := fs.String("kbs", "", "key broker URL; when set, secrets come only from it (no env fallback)")
	kbsPin := fs.String("kbs-pin", "", "hex sha256 of the broker's SPKI (printed by `attestd kbs`)")
	kbsFetch := fs.String("kbs-fetch", "", "comma-separated secrets to fetch at startup (to prove the broker path)")
	receipts := fs.Bool("receipts", true, "sign every response (Attestd-Receipt) so attestation survives a TLS-terminating edge")
	meterEvery := fs.Duration("meter-every", 0, "post signed usage statements to the log this often (0 = off)")
	tokenReceipts := fs.Bool("token-receipts", true, "sign a receipt (tokens in/reasoning/out, model, prompt and output hashes) for every model call and log it")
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

	a := &agent{
		mr: tee.mr, id: id, lc: lc,
		model: egress.SimModel{}, sink: &egress.SimPlatform{Path: *platform},
		reviewer: egress.Local{M: review.SimReviewer{}, Name: "sim-reviewer-1"}, comments: egress.SimGitHub{Path: *platform},
	}
	if *tokenReceipts {
		a.ledger = meter.NewLedger(id.Key, id.SPKIHash)
		a.ledger.Post = func(n tlog.Inference) (int64, error) { return lc.Append("/v1/inference", n) }
	}

	// Secrets: from the key broker after attestation, or (pre-broker) from env.
	var kc *kbs.Client
	if *kbsURL != "" {
		kc = &kbs.Client{URL: *kbsURL, ID: id, PinSPKI: *kbsPin}
	}
	secret := secretSource(kc)
	for _, name := range strings.Split(*kbsFetch, ",") {
		if name = strings.TrimSpace(name); name != "" {
			_ = secret(name) // fatal on refusal; the value stays in memory only
			a.brokered = append(a.brokered, name)
		}
	}
	if len(a.brokered) > 0 {
		log.Printf("fetched %v from the key broker after attestation", a.brokered)
	}
	if *real {
		key := secret("ANTHROPIC_API_KEY")
		a.model = egress.AnthropicModel{Key: key, Model: *model}
		a.sink = egress.XSink{Token: secret("X_USER_TOKEN")}
		a.reviewer = egress.AnthropicModel{Key: key, Model: *model, MaxTokens: 2048}
		a.comments = egress.GitHubSink{Token: secret("GITHUB_TOKEN")}
	}

	handler := a.routes()
	if *receipts {
		handler = receipt.Middleware(id.Key, id.SPKIHash, handler)
	}
	if *meterEvery > 0 {
		a.meter = meter.New(id.Key, id.SPKIHash)
		a.meter.Post = func(u tlog.Usage) error { return lc.Post("/v1/usage", u) }
		handler = a.meter.Middleware(handler)
		go a.meter.Run(context.Background(), *meterEvery, func(err error) { log.Printf("meter: %v (will retry)", err) })
		log.Printf("metering: signed usage to the log every %s", *meterEvery)
	}

	srv := &http.Server{
		Addr:              *addr,
		Handler:           handler,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{id.Cert}, MinVersion: tls.VersionTLS13},
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("RA-TLS listening %s", *addr)
	must(srv.ListenAndServeTLS("", ""))
}

// agent is the enclave workload: an attested key plus its outbound legs.
type agent struct {
	mr       string
	id       *ratls.Identity
	lc       tlog.Client
	model    egress.Model
	sink     egress.Sink
	reviewer egress.Model
	comments egress.CommentSink
	meter    *meter.Meter  // nil = metering off
	ledger   *meter.Ledger // nil = no per-call token receipts
	brokered []string      // secret names received from the key broker
}

func (a *agent) count(name string, n int) {
	if a.meter != nil {
		a.meter.Add(name, uint64(n))
	}
}

func (a *agent) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /hello", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"hello": "from inside the enclave", "mr_image": a.mr, "spki": a.id.SPKIHash, "secrets_from_kbs": a.brokered})
	})
	mux.HandleFunc("POST /meter/flush", func(w http.ResponseWriter, r *http.Request) {
		if a.meter == nil {
			http.Error(w, "metering off", http.StatusNotFound)
			return
		}
		posted, err := a.meter.Flush()
		if err == nil && a.ledger != nil {
			err = a.ledger.Flush()
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		writeJSON(w, map[string]any{"posted": len(posted)})
	})
	mux.HandleFunc("POST /act", a.act)
	mux.HandleFunc("POST /review", a.review)
	return mux
}

// POST /act {"prompt": "..."} → model → destination → signed action in log.
func (a *agent) act(w http.ResponseWriter, r *http.Request) {
	var in struct{ Prompt string }
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Prompt == "" {
		http.Error(w, "need prompt", 400)
		return
	}
	c, rcpt, err := a.callModel(r.Context(), a.model, in.Prompt)
	if err != nil {
		http.Error(w, err.Error(), 502)
		return
	}
	text, host := c.Text, c.Host
	artifact, err := a.sink.Publish(r.Context(), text)
	if err != nil {
		http.Error(w, err.Error(), 502)
		return
	}
	act := tlog.Action{
		Dest: a.sink.Dest(), ArtifactID: artifact,
		PromptHash: quote.HashHex([]byte(in.Prompt)), ResponseHash: quote.HashHex([]byte(text)),
		ModelHost: host, SPKIHash: a.id.SPKIHash, Time: time.Now().Unix(),
	}
	if _, err := a.logAction(&act); err != nil {
		// The effect happened but is unlogged: reconcile will flag it as bypass.
		http.Error(w, "published but log append failed: "+err.Error(), 500)
		return
	}
	writeJSON(w, map[string]any{"artifact_id": artifact, "text": text, "prompt_hash": act.PromptHash, "inference": rcpt})
}

// POST /review {"repo","pr","head_sha","diff"} → reviewer model → PR comment →
// signed action binding the comment to the exact diff, prompt and body.
func (a *agent) review(w http.ResponseWriter, r *http.Request) {
	var req review.Request
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad json: "+err.Error(), 400)
		return
	}
	if err := req.Validate(); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	prompt := review.Prompt(req)
	c, rcpt, err := a.callModel(r.Context(), a.reviewer, prompt)
	if err != nil {
		http.Error(w, err.Error(), 502)
		return
	}
	text, host := c.Text, c.Host
	verdict, findings, err := review.Parse(text)
	if err != nil {
		http.Error(w, "nothing posted: "+err.Error(), 502)
		return
	}
	body := review.Render(req, verdict, findings, a.mr, a.id.SPKIHash)
	comment, err := a.comments.Comment(r.Context(), req.Repo, req.PR, body)
	if err != nil {
		http.Error(w, err.Error(), 502)
		return
	}
	act := tlog.Action{
		Dest: egress.GitDest(req.Repo), ArtifactID: comment,
		Subject: req.Subject(), InputHash: req.DiffHash(),
		PromptHash: quote.HashHex([]byte(prompt)), ResponseHash: quote.HashHex([]byte(body)),
		ModelHost: host, SPKIHash: a.id.SPKIHash, Time: time.Now().Unix(),
	}
	idx, err := a.logAction(&act)
	if err != nil {
		http.Error(w, "comment posted but log append failed: "+err.Error(), 500)
		return
	}
	writeJSON(w, map[string]any{
		"comment_id": comment, "verdict": verdict, "findings": findings,
		"log_index": idx, "body": body, "action": act, "inference": rcpt,
	})
}

// inferenceReply is the receipt as the caller gets it. Logged is false when
// the log was unreachable: the receipt is signed and queued, and goes out
// before the next one.
type inferenceReply struct {
	Receipt  tlog.Inference `json:"receipt"`
	LogIndex int64          `json:"log_index"`
	Logged   bool           `json:"logged"`
}

// callModel runs one model call, counts it, and signs its token receipt.
// The receipt is signed before any side effect: the tokens were spent
// whether or not the post that follows succeeds.
func (a *agent) callModel(ctx context.Context, m egress.Model, prompt string) (egress.Completion, *inferenceReply, error) {
	c, err := egress.Call(ctx, m, prompt)
	if err != nil {
		return c, nil, err
	}
	a.count("model_calls", 1)
	a.count("model_prompt_bytes", len(prompt))
	a.count("model_response_bytes", len(c.Text))
	if a.ledger == nil {
		return c, nil, nil
	}
	n, idx, err := a.ledger.Record(prompt, c)
	if n.Sig == nil {
		return c, nil, err // nothing signed: the model reported no usage
	}
	if err != nil {
		log.Printf("ledger: %v (will retry)", err)
	}
	return c, &inferenceReply{Receipt: n, LogIndex: idx, Logged: err == nil}, nil
}

func (a *agent) logAction(act *tlog.Action) (int64, error) {
	act.Sig = signAction(a.id.Key, *act)
	return a.lc.Append("/v1/action", act)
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

var getenv = os.Getenv

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func listen(addr string, h http.Handler) error {
	srv := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second}
	return srv.ListenAndServe()
}
