package meter

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/mike-boodoo/attestd/internal/egress"
	"github.com/mike-boodoo/attestd/internal/policy"
	"github.com/mike-boodoo/attestd/internal/quote"
	"github.com/mike-boodoo/attestd/internal/tlog"
)

// Token counter names. Audit keys them per model: "output_tokens/sim-model-1".
const (
	InputTokens      = "input_tokens"
	CacheReadTokens  = "cache_read_tokens"
	CacheWriteTokens = "cache_write_tokens"
	ReasoningTokens  = "reasoning_tokens"
	OutputTokens     = "output_tokens"
)

// Ledger signs one inference receipt per model call and chains them in the
// log. Signing happens under a lock so the chain stays linear however many
// requests run at once; receipts the log hasn't accepted stay queued and go
// out, in order, before the next one.
type Ledger struct {
	Post func(tlog.Inference) (int64, error) // appends to the log; nil = keep pending

	mu      sync.Mutex
	key     *ecdsa.PrivateKey
	spki    string
	seq     uint64
	prev    string
	pending []tlog.Inference
}

func NewLedger(key *ecdsa.PrivateKey, spkiHash string) *Ledger {
	return &Ledger{key: key, spki: spkiHash}
}

// Record signs a receipt for c, queues it and posts the queue. It returns the
// signed receipt and its log index; on a post failure the receipt is still
// signed and queued, and the error says it isn't in the log yet.
func (l *Ledger) Record(prompt string, c egress.Completion) (tlog.Inference, int64, error) {
	if c.Usage.Source != tlog.CountInEnclave && c.Usage.Source != tlog.CountUpstreamReported {
		return tlog.Inference{}, -1, fmt.Errorf("model reported no token usage (source %q); refusing to sign a count", c.Usage.Source)
	}
	n := tlog.Inference{
		SPKIHash: l.spki, PromptHash: hashHex([]byte(prompt)), OutputHash: hashHex([]byte(c.Text)),
		Model: c.Model, ModelHost: c.Host,
		InputTokens: c.Usage.Input, CacheReadTokens: c.Usage.CacheRead, CacheWriteTokens: c.Usage.CacheWrite,
		ReasoningTokens: c.Usage.Reasoning, OutputTokens: c.Usage.Output,
		CountSource: c.Usage.Source, Time: time.Now().Unix(),
	}
	if c.Reasoning != "" {
		n.ReasoningHash = hashHex([]byte(c.Reasoning))
	}
	if len(c.Usage.UpstreamRaw) > 0 {
		n.UpstreamUsageHash = hashHex(c.Usage.UpstreamRaw)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	n.Seq, n.Prev = l.seq, l.prev
	d := sha256.Sum256(n.SigningBytes())
	sig, err := ecdsa.SignASN1(rand.Reader, l.key, d[:])
	if err != nil {
		return tlog.Inference{}, -1, err
	}
	n.Sig = sig
	l.seq, l.prev = l.seq+1, n.Hash()
	l.pending = append(l.pending, n)
	idx, err := l.flushLocked()
	return n, idx, err
}

// Flush posts queued receipts in order, stopping at the first failure.
func (l *Ledger) Flush() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, err := l.flushLocked()
	return err
}

func (l *Ledger) flushLocked() (int64, error) {
	idx := int64(-1)
	if l.Post == nil {
		return idx, nil
	}
	for len(l.pending) > 0 {
		i, err := l.Post(l.pending[0])
		if err != nil {
			return -1, fmt.Errorf("receipt seq %d not logged yet: %w", l.pending[0].Seq, err)
		}
		idx = i
		l.pending = l.pending[1:]
	}
	return idx, nil
}

func hashHex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// TokenAccount is one enclave's verified inference receipts.
type TokenAccount struct {
	SPKIHash string            `json:"spki_hash"`
	MRImage  string            `json:"mr_image,omitempty"`
	Receipts int               `json:"receipts"`          // verified, contiguous from seq 0
	Counters map[string]uint64 `json:"counters"`          // "<counter>/<model>", only receipts with an accepted source
	Skipped  map[string]int    `json:"skipped,omitempty"` // count_source → receipts verified but not counted
	Problems []string          `json:"problems,omitempty"`
}

// AuditInference verifies every inference receipt and totals tokens per
// enclave and model, with the same rules as Audit: the enclave's quote must
// pass policy, every signature must verify, and the chain must be unbroken
// from seq 0. Counting stops at the first break. Receipts whose count_source
// isn't in sources (nil = any) are verified but not counted, so a bill can
// refuse relayed counts and pay only for tokens the measured code counted.
func AuditInference(entries []tlog.Indexed, enclaves map[string]tlog.Enclave, v quote.Verifier, p policy.Policy, from, to time.Time, sources map[string]bool) []TokenAccount {
	p.MaxAge = 0
	type item struct {
		n   tlog.Inference
		idx int64
	}
	by := map[string][]item{}
	for _, e := range entries {
		var n tlog.Inference
		if json.Unmarshal(e.Data, &n) == nil {
			by[n.SPKIHash] = append(by[n.SPKIHash], item{n, e.Index})
		}
	}
	var out []TokenAccount
	for spki, items := range by {
		a := TokenAccount{SPKIHash: spki, Counters: map[string]uint64{}}
		enc, ok := enclaves[spki]
		if !ok {
			a.Problems = append(a.Problems, "unknown_enclave: receipts from a key never registered")
			out = append(out, a)
			continue
		}
		body, err := p.Evaluate(v, enc.Quote, enc.SPKIHash, time.Now())
		a.MRImage = body.MRImage
		if err != nil {
			a.Problems = append(a.Problems, fmt.Sprintf("%s: enclave evidence fails policy: %v", policy.ReasonOf(err), err))
			out = append(out, a)
			continue
		}
		sort.SliceStable(items, func(i, j int) bool { return items[i].n.Seq < items[j].n.Seq })
		var prev tlog.Inference
		for i, it := range items {
			n := it.n
			switch {
			case tlog.VerifyEnclaveSig(enc, n.SigningBytes(), n.Sig) != nil:
				a.Problems = append(a.Problems, fmt.Sprintf("bad_signature: log index %d", it.idx))
			case i > 0 && n.Seq == prev.Seq:
				a.Problems = append(a.Problems, fmt.Sprintf("chain_fork: two receipts with seq %d", n.Seq))
			case n.Seq != uint64(i):
				a.Problems = append(a.Problems, fmt.Sprintf("chain_gap: expected seq %d, found %d", i, n.Seq))
			case i == 0 && n.Prev != "":
				a.Problems = append(a.Problems, "chain_gap: seq 0 links to a previous receipt")
			case i > 0 && n.Prev != prev.Hash():
				a.Problems = append(a.Problems, fmt.Sprintf("chain_break: seq %d does not link to seq %d", n.Seq, prev.Seq))
			}
			if len(a.Problems) > 0 {
				break
			}
			a.Receipts++
			prev = n
			at := time.Unix(n.Time, 0)
			if (!from.IsZero() && at.Before(from)) || (!to.IsZero() && !at.Before(to)) {
				continue
			}
			if sources != nil && !sources[n.CountSource] {
				if a.Skipped == nil {
					a.Skipped = map[string]int{}
				}
				a.Skipped[n.CountSource]++
				continue
			}
			for k, c := range map[string]uint64{
				InputTokens: n.InputTokens, CacheReadTokens: n.CacheReadTokens, CacheWriteTokens: n.CacheWriteTokens,
				ReasoningTokens: n.ReasoningTokens, OutputTokens: n.OutputTokens,
			} {
				if c > 0 {
					a.Counters[k+"/"+n.Model] += c
				}
			}
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SPKIHash < out[j].SPKIHash })
	return out
}

// TokenTotal sums token counters across accounts.
func TokenTotal(accts []TokenAccount) map[string]uint64 {
	t := map[string]uint64{}
	for _, a := range accts {
		for k, n := range a.Counters {
			t[k] += n
		}
	}
	return t
}

// Check is one line of a receipt verification.
type Check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// VerifyInference checks one receipt a caller holds: it is signed by an
// enclave whose quote passes policy, the log holds exactly this receipt, and
// the caller's prompt and output hash to what was signed. Empty prompt or
// output skips that check. The caller learns the token counts and their
// source; for upstream_reported, upstreamUsage (if given) must hash to the
// signed value.
func VerifyInference(lc tlog.Client, v quote.Verifier, p policy.Policy, n tlog.Inference, prompt, output, upstreamUsage []byte) ([]Check, error) {
	p.MaxAge = 0
	var checks []Check
	fail := func(name, detail string) ([]Check, error) {
		checks = append(checks, Check{name, false, detail})
		return checks, fmt.Errorf("%s: %s", name, detail)
	}
	ok := func(name, detail string) { checks = append(checks, Check{name, true, detail}) }

	enc, err := lc.Enclave(n.SPKIHash)
	if err != nil {
		return fail("enclave", err.Error())
	}
	body, err := p.Evaluate(v, enc.Quote, enc.SPKIHash, time.Now())
	if err != nil {
		return fail("enclave", fmt.Sprintf("%s: %v", policy.ReasonOf(err), err))
	}
	ok("enclave", fmt.Sprintf("quote passes policy, mr_image=%.12s… (published)", body.MRImage))
	if err := tlog.VerifyEnclaveSig(enc, n.SigningBytes(), n.Sig); err != nil {
		return fail("signature", "receipt is not signed by that enclave's key")
	}
	ok("signature", "signed by the key the quote binds")

	ents, err := lc.Entries("inference")
	if err != nil {
		return fail("logged", err.Error())
	}
	found := int64(-1)
	for _, e := range ents {
		var m tlog.Inference
		if json.Unmarshal(e.Data, &m) == nil && m.SPKIHash == n.SPKIHash && m.Seq == n.Seq {
			if m.Hash() != n.Hash() {
				return fail("logged", fmt.Sprintf("log index %d holds a different receipt for seq %d (fork)", e.Index, n.Seq))
			}
			found = e.Index
		}
	}
	if found < 0 {
		return fail("logged", fmt.Sprintf("no receipt seq %d from this enclave in the log", n.Seq))
	}
	proof, err := lc.Proof(found)
	if err != nil || !proof.Verify() {
		return fail("logged", "inclusion proof does not check")
	}
	ok("logged", fmt.Sprintf("log index %d, seq %d, inclusion proof checks", found, n.Seq))

	if prompt != nil {
		if hashHex(prompt) != n.PromptHash {
			return fail("prompt", "your prompt does not hash to the signed prompt_hash")
		}
		ok("prompt", "matches prompt_hash")
	}
	if output != nil {
		if hashHex(output) != n.OutputHash {
			return fail("output", "your output does not hash to the signed output_hash")
		}
		ok("output", "matches output_hash")
	}
	switch n.CountSource {
	case tlog.CountInEnclave:
		ok("count_source", "in_enclave: the measured code counted these tokens itself")
	case tlog.CountUpstreamReported:
		detail := "upstream_reported: the measured code relayed " + n.ModelHost + "'s count unchanged; it did not count them"
		if upstreamUsage != nil {
			if hashHex(upstreamUsage) != n.UpstreamUsageHash {
				return fail("count_source", "the upstream usage JSON you hold does not match the signed upstream_usage_hash")
			}
			detail += " (your upstream usage JSON matches)"
		}
		ok("count_source", detail)
	default:
		return fail("count_source", fmt.Sprintf("unknown source %q", n.CountSource))
	}
	reason := fmt.Sprint(n.ReasoningTokens)
	if n.ReasoningHash != "" {
		reason += " (hidden; hash " + n.ReasoningHash[:12] + "…)"
	}
	ok("tokens", fmt.Sprintf("model=%s in=%d reasoning=%s out=%d", n.Model, n.InputTokens, reason, n.OutputTokens))
	return checks, nil
}
