// Package tlog is an append-only Merkle log (RFC 6962/9162 hashing) with
// signed tree heads. It holds three kinds of entries:
//
//	measurement  a builder publishes an expected MRImage (reproducible build output)
//	enclave      a running enclave registers its quote + SPKI once
//	action       an enclave records a side effect (post, commit, exec) it signed
//	usage        an enclave records a signed, hash-chained usage statement
//	inference    an enclave records a signed, hash-chained receipt for one model call
//
// Verifiers only accept measurements that appear here (measurement
// transparency); reconciliation walks action entries back to a measurement.
package tlog

import (
	"bufio"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"time"
)

type Entry struct {
	Kind string          `json:"kind"`
	Time int64           `json:"time"`
	Data json.RawMessage `json:"data"`
}

type Measurement struct {
	MRImage string `json:"mr_image"`
	Name    string `json:"name"`
	Source  string `json:"source,omitempty"` // git rev / build recipe
}

type Enclave struct {
	SPKIHash string `json:"spki_hash"`
	PubKey   string `json:"pubkey"` // hex PKIX DER, to verify action signatures
	Quote    []byte `json:"quote"`
}

// Action is what an enclave signs when it causes an effect outside itself.
type Action struct {
	Dest         string `json:"dest"`                 // "x.com", "git:github.com/o/r", "exec"
	ArtifactID   string `json:"artifact_id"`          // tweet id, commit sha, run id
	Subject      string `json:"subject,omitempty"`    // what the action is about, e.g. "pull/42@<head sha>"
	InputHash    string `json:"input_hash,omitempty"` // sha256 of the input the agent judged, e.g. the diff
	PromptHash   string `json:"prompt_hash"`
	ResponseHash string `json:"response_hash"`
	ModelHost    string `json:"model_host,omitempty"`
	SPKIHash     string `json:"spki_hash"`
	Time         int64  `json:"time"`
	Sig          []byte `json:"sig"` // ECDSA over Action with Sig empty
}

func (a Action) SigningBytes() []byte {
	a.Sig = nil
	b, _ := json.Marshal(a)
	return b
}

// Usage is one metering period, signed by the enclave that did the work.
// Statements from one enclave form a hash chain (Seq from 0, Prev = Hash of
// the previous one), so dropping, reordering or forking them is detectable.
// The platform can't inflate a bill it has to justify with these, and the
// tenant can't deny usage its own attested code signed.
type Usage struct {
	SPKIHash string            `json:"spki_hash"`
	Seq      uint64            `json:"seq"`
	From     int64             `json:"from"` // unix seconds, period start
	To       int64             `json:"to"`   // unix seconds, period end
	Counters map[string]uint64 `json:"counters"`
	Prev     string            `json:"prev"` // hex sha256 of the previous statement's signing bytes; "" for seq 0
	Sig      []byte            `json:"sig"`  // ECDSA over Usage with Sig empty
}

func (u Usage) SigningBytes() []byte {
	u.Sig = nil
	b, _ := json.Marshal(u) // map keys are sorted: deterministic
	return b
}

// Hash is what the next statement's Prev must equal.
func (u Usage) Hash() string {
	s := sha256.Sum256(u.SigningBytes())
	return hex.EncodeToString(s[:])
}

// Token-count sources, from strongest to weakest claim. Verifiers and bills
// can refuse the weaker ones (bill --count-source).
const (
	// CountInEnclave: the model ran inside the measured boundary and the
	// measured code counted the tokens it generated. The count is as good as
	// the published counter.
	CountInEnclave = "in_enclave"
	// CountUpstreamReported: the model ran elsewhere (e.g. a vendor API) and
	// the measured code relayed the usage that upstream returned, unchanged.
	// The signature proves the relay, not that upstream counted honestly;
	// UpstreamUsageHash pins the exact bytes relayed.
	CountUpstreamReported = "upstream_reported"
)

// Inference is a signed receipt for one model call:
//
//	Sign_enclave( H(prompt) ‖ H(output) ‖ H(reasoning) ‖ N_in ‖ N_reason ‖ N_out ‖ model ‖ source )
//
// Hidden reasoning is never revealed: only its hash and token count are
// signed. Receipts from one enclave form a hash chain like Usage statements
// (Seq from 0, Prev = Hash of the previous receipt), so a provider can't drop
// a receipt to hide a call and a tenant can't drop one to dodge a charge.
type Inference struct {
	SPKIHash         string `json:"spki_hash"`
	Seq              uint64 `json:"seq"`
	Prev             string `json:"prev"`                     // hex sha256 of the previous receipt's signing bytes; "" for seq 0
	PromptHash       string `json:"prompt_hash"`              // sha256 of the exact prompt sent to the model
	OutputHash       string `json:"output_hash"`              // sha256 of the visible output returned to the caller
	ReasoningHash    string `json:"reasoning_hash,omitempty"` // sha256 of hidden reasoning, when the counter could see it
	Model            string `json:"model"`                    // model id that served the call, as known to the counter
	ModelHost        string `json:"model_host"`
	InputTokens      uint64 `json:"input_tokens"`
	CacheReadTokens  uint64 `json:"cache_read_tokens,omitempty"`
	CacheWriteTokens uint64 `json:"cache_write_tokens,omitempty"`
	// ReasoningTokens is 0 when upstream folds reasoning into OutputTokens
	// and reports no split (the Anthropic Messages API does this).
	ReasoningTokens   uint64 `json:"reasoning_tokens"`
	OutputTokens      uint64 `json:"output_tokens"`
	CountSource       string `json:"count_source"`                  // CountInEnclave or CountUpstreamReported
	UpstreamUsageHash string `json:"upstream_usage_hash,omitempty"` // sha256 of the raw usage JSON upstream returned
	Time              int64  `json:"time"`
	Sig               []byte `json:"sig"` // ECDSA over Inference with Sig empty
}

func (n Inference) SigningBytes() []byte {
	n.Sig = nil
	b, _ := json.Marshal(n)
	return b
}

// Hash is what the next receipt's Prev must equal.
func (n Inference) Hash() string {
	s := sha256.Sum256(n.SigningBytes())
	return hex.EncodeToString(s[:])
}

type STH struct {
	Size int64  `json:"size"`
	Root string `json:"root"`
	Time int64  `json:"time"`
	Sig  []byte `json:"sig"`
}

func (s STH) signingBytes() []byte {
	s.Sig = nil
	b, _ := json.Marshal(s)
	return b
}

func VerifySTH(pub ed25519.PublicKey, s STH) bool {
	return ed25519.Verify(pub, s.signingBytes(), s.Sig)
}

// ---- Merkle hashing ----

func leafHash(b []byte) []byte {
	h := sha256.New()
	h.Write([]byte{0})
	h.Write(b)
	return h.Sum(nil)
}

func nodeHash(l, r []byte) []byte {
	h := sha256.New()
	h.Write([]byte{1})
	h.Write(l)
	h.Write(r)
	return h.Sum(nil)
}

func split(n int) int {
	k := 1
	for k<<1 < n {
		k <<= 1
	}
	return k
}

func mth(leaves [][]byte) []byte {
	switch len(leaves) {
	case 0:
		s := sha256.Sum256(nil)
		return s[:]
	case 1:
		return leaves[0]
	}
	k := split(len(leaves))
	return nodeHash(mth(leaves[:k]), mth(leaves[k:]))
}

func path(m int, leaves [][]byte) [][]byte {
	n := len(leaves)
	if n <= 1 {
		return nil
	}
	k := split(n)
	if m < k {
		return append(path(m, leaves[:k]), mth(leaves[k:]))
	}
	return append(path(m-k, leaves[k:]), mth(leaves[:k]))
}

// VerifyInclusion implements RFC 9162 §2.1.3.2.
func VerifyInclusion(entry []byte, index, size int64, proof [][]byte, root []byte) bool {
	if index >= size {
		return false
	}
	fn, sn := index, size-1
	r := leafHash(entry)
	for _, p := range proof {
		if sn == 0 {
			return false
		}
		if fn&1 == 1 || fn == sn {
			r = nodeHash(p, r)
			if fn&1 == 0 {
				for fn&1 == 0 && fn != 0 {
					fn >>= 1
					sn >>= 1
				}
			}
		} else {
			r = nodeHash(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	return sn == 0 && hex.EncodeToString(r) == hex.EncodeToString(root)
}

// ---- Log ----

type Log struct {
	mu      sync.RWMutex
	path    string
	raw     [][]byte
	leaves  [][]byte
	entries []Entry
	key     ed25519.PrivateKey
}

// Open loads (or creates) a JSONL-backed log. Recomputing the tree on each
// read is O(n); fine to ~10^5 entries. Swap in Trillian/Tessera beyond that.
func Open(path string, key ed25519.PrivateKey) (*Log, error) {
	l := &Log{path: path, key: key}
	f, err := os.OpenFile(path, os.O_RDONLY|os.O_CREATE, 0o644)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		line := append([]byte(nil), sc.Bytes()...)
		var e Entry
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, err
		}
		l.raw = append(l.raw, line)
		l.leaves = append(l.leaves, leafHash(line))
		l.entries = append(l.entries, e)
	}
	return l, sc.Err()
}

func (l *Log) Append(kind string, data any) (int64, error) {
	d, err := json.Marshal(data)
	if err != nil {
		return 0, err
	}
	e := Entry{Kind: kind, Time: time.Now().Unix(), Data: d}
	line, _ := json.Marshal(e)
	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return 0, err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		f.Close()
		return 0, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return 0, err
	}
	f.Close()
	l.raw = append(l.raw, line)
	l.leaves = append(l.leaves, leafHash(line))
	l.entries = append(l.entries, e)
	return int64(len(l.leaves) - 1), nil
}

func (l *Log) STH() STH {
	l.mu.RLock()
	defer l.mu.RUnlock()
	s := STH{Size: int64(len(l.leaves)), Root: hex.EncodeToString(mth(l.leaves)), Time: time.Now().Unix()}
	s.Sig = ed25519.Sign(l.key, s.signingBytes())
	return s
}

type Proof struct {
	Index int64    `json:"index"`
	Size  int64    `json:"size"`
	Entry string   `json:"entry"` // exact bytes of the leaf
	Path  []string `json:"path"`
	Root  string   `json:"root"`
}

func (l *Log) Prove(index int64) (Proof, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if index < 0 || index >= int64(len(l.leaves)) {
		return Proof{}, errors.New("index out of range")
	}
	p := Proof{Index: index, Size: int64(len(l.leaves)), Entry: string(l.raw[index]), Root: hex.EncodeToString(mth(l.leaves))}
	for _, h := range path(int(index), l.leaves) {
		p.Path = append(p.Path, hex.EncodeToString(h))
	}
	return p, nil
}

func (p Proof) Verify() bool {
	root, err := hex.DecodeString(p.Root)
	if err != nil {
		return false
	}
	var pp [][]byte
	for _, s := range p.Path {
		b, err := hex.DecodeString(s)
		if err != nil {
			return false
		}
		pp = append(pp, b)
	}
	return VerifyInclusion([]byte(p.Entry), p.Index, p.Size, pp, root)
}

type Indexed struct {
	Index int64 `json:"index"`
	Entry
}

func (l *Log) List(kind string) []Indexed {
	l.mu.RLock()
	defer l.mu.RUnlock()
	var out []Indexed
	for i, e := range l.entries {
		if kind == "" || e.Kind == kind {
			out = append(out, Indexed{int64(i), e})
		}
	}
	return out
}
