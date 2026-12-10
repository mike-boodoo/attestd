// Package meter is attested metering: the workload counts its own usage
// inside the TEE, signs each period with its enclave key, and chains the
// statements in the transparency log. Audit turns the log back into per-
// enclave totals and Compare checks a provider's invoice against them.
//
// This is the inverse of an opaque platform markup. A Render-style platform
// earns its margin from bin-packing the customer cannot see; here the bill
// has to be justified by statements signed by code both sides can identify
// by measurement. The meter must therefore be part of the published,
// measured image — if the tenant could swap it, the tenant could under-count.
package meter

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"net/http"
	"sync"
	"time"

	"github.com/mike-boodoo/attestd/internal/tlog"
)

// Standard counter names the middleware fills in.
const (
	Requests  = "requests"
	ReqBytes  = "req_bytes"
	RespBytes = "resp_bytes"
	HandlerMS = "handler_ms"
)

type Meter struct {
	Post func(tlog.Usage) error // appends to the log; nil = keep pending

	mu       sync.Mutex
	key      *ecdsa.PrivateKey
	spki     string
	counters map[string]uint64
	from     time.Time
	seq      uint64
	prev     string
	pending  []tlog.Usage // signed but not yet accepted by the log, in order
}

func New(key *ecdsa.PrivateKey, spkiHash string) *Meter {
	return &Meter{key: key, spki: spkiHash, counters: map[string]uint64{}, from: time.Now()}
}

func (m *Meter) Add(name string, n uint64) {
	m.mu.Lock()
	m.counters[name] += n
	m.mu.Unlock()
}

// Flush closes the current period. If anything was counted it signs a
// statement and queues it; then it posts every queued statement in order,
// stopping at the first failure so the chain never has holes in the log.
func (m *Meter) Flush() ([]tlog.Usage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	if len(m.counters) > 0 {
		u := tlog.Usage{SPKIHash: m.spki, Seq: m.seq, From: m.from.Unix(), To: now.Unix(), Counters: m.counters, Prev: m.prev}
		d := sha256.Sum256(u.SigningBytes())
		sig, err := ecdsa.SignASN1(rand.Reader, m.key, d[:])
		if err != nil {
			return nil, err
		}
		u.Sig = sig
		m.pending = append(m.pending, u)
		m.seq, m.prev = m.seq+1, u.Hash()
		m.counters = map[string]uint64{}
	}
	m.from = now
	if m.Post == nil {
		return nil, nil
	}
	var posted []tlog.Usage
	for len(m.pending) > 0 {
		if err := m.Post(m.pending[0]); err != nil {
			return posted, err
		}
		posted = append(posted, m.pending[0])
		m.pending = m.pending[1:]
	}
	return posted, nil
}

// Run flushes every interval until ctx ends, then flushes once more.
func (m *Meter) Run(ctx context.Context, every time.Duration, onErr func(error)) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			if _, err := m.Flush(); err != nil && onErr != nil {
				onErr(err)
			}
			return
		case <-t.C:
			if _, err := m.Flush(); err != nil && onErr != nil {
				onErr(err)
			}
		}
	}
}

// Middleware counts requests, bytes in and out, and handler time.
func (m *Meter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		cw := &countWriter{ResponseWriter: w}
		cr := &countReader{r: r.Body}
		r.Body = cr
		next.ServeHTTP(cw, r)
		m.mu.Lock()
		m.counters[Requests]++
		m.counters[ReqBytes] += cr.n
		m.counters[RespBytes] += cw.n
		m.counters[HandlerMS] += uint64(time.Since(start).Milliseconds())
		m.mu.Unlock()
	})
}

type countWriter struct {
	http.ResponseWriter
	n uint64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.ResponseWriter.Write(p)
	c.n += uint64(n)
	return n, err
}

type countReader struct {
	r interface {
		Read([]byte) (int, error)
		Close() error
	}
	n uint64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += uint64(n)
	return n, err
}
func (c *countReader) Close() error { return c.r.Close() }
