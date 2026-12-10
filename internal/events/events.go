// Package events is the feedback store: every verification, every proxied
// request, every canary and every reconciliation lands here. Think of it as
// the Formal-style audit log, but the question it answers is "is attestation
// actually covering the traffic, and does it still say no when it should?"
package events

import (
	"encoding/json"
	"os"
	"sort"
	"sync"
	"time"
)

type Event struct {
	Time     time.Time `json:"time"`
	Source   string    `json:"source"` // proxy | verify | canary | reconcile
	Route    string    `json:"route,omitempty"`
	Upstream string    `json:"upstream,omitempty"`
	Attested bool      `json:"attested"`
	Reason   string    `json:"reason"`
	MRImage  string    `json:"mr_image,omitempty"`
	TCB      uint32    `json:"tcb,omitempty"`
	SPKI     string    `json:"spki,omitempty"`
	Detail   string    `json:"detail,omitempty"`
	// canary fields
	Case   string `json:"case,omitempty"`
	Expect string `json:"expect,omitempty"`
	Pass   *bool  `json:"pass,omitempty"`
	// reconcile fields
	Counts map[string]int `json:"counts,omitempty"`
}

type CanaryStatus struct {
	Case   string    `json:"case"`
	Expect string    `json:"expect"`
	Got    string    `json:"got"`
	Pass   bool      `json:"pass"`
	Time   time.Time `json:"time"`
}

type Stats struct {
	Requests       int            `json:"requests"`
	AttestedReqs   int            `json:"attested_requests"`
	UnattestedReqs int            `json:"unattested_requests"`
	RejectedReqs   int            `json:"rejected_requests"`
	Coverage       float64        `json:"coverage"` // attested / requests
	Verifications  int            `json:"verifications"`
	ByReason       map[string]int `json:"by_reason"`
	Measurements   map[string]int `json:"measurements_seen"`
	Canaries       []CanaryStatus `json:"canaries"`
	CanaryHealthy  bool           `json:"canary_healthy"`
	LastReconcile  map[string]int `json:"last_reconcile,omitempty"`
	ReconcileTime  time.Time      `json:"reconcile_time,omitempty"`
	Alerts         []string       `json:"alerts"`
}

type Store struct {
	mu     sync.Mutex
	f      *os.File
	ring   []Event
	max    int
	st     Stats
	canary map[string]CanaryStatus
}

func Open(path string) (*Store, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	return &Store{f: f, max: 500, canary: map[string]CanaryStatus{},
		st: Stats{ByReason: map[string]int{}, Measurements: map[string]int{}}}, nil
}

func (s *Store) Record(e Event) {
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if b, err := json.Marshal(e); err == nil {
		_, _ = s.f.Write(append(b, '\n'))
	}
	s.ring = append(s.ring, e)
	if len(s.ring) > s.max {
		s.ring = s.ring[len(s.ring)-s.max:]
	}
	switch e.Source {
	case "proxy":
		s.st.Requests++
		switch {
		case e.Reason == "unattested_route":
			s.st.UnattestedReqs++
		case e.Attested:
			s.st.AttestedReqs++
		default:
			s.st.RejectedReqs++
		}
	case "verify":
		s.st.Verifications++
		s.st.ByReason[e.Reason]++
		if e.Attested && e.MRImage != "" {
			s.st.Measurements[e.MRImage]++
		}
	case "canary":
		pass := e.Pass != nil && *e.Pass
		s.canary[e.Case] = CanaryStatus{Case: e.Case, Expect: e.Expect, Got: e.Reason, Pass: pass, Time: e.Time}
	case "reconcile":
		s.st.LastReconcile = e.Counts
		s.st.ReconcileTime = e.Time
	}
}

func (s *Store) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.st
	out.ByReason = copyMap(s.st.ByReason)
	out.Measurements = copyMap(s.st.Measurements)
	if out.Requests > 0 {
		out.Coverage = float64(out.AttestedReqs) / float64(out.Requests)
	}
	out.Canaries = nil
	out.CanaryHealthy = len(s.canary) > 0
	for _, c := range s.canary {
		out.Canaries = append(out.Canaries, c)
		if !c.Pass {
			out.CanaryHealthy = false
		}
	}
	sort.Slice(out.Canaries, func(i, j int) bool { return out.Canaries[i].Case < out.Canaries[j].Case })

	// Alerts: the conditions under which "attestation is working" is false.
	out.Alerts = nil
	if len(s.canary) == 0 {
		out.Alerts = append(out.Alerts, "no canary run yet: rejection path is unverified")
	} else if !out.CanaryHealthy {
		out.Alerts = append(out.Alerts, "a canary was ACCEPTED or rejected for the wrong reason: verifier is not enforcing policy")
	} else if time.Since(latest(out.Canaries)) > time.Hour {
		out.Alerts = append(out.Alerts, "canaries older than 1h")
	}
	if out.UnattestedReqs > 0 {
		out.Alerts = append(out.Alerts, "traffic is flowing through unattested routes")
	}
	if n := out.LastReconcile["bypass"]; n > 0 {
		out.Alerts = append(out.Alerts, "reconcile found actions at the destination with no attested record (bypass)")
	}
	if n := out.LastReconcile["invalid"]; n > 0 {
		out.Alerts = append(out.Alerts, "reconcile found action records whose chain to a published measurement is broken")
	}
	return out
}

func (s *Store) Recent(n int) []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n > len(s.ring) {
		n = len(s.ring)
	}
	out := make([]Event, n)
	for i := 0; i < n; i++ {
		out[i] = s.ring[len(s.ring)-1-i]
	}
	return out
}

func latest(cs []CanaryStatus) time.Time {
	var t time.Time
	for _, c := range cs {
		if c.Time.After(t) {
			t = c.Time
		}
	}
	return t
}

func copyMap(m map[string]int) map[string]int {
	o := make(map[string]int, len(m))
	for k, v := range m {
		o[k] = v
	}
	return o
}
