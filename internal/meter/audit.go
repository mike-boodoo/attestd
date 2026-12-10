package meter

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/mike-boodoo/attestd/internal/policy"
	"github.com/mike-boodoo/attestd/internal/quote"
	"github.com/mike-boodoo/attestd/internal/tlog"
)

// Account is one enclave's verified usage.
type Account struct {
	SPKIHash   string            `json:"spki_hash"`
	MRImage    string            `json:"mr_image,omitempty"`
	Statements int               `json:"statements"` // verified, contiguous from seq 0
	Counters   map[string]uint64 `json:"counters"`
	Problems   []string          `json:"problems,omitempty"`
}

// Audit verifies every usage statement in the log and totals them per
// enclave. A statement counts only if its enclave's quote passes policy, its
// signature verifies, and it extends that enclave's chain (seq contiguous
// from 0, prev = hash of the one before, periods in order). Counting stops at
// the first break; the break is reported. Statements whose period ends
// outside [from, to) are verified but not totalled (zero means unbounded).
func Audit(usage []tlog.Indexed, enclaves map[string]tlog.Enclave, v quote.Verifier, p policy.Policy, from, to time.Time) []Account {
	// Billing looks backwards: an enclave whose quote has since aged out
	// still did the work. Every other policy check applies.
	p.MaxAge = 0
	type item struct {
		u   tlog.Usage
		idx int64
	}
	by := map[string][]item{}
	for _, e := range usage {
		var u tlog.Usage
		if json.Unmarshal(e.Data, &u) == nil {
			by[u.SPKIHash] = append(by[u.SPKIHash], item{u, e.Index})
		}
	}
	var out []Account
	for spki, items := range by {
		a := Account{SPKIHash: spki, Counters: map[string]uint64{}}
		enc, ok := enclaves[spki]
		if !ok {
			a.Problems = append(a.Problems, "unknown_enclave: statements from a key never registered")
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
		sort.SliceStable(items, func(i, j int) bool { return items[i].u.Seq < items[j].u.Seq })
		var prev tlog.Usage
		for i, it := range items {
			u := it.u
			switch {
			case tlog.VerifyEnclaveSig(enc, u.SigningBytes(), u.Sig) != nil:
				a.Problems = append(a.Problems, fmt.Sprintf("bad_signature: log index %d", it.idx))
			case i > 0 && u.Seq == prev.Seq:
				a.Problems = append(a.Problems, fmt.Sprintf("chain_fork: two statements with seq %d", u.Seq))
			case u.Seq != uint64(i):
				a.Problems = append(a.Problems, fmt.Sprintf("chain_gap: expected seq %d, found %d", i, u.Seq))
			case i == 0 && u.Prev != "":
				a.Problems = append(a.Problems, "chain_gap: seq 0 links to a previous statement")
			case i > 0 && u.Prev != prev.Hash():
				a.Problems = append(a.Problems, fmt.Sprintf("chain_break: seq %d does not link to seq %d", u.Seq, prev.Seq))
			case u.To < u.From || (i > 0 && u.From < prev.To):
				a.Problems = append(a.Problems, fmt.Sprintf("bad_period: seq %d overlaps or runs backwards", u.Seq))
			}
			if len(a.Problems) > 0 {
				break
			}
			a.Statements++
			end := time.Unix(u.To, 0)
			if (from.IsZero() || !end.Before(from)) && (to.IsZero() || end.Before(to)) {
				for k, n := range u.Counters {
					a.Counters[k] += n
				}
			}
			prev = u
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SPKIHash < out[j].SPKIHash })
	return out
}

// Total sums counters across accounts.
func Total(accts []Account) map[string]uint64 {
	t := map[string]uint64{}
	for _, a := range accts {
		for k, n := range a.Counters {
			t[k] += n
		}
	}
	return t
}

// Prices are per unit of each counter, e.g. {"requests": 0.0001}.
type Prices map[string]float64

// Invoice is what the provider claims. Either field may be empty.
type Invoice struct {
	Counters map[string]uint64 `json:"counters"`
	Total    float64           `json:"total"`
}

type Line struct {
	Counter  string  `json:"counter"`
	Attested uint64  `json:"attested"`
	Billed   uint64  `json:"billed"`
	Price    float64 `json:"price"`
	Over     bool    `json:"over"` // billed more units than were attested
}

type Report struct {
	Lines         []Line  `json:"lines"`
	AttestedTotal float64 `json:"attested_total"`
	BilledTotal   float64 `json:"billed_total"`
	Overcharged   bool    `json:"overcharged"`
}

// Compare prices the attested usage and checks the invoice against it. Any
// counter billed above its attested count, or a total above the attested
// total (beyond a cent of rounding), is an overcharge.
func Compare(attested map[string]uint64, prices Prices, inv Invoice) Report {
	names := map[string]bool{}
	for k := range attested {
		names[k] = true
	}
	for k := range prices {
		names[k] = true
	}
	for k := range inv.Counters {
		names[k] = true
	}
	var r Report
	keys := make([]string, 0, len(names))
	for k := range names {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	billedFromLines := 0.0
	for _, k := range keys {
		l := Line{Counter: k, Attested: attested[k], Billed: inv.Counters[k], Price: prices[k]}
		l.Over = inv.Counters != nil && l.Billed > l.Attested
		r.Overcharged = r.Overcharged || l.Over
		r.AttestedTotal += float64(l.Attested) * l.Price
		billedFromLines += float64(l.Billed) * l.Price
		r.Lines = append(r.Lines, l)
	}
	r.BilledTotal = inv.Total
	if r.BilledTotal == 0 {
		r.BilledTotal = billedFromLines
	}
	r.AttestedTotal = math.Round(r.AttestedTotal*100) / 100
	if r.BilledTotal > r.AttestedTotal+0.01 {
		r.Overcharged = true
	}
	return r
}
