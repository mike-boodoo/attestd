package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/mike-boodoo/attestd/internal/meter"
	"github.com/mike-boodoo/attestd/internal/tlog"
)

// runBill rebuilds usage from signed statements in the log and, given an
// invoice, says whether the provider billed more than the enclaves attested.
func runBill(args []string) {
	fs := flag.NewFlagSet("bill", flag.ExitOnError)
	pricesF := fs.String("prices", "", `per-unit prices, e.g. {"requests":0.0001,"handler_ms":0.00001}`)
	invF := fs.String("invoice", "", `provider's claim: {"counters":{...}} and/or {"total":12.34}`)
	fromF := fs.String("from", "", "RFC3339; count periods ending at or after this")
	toF := fs.String("to", "", "RFC3339; count periods ending before this")
	asJSON := fs.Bool("json", false, "")
	pf := addPolicyFlags(fs)
	fs.Parse(args)

	var prices meter.Prices
	if *pricesF != "" {
		readJSON(*pricesF, &prices)
	}
	var inv meter.Invoice
	if *invF != "" {
		readJSON(*invF, &inv)
	}
	from, to := parseTime(*fromF), parseTime(*toF)

	v, p := pf.build()
	lc := tlog.Client{Base: *pf.logURL}
	usage, err := lc.Entries("usage")
	must(err)
	encs, err := lc.Entries("enclave")
	must(err)
	enclaves := map[string]tlog.Enclave{}
	for _, e := range encs {
		var en tlog.Enclave
		if json.Unmarshal(e.Data, &en) == nil {
			enclaves[en.SPKIHash] = en
		}
	}
	accts := meter.Audit(usage, enclaves, v, p, from, to)
	rep := meter.Compare(meter.Total(accts), prices, inv)

	if *asJSON {
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"accounts": accts, "report": rep})
	} else {
		for _, a := range accts {
			fmt.Printf("enclave %.12s… mr=%.12s… statements=%d %v\n", a.SPKIHash, a.MRImage, a.Statements, a.Counters)
			for _, pr := range a.Problems {
				fmt.Printf("  PROBLEM %s (usage after this is not counted)\n", pr)
			}
		}
		fmt.Printf("%-22s %12s %12s %10s\n", "counter", "attested", "billed", "price")
		for _, l := range rep.Lines {
			mark := ""
			if l.Over {
				mark = "  ← billed above attested"
			}
			fmt.Printf("%-22s %12d %12d %10g%s\n", l.Counter, l.Attested, l.Billed, l.Price, mark)
		}
		fmt.Printf("attested total %.2f, billed total %.2f\n", rep.AttestedTotal, rep.BilledTotal)
	}
	if rep.Overcharged {
		fmt.Println("OVERCHARGED: the invoice claims usage the enclaves did not sign")
		os.Exit(1)
	}
	if *invF != "" {
		fmt.Println("INVOICE OK: every billed unit is covered by signed usage")
	}
}

func readJSON(path string, v any) {
	b, err := os.ReadFile(path)
	must(err)
	if err := json.Unmarshal(b, v); err != nil {
		must(fmt.Errorf("%s: %w", path, err))
	}
}

func parseTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, s)
	must(err)
	return t
}
