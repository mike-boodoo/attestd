package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/mike-boodoo/attestd/internal/meter"
	"github.com/mike-boodoo/attestd/internal/tlog"
)

// runVerifyUsage checks one model call's token receipt, as returned in the
// app's "inference" field (or the bare receipt), against the log, and
// optionally against the caller's own prompt, output and upstream usage.
func runVerifyUsage(args []string) {
	fs := flag.NewFlagSet("verify-usage", flag.ExitOnError)
	rf := fs.String("receipt", "", `JSON: the app's response, its "inference" object, or a bare receipt`)
	pf := fs.String("prompt", "", "file with the exact prompt you sent (optional)")
	of := fs.String("output", "", "file with the exact output you got (optional)")
	uf := fs.String("upstream-usage", "", "file with upstream's raw usage JSON (optional, upstream_reported only)")
	pol := addPolicyFlags(fs)
	fs.Parse(args)
	if *rf == "" {
		log.Fatal("need --receipt")
	}
	b, err := os.ReadFile(*rf)
	must(err)
	n, err := parseReceipt(b)
	must(err)
	read := func(path string) []byte {
		if path == "" {
			return nil
		}
		b, err := os.ReadFile(path)
		must(err)
		return b
	}
	v, p := pol.build()
	checks, verr := meter.VerifyInference(tlog.Client{Base: *pol.logURL}, v, p, n, read(*pf), read(*of), read(*uf))
	for _, c := range checks {
		mark := "✓"
		if !c.OK {
			mark = "✗"
		}
		fmt.Printf("  %s %-13s %s\n", mark, c.Name, c.Detail)
	}
	if verr != nil {
		fmt.Println("\nNOT ATTESTED:", verr)
		os.Exit(1)
	}
	fmt.Printf("\nATTESTED: %d in, %d reasoning, %d out on %s, counted %s\n", n.InputTokens, n.ReasoningTokens, n.OutputTokens, n.Model, n.CountSource)
}

// parseReceipt accepts a full app response, its "inference" object, or a bare receipt.
func parseReceipt(b []byte) (tlog.Inference, error) {
	var outer struct {
		Inference *struct {
			Receipt tlog.Inference `json:"receipt"`
		} `json:"inference"`
		Receipt *tlog.Inference `json:"receipt"`
	}
	if err := json.Unmarshal(b, &outer); err != nil {
		return tlog.Inference{}, err
	}
	switch {
	case outer.Inference != nil:
		return outer.Inference.Receipt, nil
	case outer.Receipt != nil:
		return *outer.Receipt, nil
	}
	var n tlog.Inference
	if err := json.Unmarshal(b, &n); err != nil || n.Sig == nil {
		return n, fmt.Errorf("no receipt found in input")
	}
	return n, nil
}
