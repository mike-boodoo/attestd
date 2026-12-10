package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"sort"
	"time"

	"github.com/mike-boodoo/attestd/internal/egress"
	"github.com/mike-boodoo/attestd/internal/policy"
	"github.com/mike-boodoo/attestd/internal/quote"
	"github.com/mike-boodoo/attestd/internal/tlog"
)

// runReconcile compares what the destination says happened (X timeline,
// git log, cloud audit trail) with what attested code says it did.
//
//	attested  on platform AND has a valid chain: action sig → enclave key →
//	          quote (vendor-signed, policy-passing) → published measurement,
//	          with a Merkle inclusion proof against the current tree head
//	bypass    on platform, no valid attested record  ← someone used the credential outside the enclave
//	orphan    attested record, not on platform       ← deleted, or a claim for something that never happened
//	invalid   record in the log whose chain doesn't verify
func runReconcile(args []string) {
	fs := flag.NewFlagSet("reconcile", flag.ExitOnError)
	platform := fs.String("platform", "platform.jsonl", "destination export (JSONL of {artifact_id,dest,...})")
	dest := fs.String("dest", "x.com", "")
	gateURL := fs.String("gate", "", "if set, POST summary to the gate dashboard")
	verbose := fs.Bool("v", false, "list every artifact")
	logPub := fs.String("log-pub", os.Getenv("LOG_PUB"), "hex ed25519 key of the log (verifies the signed tree head)")
	pf := addPolicyFlags(fs)
	fs.Parse(args)
	v, p := pf.build()
	p.MaxAge = 0 // historical quotes are allowed to be old
	lc := tlog.Client{Base: *pf.logURL}

	onPlatform := map[string]egress.PlatformRecord{}
	f, err := os.Open(*platform)
	must(err)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var r egress.PlatformRecord
		if json.Unmarshal(sc.Bytes(), &r) == nil && r.Dest == *dest {
			onPlatform[r.ArtifactID] = r
		}
	}
	f.Close()

	enclaves := map[string]tlog.Enclave{}
	ents, err := lc.Entries("enclave")
	must(err)
	for _, e := range ents {
		var en tlog.Enclave
		if json.Unmarshal(e.Data, &en) == nil {
			enclaves[en.SPKIHash] = en
		}
	}
	sth, err := lc.STH()
	must(err)
	if *logPub != "" {
		pk, err := hex.DecodeString(*logPub)
		if err != nil || !tlog.VerifySTH(ed25519.PublicKey(pk), sth) {
			log.Fatal("signed tree head does not verify under --log-pub")
		}
	}
	acts, err := lc.Entries("action")
	must(err)

	attestedIDs := map[string]bool{}
	status := map[string]string{}
	counts := map[string]int{"attested": 0, "bypass": 0, "orphan": 0, "invalid": 0}
	for _, it := range acts {
		var a tlog.Action
		if json.Unmarshal(it.Data, &a) != nil || a.Dest != *dest {
			continue
		}
		if why := checkChain(lc, sth, it, a, enclaves, v, p); why != "" {
			counts["invalid"]++
			status[a.ArtifactID] = "invalid: " + why
			continue
		}
		attestedIDs[a.ArtifactID] = true
	}
	for id := range onPlatform {
		if attestedIDs[id] {
			counts["attested"]++
			status[id] = "attested"
		} else if _, bad := status[id]; !bad {
			counts["bypass"]++
			status[id] = "bypass (client=" + onPlatform[id].Client + ")"
		}
	}
	for id := range attestedIDs {
		if _, ok := onPlatform[id]; !ok {
			counts["orphan"]++
			status[id] = "orphan"
		}
	}

	if *verbose {
		ids := make([]string, 0, len(status))
		for id := range status {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			fmt.Printf("  %s  %s\n", id, status[id])
		}
	}
	fmt.Printf("attested=%d bypass=%d orphan=%d invalid=%d\n", counts["attested"], counts["bypass"], counts["orphan"], counts["invalid"])
	if *gateURL != "" {
		b, _ := json.Marshal(counts)
		resp, err := http.Post(*gateURL+"/_gate/report", "application/json", bytes.NewReader(b))
		if err != nil {
			log.Printf("report to gate: %v", err)
		} else {
			resp.Body.Close()
		}
	}
	if counts["bypass"]+counts["invalid"] > 0 {
		os.Exit(1)
	}
}

func checkChain(lc tlog.Client, sth tlog.STH, it tlog.Indexed, a tlog.Action, enclaves map[string]tlog.Enclave, v quote.Verifier, p policy.Policy) string {
	en, ok := enclaves[a.SPKIHash]
	if !ok {
		return "unknown enclave"
	}
	if err := tlog.VerifyActionSig(en, a); err != nil {
		return err.Error()
	}
	// Re-run the full policy on the enclave's quote: vendor sig, key binding,
	// debug, TCB, and that its measurement was published.
	if _, err := p.Evaluate(v, en.Quote, en.SPKIHash, time.Now()); err != nil {
		return "enclave quote: " + err.Error()
	}
	// Inclusion proof must be for this exact entry and against the signed head.
	pr, err := lc.Proof(it.Index)
	if err != nil || !pr.Verify() {
		return "no valid inclusion proof"
	}
	if pr.Root != sth.Root || pr.Size != sth.Size {
		if pr.Size < sth.Size {
			return "proof is for an older tree than the signed head"
		}
		// log grew between calls; acceptable only if our STH is a prefix (consistency proofs: TODO)
	}
	var e tlog.Entry
	if json.Unmarshal([]byte(pr.Entry), &e) != nil || !bytes.Equal(compact(e.Data), compact(it.Data)) {
		return "proof entry does not match listed entry"
	}
	return ""
}

func compact(b []byte) []byte {
	var buf bytes.Buffer
	if json.Compact(&buf, b) != nil {
		return b
	}
	return buf.Bytes()
}
