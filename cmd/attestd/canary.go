package main

import (
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/mike-boodoo/attestd/internal/policy"
	"github.com/mike-boodoo/attestd/internal/quote"
	"github.com/mike-boodoo/attestd/internal/ratls"
)

// runCanary stands up one RA-TLS server per failure mode, asks the gate to
// verify each, and checks the gate rejected it for the right reason. Plus one
// known-good server, so a gate that rejects everything also fails.
//
// On real hardware: bad_signature, unknown_measurement, key_mismatch,
// no_evidence and expired need no vendor key (forge or replay evidence).
// debug_tee and stale_tcb need a real debug-mode / unpatched canary CVM.
func runCanary(args []string) {
	fs := flag.NewFlagSet("canary", flag.ExitOnError)
	gateURL := fs.String("gate", "http://127.0.0.1:8080", "")
	vendorKey := fs.String("vendor-key", "vendor.key", "SIM: to mint debug/stale-TCB evidence")
	goodMR := fs.String("good-mr", "", "a published measurement (for the ok and key_mismatch cases)")
	minTCB := fs.Uint("min-tcb", 3, "gate's minimum TCB")
	host := fs.String("host", "127.0.0.1", "address the gate can reach canaries on")
	fs.Parse(args)
	if *goodMR == "" {
		log.Fatal("--good-mr required")
	}
	vk, err := quote.ReadVendorKey(*vendorKey)
	must(err)
	_, rogue, _ := ed25519.GenerateKey(nil)
	now := time.Now().Unix()
	good := func(rd string) quote.Body {
		return quote.Body{Platform: "sim", TCB: uint32(*minTCB) + 2, MRImage: *goodMR, ReportData: rd, IssuedAt: now}
	}

	type tc struct {
		name   string
		expect policy.Reason
		mk     func(rd string) []byte // rd = this server's real SPKI hash
	}
	cases := []tc{
		{"good", policy.OK, func(rd string) []byte { return quote.SignSim(vk, good(rd)).Marshal() }},
		{"forged-vendor", policy.BadSignature, func(rd string) []byte { return quote.SignSim(rogue, good(rd)).Marshal() }},
		{"debug-tee", policy.Debug, func(rd string) []byte { b := good(rd); b.Debug = true; return quote.SignSim(vk, b).Marshal() }},
		{"unpatched-tcb", policy.StaleTCB, func(rd string) []byte {
			b := good(rd)
			b.TCB = uint32(*minTCB) - 1
			return quote.SignSim(vk, b).Marshal()
		}},
		{"unpublished-image", policy.UnknownMeasurement, func(rd string) []byte {
			b := good(rd)
			b.MRImage = quote.HashHex([]byte(fmt.Sprint("rogue-build-", now)))
			return quote.SignSim(vk, b).Marshal()
		}},
		{"replayed-quote", policy.KeyMismatch, func(string) []byte {
			// a valid quote lifted from some other enclave's cert
			_, other, _ := ratls.NewKeyAndHash()
			return quote.SignSim(vk, good(other)).Marshal()
		}},
		{"stale-quote", policy.Expired, func(rd string) []byte {
			b := good(rd)
			b.IssuedAt = now - 72*3600
			return quote.SignSim(vk, b).Marshal()
		}},
		{"plain-tls", policy.NoEvidence, func(string) []byte { return nil }},
	}
	if *minTCB == 0 {
		cases = append(cases[:3], cases[4:]...) // can't go below 0
	}

	failed := 0
	for _, c := range cases {
		key, rd, err := ratls.NewKeyAndHash()
		must(err)
		id, err := ratls.IssueForKey(key, c.mk(rd), []string{"localhost"})
		must(err)
		ln, err := tls.Listen("tcp", net.JoinHostPort(*host, "0"), &tls.Config{Certificates: []tls.Certificate{id.Cert}})
		must(err)
		srv := &http.Server{Handler: http.NotFoundHandler(), ReadHeaderTimeout: 5 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
		go srv.Serve(ln)

		up := "https://" + ln.Addr().String()
		q := url.Values{"upstream": {up}, "canary": {c.name}, "expect": {string(c.expect)}}
		resp, err := http.Get(*gateURL + "/_gate/verify?" + q.Encode())
		var out struct {
			Reason string `json:"reason"`
			Pass   bool   `json:"pass"`
		}
		if err == nil {
			_ = json.NewDecoder(resp.Body).Decode(&out)
			resp.Body.Close()
		}
		srv.Close()
		mark := "PASS"
		if err != nil || !out.Pass {
			mark, failed = "FAIL", failed+1
		}
		fmt.Printf("%-4s  %-18s expect=%-20s got=%s\n", mark, c.name, c.expect, out.Reason)
	}
	if failed > 0 {
		fmt.Printf("%d canary case(s) failed: the verifier is not enforcing policy\n", failed)
		os.Exit(1)
	}
	fmt.Println("all canaries behaved: verifier accepts good evidence and rejects each failure mode")
}
