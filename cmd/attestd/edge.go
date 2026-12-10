package main

import (
	"bytes"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/mike-boodoo/attestd/internal/policy"
	"github.com/mike-boodoo/attestd/internal/receipt"
	"github.com/mike-boodoo/attestd/internal/tlog"
)

// runEdge stands in for Cloudflare: it terminates the client's connection and
// opens its own to the origin, trusting it blindly (like "Full", not "Full
// (strict)"). RA-TLS cannot be checked through it — the client only ever sees
// the edge. --tamper rewrites response bodies to show receipts catching it.
func runEdge(args []string) {
	fs := flag.NewFlagSet("edge", flag.ExitOnError)
	addr := fs.String("addr", ":8081", "")
	upstream := fs.String("upstream", "https://127.0.0.1:8443", "")
	tamper := fs.Bool("tamper", false, `replace the first "enclave" in each response body with "edge"`)
	fs.Parse(args)
	u, err := url.Parse(*upstream)
	must(err)
	rp := httputil.NewSingleHostReverseProxy(u)
	rp.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // that's the point
	if *tamper {
		rp.ModifyResponse = func(r *http.Response) error {
			b, err := io.ReadAll(r.Body)
			r.Body.Close()
			if err != nil {
				return err
			}
			b = bytes.Replace(b, []byte("enclave"), []byte("edge"), 1)
			r.Body = io.NopCloser(bytes.NewReader(b))
			r.ContentLength = int64(len(b))
			r.Header.Set("Content-Length", strconv.Itoa(len(b)))
			return nil
		}
	}
	log.Printf("edge %s → %s tamper=%v", *addr, *upstream, *tamper)
	must(listen(*addr, rp))
}

// runCurl makes one request and verifies the response's receipt. Exit 0 with
// ATTESTED, or 1 with NOT ATTESTED and the reason.
func runCurl(args []string) {
	fs := flag.NewFlagSet("curl", flag.ExitOnError)
	method := fs.String("X", "", "method (default GET, or POST with -d)")
	data := fs.String("d", "", "request body")
	insecure := fs.Bool("k", false, "skip TLS verification of the edge (the receipt is the trust)")
	pf := addPolicyFlags(fs)
	fs.Parse(args)
	if fs.NArg() != 1 {
		log.Fatal("usage: attestd curl [-X M] [-d BODY] [policy flags] URL")
	}
	target := fs.Arg(0)
	m := *method
	if m == "" {
		m = "GET"
		if *data != "" {
			m = "POST"
		}
	}
	v, p := pf.build()
	rv := receipt.Verifier{V: v, P: p, Lookup: receipt.LogLookup(tlog.Client{Base: *pf.logURL})}

	req, err := http.NewRequest(m, target, strings.NewReader(*data))
	must(err)
	nonce := receipt.NewNonce()
	req.Header.Set(receipt.NonceHeader, nonce)
	hc := &http.Client{Timeout: 30 * time.Second}
	if *insecure {
		hc.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec
	}
	resp, err := hc.Do(req)
	must(err)
	body, _ := io.ReadAll(io.LimitReader(resp.Body, receipt.MaxBody))
	resp.Body.Close()
	fmt.Printf("%s\n", bytes.TrimSpace(body))
	c, qb, err := rv.Verify(resp.Header.Get(receipt.Header), receipt.Expect{
		Method: m, Path: req.URL.RequestURI(), Status: resp.StatusCode,
		ReqBody: []byte(*data), RespBody: body, Nonce: nonce,
	})
	if err != nil {
		fmt.Printf("NOT ATTESTED: %s\n", err)
		fmt.Fprintf(os.Stderr, "reason=%s\n", policy.ReasonOf(err))
		os.Exit(1)
	}
	fmt.Printf("ATTESTED: mr_image=%.16s… tcb=%d spki=%.16s… status=%d\n", qb.MRImage, qb.TCB, c.SPKIHash, c.Status)
}
