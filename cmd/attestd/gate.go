package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/mike-boodoo/attestd/internal/events"
	"github.com/mike-boodoo/attestd/internal/policy"
	"github.com/mike-boodoo/attestd/internal/quote"
	"github.com/mike-boodoo/attestd/internal/ratls"
	"github.com/mike-boodoo/attestd/internal/receipt"
	"github.com/mike-boodoo/attestd/internal/tlog"
)

type route struct {
	Prefix   string `json:"prefix"`
	Upstream string `json:"upstream"`
	Attest   bool   `json:"attest"`  // RA-TLS: the TLS session must end in the enclave
	Receipt  bool   `json:"receipt"` // receipts: for upstreams behind a TLS-terminating edge
}

type gate struct {
	v      quote.Verifier
	p      policy.Policy
	rv     receipt.Verifier
	ev     *events.Store
	routes []route
}

// runGate is the Formal-style proxy: callers talk to the gate, the gate only
// forwards to upstreams whose attestation passes, and records everything.
func runGate(args []string) {
	fs := flag.NewFlagSet("gate", flag.ExitOnError)
	addr := fs.String("addr", ":8080", "")
	routesF := fs.String("routes", "routes.json", `[{"prefix":"/bot/","upstream":"https://127.0.0.1:8443","attest":true}]`)
	evf := fs.String("events", "events.jsonl", "")
	pf := addPolicyFlags(fs)
	fs.Parse(args)

	v, p := pf.build()
	ev, err := events.Open(*evf)
	must(err)
	var routes []route
	b, err := os.ReadFile(*routesF)
	must(err)
	must(json.Unmarshal(b, &routes))
	g := &gate{v: v, p: p, ev: ev, routes: routes,
		rv: receipt.Verifier{V: v, P: p, Lookup: receipt.LogLookup(tlog.Client{Base: *pf.logURL})}}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /_gate/", g.dashboard)
	mux.HandleFunc("GET /_gate/api/stats", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, ev.Stats()) })
	mux.HandleFunc("GET /_gate/api/events", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, ev.Recent(200)) })
	mux.HandleFunc("GET /_gate/verify", g.verify)
	mux.HandleFunc("POST /_gate/report", g.report)
	for _, rt := range routes {
		mux.Handle(rt.Prefix, g.proxy(rt))
		log.Printf("route %s → %s attest=%v receipt=%v", rt.Prefix, rt.Upstream, rt.Attest, rt.Receipt)
	}
	log.Printf("gate listening %s (dashboard /_gate/)", *addr)
	must(listen(*addr, mux))
}

func (g *gate) recordVerify(src, upstream string, r ratls.Result) {
	e := events.Event{Source: "verify", Upstream: upstream, Attested: r.Err == nil,
		Reason: string(policy.ReasonOf(r.Err)), MRImage: r.Body.MRImage, TCB: r.Body.TCB, SPKI: r.SPKIHash}
	if r.Err != nil {
		e.Detail = r.Err.Error()
	}
	if src != "" {
		e.Detail = strings.TrimSpace(src + " " + e.Detail)
	}
	g.ev.Record(e)
}

func (g *gate) proxy(rt route) http.Handler {
	u, err := url.Parse(rt.Upstream)
	must(err)
	rp := httputil.NewSingleHostReverseProxy(u)
	if rt.Attest {
		rp.Transport = &http.Transport{
			TLSClientConfig: ratls.ClientConfig(g.v, g.p, func(r ratls.Result) { g.recordVerify("", rt.Upstream, r) }),
			// Short idle lifetime forces periodic re-handshake → re-verification.
			IdleConnTimeout:     30 * time.Second,
			MaxIdleConnsPerHost: 4,
			ForceAttemptHTTP2:   true,
		}
	}
	rp.ModifyResponse = func(resp *http.Response) error {
		e := events.Event{Source: "proxy", Route: rt.Prefix, Upstream: rt.Upstream, Detail: resp.Request.Method + " " + resp.Request.URL.Path}
		if rt.Receipt {
			body, err := g.checkReceipt(resp)
			if err != nil {
				return err // → ErrorHandler: 502 with the reason, recorded there
			}
			e.Attested, e.Reason, e.MRImage, e.TCB = true, "ok", body.MRImage, body.TCB
			resp.Header.Set("X-Attestation", "verified-receipt")
			resp.Header.Set("X-Attested-MR-Image", body.MRImage)
			resp.Header.Set("X-Attested-TCB", fmt.Sprint(body.TCB))
		} else if !rt.Attest {
			e.Reason = string(policy.Unattested)
			resp.Header.Set("X-Attestation", "none")
		} else if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
			// Handshake already passed policy; surface the claims to the caller.
			var q quote.Quote
			_ = json.Unmarshal(ratls.ExtractQuote(resp.TLS.PeerCertificates[0]), &q)
			e.Attested, e.Reason, e.MRImage, e.TCB = true, "ok", q.Body.MRImage, q.Body.TCB
			resp.Header.Set("X-Attestation", "verified")
			resp.Header.Set("X-Attested-MR-Image", q.Body.MRImage)
			resp.Header.Set("X-Attested-TCB", fmt.Sprint(q.Body.TCB))
		}
		g.ev.Record(e)
		return nil
	}
	rp.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		reason := "upstream_error"
		var rej *policy.Rejection
		if errors.As(err, &rej) {
			reason = string(rej.Reason)
		}
		g.ev.Record(events.Event{Source: "proxy", Route: rt.Prefix, Upstream: rt.Upstream, Reason: reason, Detail: err.Error()})
		http.Error(w, "attestation gate: "+reason, http.StatusBadGateway)
	}
	var h http.Handler = rp
	if rt.Receipt {
		h = withReceiptNonce(rp)
	}
	return http.StripPrefix(strings.TrimSuffix(rt.Prefix, "/"), h)
}

type receiptCtx struct{}

type pending struct {
	nonce   string
	reqBody []byte
}

// withReceiptNonce buffers the request body (its hash is in the receipt) and
// adds a fresh nonce the enclave must echo, so a replayed response fails.
func withReceiptNonce(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(io.LimitReader(r.Body, receipt.MaxBody+1))
		if err != nil || len(b) > receipt.MaxBody {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		p := pending{nonce: receipt.NewNonce(), reqBody: b}
		r = r.WithContext(context.WithValue(r.Context(), receiptCtx{}, p))
		r.Body = io.NopCloser(bytes.NewReader(b))
		r.Header.Set(receipt.NonceHeader, p.nonce)
		r.Header.Del(receipt.Header)
		next.ServeHTTP(w, r)
	})
}

// checkReceipt verifies the upstream's receipt against what the gate sent and
// received, then puts the (unchanged) body back for the caller.
func (g *gate) checkReceipt(resp *http.Response) (quote.Body, error) {
	p, _ := resp.Request.Context().Value(receiptCtx{}).(pending)
	b, err := io.ReadAll(io.LimitReader(resp.Body, receipt.MaxBody+1))
	resp.Body.Close()
	if err != nil {
		return quote.Body{}, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(b))
	_, body, err := g.rv.Verify(resp.Header.Get(receipt.Header), receipt.Expect{
		Method: resp.Request.Method, Path: resp.Request.URL.RequestURI(), Status: resp.StatusCode,
		ReqBody: p.reqBody, RespBody: b, Nonce: p.nonce,
	})
	g.ev.Record(events.Event{Source: "verify", Upstream: resp.Request.URL.Host, Attested: err == nil,
		Reason: string(policy.ReasonOf(err)), MRImage: body.MRImage, TCB: body.TCB, Detail: "receipt " + errText(err)})
	return body, err
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// verify dials an upstream, runs RA-TLS verification, and reports the result.
// With ?canary=CASE&expect=REASON it also scores the result as a canary.
func (g *gate) verify(w http.ResponseWriter, r *http.Request) {
	up := r.URL.Query().Get("upstream")
	u, err := url.Parse(up)
	if err != nil || u.Host == "" {
		http.Error(w, "upstream=https://host:port required", 400)
		return
	}
	var res ratls.Result
	seen := false
	cfg := ratls.ClientConfig(g.v, g.p, func(rr ratls.Result) { res, seen = rr, true })
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	d := tls.Dialer{NetDialer: &net.Dialer{}, Config: cfg}
	conn, derr := d.DialContext(ctx, "tcp", u.Host)
	if conn != nil {
		conn.Close()
	}
	if !seen {
		res = ratls.Result{Err: fmt.Errorf("dial: %v", derr)}
	}
	got := string(policy.ReasonOf(res.Err))
	if !seen {
		got = "unreachable"
	}
	cname := r.URL.Query().Get("canary")
	src := ""
	if cname != "" {
		src = "[canary:" + cname + "]"
	}
	g.recordVerify(src, up, res)
	out := map[string]any{"upstream": up, "attested": res.Err == nil, "reason": got, "claims": res.Body}
	if res.Err != nil {
		out["detail"] = res.Err.Error()
	}
	if cname != "" {
		expect := r.URL.Query().Get("expect")
		pass := got == expect
		g.ev.Record(events.Event{Source: "canary", Case: cname, Expect: expect, Reason: got, Pass: &pass, Upstream: up})
		out["canary"], out["expect"], out["pass"] = cname, expect, pass
	}
	writeJSON(w, out)
}

// report accepts a reconcile summary so it shows up next to live traffic.
func (g *gate) report(w http.ResponseWriter, r *http.Request) {
	var counts map[string]int
	if err := json.NewDecoder(r.Body).Decode(&counts); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	g.ev.Record(events.Event{Source: "reconcile", Counts: counts})
	w.WriteHeader(204)
}
