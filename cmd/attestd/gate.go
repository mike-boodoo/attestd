package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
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
)

type route struct {
	Prefix   string `json:"prefix"`
	Upstream string `json:"upstream"`
	Attest   bool   `json:"attest"`
}

type gate struct {
	v      quote.Verifier
	p      policy.Policy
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
	g := &gate{v: v, p: p, ev: ev, routes: routes}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /_gate/", g.dashboard)
	mux.HandleFunc("GET /_gate/api/stats", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, ev.Stats()) })
	mux.HandleFunc("GET /_gate/api/events", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, ev.Recent(200)) })
	mux.HandleFunc("GET /_gate/verify", g.verify)
	mux.HandleFunc("POST /_gate/report", g.report)
	for _, rt := range routes {
		mux.Handle(rt.Prefix, g.proxy(rt))
		log.Printf("route %s → %s attest=%v", rt.Prefix, rt.Upstream, rt.Attest)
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
		if !rt.Attest {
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
	return http.StripPrefix(strings.TrimSuffix(rt.Prefix, "/"), rp)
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
