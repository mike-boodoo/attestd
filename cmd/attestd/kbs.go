package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"time"

	"github.com/mike-boodoo/attestd/internal/events"
	"github.com/mike-boodoo/attestd/internal/kbs"
)

// runKBS is the key broker: secrets go only to attested workloads whose
// measurement the secret's rule names. Every grant and refusal is recorded.
func runKBS(args []string) {
	fs := flag.NewFlagSet("kbs", flag.ExitOnError)
	addr := fs.String("addr", ":7443", "")
	rulesF := fs.String("rules", "secrets.json", `{"GITHUB_TOKEN":{"from_env":"GITHUB_TOKEN","allow":["<mr_image>"]}}`)
	evf := fs.String("events", "kbs-events.jsonl", "audit log of every release and refusal")
	pf := addPolicyFlags(fs)
	fs.Parse(args)

	v, p := pf.build()
	rules, err := kbs.LoadRules(*rulesF)
	must(err)
	ev, err := events.Open(*evf)
	must(err)
	s := &kbs.Server{V: v, P: p, Rules: rules, OnRelease: func(r kbs.Release) {
		ev.Record(events.Event{Source: "kbs", Attested: r.Reason == "ok", Reason: string(r.Reason),
			MRImage: r.MRImage, SPKI: r.SPKI, Detail: r.Name + " " + r.Detail})
		name := r.Name
		if name == "" {
			name = "(refused at handshake)"
		}
		log.Printf("%s secret=%s mr=%.12s… %s", r.Reason, name, r.MRImage, r.Detail)
	}}
	cert, pin, err := kbs.BrokerIdentity([]string{"localhost"})
	must(err)
	log.Printf("broker pin %s, %d rule(s), listening %s", pin, len(rules), *addr)
	srv := &http.Server{Addr: *addr, Handler: s.Handler(), TLSConfig: s.TLSConfig(cert), ReadHeaderTimeout: 10 * time.Second}
	must(srv.ListenAndServeTLS("", ""))
}

// secretSource returns a lookup that reads from the broker when one is
// configured, otherwise from the environment (the pre-broker behaviour).
func secretSource(c *kbs.Client) func(name string) string {
	if c == nil {
		return getenv
	}
	return func(name string) string {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		v, err := c.Get(ctx, name)
		if err != nil {
			log.Fatalf("secret %s: %v", name, err) // fail closed: no env fallback once a broker is set
		}
		return v
	}
}
