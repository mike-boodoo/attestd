package main

import (
	"flag"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/mike-boodoo/attestd/internal/admit"
	"github.com/mike-boodoo/attestd/internal/events"
	"github.com/mike-boodoo/attestd/internal/tlog"
)

// runAdmit is the Kubernetes validating webhook: confidential runtime class,
// digest-pinned images, published initdata. Kubernetes requires HTTPS; give it
// the cert-manager (or kubeadm) issued pair. --http is for local testing.
func runAdmit(args []string) {
	fs := flag.NewFlagSet("admit", flag.ExitOnError)
	addr := fs.String("addr", ":8442", "")
	cert := fs.String("tls-cert", "/tls/tls.crt", "")
	key := fs.String("tls-key", "/tls/tls.key", "")
	plain := fs.Bool("http", false, "serve plain HTTP (local testing only; the API server will not call it)")
	rcs := fs.String("runtime-classes", "kata-qemu-snp,kata-qemu-tdx", "RuntimeClasses that give each pod its own confidential VM")
	ann := fs.String("initdata-annotation", admit.DefaultInitDataAnnotation, "")
	logURL := fs.String("log", "http://127.0.0.1:7000", "transparency log holding published measurements")
	evf := fs.String("events", "admit-events.jsonl", "")
	fs.Parse(args)

	ev, err := events.Open(*evf)
	must(err)
	c := admit.Config{
		RuntimeClasses:     strings.Split(*rcs, ","),
		InitDataAnnotation: *ann,
		Allow:              &tlog.Allowlist{C: tlog.Client{Base: *logURL}, TTL: 5 * time.Second},
		OnDecision: func(d admit.Decision) {
			ev.Record(events.Event{Source: "admit", Attested: d.Reason == "ok", Reason: string(d.Reason),
				MRImage: d.MRImage, Detail: d.Namespace + "/" + d.Name + " " + d.Detail})
			log.Printf("%s %s/%s %s", d.Reason, d.Namespace, d.Name, d.Detail)
		},
	}
	mux := http.NewServeMux()
	mux.Handle("POST /validate", c.Handler())
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })
	srv := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	log.Printf("admission webhook on %s/validate (runtime classes %s)", *addr, *rcs)
	if *plain {
		must(srv.ListenAndServe())
	}
	must(srv.ListenAndServeTLS(*cert, *key))
}
