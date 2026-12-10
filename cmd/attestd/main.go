// attestd — attested-service toolkit.
//
//	attestd vendor-keygen  --out vendor.key            sim hardware root (stands in for Intel/AMD)
//	attestd measure        FILE                        print MRImage for an image/compose file
//	attestd log            --addr :7000 ...            transparency log
//	attestd publish        --log URL --image FILE      builder publishes expected measurement
//	attestd app            --addr :8443 ...            attested agent service (RA-TLS)
//	attestd gate           --addr :8080 ...            attestation-aware proxy + feedback dashboard
//	attestd canary         --gate URL ...              prove the verifier still says no
//	attestd reconcile      --log URL --platform FILE   destination records vs attested actions
//	attestd review         --app URL --repo O/R ...    ask the attested reviewer to review a PR diff
//	attestd verify-review  --repo O/R --comment ID ... check a review comment's attestation
//	attestd native-post    --platform FILE             simulate a post that bypasses the enclave
//	attestd kbs            --rules FILE ...            key broker: secrets only to attested workloads
//	attestd admit          --log URL ...               Kubernetes admission webhook (confidential pods only)
//	attestd edge           --upstream URL [--tamper]   stand-in for a TLS-terminating CDN edge
//	attestd curl           [-d BODY] URL               request + verify the enclave's receipt
//	attestd bill           --prices F [--invoice F]    rebuild usage from signed statements, check an invoice
//	attestd verify-usage   --receipt F [--prompt F]    check one model call's signed token receipt
package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/mike-boodoo/attestd/internal/egress"
	"github.com/mike-boodoo/attestd/internal/policy"
	"github.com/mike-boodoo/attestd/internal/quote"
	"github.com/mike-boodoo/attestd/internal/tlog"
)

func main() {
	log.SetFlags(log.Ltime | log.Lmsgprefix)
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	log.SetPrefix(cmd + ": ")
	switch cmd {
	case "vendor-keygen":
		fs := flag.NewFlagSet(cmd, flag.ExitOnError)
		out := fs.String("out", "vendor.key", "")
		fs.Parse(args)
		pub, err := quote.WriteVendorKey(*out)
		must(err)
		fmt.Println(hex.EncodeToString(pub))
	case "measure":
		if len(args) != 1 {
			usage()
		}
		b, err := os.ReadFile(args[0])
		must(err)
		fmt.Println(quote.HashHex(b))
	case "log":
		runLog(args)
	case "publish":
		runPublish(args)
	case "app":
		runApp(args)
	case "gate":
		runGate(args)
	case "canary":
		runCanary(args)
	case "reconcile":
		runReconcile(args)
	case "review":
		runReview(args)
	case "verify-review":
		runVerifyReview(args)
	case "kbs":
		runKBS(args)
	case "admit":
		runAdmit(args)
	case "edge":
		runEdge(args)
	case "curl":
		runCurl(args)
	case "verify-usage":
		runVerifyUsage(args)
	case "bill":
		runBill(args)
	case "native-post":
		fs := flag.NewFlagSet(cmd, flag.ExitOnError)
		pf := fs.String("platform", "platform.jsonl", "")
		text := fs.String("text", "posted by hand, not by the agent", "")
		repo := fs.String("repo", "", "post a PR comment on this owner/name instead of a post on x.com")
		fs.Parse(args)
		var id string
		var err error
		if *repo != "" {
			id, err = egress.SimGitHub{Path: *pf}.Write(*repo, *text, "human-native-client")
		} else {
			id, err = (&egress.SimPlatform{Path: *pf}).Write(*text, "human-native-client")
		}
		must(err)
		fmt.Println(id)
	default:
		usage()
	}
}

func runLog(args []string) {
	fs := flag.NewFlagSet("log", flag.ExitOnError)
	addr := fs.String("addr", ":7000", "")
	file := fs.String("file", "tlog.jsonl", "")
	keyf := fs.String("key", "tlog.key", "ed25519 STH signing key (created if missing)")
	tok := fs.String("builder-token", os.Getenv("BUILDER_TOKEN"), "required to publish measurements")
	fs.Parse(args)
	key := loadOrCreateEd25519(*keyf)
	l, err := tlog.Open(*file, key)
	must(err)
	log.Printf("log pubkey %s, %d entries, listening %s", hex.EncodeToString(key.Public().(ed25519.PublicKey)), l.STH().Size, *addr)
	must(listen(*addr, l.Handler(*tok)))
}

func runPublish(args []string) {
	fs := flag.NewFlagSet("publish", flag.ExitOnError)
	logURL := fs.String("log", "http://127.0.0.1:7000", "")
	tok := fs.String("token", os.Getenv("BUILDER_TOKEN"), "")
	mr := fs.String("mr", "", "measurement hex (or use --image)")
	img := fs.String("image", "", "file to measure")
	name := fs.String("name", "", "")
	src := fs.String("source", "", "git rev / build recipe")
	fs.Parse(args)
	if *img != "" {
		b, err := os.ReadFile(*img)
		must(err)
		*mr = quote.HashHex(b)
	}
	must(tlog.Client{Base: *logURL, Token: *tok}.Post("/v1/measurement", tlog.Measurement{MRImage: *mr, Name: *name, Source: *src}))
	fmt.Println(*mr)
}

// policyFlags wires the same verification policy into gate, canary and reconcile.
type policyFlags struct {
	vendorPub *string
	minTCB    *uint
	maxAge    *time.Duration
	logURL    *string
}

func addPolicyFlags(fs *flag.FlagSet) policyFlags {
	return policyFlags{
		vendorPub: fs.String("vendor-pub", os.Getenv("VENDOR_PUB"), "comma-separated hex ed25519 vendor roots (sim backend)"),
		minTCB:    fs.Uint("min-tcb", 3, "minimum TCB security version"),
		maxAge:    fs.Duration("max-age", 24*time.Hour, "max quote age (0 = none)"),
		logURL:    fs.String("log", "http://127.0.0.1:7000", "transparency log"),
	}
}

func (pf policyFlags) build() (quote.Verifier, policy.Policy) {
	var roots []ed25519.PublicKey
	for _, h := range strings.Split(*pf.vendorPub, ",") {
		b, err := hex.DecodeString(strings.TrimSpace(h))
		if err != nil || len(b) != ed25519.PublicKeySize {
			log.Fatalf("bad --vendor-pub %q", h)
		}
		roots = append(roots, b)
	}
	return quote.SimVerifier{Roots: roots}, policy.Policy{
		MinTCB: uint32(*pf.minTCB),
		MaxAge: *pf.maxAge,
		Allow:  &tlog.Allowlist{C: tlog.Client{Base: *pf.logURL}, TTL: 5 * time.Second},
	}
}

func loadOrCreateEd25519(path string) ed25519.PrivateKey {
	if k, err := quote.ReadVendorKey(path); err == nil {
		return k
	}
	_, err := quote.WriteVendorKey(path)
	must(err)
	k, err := quote.ReadVendorKey(path)
	must(err)
	return k
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: attestd {vendor-keygen|measure|log|publish|app|gate|canary|reconcile|review|verify-review|native-post|kbs|admit|edge|curl|bill|verify-usage} [flags]")
	os.Exit(2)
}
