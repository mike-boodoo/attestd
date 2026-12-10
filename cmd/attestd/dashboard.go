package main

import (
	"fmt"
	"html/template"
	"net/http"
	"sort"

	"github.com/mike-boodoo/attestd/internal/events"
)

var dashT = template.Must(template.New("d").Funcs(template.FuncMap{
	"pct": fmtPct,
	"short": func(s string) string {
		if len(s) > 12 {
			return s[:12] + "…"
		}
		return s
	},
}).Parse(`<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="refresh" content="5"><title>attestd gate</title>
<style>
:root{--bg:#0f1115;--fg:#e6e6e6;--mut:#8a8f98;--ok:#3fb950;--bad:#f85149;--warn:#d29922;--card:#171a21;--line:#262b36}
@media (prefers-color-scheme: light){:root{--bg:#fafafa;--fg:#1b1f24;--mut:#5b636e;--card:#fff;--line:#e3e6ea}}
body{margin:0;font:14px/1.45 ui-sans-serif,system-ui,sans-serif;background:var(--bg);color:var(--fg)}
main{max-width:1000px;margin:0 auto;padding:20px}
h1{font-size:18px;margin:0 0 4px} h2{font-size:13px;text-transform:uppercase;letter-spacing:.06em;color:var(--mut);margin:24px 0 8px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}
.tile{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px}
.tile b{display:block;font-size:24px;font-variant-numeric:tabular-nums}
.tile span{color:var(--mut);font-size:12px}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:8px;overflow:hidden}
td,th{padding:6px 10px;border-bottom:1px solid var(--line);text-align:left;font-size:13px}
th{color:var(--mut);font-weight:500}
.ok{color:var(--ok)} .bad{color:var(--bad)} .warn{color:var(--warn)}
code{font:12px ui-monospace,monospace}
.alert{background:var(--card);border-left:3px solid var(--bad);padding:8px 12px;margin:6px 0;border-radius:4px}
.allgood{border-left-color:var(--ok)}
</style></head><body><main>
<h1>Attestation gate</h1><div style="color:var(--mut)">Is attestation covering the traffic, and does it still say no?</div>

<h2>Health</h2>
{{if .S.Alerts}}{{range .S.Alerts}}<div class="alert">{{.}}</div>{{end}}
{{else}}<div class="alert allgood">Coverage, canaries and reconciliation all clean.</div>{{end}}

<div class="grid" style="margin-top:10px">
 <div class="tile"><b class="{{if ge .S.Coverage 0.999}}ok{{else}}warn{{end}}">{{pct .S.Coverage}}</b><span>coverage (attested ÷ requests)</span></div>
 <div class="tile"><b>{{.S.Requests}}</b><span>requests via gate</span></div>
 <div class="tile"><b class="{{if .S.UnattestedReqs}}warn{{end}}">{{.S.UnattestedReqs}}</b><span>unattested route</span></div>
 <div class="tile"><b class="{{if .S.RejectedReqs}}bad{{end}}">{{.S.RejectedReqs}}</b><span>blocked by policy</span></div>
 <div class="tile"><b class="{{if .S.CanaryHealthy}}ok{{else}}bad{{end}}">{{len .S.Canaries}}</b><span>canary cases {{if .S.CanaryHealthy}}all rejecting{{else}}NOT healthy{{end}}</span></div>
</div>

<h2>Verifications by reason</h2>
<table><tr><th>reason</th><th>count</th></tr>
{{range .Reasons}}<tr><td class="{{if eq .K "ok"}}ok{{else}}bad{{end}}">{{.K}}</td><td>{{.V}}</td></tr>{{else}}<tr><td colspan=2>none yet</td></tr>{{end}}</table>

<h2>Canaries (must reject for the expected reason)</h2>
<table><tr><th>case</th><th>expect</th><th>got</th><th></th></tr>
{{range .S.Canaries}}<tr><td>{{.Case}}</td><td><code>{{.Expect}}</code></td><td><code>{{.Got}}</code></td><td class="{{if .Pass}}ok{{else}}bad{{end}}">{{if .Pass}}✓{{else}}✗{{end}}</td></tr>
{{else}}<tr><td colspan=4>never run — run <code>attestd canary</code></td></tr>{{end}}</table>

<h2>Reconciliation (destination vs attested log)</h2>
{{if .S.LastReconcile}}<table><tr><th>attested</th><th>bypass</th><th>orphan</th><th>invalid</th><th>at</th></tr>
<tr><td class="ok">{{index .S.LastReconcile "attested"}}</td><td class="{{if index .S.LastReconcile "bypass"}}bad{{end}}">{{index .S.LastReconcile "bypass"}}</td>
<td class="{{if index .S.LastReconcile "orphan"}}warn{{end}}">{{index .S.LastReconcile "orphan"}}</td><td class="{{if index .S.LastReconcile "invalid"}}bad{{end}}">{{index .S.LastReconcile "invalid"}}</td>
<td>{{.S.ReconcileTime.Format "15:04:05"}}</td></tr></table>
{{else}}<div style="color:var(--mut)">never run — run <code>attestd reconcile --gate …</code></div>{{end}}

<h2>Measurements seen</h2>
<table><tr><th>mr_image</th><th>verifications</th></tr>
{{range $k,$v := .S.Measurements}}<tr><td><code>{{short $k}}</code></td><td>{{$v}}</td></tr>{{else}}<tr><td colspan=2>none</td></tr>{{end}}</table>

<h2>Recent events</h2>
<table><tr><th>time</th><th>source</th><th>reason</th><th>detail</th></tr>
{{range .Recent}}<tr><td>{{.Time.Format "15:04:05"}}</td><td>{{.Source}}</td>
<td class="{{if or .Attested (eq .Reason "ok")}}ok{{else if eq .Reason "unattested_route"}}warn{{else if .Reason}}bad{{end}}">{{.Reason}}{{if .Case}} ({{.Case}}){{end}}</td>
<td><code>{{short .MRImage}}</code> {{.Detail}}</td></tr>{{end}}</table>
</main></body></html>`))

type kv struct {
	K string
	V int
}

func (g *gate) dashboard(w http.ResponseWriter, r *http.Request) {
	s := g.ev.Stats()
	var reasons []kv
	for k, v := range s.ByReason {
		reasons = append(reasons, kv{k, v})
	}
	sort.Slice(reasons, func(i, j int) bool { return reasons[i].V > reasons[j].V })
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = dashT.Execute(w, struct {
		S       events.Stats
		Reasons []kv
		Recent  []events.Event
	}{s, reasons, g.ev.Recent(40)})
}

func fmtPct(f float64) string { return fmt.Sprintf("%.1f%%", f*100) }
