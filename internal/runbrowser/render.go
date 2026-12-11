package runbrowser

import (
	"bytes"
	"fmt"
	"html/template"
	"time"
)

// htmlTemplate is a single self-contained page: no external assets, so a CI job
// can drop the file anywhere and open it. Every value is escaped by
// html/template.
var htmlTemplate = template.Must(template.New("runs").Funcs(template.FuncMap{
	"when": func(t time.Time) string {
		if t.IsZero() {
			return "—"
		}
		return t.UTC().Format(time.RFC3339)
	},
	"complete": func(r Run) string {
		switch {
		case r.Complete == nil:
			return "—"
		case *r.Complete:
			return "complete"
		default:
			return "incomplete"
		}
	},
	"findings": func(r Run) string {
		if r.Findings == nil {
			return "—"
		}
		if r.FindingsUnrated != nil && *r.FindingsUnrated > 0 {
			return fmt.Sprintf("%d (%d unrated)", *r.Findings, *r.FindingsUnrated)
		}
		return fmt.Sprintf("%d", *r.Findings)
	},
	"verify": func(r Run) string {
		switch {
		case r.LoadError != "":
			return "unreadable"
		case r.VerifyError != "":
			return "tampered"
		case r.Verified:
			return "ok"
		default:
			return "—"
		}
	},
	"clean": func(r Run) bool {
		return r.VerifyError == "" && r.LoadError == "" && (r.Complete == nil || *r.Complete)
	},
}).Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Kestrel runs</title>
<style>
body { font: 14px/1.5 system-ui, sans-serif; margin: 2rem; color: #1b1f23; }
h1 { font-size: 1.4rem; }
table { border-collapse: collapse; width: 100%; margin-top: 1rem; }
th, td { text-align: left; padding: 6px 10px; border-bottom: 1px solid #e1e4e8; vertical-align: top; }
th { background: #f6f8fa; }
tr.bad { background: #fff5f5; }
code { font-family: ui-monospace, monospace; font-size: 12px; }
</style>
</head>
<body>
<h1>Kestrel run browser</h1>
<p>{{len .}} run(s) discovered.</p>
<table>
<thead><tr><th>Directory</th><th>Project</th><th>Created</th><th>Artifacts</th><th>Verify</th><th>Assessment</th><th>Findings</th><th>Checkpoint</th><th>Digest</th></tr></thead>
<tbody>
{{range .}}<tr{{if not (clean .)}} class="bad"{{end}}>
<td><code>{{.Dir}}</code></td>
<td>{{if .Project}}{{.Project}}{{else}}—{{end}}</td>
<td>{{when .CreatedAt}}</td>
<td>{{.Artifacts}}</td>
<td>{{verify .}}{{if .VerifyError}} <code>{{.VerifyError}}</code>{{end}}{{if .LoadError}} <code>{{.LoadError}}</code>{{end}}</td>
<td>{{complete .}}{{if .Reasons}} — {{range $i, $r := .Reasons}}{{if $i}}, {{end}}{{$r}}{{end}}{{end}}</td>
<td>{{findings .}}</td>
<td>{{if .Checkpoint}}{{.Checkpoint}}{{else}}—{{end}}</td>
<td>{{if .Digest}}<code>{{.Digest}}</code>{{else}}—{{end}}</td>
</tr>
{{end}}</tbody>
</table>
</body>
</html>
`))

// RenderHTML renders the discovered runs as one self-contained HTML page.
func RenderHTML(runs []Run) ([]byte, error) {
	var buf bytes.Buffer
	if err := htmlTemplate.Execute(&buf, runs); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
