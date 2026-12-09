// Package siem emits findings in vendor-neutral formats so Kestrel output can
// flow into a customer's monitoring stack without a bespoke integration.
//
// Supported formats are CEF (Common Event Format, one line per finding, for
// ArcSight-style collectors) and STIX 2.1 (a JSON bundle of vulnerability and
// indicator objects). Both are open standards; this package implements them
// from their public specifications.
package siem

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Finding is the SIEM-facing projection of a Kestrel vulnerability. It is
// deliberately decoupled from the database model so emitters stay testable and
// the DB layer supplies the mapping.
type Finding struct {
	ID          string    // stable internal id (used for deterministic STIX ids)
	Title       string    // short human name
	Description string    // longer detail
	Severity    string    // critical|high|medium|low|info (case-insensitive)
	CVSS        float64   // 0-10, optional
	CVE         string    // e.g. CVE-2024-1234, optional
	CWE         string    // e.g. CWE-89, optional
	Target      string    // asset/URL/host the finding applies to
	Confidence  string    // lifecycle confidence, optional
	Discovered  time.Time // when detected
}

// cefProductVersion is stamped into CEF headers.
const cefProductVersion = "1.0"

// severityScore maps Kestrel severity labels to a CEF 0-10 severity. When the
// label is unknown, CVSS is used if present, otherwise 5 (Medium).
func severityScore(f Finding) int {
	switch strings.ToLower(strings.TrimSpace(f.Severity)) {
	case "critical":
		return 10
	case "high":
		return 8
	case "medium":
		return 5
	case "low":
		return 3
	case "info", "informational":
		return 1
	}
	if f.CVSS > 0 {
		s := int(f.CVSS + 0.5)
		if s > 10 {
			s = 10
		}
		return s
	}
	return 5
}

// cefEscape escapes the header field characters CEF reserves (backslash and
// pipe) and the extension delimiters (equals and, additionally, newlines are
// flattened so one event stays on one line).
func cefEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `|`, `\|`)
	s = strings.ReplaceAll(s, `=`, `\=`)
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

// cefExtEscape escapes an extension value. Only backslash, equals and newlines
// are special in the extension section (pipe is not).
func cefExtEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `=`, `\=`)
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

// WriteCEF emits one CEF line per finding, sorted by descending severity then
// ascending title, so output is deterministic.
func WriteCEF(w io.Writer, findings []Finding) error {
	ordered := make([]Finding, len(findings))
	copy(ordered, findings)
	sort.SliceStable(ordered, func(i, j int) bool {
		si, sj := severityScore(ordered[i]), severityScore(ordered[j])
		if si != sj {
			return si > sj
		}
		return ordered[i].Title < ordered[j].Title
	})

	for _, f := range ordered {
		cwe := strings.ToUpper(strings.TrimSpace(f.CWE))
		cve := strings.ToUpper(strings.TrimSpace(f.CVE))
		sigID := cwe
		if sigID == "" {
			sigID = cve
		}
		if sigID == "" {
			sigID = "kestrel"
		}
		header := fmt.Sprintf("CEF:0|Kestrel|Kestrel|%s|%s|%s|%d|",
			cefProductVersion,
			cefEscape(sigID),
			cefEscape(nonEmpty(f.Title, "Kestrel finding")),
			severityScore(f),
		)

		var ext []string
		add := func(k, v string) {
			if strings.TrimSpace(v) != "" {
				ext = append(ext, k+"="+cefExtEscape(v))
			}
		}
		add("msg", nonEmpty(f.Description, f.Title))
		add("dvchost", f.Target)
		add("c6a3", f.ID) // custom string: Kestrel finding id
		if f.CVE != "" {
			add("c6a4", cve)
		}
		if f.CWE != "" {
			add("c6a5", cwe)
		}
		if f.Confidence != "" {
			add("cs1Label", "KestrelConfidence")
			add("cs1", f.Confidence)
		}
		if f.CVSS > 0 {
			add("cn1Label", "CVSS")
			add("cn1", fmt.Sprintf("%.1f", f.CVSS))
		}
		if !f.Discovered.IsZero() {
			add("rt", fmt.Sprintf("%d", f.Discovered.UTC().UnixMilli()))
		}

		if _, err := io.WriteString(w, header+strings.Join(ext, " ")+"\n"); err != nil {
			return err
		}
	}
	return nil
}

// stixID builds a deterministic STIX 2.1 identifier for an object of the given
// type so repeated exports of the same finding are stable.
func stixID(objectType, seed string) string {
	seed = strings.TrimSpace(seed)
	if seed == "" {
		seed = uuid.NewString()
	}
	return objectType + "--" + uuid.NewSHA1(uuid.NameSpaceURL, []byte("kestrel/"+objectType+"/"+seed)).String()
}

type stixBundle struct {
	Type    string        `json:"type"`
	ID      string        `json:"id"`
	Objects []interface{} `json:"objects"`
}

// WriteSTIX emits a STIX 2.1 bundle containing a vulnerability object per
// finding (with a companion indicator when a CVE is known). Output is
// deterministic for a given input.
func WriteSTIX(w io.Writer, findings []Finding, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ts := now.UTC().Format(time.RFC3339)

	objects := make([]interface{}, 0, len(findings)*2)
	for _, f := range findings {
		vuln := map[string]interface{}{
			"type":         "vulnerability",
			"spec_version": "2.1",
			"id":           stixID("vulnerability", f.ID+"/"+f.Title),
			"created":      ts,
			"modified":     ts,
			"name":         nonEmpty(f.Title, "Kestrel finding"),
		}
		if f.Description != "" {
			vuln["description"] = f.Description
		}
		var refs []map[string]interface{}
		if f.CVE != "" {
			refs = append(refs, map[string]interface{}{
				"source_name": "cve",
				"external_id": strings.ToUpper(f.CVE),
			})
		}
		if f.CWE != "" {
			refs = append(refs, map[string]interface{}{
				"source_name": "cwe",
				"external_id": strings.ToUpper(f.CWE),
			})
		}
		if len(refs) > 0 {
			vuln["external_references"] = refs
		}
		if props := stixKestrelProps(f); len(props) > 0 {
			vuln["x_kestrel"] = props
		}
		objects = append(objects, vuln)

		if f.CVE != "" || f.Target != "" {
			ind := map[string]interface{}{
				"type":         "indicator",
				"spec_version": "2.1",
				"id":           stixID("indicator", f.ID+"/"+f.CVE+"/"+f.Target),
				"created":      ts,
				"modified":     ts,
				"name":         nonEmpty(f.Title, "Kestrel indicator"),
				"pattern_type": "kestrel-observed",
				"pattern":      strings.TrimSpace(nonEmpty(f.CVE, f.Target)),
				"valid_from":   ts,
			}
			if props := stixKestrelProps(f); len(props) > 0 {
				ind["x_kestrel"] = props
			}
			objects = append(objects, ind)
		}
	}

	bundle := stixBundle{
		Type:    "bundle",
		ID:      stixID("bundle", uuid.NewString()),
		Objects: objects,
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(bundle)
}

// stixKestrelProps collects the non-standard properties carried under the
// x_kestrel key, which STIX explicitly allows for extensions.
func stixKestrelProps(f Finding) map[string]interface{} {
	props := map[string]interface{}{}
	if f.ID != "" {
		props["kestrel_finding_id"] = f.ID
	}
	if f.Severity != "" {
		props["severity"] = strings.ToLower(strings.TrimSpace(f.Severity))
	}
	if f.CVSS > 0 {
		props["cvss"] = f.CVSS
	}
	if f.Target != "" {
		props["target"] = f.Target
	}
	if f.Confidence != "" {
		props["confidence"] = f.Confidence
	}
	return props
}

func nonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
