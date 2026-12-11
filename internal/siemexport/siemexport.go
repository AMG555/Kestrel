// Package siemexport maps Kestrel's stored findings onto the vendor-neutral
// formats in internal/siem, so the DB layer stays decoupled from the emitters.
package siemexport

import (
	"bytes"
	"fmt"
	"strings"
	"time"

	"kestrel/internal/database"
	"kestrel/internal/siem"
)

// Findings projects database vulnerabilities onto SIEM findings.
func Findings(vulns []*database.Vulnerability) []siem.Finding {
	out := make([]siem.Finding, 0, len(vulns))
	for _, v := range vulns {
		if v == nil {
			continue
		}
		out = append(out, siem.Finding{
			ID:          v.ID,
			Title:       v.Title,
			Description: v.Description,
			Severity:    v.Severity,
			// Kestrel's severity vocabulary is closed; anything else means
			// Kestrel cannot rate the finding, and the emitter must say so
			// rather than let a collector bucket it on a fabricated score.
			SeverityUnrated: !database.IsKnownFindingSeverity(v.Severity),
			CVSS:            v.CVSSScore,
			CVE:             v.CVE,
			CWE:             strings.TrimSpace(firstNonEmpty(v.CWE, v.Type)),
			Target:          v.Target,
			Confidence:      strings.TrimSpace(firstNonEmpty(v.Confidence, v.Status)),
			Discovered:      v.CreatedAt,
		})
	}
	return out
}

// RenderCEF returns a CEF document (one line per finding) as bytes.
func RenderCEF(vulns []*database.Vulnerability) ([]byte, error) {
	var buf bytes.Buffer
	if err := siem.WriteCEF(&buf, Findings(vulns)); err != nil {
		return nil, fmt.Errorf("render CEF: %w", err)
	}
	return buf.Bytes(), nil
}

// RenderSTIX returns a STIX 2.1 bundle of findings as bytes.
func RenderSTIX(vulns []*database.Vulnerability, now time.Time) ([]byte, error) {
	var buf bytes.Buffer
	if err := siem.WriteSTIX(&buf, Findings(vulns), now); err != nil {
		return nil, fmt.Errorf("render STIX: %w", err)
	}
	return buf.Bytes(), nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
