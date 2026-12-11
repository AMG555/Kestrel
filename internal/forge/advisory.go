package forge

import (
	"encoding/json"
	"fmt"
	"strings"
)

// ParseAdvisory normalizes an advisory document. It accepts a CVE JSON 5.x
// record (extracting the metadata, English description, affected products,
// weaknesses, references and severity), a small {id,title,description,severity}
// object, or plain text (the first non-empty line becomes the title and the
// whole document the description). Only a document with nothing usable is an
// error.
func ParseAdvisory(data []byte) (Advisory, error) {
	text := strings.TrimSpace(string(data))
	if text == "" {
		return Advisory{}, fmt.Errorf("advisory is empty")
	}

	if json.Valid(data) {
		if a, ok := parseCVE5(data); ok {
			return a, nil
		}
		if a, ok := parseSimpleJSON(data); ok {
			return a, nil
		}
	}

	// Plain text fallback: the first line is the title, the whole text is the
	// description.
	lines := strings.Split(text, "\n")
	title := strings.TrimSpace(strings.TrimLeft(lines[0], "#"))
	title = strings.TrimSpace(strings.TrimPrefix(title, "Title:"))
	if title == "" {
		title = firstNonEmptyLine(lines)
	}
	return Advisory{Title: title, Description: text}, nil
}

type cve5 struct {
	CVEMetadata struct {
		CVEID string `json:"cveId"`
		State string `json:"state"`
	} `json:"cveMetadata"`
	Containers struct {
		CNA struct {
			Title        string `json:"title"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Affected []struct {
				Vendor  string `json:"vendor"`
				Product string `json:"product"`
			} `json:"affected"`
			ProblemTypes []struct {
				Descriptions []struct {
					Description string `json:"description"`
					Lang        string `json:"lang"`
					Type        string `json:"type"`
				} `json:"descriptions"`
			} `json:"problemTypes"`
			References []struct {
				URL string `json:"url"`
			} `json:"references"`
			Metrics []struct {
				CVSSV31 *struct {
					BaseSeverity string `json:"baseSeverity"`
				} `json:"cvssV3_1"`
				CVSSV30 *struct {
					BaseSeverity string `json:"baseSeverity"`
				} `json:"cvssV3_0"`
			} `json:"metrics"`
		} `json:"cna"`
	} `json:"containers"`
}

func parseCVE5(data []byte) (Advisory, bool) {
	var rec cve5
	if err := json.Unmarshal(data, &rec); err != nil {
		return Advisory{}, false
	}
	cna := rec.Containers.CNA
	if rec.CVEMetadata.CVEID == "" && cna.Title == "" && len(cna.Descriptions) == 0 {
		return Advisory{}, false
	}

	a := Advisory{
		ID:    strings.TrimSpace(rec.CVEMetadata.CVEID),
		Title: strings.TrimSpace(cna.Title),
	}
	a.Description = pickEnglish(cna.Descriptions)
	for _, aff := range cna.Affected {
		label := strings.TrimSpace(strings.TrimSpace(aff.Vendor + " " + aff.Product))
		if label != "" {
			a.AffectedProducts = appendUnique(a.AffectedProducts, label)
		}
	}
	for _, pt := range cna.ProblemTypes {
		for _, d := range pt.Descriptions {
			v := strings.TrimSpace(d.Description)
			if v != "" {
				a.CWEs = appendUnique(a.CWEs, v)
			}
		}
	}
	for _, ref := range cna.References {
		if u := strings.TrimSpace(ref.URL); u != "" {
			a.References = appendUnique(a.References, u)
		}
	}
	for _, m := range cna.Metrics {
		switch {
		case m.CVSSV31 != nil && m.CVSSV31.BaseSeverity != "":
			a.Severity = strings.ToLower(strings.TrimSpace(m.CVSSV31.BaseSeverity))
		case m.CVSSV30 != nil && m.CVSSV30.BaseSeverity != "":
			a.Severity = strings.ToLower(strings.TrimSpace(m.CVSSV30.BaseSeverity))
		}
		if a.Severity != "" {
			break
		}
	}
	if a.Title == "" {
		a.Title = firstLine(a.Description)
	}
	return a, true
}

func pickEnglish(ds []struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}) string {
	for _, d := range ds {
		if strings.EqualFold(d.Lang, "en") && strings.TrimSpace(d.Value) != "" {
			return strings.TrimSpace(d.Value)
		}
	}
	for _, d := range ds {
		if strings.TrimSpace(d.Value) != "" {
			return strings.TrimSpace(d.Value)
		}
	}
	return ""
}

func parseSimpleJSON(data []byte) (Advisory, bool) {
	var obj struct {
		ID          string `json:"id"`
		CVE         string `json:"cve"`
		Title       string `json:"title"`
		Description string `json:"description"`
		Severity    string `json:"severity"`
	}
	if err := json.Unmarshal(data, &obj); err != nil {
		return Advisory{}, false
	}
	id := strings.TrimSpace(obj.ID)
	if id == "" {
		id = strings.TrimSpace(obj.CVE)
	}
	if id == "" && obj.Title == "" && obj.Description == "" {
		return Advisory{}, false
	}
	a := Advisory{
		ID:          id,
		Title:       strings.TrimSpace(obj.Title),
		Description: strings.TrimSpace(obj.Description),
		Severity:    strings.ToLower(strings.TrimSpace(obj.Severity)),
	}
	if a.Title == "" {
		a.Title = firstLine(a.Description)
	}
	return a, true
}

func appendUnique(list []string, v string) []string {
	for _, existing := range list {
		if existing == v {
			return list
		}
	}
	return append(list, v)
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

func firstNonEmptyLine(lines []string) string {
	for _, l := range lines {
		if t := strings.TrimSpace(l); t != "" {
			return t
		}
	}
	return "advisory"
}

// BuildPrompt returns the system and user prompts that ask a model to draft a
// chain template grounded only in the advisory. The schema and its closed
// vocabulary are stated explicitly, because the draft is validated against
// exactly that schema.
func BuildPrompt(a Advisory) (system, user string) {
	system = strings.TrimSpace(`You draft attack-chain templates for Kestrel from a security advisory.
Return ONLY a JSON object, no prose and no Markdown fences, matching exactly:
{
  "id": "kebab-case-id",
  "name": "Short human name",
  "description": "One sentence describing the chain this template lays out.",
  "match": {"types": ["short-type-needle"], "title_contains": ["title substring"]},
  "steps": [
    {"id": "target", "type": "target", "label": "Engagement target", "risk_score": 10},
    {"id": "detect", "type": "tool", "label": "Detect: ...", "risk_score": 20, "weight": 8},
    {"id": "finding", "type": "vulnerability", "label": "Suspected ...", "risk_score": 70, "edge_type": "leads_to", "weight": 7},
    {"id": "verify", "type": "exploit", "label": "Verify: ...", "verified": true, "risk_score": 70, "edge_type": "exploits", "weight": 9},
    {"id": "report", "type": "vulnerability", "label": "Confirmed ... (reported)", "risk_score": 80, "edge_type": "enables", "weight": 6}
  ]
}
Hard rules:
- Ground the template ONLY in the advisory. Do not invent products, endpoints, parameters or exploit details the advisory does not state.
- A template is structure only: no payloads, no target-specific values, no code.
- The first step type must be "target".
- Exactly one step must carry "verified": true, marking the non-LLM verification checkpoint.
- "type" is one of target|tool|vulnerability|exploit; "edge_type" is one of leads_to|exploits|enables|depends_on.
- risk_score is 0-100; weight is 0-10.
- "match" must name at least one type or title needle so the template is opt-in, never a catch-all.
- Use at least three steps. Step ids are unique and lower-case.
- Output one JSON object only.`)
	user = fmt.Sprintf(`Advisory
ID: %s
Title: %s
Severity: %s
Weaknesses: %s
Affected: %s

Description:
%s`,
		dash(a.ID), dash(a.Title), dash(a.Severity),
		dash(strings.Join(a.CWEs, ", ")),
		dash(strings.Join(a.AffectedProducts, ", ")),
		strings.TrimSpace(a.Description))
	return system, user
}

func dash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "(none)"
	}
	return s
}
