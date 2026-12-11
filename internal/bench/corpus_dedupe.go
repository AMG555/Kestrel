package bench

import (
	"encoding/json"
	"fmt"

	"kestrel/internal/dedupe"
)

// dedupeCorpusVersion is bumped when a case or its ground truth changes.
const dedupeCorpusVersion = "1"

// dedupeCorpus scores Kestrel's deterministic near-duplicate analyzer against
// labeled finding sets. A unit is an unordered pair of finding ids the analyzer
// placed in the same cluster; the ground truth is the pairs that really do
// describe one issue.
//
// The corpus pins the analyzer's *documented* contract — it merges findings that
// are the same issue, and leaves apart findings that are clearly different
// issues (a different weakness, or a different asset). It deliberately does not
// include the ambiguous band, the similar-but-not-confident pairs the package
// routes to an optional adjudicator, because leaving those apart is by design;
// scoring them here would call the analyzer's own contract a miss.
func dedupeCorpus() Corpus {
	return Corpus{
		Name:    DedupeCorpusName,
		Version: dedupeCorpusVersion,
		Description: "Near-duplicate grouping: findings that describe one issue are " +
			"clustered, and clearly different findings are not.",
		Stage: dedupeStage,
		Cases: []Case{
			dedupeExactCase(),
			dedupeTrimCase(),
			dedupeEvidenceCase(),
			dedupeSplitTypeCase(),
			dedupeSplitHostCase(),
		},
	}
}

// dedupeFinding is the compact on-disk shape a dedupe case carries; it maps onto
// dedupe.Finding, the analyzer's input.
type dedupeFinding struct {
	ID           string `json:"id"`
	Title        string `json:"title"`
	Type         string `json:"type"`
	CWE          string `json:"cwe"`
	Target       string `json:"target"`
	Evidence     string `json:"evidence"`
	Reproduction string `json:"reproduction"`
	Severity     string `json:"severity"`
	Status       string `json:"status"`
}

// dedupeStage decodes a case's findings, runs the real analyzer, and emits every
// unordered pair of members that share a cluster.
func dedupeStage(c Case) ([]Unit, error) {
	var in []dedupeFinding
	if err := json.Unmarshal([]byte(c.Input), &in); err != nil {
		return nil, fmt.Errorf("dedupe corpus: decode findings: %w", err)
	}
	findings := make([]dedupe.Finding, 0, len(in))
	for _, f := range in {
		findings = append(findings, dedupe.Finding{
			ID:           f.ID,
			Title:        f.Title,
			Type:         f.Type,
			CWE:          f.CWE,
			Target:       f.Target,
			Evidence:     f.Evidence,
			Reproduction: f.Reproduction,
			Severity:     f.Severity,
			Status:       f.Status,
		})
	}
	result := dedupe.Analyze(findings, dedupe.Options{})
	var pairs []Unit
	for _, cluster := range result.Clusters {
		ids := make([]string, 0, len(cluster.Members))
		for _, m := range cluster.Members {
			ids = append(ids, m.Finding.ID)
		}
		for i := 0; i < len(ids); i++ {
			for j := i + 1; j < len(ids); j++ {
				pairs = append(pairs, pairKey(ids[i], ids[j]))
			}
		}
	}
	return pairs, nil
}

// pairKey canonicalizes an unordered pair so the same two ids always produce the
// same key regardless of which order the analyzer reported them in.
func pairKey(a, b string) string {
	if a > b {
		a, b = b, a
	}
	return a + "=" + b
}

func dedupeExactCase() Case {
	return Case{
		ID:     "DED-EXACT-01",
		Corpus: DedupeCorpusName,
		Note:   "a finding recorded twice verbatim is one issue; an unrelated third is its own",
		Input: `[
  {"id":"f1","title":"SQL Injection in Product Search","cwe":"CWE-89","target":"https://shop.example.com/rest/products/search","evidence":"q=' returned SQLITE_ERROR: unrecognized token","severity":"high","status":"open"},
  {"id":"f2","title":"SQL Injection in Product Search","cwe":"CWE-89","target":"https://shop.example.com/rest/products/search","evidence":"q=' returned SQLITE_ERROR: unrecognized token","severity":"high","status":"open"},
  {"id":"f3","title":"Missing Security Headers on the API Gateway","cwe":"CWE-693","target":"https://api.example.com/","evidence":"No HSTS, CSP or X-Content-Type-Options header was returned","severity":"low","status":"open"}
]`,
		Want: []Unit{"f1=f2"},
	}
}

func dedupeTrimCase() Case {
	return Case{
		ID:     "DED-TRIM-01",
		Corpus: DedupeCorpusName,
		Note:   "the same finding differing only in case and spacing is one issue",
		Input: `[
  {"id":"f1","title":"Stored Cross-Site Scripting in the profile bio","cwe":"CWE-79","target":"https://app.example.com/profile","evidence":"bio=<img src=x onerror=alert(1)> persisted and executed on reload","severity":"high","status":"open"},
  {"id":"f2","title":"stored  cross-site scripting in the Profile Bio ","cwe":"CWE-79","target":"https://app.example.com/profile","evidence":"bio=<img src=x onerror=alert(1)> persisted and executed on reload","severity":"high","status":"open"}
]`,
		Want: []Unit{"f1=f2"},
	}
}

func dedupeEvidenceCase() Case {
	return Case{
		ID:     "DED-EVIDENCE-01",
		Corpus: DedupeCorpusName,
		Note:   "one report adds an evidence paragraph; the title and target are unchanged",
		Input: `[
  {"id":"f1","title":"Reflected XSS in the search parameter","cwe":"CWE-79","target":"https://shop.example.com/search","evidence":"q=<script>alert(1)</script> was reflected unencoded","severity":"medium","status":"open"},
  {"id":"f2","title":"Reflected XSS in the search parameter","cwe":"CWE-79","target":"https://shop.example.com/search","evidence":"q=<script>alert(1)</script> was reflected unencoded in the HTML response body, which the browser then executed","severity":"medium","status":"open"}
]`,
		Want: []Unit{"f1=f2"},
	}
}

func dedupeSplitTypeCase() Case {
	return Case{
		ID:     "DED-SPLIT-TYPE-01",
		Corpus: DedupeCorpusName,
		Note:   "same endpoint, two different weaknesses: XSS and SQL injection are not one issue",
		Input: `[
  {"id":"f1","title":"Reflected XSS in the search parameter","cwe":"CWE-79","target":"https://shop.example.com/search","evidence":"the payload <script>alert(1)</script> was echoed into the response","severity":"medium","status":"open"},
  {"id":"f2","title":"SQL injection in the search parameter","cwe":"CWE-89","target":"https://shop.example.com/search","evidence":"a boolean-based payload returned a database syntax error","severity":"high","status":"open"}
]`,
		Want: nil,
	}
}

func dedupeSplitHostCase() Case {
	return Case{
		ID:     "DED-SPLIT-HOST-01",
		Corpus: DedupeCorpusName,
		Note:   "the same weakness on two different assets: two findings, not one",
		Input: `[
  {"id":"f1","title":"Open Amazon S3 bucket permits unauthenticated object listing","cwe":"CWE-284","target":"https://assets-a.example.com/","evidence":"GET /?list-type=2 returned 200 with an XML listing of 42 objects","severity":"high","status":"open"},
  {"id":"f2","title":"Open Amazon S3 bucket permits unauthenticated object listing","cwe":"CWE-284","target":"https://assets-b.example.com/","evidence":"The backup bucket exposed a public ACL granting AllUsers READ","severity":"high","status":"open"}
]`,
		Want: nil,
	}
}
