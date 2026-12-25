package wpsurface

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func advisoryMatchByID(t *testing.T, matches []AdvisoryMatch, id string) AdvisoryMatch {
	t.Helper()
	for _, match := range matches {
		if match.AdvisoryID == id {
			return match
		}
	}
	t.Fatalf("advisory match %q not found in %+v", id, matches)
	return AdvisoryMatch{}
}

func TestAnalyzeAdvisoryCorrelatesPluginThemeAndCoreVersions(t *testing.T) {
	got := Analyze(Input{
		HTML: []byte(`<meta name="generator" content="WordPress 6.4.2">` +
			`<script src="/wp-content/plugins/demo-plugin/a.js"></script>` +
			`<link href="/wp-content/themes/demo-theme/a.css">`),
		Readmes:     []Capture{{Slug: "demo-plugin", Body: []byte("=== Demo Plugin ===\nStable tag: 2.3.1\n")}},
		Stylesheets: []Capture{{Slug: "demo-theme", Body: []byte("/*\nTheme Name: Demo Theme\nVersion: 1.5.0\n*/")}},
		Advisories: []Advisory{
			{
				ID: "ADV-1", Component: "DEMO-PLUGIN", Kind: "PLUGIN",
				Introduced: "2.0.0", Fixed: "2.4.0", Severity: "HIGH", CWE: "cwe-79",
				References: []string{"https://example.test/advisory/1"},
			},
			{ID: "ADV-2", Component: "demo-plugin", Kind: "plugin", Fixed: "2.3.1"},
			{ID: "ADV-3", Component: "demo-theme", Kind: "theme", AffectedVersions: []string{"1.5", "1.5.0"}},
			{ID: "ADV-4", Component: "wordpress", Kind: "core", Introduced: "6.4", Fixed: "6.4.2"},
			{ID: "ADV-5", Component: "core", Kind: "core", Fixed: "6.5.0"},
			{ID: "ADV-6", Component: "not-present", Kind: "plugin", Fixed: "9.9.9"},
		},
	})
	if got.SkippedAdvisories != 0 || got.AdvisoryMatchesTruncated {
		t.Fatalf("unexpected advisory metadata: %+v", got)
	}
	if got.AdvisoryChecks != 5 || got.AdvisoryNotEvaluated != 0 {
		t.Fatalf("checks=%d not_evaluated=%d, want 5/0", got.AdvisoryChecks, got.AdvisoryNotEvaluated)
	}
	if len(got.AdvisoryMatches) != 3 {
		t.Fatalf("matches = %+v", got.AdvisoryMatches)
	}
	plugin := advisoryMatchByID(t, got.AdvisoryMatches, "ADV-1")
	if plugin.Status != AdvisoryPotentiallyAffected || plugin.Kind != AdvisoryKindPlugin || plugin.Component != "demo-plugin" ||
		plugin.ObservedVersion != "2.3.1" || plugin.VersionSource != SourcePluginReadme+":stable_tag" ||
		plugin.ComponentStatus != StatusFileCaptureObserved || plugin.MatchedRange != ">=2.0.0,<2.4.0" ||
		plugin.Confidence != ConfidenceLow || plugin.Severity != "high" || plugin.CWE != "CWE-79" ||
		len(plugin.References) != 1 || plugin.References[0] != "https://example.test/advisory/1" {
		t.Fatalf("plugin match = %+v", plugin)
	}
	theme := advisoryMatchByID(t, got.AdvisoryMatches, "ADV-3")
	if theme.Status != AdvisoryPotentiallyAffected || theme.Kind != AdvisoryKindTheme || theme.Component != "demo-theme" ||
		theme.ObservedVersion != "1.5.0" || theme.MatchedRange != "affected_versions" {
		t.Fatalf("theme match = %+v", theme)
	}
	core := advisoryMatchByID(t, got.AdvisoryMatches, "ADV-5")
	if core.Status != AdvisoryPotentiallyAffected || core.Kind != AdvisoryKindCore || core.Component != "core" ||
		core.ObservedVersion != "6.4.2" || core.MatchedRange != "<6.5.0" || core.VersionSource != SourceHTMLGenerator {
		t.Fatalf("core match = %+v", core)
	}
	// ADV-2 (version equal to fixed) and ADV-4 (equal fixed) evaluated but did
	// not match; absent components are not emitted at all.
	for _, match := range got.AdvisoryMatches {
		if match.AdvisoryID == "ADV-2" || match.AdvisoryID == "ADV-4" || match.AdvisoryID == "ADV-6" {
			t.Fatalf("unexpected non-matching result: %+v", match)
		}
	}
}

func TestAnalyzeAdvisoryNotEvaluatedForMissingOrNonNumericVersions(t *testing.T) {
	missing := Analyze(Input{
		HTML: []byte(`<link href="/wp-content/plugins/demo/a.css">`),
		Advisories: []Advisory{
			{ID: "ADV-MISS", Component: "demo", Kind: "plugin", Fixed: "2.0.0"},
			{ID: "ADV-ABSENT", Component: "other", Kind: "plugin", Fixed: "2.0.0"},
		},
	})
	if len(missing.AdvisoryMatches) != 1 || missing.AdvisoryChecks != 0 || missing.AdvisoryNotEvaluated != 1 {
		t.Fatalf("missing-version result = %+v", missing)
	}
	match := missing.AdvisoryMatches[0]
	if match.AdvisoryID != "ADV-MISS" || match.Status != AdvisoryNotEvaluated || match.Reason != AdvisoryReasonVersionMissing {
		t.Fatalf("missing-version match = %+v", match)
	}

	nonNumeric := Analyze(Input{
		Readmes: []Capture{{Slug: "demo", Body: []byte("=== Demo ===\nStable tag: 1.0.0-beta\n")}},
		Advisories: []Advisory{
			{ID: "ADV-BETA", Component: "demo", Kind: "plugin", Fixed: "2.0.0"},
		},
	})
	if len(nonNumeric.AdvisoryMatches) != 1 || nonNumeric.AdvisoryMatches[0].Status != AdvisoryNotEvaluated ||
		nonNumeric.AdvisoryMatches[0].Reason != AdvisoryReasonVersionNotNumeric || nonNumeric.AdvisoryChecks != 0 {
		t.Fatalf("non-numeric version result = %+v", nonNumeric)
	}

	coreMissing := Analyze(Input{
		HTML:       []byte(`<link href="/wp-content/plugins/other/a.css">`),
		Advisories: []Advisory{{ID: "ADV-CORE", Component: "core", Kind: "core", Fixed: "7.0.0"}},
	})
	if !coreMissing.WordPressObserved || len(coreMissing.AdvisoryMatches) != 1 ||
		coreMissing.AdvisoryMatches[0].Status != AdvisoryNotEvaluated ||
		coreMissing.AdvisoryMatches[0].Reason != AdvisoryReasonVersionMissing {
		t.Fatalf("core missing version result = %+v", coreMissing)
	}

	notWordPress := Analyze(Input{
		HTML:       []byte(`<html>plain</html>`),
		Advisories: []Advisory{{ID: "ADV-CORE", Component: "core", Kind: "core", Fixed: "7.0.0"}},
	})
	if len(notWordPress.AdvisoryMatches) != 0 || notWordPress.AdvisoryChecks != 0 {
		t.Fatalf("non-WordPress page produced advisory result: %+v", notWordPress)
	}
}

func TestNormalizeAdvisoriesRejectsMalformedCatalog(t *testing.T) {
	tooManyAffected := make([]string, MaxAffectedVersions+1)
	for i := range tooManyAffected {
		tooManyAffected[i] = "1.0.0"
	}
	tooManyRefs := make([]string, MaxAdvisoryReferences+1)
	for i := range tooManyRefs {
		tooManyRefs[i] = "https://example.test/advisory"
	}
	tooManyAdvisories := make([]Advisory, MaxAdvisories+1)
	for i := range tooManyAdvisories {
		tooManyAdvisories[i] = Advisory{ID: fmt.Sprintf("ADV-%d", i), Component: "demo", Kind: "plugin", Fixed: "2.0.0"}
	}
	cases := []struct {
		name     string
		input    []Advisory
		wantText string
	}{
		{name: "too many entries", input: tooManyAdvisories, wantText: "at most 256"},
		{name: "bad id", input: []Advisory{{ID: "../bad", Component: "demo", Kind: "plugin", Fixed: "2.0"}}, wantText: "id must be"},
		{name: "bad kind", input: []Advisory{{ID: "A", Component: "demo", Kind: "component", Fixed: "2.0"}}, wantText: "kind must be"},
		{name: "bad core component", input: []Advisory{{ID: "A", Component: "demo", Kind: "core", Fixed: "2.0"}}, wantText: "core advisory component"},
		{name: "bad slug", input: []Advisory{{ID: "A", Component: "../demo", Kind: "plugin", Fixed: "2.0"}}, wantText: "valid plugin slug"},
		{name: "bad introduced", input: []Advisory{{ID: "A", Component: "demo", Kind: "plugin", Introduced: "one", Fixed: "2.0"}}, wantText: "introduced must be"},
		{name: "bad fixed", input: []Advisory{{ID: "A", Component: "demo", Kind: "plugin", Fixed: "2.x"}}, wantText: "fixed must be"},
		{name: "inverted range", input: []Advisory{{ID: "A", Component: "demo", Kind: "plugin", Introduced: "2.0", Fixed: "2.0"}}, wantText: "less than fixed"},
		{name: "no upper bound", input: []Advisory{{ID: "A", Component: "demo", Kind: "plugin", Introduced: "1.0"}}, wantText: "fixed or affected_versions"},
		{name: "bad affected version", input: []Advisory{{ID: "A", Component: "demo", Kind: "plugin", AffectedVersions: []string{"1.2.x"}}}, wantText: "affected_versions[0]"},
		{name: "too many affected", input: []Advisory{{ID: "A", Component: "demo", Kind: "plugin", AffectedVersions: tooManyAffected}}, wantText: "at most 32"},
		{name: "bad severity", input: []Advisory{{ID: "A", Component: "demo", Kind: "plugin", Fixed: "2.0", Severity: "urgent"}}, wantText: "severity must be"},
		{name: "bad cwe", input: []Advisory{{ID: "A", Component: "demo", Kind: "plugin", Fixed: "2.0", CWE: "79"}}, wantText: "cwe must"},
		{name: "bad reference scheme", input: []Advisory{{ID: "A", Component: "demo", Kind: "plugin", Fixed: "2.0", References: []string{"javascript:alert(1)"}}}, wantText: "absolute http(s)"},
		{name: "too many references", input: []Advisory{{ID: "A", Component: "demo", Kind: "plugin", Fixed: "2.0", References: tooManyRefs}}, wantText: "at most 8 URLs"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NormalizeAdvisories(tc.input); err == nil || !strings.Contains(err.Error(), tc.wantText) {
				t.Fatalf("NormalizeAdvisories error = %v, want substring %q", err, tc.wantText)
			}
		})
	}
	normalized, err := NormalizeAdvisories([]Advisory{{
		ID: "ADV-OK", Component: "Demo", Kind: "plugin", Fixed: "2.0",
		CWE: "cwe-79", Severity: "Medium",
		References: []string{"HTTPS://user:secret@example.test/a?token=leak#frag", "https://example.test/a"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(normalized) != 1 || normalized[0].Component != "demo" || normalized[0].CWE != "CWE-79" ||
		normalized[0].Severity != "medium" || len(normalized[0].References) != 1 ||
		normalized[0].References[0] != "https://example.test/a" {
		t.Fatalf("normalized = %+v", normalized)
	}
	if strings.Contains(fmt.Sprintf("%+v", normalized), "secret") || strings.Contains(fmt.Sprintf("%+v", normalized), "leak") {
		t.Fatalf("normalized references leaked userinfo or query/fragment: %+v", normalized[0].References)
	}
}

func TestAnalyzeAdvisoryBoundsDeterminismAndInvalidEntries(t *testing.T) {
	advisories := make([]Advisory, 0, 120)
	for i := 0; i < 120; i++ {
		advisories = append(advisories, Advisory{
			ID: fmt.Sprintf("ADV-%03d", i), Component: "demo", Kind: "plugin", Fixed: "9.9.9",
		})
	}
	input := Input{
		Readmes:    []Capture{{Slug: "demo", Body: []byte("=== Demo ===\nStable tag: 1.2.3\n")}},
		Advisories: advisories,
	}
	first := Analyze(input)
	second := Analyze(input)
	if len(first.AdvisoryMatches) != maxAdvisoryMatches || !first.AdvisoryMatchesTruncated || !first.Truncated {
		t.Fatalf("bounded result len=%d truncated=%v/%v", len(first.AdvisoryMatches), first.AdvisoryMatchesTruncated, first.Truncated)
	}
	if first.AdvisoryChecks != 120 {
		t.Fatalf("checks = %d, want 120", first.AdvisoryChecks)
	}
	for i := 1; i < len(first.AdvisoryMatches); i++ {
		if first.AdvisoryMatches[i-1].AdvisoryID >= first.AdvisoryMatches[i].AdvisoryID {
			t.Fatalf("matches not sorted by id: %+v", first.AdvisoryMatches[:2])
		}
	}
	firstJSON, _ := json.Marshal(first)
	secondJSON, _ := json.Marshal(second)
	if string(firstJSON) != string(secondJSON) {
		t.Fatalf("advisory output not deterministic:\n%s\n%s", firstJSON, secondJSON)
	}

	invalidAndValid := Analyze(Input{
		Readmes: []Capture{{Slug: "demo", Body: []byte("=== Demo ===\nStable tag: 1.2.3\n")}},
		Advisories: []Advisory{
			{ID: "bad id", Component: "demo", Kind: "plugin", Fixed: "9.9.9"},
			{ID: "ADV-OK", Component: "demo", Kind: "plugin", Fixed: "9.9.9"},
			{ID: "ADV-NO-BOUND", Component: "demo", Kind: "plugin"},
		},
	})
	if invalidAndValid.SkippedAdvisories != 2 || len(invalidAndValid.AdvisoryMatches) != 1 ||
		invalidAndValid.AdvisoryMatches[0].AdvisoryID != "ADV-OK" {
		t.Fatalf("invalid advisory handling = %+v", invalidAndValid)
	}

	tooMany := make([]Advisory, MaxAdvisories+2)
	for i := range tooMany {
		tooMany[i] = Advisory{ID: fmt.Sprintf("ADV-%d", i), Component: "demo", Kind: "plugin", Fixed: "9.9.9"}
	}
	overCap := Analyze(Input{
		Readmes:    []Capture{{Slug: "demo", Body: []byte("=== Demo ===\nStable tag: 1.2.3\n")}},
		Advisories: tooMany,
	})
	if overCap.SkippedAdvisories != 2 || !overCap.Truncated || overCap.AdvisoryChecks != MaxAdvisories {
		t.Fatalf("over-cap advisory handling = checks %d skipped %d truncated %v", overCap.AdvisoryChecks, overCap.SkippedAdvisories, overCap.Truncated)
	}

	empty, _ := json.Marshal(Analyze(Input{HTML: []byte(`<html>plain</html>`)}))
	if strings.Contains(string(empty), `"advisory_matches":null`) || !strings.Contains(string(empty), `"advisory_matches":[]`) {
		t.Fatalf("empty advisory_matches should encode as array: %s", empty)
	}
}

func TestVersionNumbersCompareNumerically(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.2", "1.2.0", 0},
		{"1.10.0", "1.9.9", 1},
		{"2.0", "2.0.1", -1},
		{"6.4.2", "6.4.2", 0},
	}
	for _, tc := range cases {
		a, okA := parseVersionNumbers(tc.a)
		b, okB := parseVersionNumbers(tc.b)
		if !okA || !okB {
			t.Fatalf("parse failed for %q/%q", tc.a, tc.b)
		}
		if got := compareVersionNumbers(a, b); got != tc.want {
			t.Fatalf("compare(%q,%q)=%d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
	for _, bad := range []string{"", "1..2", "1.2.x", "1.2.3-beta", "1.2.3.4.5.6.7.8.9", "1234567"} {
		if _, ok := parseVersionNumbers(bad); ok {
			t.Fatalf("parseVersionNumbers(%q) unexpectedly accepted", bad)
		}
	}
}
