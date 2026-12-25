package reflectionanalyze

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func leadCodes(result Result) map[string]bool {
	out := make(map[string]bool, len(result.Leads))
	for _, lead := range result.Leads {
		out[lead.Code] = true
	}
	return out
}

func singleReflection(t *testing.T, result Result) Reflection {
	t.Helper()
	if len(result.Reflections) != 1 {
		t.Fatalf("reflections = %+v, want 1", result.Reflections)
	}
	return result.Reflections[0]
}

func TestAnalyzeRawHTMLTextReflection(t *testing.T) {
	probe := "<b>KESTREL</b>"
	response := "<html><body>hello " + probe + "</body></html>"
	result := Analyze(Input{Probe: probe, Response: []byte(response)})
	if result.ReflectionState != StateRawPresent || result.ContentTypeClass != ContentTypeClassUnspecified || !result.ContentTypeAssumedHTML {
		t.Fatalf("unexpected result state/content type: %+v", result)
	}
	ref := singleReflection(t, result)
	if ref.Form != FormRaw || ref.Context != ContextHTMLText || ref.Line != 1 || ref.Offset != len("<html><body>hello ") {
		t.Fatalf("reflection = %+v", ref)
	}
	if ref.BaselineMatch != BaselineMatchNotCompared || !strings.Contains(ref.Snippet, probe) {
		t.Fatalf("reflection metadata = %+v", ref)
	}
	leads := leadCodes(result)
	if !leads[LeadRawMarkupSyntax] {
		t.Fatalf("missing raw markup lead: %+v", result.Leads)
	}
	if result.BaselineComparison != BaselineComparisonNotCompared {
		t.Fatalf("baseline comparison = %q", result.BaselineComparison)
	}
}

func TestAnalyzeContextsAndBreakoutLeads(t *testing.T) {
	cases := []struct {
		name        string
		probe       string
		response    string
		context     string
		tag         string
		attribute   string
		wantLead    string
		wantNoLead  string
		contentType string
		description string
	}{
		{
			name: "double quoted attribute breakout", probe: `x" onmouseover=alert(1) x="`,
			response: `<input value="x" onmouseover=alert(1) x="">`,
			context:  ContextAttributeValueDoubleQuoted, tag: "input", attribute: "value",
			wantLead: LeadRawAttributeBreakout, description: "double quote breaks out",
		},
		{
			name: "single quoted attribute breakout", probe: `x' onmouseover='alert(1)`,
			response: `<input value='x' onmouseover='alert(1)'>`,
			context:  ContextAttributeValueSingleQuoted, tag: "input", attribute: "value",
			wantLead: LeadRawAttributeBreakout, description: "single quote breaks out",
		},
		{
			name: "double quoted attribute no breakout syntax", probe: "plain-token",
			response: `<input value="plain-token">`,
			context:  ContextAttributeValueDoubleQuoted, tag: "input", attribute: "value",
			wantNoLead: LeadRawAttributeBreakout, description: "no quote in probe",
		},
		{
			name: "unquoted attribute breakout", probe: "x y",
			response: `<a href=/search?q=x y>link</a>`,
			context:  ContextAttributeValueUnquoted, tag: "a", attribute: "href",
			wantLead: LeadRawAttributeBreakout, description: "space ends unquoted value",
		},
		{
			name: "between attributes reflection", probe: "x onload=alert(1)",
			response: `<div x onload=alert(1)>`,
			context:  ContextBetweenAttributes, tag: "div",
			wantLead: LeadRawTagBreakout, description: "adds attributes in tag",
		},
		{
			name: "tag name reflection", probe: "v onload=alert(1)",
			response: `<di` + "v onload=alert(1)" + `>`,
			context:  ContextTagName, tag: "di",
			wantLead: LeadRawTagBreakout, description: "tag name delimiter breakout",
		},
		{
			name: "attribute name reflection", probe: `load="x" autofocus`,
			response: `<div on` + `load="x" autofocus>` + `</div>`,
			context:  ContextAttributeName, tag: "div", attribute: "on",
			wantLead: LeadRawTagBreakout, description: "attribute name delimiter breakout",
		},
		{
			name: "html comment breakout", probe: `--><script>alert(1)</script>`,
			response: `<!-- --><script>alert(1)</script> -->`,
			context:  ContextHTMLComment,
			wantLead: LeadRawCommentBreakout, description: "comment close",
		},
		{
			name: "declaration breakout", probe: `html><script>alert(1)</script>`,
			response: `<!DOCTYPE html><script>alert(1)</script>>`,
			context:  ContextDeclaration,
			wantLead: LeadRawDeclarationBreakout, description: "declaration close",
		},
		{
			name: "cdata breakout", probe: `x]]><script>alert(1)</script>`,
			response: `<![CDATA[x]]><script>alert(1)</script>]]>`,
			context:  ContextCDATASection,
			wantLead: LeadRawDeclarationBreakout, description: "CDATA close", contentType: "application/xml",
		},
		{
			name: "script code reflection", probe: "alert(1)",
			response: `<script>var x = alert(1);</script>`,
			context:  ContextScriptBlock, tag: "script",
			wantLead: LeadRawScriptCode, description: "raw script code",
		},
		{
			name: "script string double breakout", probe: `x"; alert(1); //</script><img src=x>`,
			response: `<script>var x = "x"; alert(1); //</script><img src=x>";</script>`,
			context:  ContextScriptStringDouble, tag: "script",
			wantLead: LeadRawScriptStringBreakout, wantNoLead: LeadRawWithoutBreakout, description: "quote and script close",
		},
		{
			name: "script code non-breakout plain text", probe: "hello",
			response: `<script>var x = hello;</script>`,
			context:  ContextScriptBlock, tag: "script",
			wantLead: LeadRawScriptCode, wantNoLead: LeadRawWithoutBreakout, description: "raw script code context",
		},
		{
			name: "script string single no breakout", probe: "plain-token",
			response: `<script>var x = 'plain-token';</script>`,
			context:  ContextScriptStringSingle, tag: "script",
			wantNoLead: LeadRawScriptStringBreakout, description: "plain text in string",
		},
		{
			name: "script template interpolation", probe: "${alert(1)}",
			response: "<script>let x = `" + "${alert(1)}" + "`;</script>",
			context:  ContextScriptTemplateLiteral, tag: "script",
			wantLead: LeadRawScriptStringBreakout, description: "template interpolation",
		},
		{
			name: "script line comment breakout", probe: "x\nvar y=alert(1)",
			response: "<script>// x\nvar y=alert(1)\nvar z=2;</script>",
			context:  ContextScriptLineComment, tag: "script",
			wantLead: LeadRawScriptStringBreakout, description: "newline ends line comment",
		},
		{
			name: "script block comment breakout", probe: `*/ alert(1); /*`,
			response: `<script>/* */ alert(1); /* */</script>`,
			context:  ContextScriptBlockComment, tag: "script",
			wantLead: LeadRawScriptStringBreakout, description: "block comment close",
		},
		{
			name: "style block close", probe: `red; } </style><script>alert(1)</script>`,
			response: `<style>body { color: red; } </style><script>alert(1)</script> }</style>`,
			context:  ContextStyleBlock, tag: "style",
			wantLead: LeadRawStyleClose, description: "style close",
		},
		{
			name: "raw text element close", probe: `x</textarea><img src=x onerror=alert(1)>`,
			response: `<textarea>x</textarea><img src=x onerror=alert(1)></textarea>`,
			context:  ContextRawTextElement, tag: "textarea",
			wantLead: LeadRawRawTextBreakout, description: "textarea close",
		},
		{
			name: "event handler attribute value", probe: "alert(1)",
			response: `<img src=x onerror="alert(1)">`,
			context:  ContextAttributeValueDoubleQuoted, tag: "img", attribute: "onerror",
			wantLead: LeadRawEventHandler, wantNoLead: LeadRawWithoutBreakout, description: "inline handler JS",
		},
		{
			name: "srcdoc attribute markup", probe: `<b>hello</b>`,
			response: `<iframe srcdoc="<b>hello</b>"></iframe>`,
			context:  ContextAttributeValueDoubleQuoted, tag: "iframe", attribute: "srcdoc",
			wantLead: LeadRawSrcdocMarkup, wantNoLead: LeadRawWithoutBreakout, description: "srcdoc markup",
		},
		{
			name: "url attribute active scheme", probe: "javascript:alert(1)",
			response: `<a href="javascript:alert(1)">x</a>`,
			context:  ContextAttributeValueDoubleQuoted, tag: "a", attribute: "href",
			wantLead: LeadRawURLScheme, wantNoLead: LeadRawWithoutBreakout, description: "javascript URL",
		},
		{
			name: "url attribute obfuscated scheme", probe: "java\tscript:alert(1)",
			response: "<a href=\"java\tscript:alert(1)\">x</a>",
			context:  ContextAttributeValueDoubleQuoted, tag: "a", attribute: "href",
			wantLead: LeadRawURLScheme, wantNoLead: LeadRawWithoutBreakout, description: "whitespace in scheme",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := Analyze(Input{Probe: tc.probe, Response: []byte(tc.response), ContentType: tc.contentType})
			ref := singleReflection(t, result)
			if ref.Context != tc.context || ref.Tag != tc.tag || ref.Attribute != tc.attribute {
				t.Fatalf("reflection = %+v, want context=%q tag=%q attr=%q (%s)", ref, tc.context, tc.tag, tc.attribute, tc.description)
			}
			if ref.Form != FormRaw {
				t.Fatalf("form = %q, want raw", ref.Form)
			}
			leads := leadCodes(result)
			if tc.wantLead != "" && !leads[tc.wantLead] {
				t.Fatalf("missing lead %q in %+v", tc.wantLead, result.Leads)
			}
			if tc.wantNoLead != "" && leads[tc.wantNoLead] {
				t.Fatalf("unexpected lead %q in %+v", tc.wantNoLead, result.Leads)
			}
		})
	}
}

func TestAnalyzeEncodedForms(t *testing.T) {
	t.Run("html entity encoded", func(t *testing.T) {
		probe := "<b>KESTREL</b>"
		result := Analyze(Input{Probe: probe, Response: []byte(`<p>&lt;b&gt;KESTREL&lt;/b&gt;</p>`)})
		ref := singleReflection(t, result)
		if ref.Form != FormHTMLEntityEncoded || ref.Context != ContextHTMLText {
			t.Fatalf("reflection = %+v", ref)
		}
		if result.ReflectionState != StateEncodedOnly || !leadCodes(result)[LeadEncodedOnly] {
			t.Fatalf("state/leads = %+v", result)
		}
	})

	t.Run("url encoded", func(t *testing.T) {
		probe := "<b>KESTREL</b>"
		result := Analyze(Input{
			Probe:    probe,
			Response: []byte(`<a href="/search?q=%3Cb%3EKESTREL%3C%2Fb%3E">x</a>`),
		})
		ref := singleReflection(t, result)
		if ref.Form != FormURLEncoded || ref.Context != ContextAttributeValueDoubleQuoted || ref.Attribute != "href" {
			t.Fatalf("reflection = %+v", ref)
		}
		if result.ReflectionState != StateEncodedOnly || !leadCodes(result)[LeadEncodedOnly] {
			t.Fatalf("state/leads = %+v", result)
		}
	})

	t.Run("javascript escaped", func(t *testing.T) {
		probe := "<b>KESTREL</b>"
		response := `<script>var x = "\u003cb\u003eKESTREL\u003c\u002fb\u003e";</script>`
		result := Analyze(Input{Probe: probe, Response: []byte(response)})
		ref := singleReflection(t, result)
		if ref.Form != FormJavaScriptEscaped || ref.Context != ContextScriptStringDouble {
			t.Fatalf("reflection = %+v", ref)
		}
		if result.ReflectionState != StateEncodedOnly || !leadCodes(result)[LeadEncodedOnly] {
			t.Fatalf("state/leads = %+v", result)
		}
	})

	t.Run("json escaped in non-html", func(t *testing.T) {
		probe := `x"y`
		response := `{"msg":"x\"y"}`
		result := Analyze(Input{Probe: probe, Response: []byte(response), ContentType: "Application/JSON; charset=utf-8"})
		ref := singleReflection(t, result)
		if ref.Form != FormJSONEscaped || ref.Context != ContextNonHTMLDocument {
			t.Fatalf("reflection = %+v", ref)
		}
		if result.ContentType != "application/json" || result.ContentTypeClass != ContentTypeClassNonHTML || result.ContentTypeAssumedHTML {
			t.Fatalf("content type = %+v", result)
		}
		leads := leadCodes(result)
		if !leads[LeadEncodedOnly] || !leads[LeadReflectionInNonHTML] {
			t.Fatalf("leads = %+v", result.Leads)
		}
	})
}

func TestAnalyzePartialMarkerAndAbsent(t *testing.T) {
	probe := "KSTL1234<svg/onload=alert(1)>"
	result := Analyze(Input{Probe: probe, Response: []byte(`<p>KSTL1234</p>`)})
	ref := singleReflection(t, result)
	if ref.Form != FormPartialMarker || ref.Context != ContextHTMLText {
		t.Fatalf("reflection = %+v", ref)
	}
	if result.ReflectionState != StatePartialOnly || !leadCodes(result)[LeadPartialMarker] {
		t.Fatalf("state/leads = %+v", result)
	}

	absent := Analyze(Input{Probe: "UNIQUE-MARKER-1234", Response: []byte(`<html><body>nothing here</body></html>`)})
	if absent.ReflectionState != StateAbsent || len(absent.Reflections) != 0 || len(absent.Leads) != 0 {
		t.Fatalf("absent result = %+v", absent)
	}
	encoded, err := json.Marshal(absent)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"reflections":[]`) || !strings.Contains(string(encoded), `"leads":[]`) {
		t.Fatalf("empty lists must encode as JSON arrays: %s", encoded)
	}
}

func TestAnalyzeBaselineComparison(t *testing.T) {
	probe := "PROBE"
	response := `<p>PROBE PROBE</p>`

	notListed := Analyze(Input{Probe: probe, Response: []byte(response), Baseline: []byte(`<p>PROBE</p>`), BaselineProvided: true})
	if notListed.BaselineComparison != BaselineComparisonSomeNew || len(notListed.Reflections) != 2 {
		t.Fatalf("result = %+v", notListed)
	}
	if notListed.Reflections[0].BaselineMatch != BaselineMatchAlsoInBaseline || notListed.Reflections[1].BaselineMatch != BaselineMatchNew {
		t.Fatalf("reflection baseline matches = %+v", notListed.Reflections)
	}
	if !leadCodes(notListed)[LeadReflectionInBaseline] {
		t.Fatalf("missing baseline overlap lead: %+v", notListed.Leads)
	}

	allNew := Analyze(Input{Probe: probe, Response: []byte(response), Baseline: []byte(`<p>unrelated</p>`), BaselineProvided: true})
	if allNew.BaselineComparison != BaselineComparisonAllNew || leadCodes(allNew)[LeadReflectionInBaseline] {
		t.Fatalf("all-new result = %+v", allNew)
	}

	allOld := Analyze(Input{Probe: probe, Response: []byte(`<p>PROBE</p>`), Baseline: []byte(`<p>PROBE</p>`), BaselineProvided: true})
	if allOld.BaselineComparison != BaselineComparisonNoneNew {
		t.Fatalf("all-old result = %+v", allOld)
	}

	differentContext := Analyze(Input{
		Probe:    probe,
		Response: []byte(`<p>PROBE</p>`),
		Baseline: []byte(`<input value="PROBE">`), BaselineProvided: true,
	})
	if differentContext.BaselineComparison != BaselineComparisonAllNew {
		t.Fatalf("context should differ from baseline: %+v", differentContext)
	}

	emptyBaseline := Analyze(Input{Probe: probe, Response: []byte(`<p>PROBE</p>`), BaselineProvided: true})
	if emptyBaseline.BaselineComparison != BaselineComparisonAllNew {
		t.Fatalf("empty baseline result = %+v", emptyBaseline)
	}
	if emptyBaseline.Reflections[0].BaselineMatch != BaselineMatchNew {
		t.Fatalf("empty baseline match = %+v", emptyBaseline.Reflections[0])
	}
}

func TestAnalyzeMalformedMarkupAndSnippets(t *testing.T) {
	cases := []struct {
		name     string
		response string
		context  string
	}{
		{"unclosed script string", `<script>var s = "PROBE`, ContextScriptStringDouble},
		{"unclosed attribute", `<div title="PROBE`, ContextAttributeValueDoubleQuoted},
		{"unclosed comment", `<!-- PROBE`, ContextHTMLComment},
		{"unclosed tag", `<div PROBE`, ContextBetweenAttributes},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := Analyze(Input{Probe: "PROBE", Response: []byte(tc.response)})
			ref := singleReflection(t, result)
			if ref.Context != tc.context {
				t.Fatalf("context = %q, want %q (reflection %+v)", ref.Context, tc.context, ref)
			}
		})
	}

	position := Analyze(Input{
		Probe:    "PROBE",
		Response: []byte("<div>\n<p>PROBE</p></div>"),
	})
	posRef := singleReflection(t, position)
	if posRef.Line != 2 || posRef.Column != 4 {
		t.Fatalf("line/column = %d:%d, want 2:4", posRef.Line, posRef.Column)
	}

	result := Analyze(Input{
		Probe:    "PROBE",
		Response: []byte("<div>\n<p>\x00\x1b[31mPROBE\x07</p></div>"),
	})
	ref := singleReflection(t, result)
	if strings.ContainsAny(ref.Snippet, "\x00\x1b\x07") {
		t.Fatalf("snippet retained control characters: %q", ref.Snippet)
	}
}

func TestAnalyzeBoundsAndDeterminism(t *testing.T) {
	probe := "MARKER"
	response := strings.Repeat("<p>MARKER</p>", 40)
	result := Analyze(Input{Probe: probe, Response: []byte(response)})
	if len(result.Reflections) != maxReflections || !result.Truncated {
		t.Fatalf("reflections=%d truncated=%v, want %d and true", len(result.Reflections), result.Truncated, maxReflections)
	}
	again := Analyze(Input{Probe: probe, Response: []byte(response)})
	if !reflect.DeepEqual(result, again) {
		t.Fatal("Analyze is not deterministic")
	}
	first, _ := json.Marshal(result)
	second, _ := json.Marshal(again)
	if string(first) != string(second) {
		t.Fatal("JSON output is not deterministic")
	}

	truncated := Analyze(Input{
		Probe:    "NEEDLE-XYZ",
		Response: []byte(strings.Repeat("a", MaxBodyBytes) + "NEEDLE-XYZ"),
	})
	if !truncated.ResponseTruncated || truncated.ResponseScannedBytes != MaxBodyBytes {
		t.Fatalf("response truncation not reported: %+v", truncated)
	}
	if truncated.ReflectionState != StateAbsent {
		t.Fatalf("probe beyond body cap should be absent: %+v", truncated)
	}
}

func TestAnalyzeUnspecifiedAndHTMLContentTypes(t *testing.T) {
	result := Analyze(Input{
		Probe:       "PROBE",
		Response:    []byte(`<p>PROBE</p>`),
		ContentType: "Text/HTML; charset=UTF-8",
	})
	if result.ContentType != "text/html" || result.ContentTypeClass != ContentTypeClassHTML || result.ContentTypeAssumedHTML {
		t.Fatalf("content type = %+v", result)
	}
	if ref := singleReflection(t, result); ref.Context != ContextHTMLText {
		t.Fatalf("context = %+v", ref)
	}

	nonHTML := Analyze(Input{
		Probe:       "PROBE",
		Response:    []byte(`{"x":"PROBE"}`),
		ContentType: "text/plain",
	})
	if nonHTML.ContentTypeClass != ContentTypeClassNonHTML {
		t.Fatalf("class = %q", nonHTML.ContentTypeClass)
	}
	if ref := singleReflection(t, nonHTML); ref.Context != ContextNonHTMLDocument {
		t.Fatalf("context = %+v", ref)
	}
	if !leadCodes(nonHTML)[LeadReflectionInNonHTML] {
		t.Fatalf("missing non-html lead: %+v", nonHTML.Leads)
	}
}

func TestAnalyzeAdditionalCalibrationCases(t *testing.T) {
	t.Run("script close lead even inside string", func(t *testing.T) {
		result := Analyze(Input{
			Probe:    `x</script><b>`,
			Response: []byte(`<script>var x = "x</script><b>";</script>`),
		})
		ref := singleReflection(t, result)
		if ref.Context != ContextScriptStringDouble {
			t.Fatalf("context = %q", ref.Context)
		}
		leads := leadCodes(result)
		if !leads[LeadRawScriptClose] || !leads[LeadRawScriptStringBreakout] {
			t.Fatalf("leads = %+v", result.Leads)
		}
	})

	t.Run("baseline with no response reflection", func(t *testing.T) {
		result := Analyze(Input{
			Probe:            "ABSENT-MARKER-XYZ",
			Response:         []byte(`<p>nothing</p>`),
			Baseline:         []byte(`<p>ABSENT-MARKER-XYZ</p>`),
			BaselineProvided: true,
		})
		if result.ReflectionState != StateAbsent || result.BaselineComparison != BaselineComparisonNoReflection {
			t.Fatalf("result = %+v", result)
		}
	})

	t.Run("xml content type uses markup contexts", func(t *testing.T) {
		result := Analyze(Input{
			Probe:       `<x>PROBE</x>`,
			Response:    []byte(`<root>&lt;x&gt;PROBE&lt;/x&gt;</root>`),
			ContentType: "application/xml; charset=utf-8",
		})
		if result.ContentType != "application/xml" || result.ContentTypeClass != ContentTypeClassXML || result.ContentTypeAssumedHTML {
			t.Fatalf("content type = %+v", result)
		}
		if ref := singleReflection(t, result); ref.Form != FormHTMLEntityEncoded || ref.Context != ContextHTMLText {
			t.Fatalf("reflection = %+v", ref)
		}
	})

	t.Run("partial fallback requires a bounded token", func(t *testing.T) {
		result := Analyze(Input{
			Probe:    "short-1234",
			Response: []byte(`<p>short</p>`),
		})
		if result.ReflectionState != StateAbsent || len(result.Reflections) != 0 {
			t.Fatalf("short partial token should not match: %+v", result)
		}
	})

	t.Run("probe truncation and control content type", func(t *testing.T) {
		longProbe := strings.Repeat("a", MaxProbeBytes) + "TAIL"
		result := Analyze(Input{
			Probe:       longProbe,
			Response:    []byte("<p>" + strings.Repeat("a", MaxProbeBytes) + "</p>"),
			ContentType: "text/plain\x00; charset=utf-8",
		})
		if !result.ProbeTruncated || result.ProbeBytes != MaxProbeBytes || !result.Truncated {
			t.Fatalf("probe truncation = %+v", result)
		}
		if result.ContentType != "text/plain" || result.ContentTypeClass != ContentTypeClassNonHTML {
			t.Fatalf("content type = %+v", result)
		}
		if ref := singleReflection(t, result); ref.Length != MaxProbeBytes {
			t.Fatalf("reflection length = %d", ref.Length)
		}
	})
}

func suggestionByContext(t *testing.T, got Result, context string) ProbeSuggestion {
	t.Helper()
	for _, suggestion := range got.ProbeSuggestions {
		if suggestion.Context == context {
			return suggestion
		}
	}
	t.Fatalf("no suggestion for context %q in %+v", context, got.ProbeSuggestions)
	return ProbeSuggestion{}
}

func TestAnalyzeBuildsBenignContextProbeSuggestions(t *testing.T) {
	cases := []struct {
		name         string
		probe        string
		response     string
		contentType  string
		baseline     string
		wantContext  string
		wantStrategy string
		wantProbeSub string
		wantConf     string
	}{
		{
			name:         "html text",
			probe:        "kestrelmarker",
			response:     "<p>kestrelmarker</p>",
			contentType:  "text/html",
			wantContext:  ContextHTMLText,
			wantStrategy: StrategyHTMLTextTagBreakout,
			wantProbeSub: `<kestrel-probe data-kestrel="kestrelprobe`,
			wantConf:     ConfidenceMedium,
		},
		{
			name:         "double quoted attribute with new baseline",
			probe:        "kestrelmarker",
			response:     `<input value="kestrelmarker">`,
			baseline:     `<input value="baseline">`,
			contentType:  "text/html",
			wantContext:  ContextAttributeValueDoubleQuoted,
			wantStrategy: StrategyAttributeBreakoutDouble,
			wantProbeSub: `" data-kestrel="kestrelprobe`,
			wantConf:     ConfidenceHigh,
		},
		{
			name:         "script single quoted string",
			probe:        "kestrelmarker",
			response:     `<script>var x='kestrelmarker';</script>`,
			contentType:  "text/html",
			wantContext:  ContextScriptStringSingle,
			wantStrategy: StrategyScriptStringBreakoutSingle,
			wantProbeSub: `';kestrel_probe="kestrelprobe`,
			wantConf:     ConfidenceMedium,
		},
		{
			name:         "raw text element",
			probe:        "kestrelmarker",
			response:     `<textarea>kestrelmarker</textarea>`,
			contentType:  "text/html",
			wantContext:  ContextRawTextElement,
			wantStrategy: StrategyRawTextBreakout,
			wantProbeSub: `</textarea><kestrel-probe data-kestrel="kestrelprobe`,
			wantConf:     ConfidenceMedium,
		},
		{
			name:         "non html marker",
			probe:        "kestrelmarker",
			response:     `{"value":"kestrelmarker"}`,
			contentType:  "application/json",
			wantContext:  ContextNonHTMLDocument,
			wantStrategy: StrategyNonHTMLMarker,
			wantProbeSub: "kestrelprobe",
			wantConf:     ConfidenceMedium,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := Analyze(Input{
				Probe:            tc.probe,
				Response:         []byte(tc.response),
				Baseline:         []byte(tc.baseline),
				BaselineProvided: tc.baseline != "",
				ContentType:      tc.contentType,
			})
			suggestion := suggestionByContext(t, result, tc.wantContext)
			if suggestion.Strategy != tc.wantStrategy || suggestion.Confidence != tc.wantConf {
				t.Fatalf("suggestion = %+v", suggestion)
			}
			if !strings.Contains(suggestion.Probe, tc.wantProbeSub) || !strings.Contains(suggestion.Probe, suggestionToken(tc.probe, tc.wantContext)) {
				t.Fatalf("probe = %q, want substring %q", suggestion.Probe, tc.wantProbeSub)
			}
			if suggestion.Rationale == "" {
				t.Fatal("rationale missing")
			}
			lower := strings.ToLower(suggestion.Probe)
			for _, forbidden := range []string{"<script", "alert(", "fetch(", "xmlhttprequest", "javascript:", "onerror", "onload", "http://", "https://"} {
				if strings.Contains(lower, forbidden) {
					t.Fatalf("benign suggestion contains %q: %q", forbidden, suggestion.Probe)
				}
			}
		})
	}
}

func TestAnalyzeSuggestionConfidenceDowngradesBaselineAndEncoded(t *testing.T) {
	base := Analyze(Input{
		Probe:            "kestrelmarker",
		Response:         []byte(`<p>kestrelmarker</p>`),
		Baseline:         []byte(`<p>kestrelmarker</p>`),
		BaselineProvided: true,
		ContentType:      "text/html",
	})
	if got := suggestionByContext(t, base, ContextHTMLText); got.Confidence != ConfidenceLow {
		t.Fatalf("baseline-present suggestion confidence = %q", got.Confidence)
	}
	encoded := Analyze(Input{
		Probe:       "kestrel<marker>",
		Response:    []byte(`<p>x&lt;kestrel&lt;marker&gt;</p>`),
		ContentType: "text/html",
	})
	// An entity-encoded probe is matched by form, not as raw text inside a
	// custom element; whatever context is reported must retain low confidence.
	for _, suggestion := range encoded.ProbeSuggestions {
		if suggestion.Confidence != ConfidenceLow {
			t.Fatalf("encoded suggestion confidence = %+v", suggestion)
		}
	}
	absent := Analyze(Input{Probe: "notpresent", Response: []byte(`<p>plain</p>`), ContentType: "text/html"})
	if len(absent.ProbeSuggestions) != 0 {
		t.Fatalf("absent reflection produced suggestions: %+v", absent.ProbeSuggestions)
	}
	if json, _ := json.Marshal(absent); strings.Contains(string(json), `"probe_suggestions":null`) {
		t.Fatalf("empty probe_suggestions should encode as an array: %s", json)
	}
}

func TestAnalyzeProbeSuggestionsBoundAndAvoidActiveSyntax(t *testing.T) {
	contexts := []string{
		ContextHTMLText, ContextTagName, ContextBetweenAttributes, ContextAttributeName,
		ContextAttributeValueDoubleQuoted, ContextAttributeValueSingleQuoted,
		ContextAttributeValueUnquoted, ContextHTMLComment, ContextDeclaration,
		ContextCDATASection, ContextScriptBlock, ContextScriptStringSingle,
		ContextScriptStringDouble, ContextScriptTemplateLiteral,
		ContextScriptLineComment, ContextScriptBlockComment, ContextStyleBlock,
		ContextRawTextElement, ContextNonHTMLDocument,
	}
	for _, context := range contexts {
		for _, strategy := range probeContextStrategy {
			probe := benignProbeForStrategy(strategy, "kestrelprobe12345678", "textarea")
			if probe == "" {
				t.Fatalf("strategy %q produced empty probe", strategy)
			}
			lower := strings.ToLower(probe)
			for _, forbidden := range []string{"<script", "alert(", "fetch(", "xmlhttprequest", "javascript:", "onerror", "onload", "http://", "https://"} {
				if strings.Contains(lower, forbidden) {
					t.Fatalf("strategy %q/%q contains %q: %q", context, strategy, forbidden, probe)
				}
			}
		}
	}

	reflections := make([]Reflection, 0, len(contexts))
	counts := make([]ContextCount, 0, len(contexts))
	for _, context := range contexts {
		reflections = append(reflections, Reflection{Context: context, Tag: "textarea", Form: FormRaw})
		counts = append(counts, ContextCount{Context: context, Count: 1})
	}
	first := buildProbeSuggestions("marker", reflections, counts)
	second := buildProbeSuggestions("marker", reflections, counts)
	if len(first) != maxProbeSuggestions {
		t.Fatalf("suggestion count = %d, want cap %d", len(first), maxProbeSuggestions)
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("suggestions not deterministic:\n%+v\n%+v", first, second)
	}
	seenContexts := map[string]bool{}
	for _, suggestion := range first {
		if seenContexts[suggestion.Context] {
			t.Fatalf("duplicate context %q", suggestion.Context)
		}
		seenContexts[suggestion.Context] = true
		if !strings.Contains(suggestion.Probe, "kestrelprobe") {
			t.Fatalf("suggestion lacks marker: %+v", suggestion)
		}
	}
}
