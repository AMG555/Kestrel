// Package reflectionanalyze performs deterministic, local-only classification
// of a caller-supplied probe reflection in a supplied response capture.
//
// It never sends a network request and never executes HTML or JavaScript. It
// locates exact and commonly encoded occurrences of the probe, classifies the
// approximate markup/script context at each occurrence, optionally compares
// against a baseline capture, and returns bounded deterministic hints. It is
// deliberately an approximate tokenizer, not a browser parser or a JavaScript
// parser: results are review leads, never proof of vulnerability.
package reflectionanalyze

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"net/url"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// MaxProbeBytes bounds the probe text analyzed.
	MaxProbeBytes = 4096
	// MaxBodyBytes bounds each supplied response/baseline capture. Larger
	// inputs are scanned only up to this many bytes and reported as truncated.
	MaxBodyBytes = 1 << 20
	// MaxContentTypeBytes bounds the optional content_type hint.
	MaxContentTypeBytes = 256

	maxReflections       = 25
	maxProbeSuggestions  = 8
	maxSnippetRunes      = 160
	snippetContextBytes  = 40
	maxTagNameBytes      = 64
	maxAttributeNameSize = 64
)

// Closed reflection form vocabulary.
const (
	FormRaw               = "raw"
	FormHTMLEntityEncoded = "html_entity_encoded"
	FormURLEncoded        = "url_encoded"
	FormJavaScriptEscaped = "javascript_escaped"
	FormJSONEscaped       = "json_escaped"
	FormPartialMarker     = "partial_marker"
)

// Closed reflection state vocabulary.
const (
	StateRawPresent  = "raw_present"
	StateEncodedOnly = "encoded_only"
	StatePartialOnly = "partial_only"
	StateAbsent      = "absent"
)

// Closed baseline comparison vocabulary.
const (
	BaselineComparisonNotCompared  = "not_compared"
	BaselineComparisonNoReflection = "no_reflection_in_response"
	BaselineComparisonAllNew       = "all_reflections_new"
	BaselineComparisonSomeNew      = "some_reflections_new"
	BaselineComparisonNoneNew      = "none_new_since_baseline"
	BaselineMatchNotCompared       = "not_compared"
	BaselineMatchNew               = "new"
	BaselineMatchAlsoInBaseline    = "also_in_baseline"
)

// Closed content-type class vocabulary.
const (
	ContentTypeClassHTML        = "html"
	ContentTypeClassXML         = "xml"
	ContentTypeClassNonHTML     = "non_html"
	ContentTypeClassUnspecified = "unspecified"
)

// Closed context vocabulary.
const (
	ContextHTMLText                   = "html_text"
	ContextTagName                    = "tag_name"
	ContextBetweenAttributes          = "between_attributes"
	ContextAttributeName              = "attribute_name"
	ContextAttributeValueDoubleQuoted = "attribute_value_double_quoted"
	ContextAttributeValueSingleQuoted = "attribute_value_single_quoted"
	ContextAttributeValueUnquoted     = "attribute_value_unquoted"
	ContextHTMLComment                = "html_comment"
	ContextDeclaration                = "declaration"
	ContextCDATASection               = "cdata_section"
	ContextScriptBlock                = "script_block"
	ContextScriptStringSingle         = "script_string_single_quoted"
	ContextScriptStringDouble         = "script_string_double_quoted"
	ContextScriptTemplateLiteral      = "script_template_literal"
	ContextScriptLineComment          = "script_line_comment"
	ContextScriptBlockComment         = "script_block_comment"
	ContextStyleBlock                 = "style_block"
	ContextRawTextElement             = "raw_text_element"
	ContextNonHTMLDocument            = "non_html_document"
)

// Closed lead vocabulary.
const (
	LeadRawMarkupSyntax         = "raw_markup_syntax_reflection"
	LeadRawAttributeBreakout    = "raw_attribute_breakout_syntax"
	LeadRawTagBreakout          = "raw_tag_breakout_syntax"
	LeadRawCommentBreakout      = "raw_comment_breakout_syntax"
	LeadRawScriptCode           = "raw_script_code_reflection"
	LeadRawScriptClose          = "raw_script_close_breakout_syntax"
	LeadRawScriptStringBreakout = "raw_script_string_breakout_syntax"
	LeadRawEventHandler         = "raw_event_handler_value_reflection"
	LeadRawSrcdocMarkup         = "raw_srcdoc_markup_reflection"
	LeadRawURLScheme            = "raw_url_scheme_syntax"
	LeadRawStyleClose           = "raw_style_close_breakout_syntax"
	LeadRawRawTextBreakout      = "raw_raw_text_breakout_syntax"
	LeadRawDeclarationBreakout  = "raw_declaration_breakout_syntax"
	LeadRawWithoutBreakout      = "raw_reflection_without_breakout_syntax"
	LeadEncodedOnly             = "encoded_reflection_only"
	LeadPartialMarker           = "partial_marker_reflection"
	LeadReflectionInBaseline    = "reflection_also_in_baseline"
	LeadReflectionInNonHTML     = "reflection_in_non_html_content"
)

// Closed benign next-probe strategy vocabulary.
const (
	StrategyHTMLTextTagBreakout        = "html_text_tag_breakout"
	StrategyAttributeInjection         = "attribute_injection"
	StrategyTagNameAttributeInjection  = "tag_name_attribute_injection"
	StrategyAttributeBreakoutDouble    = "attribute_breakout_double_quoted"
	StrategyAttributeBreakoutSingle    = "attribute_breakout_single_quoted"
	StrategyAttributeBreakoutUnquoted  = "attribute_breakout_unquoted"
	StrategyCommentBreakout            = "comment_breakout"
	StrategyDeclarationBreakout        = "declaration_breakout"
	StrategyCDATABreakout              = "cdata_breakout"
	StrategyScriptBlockBreakout        = "script_block_breakout"
	StrategyScriptStringBreakoutSingle = "script_string_breakout_single_quoted"
	StrategyScriptStringBreakoutDouble = "script_string_breakout_double_quoted"
	StrategyScriptTemplateBreakout     = "script_template_literal_breakout"
	StrategyScriptLineCommentBreakout  = "script_line_comment_breakout"
	StrategyScriptBlockCommentBreakout = "script_block_comment_breakout"
	StrategyStyleBlockBreakout         = "style_block_breakout"
	StrategyRawTextBreakout            = "raw_text_element_breakout"
	StrategyNonHTMLMarker              = "non_html_marker"
)

// Closed confidence vocabulary.
const (
	ConfidenceHigh   = "high"
	ConfidenceMedium = "medium"
	ConfidenceLow    = "low"
)

// Input is a caller-supplied reflection capture.
type Input struct {
	Probe            string
	Response         []byte
	Baseline         []byte
	BaselineProvided bool
	ContentType      string
}

// Reflection is one located probe occurrence with its approximate context.
type Reflection struct {
	Form          string `json:"form"`
	Context       string `json:"context"`
	Tag           string `json:"tag,omitempty"`
	Attribute     string `json:"attribute,omitempty"`
	Offset        int    `json:"offset"`
	Line          int    `json:"line"`
	Column        int    `json:"column"`
	Length        int    `json:"length"`
	BaselineMatch string `json:"baseline_match"`
	Snippet       string `json:"snippet"`
}

// FormCount is a deterministic count by reflection form.
type FormCount struct {
	Form  string `json:"form"`
	Count int    `json:"count"`
}

// ContextCount is a deterministic count by reflection context.
type ContextCount struct {
	Context string `json:"context"`
	Count   int    `json:"count"`
}

// Lead is one deterministic review lead. Confidence is a triage hint, not proof
// of exploitability.
type Lead struct {
	Code       string `json:"code"`
	Category   string `json:"category"`
	Confidence string `json:"confidence"`
	Message    string `json:"message"`
}

// ProbeSuggestion is a benign, non-executing follow-up probe plan derived from
// an observed approximate context. It contains only a harmless marker (for
// example a custom element or data attribute) and never a script, event
// handler, URL scheme or network callback. Sending a suggested probe is an
// operator/agent action outside Analyze; no suggestion is proof of XSS.
type ProbeSuggestion struct {
	Context    string `json:"context"`
	Strategy   string `json:"strategy"`
	Probe      string `json:"probe"`
	Confidence string `json:"confidence"`
	Rationale  string `json:"rationale"`
}

// Result is the deterministic output of one Analyze call.
type Result struct {
	ProbeBytes             int               `json:"probe_bytes"`
	ProbeTruncated         bool              `json:"probe_truncated,omitempty"`
	ResponseScannedBytes   int               `json:"response_scanned_bytes"`
	ResponseTruncated      bool              `json:"response_truncated,omitempty"`
	BaselineProvided       bool              `json:"baseline_provided"`
	BaselineScannedBytes   int               `json:"baseline_scanned_bytes"`
	BaselineTruncated      bool              `json:"baseline_truncated,omitempty"`
	ContentType            string            `json:"content_type,omitempty"`
	ContentTypeClass       string            `json:"content_type_class"`
	ContentTypeAssumedHTML bool              `json:"content_type_assumed_html,omitempty"`
	ReflectionState        string            `json:"reflection_state"`
	BaselineComparison     string            `json:"baseline_comparison"`
	Reflections            []Reflection      `json:"reflections"`
	FormCounts             []FormCount       `json:"form_counts"`
	ContextCounts          []ContextCount    `json:"context_counts"`
	ProbeSuggestions       []ProbeSuggestion `json:"probe_suggestions"`
	Leads                  []Lead            `json:"leads"`
	Truncated              bool              `json:"truncated,omitempty"`
}

type match struct {
	start    int
	end      int
	form     string
	priority int
}

type variant struct {
	form  string
	value string
}

var formPriority = map[string]int{
	FormRaw:               0,
	FormHTMLEntityEncoded: 1,
	FormURLEncoded:        2,
	FormJavaScriptEscaped: 3,
	FormJSONEscaped:       4,
	FormPartialMarker:     5,
}

// Analyze locates probe reflections in Response, classifies their approximate
// context, optionally compares against Baseline and returns deterministic,
// bounded leads. It performs no network I/O and executes nothing.
func Analyze(in Input) Result {
	contentType, contentTypeClass := normalizeContentType(in.ContentType)
	result := Result{
		BaselineProvided:       in.BaselineProvided,
		ContentType:            contentType,
		ContentTypeClass:       contentTypeClass,
		ContentTypeAssumedHTML: contentTypeClass == ContentTypeClassUnspecified,
		ReflectionState:        StateAbsent,
		BaselineComparison:     BaselineComparisonNotCompared,
		Reflections:            []Reflection{},
		FormCounts:             []FormCount{},
		ContextCounts:          []ContextCount{},
		ProbeSuggestions:       []ProbeSuggestion{},
		Leads:                  []Lead{},
	}

	probe := in.Probe
	if len(probe) > MaxProbeBytes {
		probe = probe[:MaxProbeBytes]
		result.ProbeTruncated = true
		result.Truncated = true
	}
	result.ProbeBytes = len(probe)

	body := in.Response
	if len(body) > MaxBodyBytes {
		body = body[:MaxBodyBytes]
		result.ResponseTruncated = true
	}
	result.ResponseScannedBytes = len(body)

	var baseline []byte
	if in.BaselineProvided {
		baseline = in.Baseline
		if len(baseline) > MaxBodyBytes {
			baseline = baseline[:MaxBodyBytes]
			result.BaselineTruncated = true
		}
		result.BaselineScannedBytes = len(baseline)
	}

	if probe == "" {
		return result
	}

	matches := findMatches(body, probe)
	if len(matches) > maxReflections {
		matches = matches[:maxReflections]
		result.Truncated = true
	}

	offsets := make([]int, len(matches))
	for i, m := range matches {
		offsets[i] = m.start
	}
	contexts := classifyContexts(body, offsets, contentTypeClass)

	var baseCounts map[string]int
	if in.BaselineProvided && len(baseline) > 0 {
		baseMatches := findMatches(baseline, probe)
		baseOffsets := make([]int, len(baseMatches))
		for i, m := range baseMatches {
			baseOffsets[i] = m.start
		}
		baseContexts := classifyContexts(baseline, baseOffsets, contentTypeClass)
		baseCounts = make(map[string]int, len(baseMatches))
		for _, m := range baseMatches {
			ctx := baseContexts[m.start].Context
			baseCounts[m.form+"\x00"+ctx]++
		}
	}

	lines := newLineIndex(string(body))
	formCounts := map[string]int{}
	contextCounts := map[string]int{}
	hasRaw := false
	hasEncoded := false
	hasPartial := false
	alsoInBaseline := 0

	for _, m := range matches {
		info := contexts[m.start]
		baselineMatch := BaselineMatchNotCompared
		if in.BaselineProvided {
			key := m.form + "\x00" + info.Context
			if baseCounts != nil && baseCounts[key] > 0 {
				baseCounts[key]--
				baselineMatch = BaselineMatchAlsoInBaseline
				alsoInBaseline++
			} else {
				baselineMatch = BaselineMatchNew
			}
		}
		line, column := lines.at(m.start)
		reflection := Reflection{
			Form:          m.form,
			Context:       info.Context,
			Tag:           info.Tag,
			Attribute:     info.Attribute,
			Offset:        m.start,
			Line:          line,
			Column:        column,
			Length:        m.end - m.start,
			BaselineMatch: baselineMatch,
			Snippet:       sanitizeSnippet(body, m.start, m.end),
		}
		result.Reflections = append(result.Reflections, reflection)
		formCounts[m.form]++
		contextCounts[info.Context]++
		switch m.form {
		case FormRaw:
			hasRaw = true
		case FormPartialMarker:
			hasPartial = true
		default:
			hasEncoded = true
		}
	}

	switch {
	case len(result.Reflections) == 0:
		result.ReflectionState = StateAbsent
	case hasRaw:
		result.ReflectionState = StateRawPresent
	case hasEncoded:
		result.ReflectionState = StateEncodedOnly
	case hasPartial:
		result.ReflectionState = StatePartialOnly
	}

	if in.BaselineProvided {
		switch {
		case len(result.Reflections) == 0:
			result.BaselineComparison = BaselineComparisonNoReflection
		case alsoInBaseline == 0:
			result.BaselineComparison = BaselineComparisonAllNew
		case alsoInBaseline == len(result.Reflections):
			result.BaselineComparison = BaselineComparisonNoneNew
		default:
			result.BaselineComparison = BaselineComparisonSomeNew
		}
	}

	result.FormCounts = sortedFormCounts(formCounts)
	result.ContextCounts = sortedContextCounts(contextCounts)
	result.ProbeSuggestions = buildProbeSuggestions(probe, result.Reflections, result.ContextCounts)
	result.Leads = buildLeads(result.Reflections, probe, result.ReflectionState)
	return result
}

var probeContextStrategy = map[string]string{
	ContextHTMLText:                   StrategyHTMLTextTagBreakout,
	ContextTagName:                    StrategyTagNameAttributeInjection,
	ContextBetweenAttributes:          StrategyAttributeInjection,
	ContextAttributeName:              StrategyAttributeInjection,
	ContextAttributeValueDoubleQuoted: StrategyAttributeBreakoutDouble,
	ContextAttributeValueSingleQuoted: StrategyAttributeBreakoutSingle,
	ContextAttributeValueUnquoted:     StrategyAttributeBreakoutUnquoted,
	ContextHTMLComment:                StrategyCommentBreakout,
	ContextDeclaration:                StrategyDeclarationBreakout,
	ContextCDATASection:               StrategyCDATABreakout,
	ContextScriptBlock:                StrategyScriptBlockBreakout,
	ContextScriptStringSingle:         StrategyScriptStringBreakoutSingle,
	ContextScriptStringDouble:         StrategyScriptStringBreakoutDouble,
	ContextScriptTemplateLiteral:      StrategyScriptTemplateBreakout,
	ContextScriptLineComment:          StrategyScriptLineCommentBreakout,
	ContextScriptBlockComment:         StrategyScriptBlockCommentBreakout,
	ContextStyleBlock:                 StrategyStyleBlockBreakout,
	ContextRawTextElement:             StrategyRawTextBreakout,
	ContextNonHTMLDocument:            StrategyNonHTMLMarker,
}

var probeStrategyRationale = map[string]string{
	StrategyHTMLTextTagBreakout:        "Checks whether a harmless custom element reflects raw in HTML text; the probe contains no script, event handler or URL scheme.",
	StrategyTagNameAttributeInjection:  "Checks whether tag-name context accepts a bounded attribute injection; only a data attribute and marker are included.",
	StrategyAttributeInjection:         "Checks whether an attribute-name/between-attributes context accepts a benign data attribute with a unique marker.",
	StrategyAttributeBreakoutDouble:    "Uses a double-quote closure followed by a harmless data attribute; no event handler, script or URL scheme is included.",
	StrategyAttributeBreakoutSingle:    "Uses a single-quote closure followed by a harmless data attribute; no event handler, script or URL scheme is included.",
	StrategyAttributeBreakoutUnquoted:  "Uses whitespace separation to add a harmless data attribute with a unique marker.",
	StrategyCommentBreakout:            "Closes an HTML comment, adds a harmless custom element and reopens the comment to observe markup breakout.",
	StrategyDeclarationBreakout:        "Closes a markup declaration and adds a harmless custom element with a unique marker.",
	StrategyCDATABreakout:              "Closes a CDATA section and adds a harmless custom element with a unique marker.",
	StrategyScriptBlockBreakout:        "Closes a script block and adds a harmless custom element; no script body is executed by the probe.",
	StrategyScriptStringBreakoutSingle: "Uses a benign marker assignment with a comment boundary in a single-quoted script string; no alert, redirect or network call is included.",
	StrategyScriptStringBreakoutDouble: "Uses a benign marker assignment with a comment boundary in a double-quoted script string; no alert, redirect or network call is included.",
	StrategyScriptTemplateBreakout:     "Uses a benign marker assignment with a comment boundary after a template literal; no alert, redirect or network call is included.",
	StrategyScriptLineCommentBreakout:  "Breaks a script line comment with a newline and benign marker assignment; no alert, redirect or network call is included.",
	StrategyScriptBlockCommentBreakout: "Closes a script block comment and adds a benign marker assignment; no alert, redirect or network call is included.",
	StrategyStyleBlockBreakout:         "Closes a style block and adds a harmless custom element; no CSS expression or script is included.",
	StrategyRawTextBreakout:            "Closes the raw-text element and adds a harmless custom element with a unique marker.",
	StrategyNonHTMLMarker:              "Uses a plain alphanumeric marker in a non-HTML document to observe reflection or transformation before interpreting markup syntax.",
}

func buildProbeSuggestions(probe string, reflections []Reflection, contextCounts []ContextCount) []ProbeSuggestion {
	if len(reflections) == 0 || len(contextCounts) == 0 {
		return []ProbeSuggestion{}
	}
	type contextState struct {
		confidence string
		tag        string
	}
	states := make(map[string]contextState)
	for _, reflection := range reflections {
		if _, ok := probeContextStrategy[reflection.Context]; !ok {
			continue
		}
		state := states[reflection.Context]
		if state.tag == "" && reflection.Context == ContextRawTextElement {
			state.tag = safeTagName(reflection.Tag)
		}
		if probeConfidencePriority(reflectionConfidence(reflection)) > probeConfidencePriority(state.confidence) {
			state.confidence = reflectionConfidence(reflection)
		}
		states[reflection.Context] = state
	}
	out := make([]ProbeSuggestion, 0, maxProbeSuggestions)
	for _, count := range contextCounts {
		if len(out) >= maxProbeSuggestions {
			break
		}
		strategy, ok := probeContextStrategy[count.Context]
		if !ok {
			continue
		}
		state, seen := states[count.Context]
		if !seen {
			continue
		}
		token := suggestionToken(probe, count.Context)
		probeText := benignProbeForStrategy(strategy, token, state.tag)
		if probeText == "" {
			continue
		}
		out = append(out, ProbeSuggestion{
			Context:    count.Context,
			Strategy:   strategy,
			Probe:      probeText,
			Confidence: state.confidence,
			Rationale:  probeStrategyRationale[strategy],
		})
	}
	return out
}

func suggestionToken(probe, context string) string {
	sum := sha256.Sum256([]byte("kestrel-probe-suggestion:" + probe + "\x00" + context))
	return "kestrelprobe" + hex.EncodeToString(sum[:4])
}

func benignProbeForStrategy(strategy, token, tag string) string {
	switch strategy {
	case StrategyHTMLTextTagBreakout:
		return `<kestrel-probe data-kestrel="` + token + `">`
	case StrategyTagNameAttributeInjection:
		return ` data-kestrel="` + token + `"`
	case StrategyAttributeInjection:
		return `data-kestrel="` + token + `"`
	case StrategyAttributeBreakoutDouble:
		return `" data-kestrel="` + token
	case StrategyAttributeBreakoutSingle:
		return `' data-kestrel='` + token
	case StrategyAttributeBreakoutUnquoted:
		return ` data-kestrel=` + token
	case StrategyCommentBreakout:
		return `--><kestrel-probe data-kestrel="` + token + `"><!--`
	case StrategyDeclarationBreakout:
		return `><kestrel-probe data-kestrel="` + token + `">`
	case StrategyCDATABreakout:
		return `]]><kestrel-probe data-kestrel="` + token + `">`
	case StrategyScriptBlockBreakout:
		return `</script><kestrel-probe data-kestrel="` + token + `">`
	case StrategyScriptStringBreakoutSingle:
		return `';kestrel_probe="` + token + `";//`
	case StrategyScriptStringBreakoutDouble:
		return `";kestrel_probe="` + token + `";//`
	case StrategyScriptTemplateBreakout:
		return "`;kestrel_probe=\"" + token + "\";//"
	case StrategyScriptLineCommentBreakout:
		return "\nkestrel_probe=\"" + token + "\";//"
	case StrategyScriptBlockCommentBreakout:
		return `*/kestrel_probe="` + token + `";/*`
	case StrategyStyleBlockBreakout:
		return `</style><kestrel-probe data-kestrel="` + token + `">`
	case StrategyRawTextBreakout:
		if tag == "" {
			tag = "textarea"
		}
		return `</` + tag + `><kestrel-probe data-kestrel="` + token + `">`
	case StrategyNonHTMLMarker:
		return token
	default:
		return ""
	}
}

func safeTagName(raw string) string {
	tag := strings.ToLower(strings.TrimSpace(raw))
	if len(tag) == 0 || len(tag) > 32 {
		return ""
	}
	for i := 0; i < len(tag); i++ {
		c := tag[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return ""
		}
	}
	if tag[0] < 'a' || tag[0] > 'z' {
		return ""
	}
	return tag
}

func reflectionConfidence(reflection Reflection) string {
	if reflection.Form != FormRaw {
		return ConfidenceLow
	}
	if reflection.BaselineMatch == BaselineMatchAlsoInBaseline {
		return ConfidenceLow
	}
	if reflection.BaselineMatch == BaselineMatchNew {
		return ConfidenceHigh
	}
	return ConfidenceMedium
}

func probeConfidencePriority(s string) int {
	switch s {
	case ConfidenceHigh:
		return 3
	case ConfidenceMedium:
		return 2
	case ConfidenceLow:
		return 1
	default:
		return 0
	}
}

func normalizeContentType(raw string) (contentType, class string) {
	cleaned := strings.ToValidUTF8(raw, "?")
	cleaned = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, cleaned)
	cleaned = strings.TrimSpace(cleaned)
	if idx := strings.Index(cleaned, ";"); idx >= 0 {
		cleaned = strings.TrimSpace(cleaned[:idx])
	}
	cleaned = strings.ToLower(cleaned)
	if len(cleaned) > MaxContentTypeBytes {
		cleaned = cleaned[:MaxContentTypeBytes]
	}
	switch cleaned {
	case "":
		return "", ContentTypeClassUnspecified
	case "text/html", "application/xhtml+xml":
		return cleaned, ContentTypeClassHTML
	case "application/xml", "text/xml", "image/svg+xml":
		return cleaned, ContentTypeClassXML
	default:
		return cleaned, ContentTypeClassNonHTML
	}
}

func findMatches(body []byte, probe string) []match {
	matches := findFullMatches(body, probe)
	if len(matches) == 0 {
		matches = findPartialMatches(body, probe)
	}
	return matches
}

func findFullMatches(body []byte, probe string) []match {
	if len(body) == 0 || probe == "" {
		return nil
	}
	limit := maxReflections + 1
	var candidates []match
	addOccurrences := func(form, needle string) {
		if needle == "" || needle == probe {
			return
		}
		for _, start := range occurrences(body, needle, limit) {
			candidates = append(candidates, match{
				start:    start,
				end:      start + len(needle),
				form:     form,
				priority: formPriority[form],
			})
		}
	}

	for _, start := range occurrences(body, probe, limit) {
		candidates = append(candidates, match{
			start:    start,
			end:      start + len(probe),
			form:     FormRaw,
			priority: formPriority[FormRaw],
		})
	}
	for _, v := range encodedVariants(probe) {
		addOccurrences(v.form, v.value)
	}
	if len(candidates) == 0 {
		return nil
	}
	return sortAndLimitMatches(candidates, limit)
}

func findPartialMatches(body []byte, probe string) []match {
	if len(body) == 0 {
		return nil
	}
	token := longestAlnumToken(probe)
	if len(token) < 8 || token == probe {
		return nil
	}
	var out []match
	for _, start := range occurrences(body, token, maxReflections+1) {
		out = append(out, match{
			start:    start,
			end:      start + len(token),
			form:     FormPartialMarker,
			priority: formPriority[FormPartialMarker],
		})
	}
	return out
}

func sortAndLimitMatches(candidates []match, limit int) []match {
	sort.SliceStable(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if a.start != b.start {
			return a.start < b.start
		}
		if a.priority != b.priority {
			return a.priority < b.priority
		}
		if a.end != b.end {
			return a.end > b.end
		}
		return a.form < b.form
	})
	out := make([]match, 0, limit)
	lastEnd := -1
	for _, c := range candidates {
		if lastEnd >= 0 && c.start < lastEnd {
			continue
		}
		out = append(out, c)
		lastEnd = c.end
		if len(out) >= limit {
			break
		}
	}
	return out
}

func occurrences(body []byte, needle string, limit int) []int {
	if needle == "" || limit <= 0 || len(needle) > len(body) {
		return nil
	}
	out := make([]int, 0, 4)
	pos := 0
	for len(out) < limit && pos <= len(body)-len(needle) {
		idx := bytes.Index(body[pos:], []byte(needle))
		if idx < 0 {
			break
		}
		start := pos + idx
		out = append(out, start)
		pos = start + len(needle)
	}
	return out
}

func encodedVariants(probe string) []variant {
	seen := map[string]bool{}
	out := make([]variant, 0, 24)
	add := func(form, value string) {
		if value == "" || value == probe || seen[value] {
			return
		}
		seen[value] = true
		out = append(out, variant{form: form, value: value})
	}

	// HTML entity encodings.
	add(FormHTMLEntityEncoded, html.EscapeString(probe))
	add(FormHTMLEntityEncoded, strings.NewReplacer(
		"&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#x27;",
	).Replace(probe))
	add(FormHTMLEntityEncoded, strings.NewReplacer(
		"&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#039;",
	).Replace(probe))
	add(FormHTMLEntityEncoded, strings.NewReplacer(
		"&", "&#38;", "<", "&#60;", ">", "&#62;", `"`, "&#34;", "'", "&#39;",
	).Replace(probe))
	add(FormHTMLEntityEncoded, strings.NewReplacer(
		"&", "&#x26;", "<", "&#x3C;", ">", "&#x3E;", `"`, "&#x22;", "'", "&#x27;",
	).Replace(probe))
	add(FormHTMLEntityEncoded, strings.NewReplacer(
		"&", "&#x26;", "<", "&#x3c;", ">", "&#x3e;", `"`, "&#x22;", "'", "&#x27;",
	).Replace(probe))

	// URL encodings.
	queryEscaped := url.QueryEscape(probe)
	pathEscaped := url.PathEscape(probe)
	querySpaces := strings.ReplaceAll(queryEscaped, "+", "%20")
	baseURLVariants := []string{queryEscaped, pathEscaped, querySpaces}
	for _, candidate := range baseURLVariants {
		add(FormURLEncoded, candidate)
		add(FormURLEncoded, normalizePercentHex(candidate, true))
		add(FormURLEncoded, normalizePercentHex(candidate, false))
	}

	// JavaScript unicode and hex escapes.
	add(FormJavaScriptEscaped, escapeJS(probe, false, true))
	add(FormJavaScriptEscaped, escapeJS(probe, true, true))
	add(FormJavaScriptEscaped, escapeJS(probe, false, false))
	add(FormJavaScriptEscaped, escapeJS(probe, true, false))

	// JSON string escaping (both minimal and HTML-safe variants).
	add(FormJSONEscaped, jsonEscapedVariant(probe, false))
	add(FormJSONEscaped, jsonEscapedVariant(probe, true))
	return out
}

func normalizePercentHex(s string, upper bool) string {
	if !strings.Contains(s, "%") {
		return s
	}
	out := []byte(s)
	for i := 0; i+2 < len(out); i++ {
		if out[i] != '%' {
			continue
		}
		if hexDigit(out[i+1]) && hexDigit(out[i+2]) {
			for k := 1; k <= 2; k++ {
				b := out[i+k]
				switch {
				case b >= 'a' && b <= 'f' && upper:
					b -= 'a' - 'A'
				case b >= 'A' && b <= 'F' && !upper:
					b += 'a' - 'A'
				}
				out[i+k] = b
			}
			i += 2
		}
	}
	return string(out)
}

func hexDigit(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func escapeJS(probe string, upperHex, unicodeStyle bool) string {
	var b strings.Builder
	for _, r := range probe {
		if r == 0x2028 || r == 0x2029 {
			if upperHex {
				b.WriteString(fmt.Sprintf("\\u%04X", r))
			} else {
				b.WriteString(fmt.Sprintf("\\u%04x", r))
			}
			continue
		}
		if r < utf8.RuneSelf && isJSEscapedASCII(byte(r)) {
			if unicodeStyle {
				if upperHex {
					b.WriteString(fmt.Sprintf("\\u%04X", r))
				} else {
					b.WriteString(fmt.Sprintf("\\u%04x", r))
				}
			} else {
				if upperHex {
					b.WriteString(fmt.Sprintf("\\x%02X", r))
				} else {
					b.WriteString(fmt.Sprintf("\\x%02x", r))
				}
			}
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func isJSEscapedASCII(b byte) bool {
	switch b {
	case '<', '>', '&', '"', '\'', '`', '/', '\\':
		return true
	default:
		return false
	}
}

func jsonEscapedVariant(probe string, escapeHTML bool) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(escapeHTML)
	if err := enc.Encode(probe); err != nil {
		return ""
	}
	s := strings.TrimSuffix(buf.String(), "\n")
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

func longestAlnumToken(probe string) string {
	best := ""
	start := -1
	for i := 0; i <= len(probe); i++ {
		isToken := i < len(probe) && isASCIIAlnum(probe[i])
		if isToken {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			if i-start > len(best) {
				best = probe[start:i]
			}
			start = -1
		}
	}
	return best
}

func isASCIIAlnum(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

type contextInfo struct {
	Context   string
	Tag       string
	Attribute string
}

type scanState int

const (
	stateData scanState = iota
	stateTagName
	stateBeforeAttrName
	stateAttrName
	stateAfterAttrName
	stateBeforeAttrValue
	stateAttrValueDouble
	stateAttrValueSingle
	stateAttrValueUnquoted
	stateComment
	stateDeclaration
	stateCDATA
	stateRawText
)

type rawKind int

const (
	rawKindNone rawKind = iota
	rawKindScript
	rawKindStyle
	rawKindText
)

type jsState int

const (
	jsCode jsState = iota
	jsSingle
	jsDouble
	jsTemplate
	jsLineComment
	jsBlockComment
)

type htmlScanner struct {
	state     scanState
	tagName   string
	attrName  string
	isEndTag  bool
	rawTag    string
	rawKind   rawKind
	jsState   jsState
	jsEscaped bool
	jsStar    bool
}

func newHTMLScanner() *htmlScanner {
	return &htmlScanner{state: stateData}
}

func (st *htmlScanner) current() contextInfo {
	switch st.state {
	case stateData:
		return contextInfo{Context: ContextHTMLText}
	case stateTagName:
		return contextInfo{Context: ContextTagName, Tag: st.tagName}
	case stateBeforeAttrName, stateAfterAttrName:
		return contextInfo{Context: ContextBetweenAttributes, Tag: st.tagName}
	case stateAttrName:
		return contextInfo{Context: ContextAttributeName, Tag: st.tagName, Attribute: st.attrName}
	case stateBeforeAttrValue, stateAttrValueUnquoted:
		return contextInfo{Context: ContextAttributeValueUnquoted, Tag: st.tagName, Attribute: st.attrName}
	case stateAttrValueDouble:
		return contextInfo{Context: ContextAttributeValueDoubleQuoted, Tag: st.tagName, Attribute: st.attrName}
	case stateAttrValueSingle:
		return contextInfo{Context: ContextAttributeValueSingleQuoted, Tag: st.tagName, Attribute: st.attrName}
	case stateComment:
		return contextInfo{Context: ContextHTMLComment}
	case stateDeclaration:
		return contextInfo{Context: ContextDeclaration}
	case stateCDATA:
		return contextInfo{Context: ContextCDATASection}
	case stateRawText:
		switch st.rawKind {
		case rawKindScript:
			info := contextInfo{Tag: st.rawTag}
			switch st.jsState {
			case jsSingle:
				info.Context = ContextScriptStringSingle
			case jsDouble:
				info.Context = ContextScriptStringDouble
			case jsTemplate:
				info.Context = ContextScriptTemplateLiteral
			case jsLineComment:
				info.Context = ContextScriptLineComment
			case jsBlockComment:
				info.Context = ContextScriptBlockComment
			default:
				info.Context = ContextScriptBlock
			}
			return info
		case rawKindStyle:
			return contextInfo{Context: ContextStyleBlock, Tag: st.rawTag}
		default:
			return contextInfo{Context: ContextRawTextElement, Tag: st.rawTag}
		}
	default:
		return contextInfo{Context: ContextHTMLText}
	}
}

func (st *htmlScanner) afterTag() {
	if st.isEndTag {
		st.state = stateData
		st.isEndTag = false
		st.tagName = ""
		st.attrName = ""
		st.rawTag = ""
		st.rawKind = rawKindNone
		return
	}
	tag := st.tagName
	st.tagName = ""
	st.attrName = ""
	st.isEndTag = false
	st.rawTag = ""
	st.rawKind = rawKindNone
	st.jsState = jsCode
	st.jsEscaped = false
	st.jsStar = false
	switch tag {
	case "script":
		st.state = stateRawText
		st.rawKind = rawKindScript
		st.rawTag = "script"
	case "style":
		st.state = stateRawText
		st.rawKind = rawKindStyle
		st.rawTag = "style"
	case "textarea", "title", "xmp", "iframe", "noembed", "noframes":
		st.state = stateRawText
		st.rawKind = rawKindText
		st.rawTag = tag
	default:
		st.state = stateData
	}
}

func classifyContexts(body []byte, offsets []int, contentTypeClass string) map[int]contextInfo {
	out := make(map[int]contextInfo, len(offsets))
	if len(offsets) == 0 {
		return out
	}
	if contentTypeClass == ContentTypeClassNonHTML {
		for _, off := range offsets {
			out[off] = contextInfo{Context: ContextNonHTMLDocument}
		}
		return out
	}

	wanted := make(map[int]bool, len(offsets))
	for _, off := range offsets {
		wanted[off] = true
	}
	record := func(idx int, info contextInfo) {
		if !wanted[idx] {
			return
		}
		if _, exists := out[idx]; exists {
			return
		}
		out[idx] = info
	}
	st := newHTMLScanner()
	recordRange := func(from, to int, scanner *htmlScanner) {
		if from < 0 {
			from = 0
		}
		if to > len(body) {
			to = len(body)
		}
		for idx := from; idx < to; idx++ {
			record(idx, scanner.current())
		}
	}

	for i := 0; i < len(body); {
		record(i, st.current())
		b := body[i]
		switch st.state {
		case stateData:
			if b == '<' {
				if bytes.HasPrefix(body[i:], []byte("<!--")) {
					st.state = stateComment
					recordRange(i+1, i+4, st)
					i += 4
					continue
				}
				if bytes.HasPrefix(body[i:], []byte("<![CDATA[")) {
					st.state = stateCDATA
					recordRange(i+1, i+9, st)
					i += 9
					continue
				}
				if i+1 < len(body) && body[i+1] == '!' {
					st.state = stateDeclaration
					recordRange(i+1, i+2, st)
					i += 2
					continue
				}
				if i+1 < len(body) && body[i+1] == '?' {
					st.state = stateDeclaration
					recordRange(i+1, i+2, st)
					i += 2
					continue
				}
				if i+1 < len(body) && body[i+1] == '/' {
					st.state = stateTagName
					st.isEndTag = true
					st.tagName = ""
					st.attrName = ""
					recordRange(i+1, i+2, st)
					i += 2
					continue
				}
				if i+1 < len(body) && isASCIIAlpha(body[i+1]) {
					st.state = stateTagName
					st.isEndTag = false
					st.tagName = ""
					st.attrName = ""
					i++
					continue
				}
			}
			i++
		case stateTagName:
			switch {
			case isHTMLSpace(b):
				st.state = stateBeforeAttrName
			case b == '>':
				st.afterTag()
			case b == '/':
				st.state = stateBeforeAttrName
			default:
				if len(st.tagName) < maxTagNameBytes && isTagNameByte(b) {
					st.tagName += string(lowerASCII(b))
				}
			}
			i++
		case stateBeforeAttrName:
			switch {
			case isHTMLSpace(b):
			case b == '>':
				st.afterTag()
			case b == '/':
			case isAttributeNameByte(b):
				st.attrName = string(lowerASCII(b))
				st.state = stateAttrName
			}
			i++
		case stateAttrName:
			switch {
			case isHTMLSpace(b):
				st.state = stateAfterAttrName
			case b == '=':
				st.state = stateBeforeAttrValue
			case b == '>':
				st.afterTag()
			case b == '/':
				st.attrName = ""
				st.state = stateBeforeAttrName
			default:
				if len(st.attrName) < maxAttributeNameSize && isAttributeNameByte(b) {
					st.attrName += string(lowerASCII(b))
				}
			}
			i++
		case stateAfterAttrName:
			switch {
			case isHTMLSpace(b):
			case b == '=':
				st.state = stateBeforeAttrValue
			case b == '>':
				st.afterTag()
			case b == '/':
				st.attrName = ""
				st.state = stateBeforeAttrName
			case isAttributeNameByte(b):
				st.attrName = string(lowerASCII(b))
				st.state = stateAttrName
			}
			i++
		case stateBeforeAttrValue:
			switch {
			case isHTMLSpace(b):
			case b == '"':
				st.state = stateAttrValueDouble
			case b == '\'':
				st.state = stateAttrValueSingle
			case b == '>':
				st.afterTag()
			default:
				st.state = stateAttrValueUnquoted
			}
			i++
		case stateAttrValueDouble:
			if b == '"' {
				st.attrName = ""
				st.state = stateBeforeAttrName
			}
			i++
		case stateAttrValueSingle:
			if b == '\'' {
				st.attrName = ""
				st.state = stateBeforeAttrName
			}
			i++
		case stateAttrValueUnquoted:
			switch {
			case isHTMLSpace(b):
				st.attrName = ""
				st.state = stateBeforeAttrName
			case b == '>':
				st.afterTag()
			}
			i++
		case stateComment:
			switch {
			case bytes.HasPrefix(body[i:], []byte("-->")):
				st.state = stateData
				recordRange(i+1, i+3, st)
				i += 3
			case bytes.HasPrefix(body[i:], []byte("--!>")):
				st.state = stateData
				recordRange(i+1, i+4, st)
				i += 4
			default:
				i++
			}
		case stateDeclaration:
			if b == '>' {
				st.state = stateData
			}
			i++
		case stateCDATA:
			if bytes.HasPrefix(body[i:], []byte("]]>")) {
				st.state = stateData
				recordRange(i+1, i+3, st)
				i += 3
			} else {
				i++
			}
		case stateRawText:
			if b == '<' && hasRawCloseTag(body, i, st.rawTag) {
				st.state = stateData
				st.rawTag = ""
				st.rawKind = rawKindNone
				continue
			}
			switch st.rawKind {
			case rawKindScript:
				i = advanceScript(body, i, st)
			default:
				i++
			}
		}
	}

	for _, off := range offsets {
		if _, ok := out[off]; !ok {
			out[off] = contextInfo{Context: ContextHTMLText}
		}
	}
	return out
}

func advanceScript(body []byte, i int, st *htmlScanner) int {
	b := body[i]
	next := byte(0)
	if i+1 < len(body) {
		next = body[i+1]
	}
	switch st.jsState {
	case jsCode:
		if b == '/' && next == '/' {
			st.jsState = jsLineComment
			return i + 1
		}
		if b == '/' && next == '*' {
			st.jsState = jsBlockComment
			st.jsStar = false
			return i + 1
		}
		switch b {
		case '"':
			st.jsState = jsDouble
			st.jsEscaped = false
		case '\'':
			st.jsState = jsSingle
			st.jsEscaped = false
		case '`':
			st.jsState = jsTemplate
			st.jsEscaped = false
		}
		return i + 1
	case jsSingle:
		switch {
		case st.jsEscaped:
			st.jsEscaped = false
		case b == '\\':
			st.jsEscaped = true
		case b == '\'':
			st.jsState = jsCode
		}
		return i + 1
	case jsDouble:
		switch {
		case st.jsEscaped:
			st.jsEscaped = false
		case b == '\\':
			st.jsEscaped = true
		case b == '"':
			st.jsState = jsCode
		}
		return i + 1
	case jsTemplate:
		switch {
		case st.jsEscaped:
			st.jsEscaped = false
		case b == '\\':
			st.jsEscaped = true
		case b == '`':
			st.jsState = jsCode
		}
		return i + 1
	case jsLineComment:
		if b == '\n' || b == '\r' {
			st.jsState = jsCode
		}
		return i + 1
	case jsBlockComment:
		if st.jsStar && b == '/' {
			st.jsState = jsCode
			st.jsStar = false
		} else {
			st.jsStar = b == '*'
		}
		return i + 1
	default:
		return i + 1
	}
}

func hasRawCloseTag(body []byte, i int, tag string) bool {
	if tag == "" || i+2+len(tag) > len(body) {
		return false
	}
	if body[i] != '<' || body[i+1] != '/' {
		return false
	}
	for k := 0; k < len(tag); k++ {
		b := body[i+2+k]
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if b != tag[k] {
			return false
		}
	}
	closePos := i + 2 + len(tag)
	if closePos == len(body) {
		return true
	}
	next := body[closePos]
	return isHTMLSpace(next) || next == '>' || next == '/'
}

func isHTMLSpace(b byte) bool {
	switch b {
	case ' ', '\t', '\n', '\f', '\r':
		return true
	default:
		return false
	}
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

func isTagNameByte(b byte) bool {
	return isASCIIAlnum(b) || b == ':' || b == '-' || b == '_'
}

func isAttributeNameByte(b byte) bool {
	return isASCIIAlnum(b) || b == ':' || b == '-' || b == '_' || b == '.'
}

func lowerASCII(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

type lineIndex []int

func newLineIndex(s string) lineIndex {
	starts := make([]int, 1, 1+strings.Count(s, "\n"))
	starts[0] = 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			starts = append(starts, i+1)
		}
	}
	return lineIndex(starts)
}

func (li lineIndex) at(offset int) (line, column int) {
	if len(li) == 0 {
		return 1, 1
	}
	if offset < 0 {
		offset = 0
	}
	idx := sort.Search(len(li), func(i int) bool { return li[i] > offset }) - 1
	if idx < 0 {
		idx = 0
	}
	return idx + 1, offset - li[idx] + 1
}

func sanitizeSnippet(body []byte, start, end int) string {
	from := start - snippetContextBytes
	if from < 0 {
		from = 0
	}
	to := end + snippetContextBytes
	if to > len(body) {
		to = len(body)
	}
	raw := strings.ToValidUTF8(string(body[from:to]), "?")
	var b strings.Builder
	count := 0
	truncated := false
	for _, r := range raw {
		if r == '\n' || r == '\r' || r == '\t' {
			r = ' '
		}
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			r = ' '
		}
		if count >= maxSnippetRunes {
			truncated = true
			break
		}
		b.WriteRune(r)
		count++
	}
	out := strings.TrimSpace(b.String())
	if truncated {
		out += "..."
	}
	return out
}

func sortedFormCounts(counts map[string]int) []FormCount {
	out := make([]FormCount, 0, len(counts))
	for form, count := range counts {
		out = append(out, FormCount{Form: form, Count: count})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Form < out[j].Form })
	return out
}

func sortedContextCounts(counts map[string]int) []ContextCount {
	out := make([]ContextCount, 0, len(counts))
	for context, count := range counts {
		out = append(out, ContextCount{Context: context, Count: count})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Context < out[j].Context })
	return out
}

type leadDef struct {
	code       string
	category   string
	confidence string
	message    string
}

var leadOrder = []string{
	LeadRawMarkupSyntax,
	LeadRawAttributeBreakout,
	LeadRawTagBreakout,
	LeadRawCommentBreakout,
	LeadRawDeclarationBreakout,
	LeadRawScriptCode,
	LeadRawScriptStringBreakout,
	LeadRawScriptClose,
	LeadRawEventHandler,
	LeadRawSrcdocMarkup,
	LeadRawURLScheme,
	LeadRawStyleClose,
	LeadRawRawTextBreakout,
	LeadRawWithoutBreakout,
	LeadEncodedOnly,
	LeadPartialMarker,
	LeadReflectionInBaseline,
	LeadReflectionInNonHTML,
}

var leadDefs = map[string]leadDef{
	LeadRawMarkupSyntax: {
		code: LeadRawMarkupSyntax, category: "markup", confidence: ConfidenceMedium,
		message: "A raw probe containing '<' appears in HTML text context. This can introduce markup, but exploitability depends on filtering, surrounding markup and browser parsing; verify the rendered sink under scope before claiming XSS.",
	},
	LeadRawAttributeBreakout: {
		code: LeadRawAttributeBreakout, category: "attribute", confidence: ConfidenceMedium,
		message: "A raw probe with syntax that can terminate or escape an HTML attribute value appears inside an attribute context. Verify the parsed attribute/tag context in a browser; reflection alone is not proof of XSS.",
	},
	LeadRawTagBreakout: {
		code: LeadRawTagBreakout, category: "markup", confidence: ConfidenceMedium,
		message: "A raw probe with whitespace or delimiter syntax appears in a tag name, attribute name or between-attributes area. Verify whether it can add attributes or alter the tag.",
	},
	LeadRawCommentBreakout: {
		code: LeadRawCommentBreakout, category: "markup", confidence: ConfidenceMedium,
		message: "A raw probe contains HTML comment-closing syntax inside a comment. Verify whether the following probe bytes become active markup.",
	},
	LeadRawDeclarationBreakout: {
		code: LeadRawDeclarationBreakout, category: "markup", confidence: ConfidenceMedium,
		message: "A raw probe contains syntax that can terminate a declaration or CDATA section. Verify the resulting markup context.",
	},
	LeadRawScriptCode: {
		code: LeadRawScriptCode, category: "script", confidence: ConfidenceMedium,
		message: "A raw probe appears directly in executable script code context. Execution still depends on valid JavaScript syntax, surrounding code, CSP and browser behavior; confirm impact before claiming XSS.",
	},
	LeadRawScriptStringBreakout: {
		code: LeadRawScriptStringBreakout, category: "script", confidence: ConfidenceMedium,
		message: "A raw probe contains syntax that can break out of a JavaScript string, template literal or comment (quote, newline, template interpolation, trailing escape or active script close). Verify with a benign control in scope.",
	},
	LeadRawScriptClose: {
		code: LeadRawScriptClose, category: "script", confidence: ConfidenceMedium,
		message: "A raw probe contains a script-closing sequence inside a script block. HTML parsing can end the script element even inside JavaScript strings; verify the rendered result.",
	},
	LeadRawEventHandler: {
		code: LeadRawEventHandler, category: "script", confidence: ConfidenceMedium,
		message: "A raw probe appears inside an inline event-handler attribute value. That value is JavaScript when the event fires; verify syntax, encoding and whether the handler can run.",
	},
	LeadRawSrcdocMarkup: {
		code: LeadRawSrcdocMarkup, category: "markup", confidence: ConfidenceMedium,
		message: "A raw probe containing '<' appears in a srcdoc attribute value. srcdoc content is parsed as markup when the frame renders; verify the rendered context.",
	},
	LeadRawURLScheme: {
		code: LeadRawURLScheme, category: "markup", confidence: ConfidenceMedium,
		message: "A raw probe in a URL-bearing attribute begins with an active URI scheme (javascript:, data:text/html, data:image/svg+xml or vbscript:), ignoring ASCII whitespace/control characters in the scheme. Verify browser handling and sanitization.",
	},
	LeadRawStyleClose: {
		code: LeadRawStyleClose, category: "style", confidence: ConfidenceMedium,
		message: "A raw probe contains a style-closing sequence inside a style block. Verify the resulting markup context.",
	},
	LeadRawRawTextBreakout: {
		code: LeadRawRawTextBreakout, category: "markup", confidence: ConfidenceMedium,
		message: "A raw probe contains a closing tag for its raw-text/RCDATA element (for example textarea or title). Verify the resulting markup context.",
	},
	LeadRawWithoutBreakout: {
		code: LeadRawWithoutBreakout, category: "context", confidence: ConfidenceLow,
		message: "The raw probe survives in the response, but its own characters do not include syntax needed to break out of the detected context. This is not proof of safety: encoding/decoding, client-side sinks and other parser behavior still need scoped verification.",
	},
	LeadEncodedOnly: {
		code: LeadEncodedOnly, category: "encoding", confidence: ConfidenceLow,
		message: "The probe appears only in an encoded form (HTML entity, URL, JavaScript or JSON escaping), with no raw occurrence detected. Encoding reduces direct syntax breakout but is not proof of safety; verify any decoding sink.",
	},
	LeadPartialMarker: {
		code: LeadPartialMarker, category: "encoding", confidence: ConfidenceLow,
		message: "Only an alphanumeric token from the probe appears, without the full probe or a recognized encoded form; characters may have been stripped or transformed. Inspect the transformation before relying on it.",
	},
	LeadReflectionInBaseline: {
		code: LeadReflectionInBaseline, category: "baseline", confidence: ConfidenceLow,
		message: "One or more reflections of the same form and context also occur in the supplied baseline capture. This may be static page content rather than input-derived reflection; confirm with a fresh differential probe.",
	},
	LeadReflectionInNonHTML: {
		code: LeadReflectionInNonHTML, category: "content_type", confidence: ConfidenceLow,
		message: "The supplied content type is not HTML/XML; HTML-context classification is skipped. A direct response may not execute as markup, but clients can still reinterpret it; verify the actual sink.",
	},
}

var urlAttributes = map[string]bool{
	"href": true, "src": true, "action": true, "formaction": true,
	"xlink:href": true, "poster": true, "data": true, "srcset": true,
	"cite": true, "background": true, "longdesc": true, "usemap": true,
}

func buildLeads(reflections []Reflection, probe, state string) []Lead {
	seen := map[string]bool{}
	mark := func(code string) { seen[code] = true }

	hasLT := strings.Contains(probe, "<")
	hasGT := strings.Contains(probe, ">")
	hasDoubleQuote := strings.Contains(probe, `"`)
	hasSingleQuote := strings.Contains(probe, "'")
	hasBacktick := strings.Contains(probe, "`")
	hasWhitespace := strings.IndexFunc(probe, unicode.IsSpace) >= 0
	hasNewline := strings.ContainsAny(probe, "\r\n")
	hasScriptClose := strings.Contains(strings.ToLower(probe), "</script")
	hasStyleClose := strings.Contains(strings.ToLower(probe), "</style")
	hasCommentClose := strings.Contains(probe, "-->") || strings.Contains(probe, "--!>")
	hasCDATAClose := strings.Contains(probe, "]]>")
	hasTemplateInterp := strings.Contains(probe, "${")
	trailingEscape := trailingBackslashOdd(probe)

	for _, ref := range reflections {
		if ref.Context == ContextNonHTMLDocument {
			mark(LeadReflectionInNonHTML)
		}
		if ref.BaselineMatch == BaselineMatchAlsoInBaseline {
			mark(LeadReflectionInBaseline)
		}
		if ref.Form != FormRaw {
			continue
		}
		active := false
		attr := ref.Attribute
		isEventHandler := strings.HasPrefix(attr, "on") && len(attr) > 2
		isURLAttr := urlAttributes[attr]
		switch ref.Context {
		case ContextHTMLText:
			if hasLT {
				mark(LeadRawMarkupSyntax)
				active = true
			}
		case ContextTagName, ContextBetweenAttributes, ContextAttributeName:
			if hasWhitespace || hasGT || strings.Contains(probe, "=") || hasDoubleQuote || hasSingleQuote || strings.Contains(probe, "/") {
				mark(LeadRawTagBreakout)
				active = true
			}
		case ContextAttributeValueDoubleQuoted, ContextAttributeValueSingleQuoted:
			quoteBreak := hasDoubleQuote
			if ref.Context == ContextAttributeValueSingleQuoted {
				quoteBreak = hasSingleQuote
			}
			if quoteBreak {
				mark(LeadRawAttributeBreakout)
				active = true
			}
			if isEventHandler {
				mark(LeadRawEventHandler)
				active = true
			}
			if attr == "srcdoc" && hasLT {
				mark(LeadRawSrcdocMarkup)
				active = true
			}
			if isURLAttr && hasActiveURLScheme(probe) {
				mark(LeadRawURLScheme)
				active = true
			}
		case ContextAttributeValueUnquoted:
			if hasWhitespace || hasGT {
				mark(LeadRawAttributeBreakout)
				active = true
			}
			if isEventHandler {
				mark(LeadRawEventHandler)
				active = true
			}
			if attr == "srcdoc" && hasLT {
				mark(LeadRawSrcdocMarkup)
				active = true
			}
			if isURLAttr && hasActiveURLScheme(probe) {
				mark(LeadRawURLScheme)
				active = true
			}
		case ContextHTMLComment:
			if hasCommentClose {
				mark(LeadRawCommentBreakout)
				active = true
			}
		case ContextDeclaration:
			if hasGT {
				mark(LeadRawDeclarationBreakout)
				active = true
			}
		case ContextCDATASection:
			if hasCDATAClose {
				mark(LeadRawDeclarationBreakout)
				active = true
			}
		case ContextScriptBlock:
			mark(LeadRawScriptCode)
			if hasScriptClose {
				mark(LeadRawScriptClose)
			}
			active = true
		case ContextScriptStringSingle, ContextScriptStringDouble:
			quoteBreak := hasDoubleQuote
			if ref.Context == ContextScriptStringSingle {
				quoteBreak = hasSingleQuote
			}
			if quoteBreak || hasNewline || trailingEscape || hasScriptClose {
				mark(LeadRawScriptStringBreakout)
				active = true
			}
			if hasScriptClose {
				mark(LeadRawScriptClose)
				active = true
			}
		case ContextScriptTemplateLiteral:
			if hasBacktick || hasTemplateInterp || trailingEscape || hasScriptClose {
				mark(LeadRawScriptStringBreakout)
				active = true
			}
			if hasScriptClose {
				mark(LeadRawScriptClose)
				active = true
			}
		case ContextScriptLineComment:
			if hasNewline || hasScriptClose {
				mark(LeadRawScriptStringBreakout)
				active = true
			}
			if hasScriptClose {
				mark(LeadRawScriptClose)
				active = true
			}
		case ContextScriptBlockComment:
			if strings.Contains(probe, "*/") || hasScriptClose {
				mark(LeadRawScriptStringBreakout)
				active = true
			}
			if hasScriptClose {
				mark(LeadRawScriptClose)
				active = true
			}
		case ContextStyleBlock:
			if hasStyleClose {
				mark(LeadRawStyleClose)
				active = true
			}
		case ContextRawTextElement:
			if ref.Tag != "" && strings.Contains(strings.ToLower(probe), "</"+ref.Tag) {
				mark(LeadRawRawTextBreakout)
				active = true
			}
		}
		if !active && ref.Context != ContextNonHTMLDocument {
			mark(LeadRawWithoutBreakout)
		}
	}

	if state == StateEncodedOnly {
		mark(LeadEncodedOnly)
	}
	if state == StatePartialOnly {
		mark(LeadPartialMarker)
	}

	leads := make([]Lead, 0, len(seen))
	for _, code := range leadOrder {
		if !seen[code] {
			continue
		}
		def, ok := leadDefs[code]
		if !ok {
			continue
		}
		leads = append(leads, Lead{
			Code:       def.code,
			Category:   def.category,
			Confidence: def.confidence,
			Message:    def.message,
		})
	}
	return leads
}

func hasActiveURLScheme(probe string) bool {
	// Browsers ignore ASCII whitespace and control characters around and
	// inside a URL scheme (for example "java\tscript:"), so normalize them
	// before checking for active schemes.
	var normalized strings.Builder
	for _, r := range strings.ToLower(probe) {
		if r <= 0x20 || r == 0x7f || unicode.IsSpace(r) {
			continue
		}
		normalized.WriteRune(r)
	}
	scheme := normalized.String()
	return strings.HasPrefix(scheme, "javascript:") ||
		strings.HasPrefix(scheme, "data:text/html") ||
		strings.HasPrefix(scheme, "data:image/svg+xml") ||
		strings.HasPrefix(scheme, "vbscript:")
}

func trailingBackslashOdd(s string) bool {
	count := 0
	for i := len(s) - 1; i >= 0 && s[i] == '\\'; i-- {
		count++
	}
	return count%2 == 1
}
