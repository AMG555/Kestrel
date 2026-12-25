package verify

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestRecipeForFindingClassSelection(t *testing.T) {
	cases := []struct {
		name         string
		finding      Finding
		oobDomain    string
		wantFamily   Family
		wantExploit  string
		wantContains string
		wantNoOOB    bool
	}{
		{
			name: "sqli cwe",
			finding: Finding{
				ID: "v-sqli", Target: "https://t.example/rest/products/search?q=1",
				Title: "SQL Injection in search", CWE: "CWE-89",
			},
			wantFamily:  FamilySQLi,
			wantExploit: "'",
		},
		{
			name: "xss snake type",
			finding: Finding{
				ID: "v-xss", Target: "https://t.example/search?q=hello",
				Title: "Reflected output", Type: "reflected_xss",
			},
			wantFamily:   FamilyXSS,
			wantContains: `<kestrel-probe data-token="vxss">`,
		},
		{
			name: "path traversal",
			finding: Finding{
				ID: "v-path", Target: "https://t.example/download?file=readme",
				CWE: "CWE-22",
			},
			wantFamily:  FamilyPathTraversal,
			wantExploit: "../../../../../../etc/passwd",
		},
		{
			name: "command injection timing",
			finding: Finding{
				ID: "v-cmd", Target: "https://t.example/diag?host=localhost",
				CWE: "CWE-78",
			},
			wantFamily: FamilyCommandInjection,
		},
		{
			name: "ssrf with oob domain",
			finding: Finding{
				ID: "v-ssrf", Target: "https://t.example/fetch?url=https://allowed.example",
				CWE: "CWE-918",
			},
			oobDomain:    "abcdef123456.oast.pro",
			wantFamily:   FamilySSRF,
			wantContains: "http://abcdef123456.oast.pro/vssrf",
		},
		{
			name: "ssrf without oob",
			finding: Finding{
				ID: "v-ssrf2", Target: "https://t.example/fetch?url=x",
				CWE: "CWE-918",
			},
			wantFamily: FamilySSRF,
			wantNoOOB:  true,
		},
		{
			name: "xxe stays explicit",
			finding: Finding{
				ID: "v-xxe", Target: "https://t.example/xml?input=x",
				CWE: "CWE-611",
			},
			wantFamily: FamilyXXE,
		},
		{
			name: "cwe field wins over conflicting type",
			finding: Finding{
				ID: "v-conflict", Target: "https://t.example/?q=x",
				CWE: "CWE-79", Type: "CWE-89",
			},
			wantFamily: FamilyXSS,
		},
		{
			name: "ambiguous prose falls back to reflection",
			finding: Finding{
				ID: "v-ambig", Target: "https://t.example/?q=x",
				Title: "Possible SQL injection and XSS",
			},
			wantFamily: FamilyReflection,
		},
		{
			name: "type field sql_injection",
			finding: Finding{
				ID: "v-type", Target: "https://t.example/?q=x",
				Type: "sql_injection",
			},
			wantFamily: FamilySQLi,
		},
		{
			name: "ssti cwe",
			finding: Finding{
				ID: "v-ssti", Target: "https://t.example/hello?name=world",
				CWE: "CWE-1336",
			},
			wantFamily: FamilySSTI,
		},
		{
			name: "ssti prose",
			finding: Finding{
				ID: "v-ssti2", Target: "https://t.example/hello?name=world",
				Title: "Server-Side Template Injection in greeting",
			},
			wantFamily: FamilySSTI,
		},
		{
			name: "csti prose stays reflection",
			finding: Finding{
				ID: "v-csti", Target: "https://t.example/#/hello?name=world",
				Title: "Client-side template injection in Angular view",
			},
			wantFamily: FamilyReflection,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := RecipeForFinding(tc.finding, tc.oobDomain)
			if got.Family != tc.wantFamily {
				t.Fatalf("family = %q, want %q", got.Family, tc.wantFamily)
			}
			if !strings.Contains(got.URL, "{PAYLOAD}") {
				t.Fatalf("derived URL lacks injection placeholder: %q", got.URL)
			}
			if tc.wantExploit != "" && got.ExploitPayload != tc.wantExploit {
				t.Fatalf("exploit payload = %q, want %q", got.ExploitPayload, tc.wantExploit)
			}
			if tc.wantContains != "" {
				combined := got.ExploitPayload + got.OOBPayload + got.SuccessSignature + strings.Join(got.SuccessSignatures, " ")
				if !strings.Contains(combined, tc.wantContains) {
					t.Fatalf("derived recipe missing %q: %#v", tc.wantContains, got)
				}
			}
			if tc.wantNoOOB && (got.OOBPayload != "" || got.OOBToken != "") {
				t.Fatalf("OOB plan derived without a listener: %#v", got)
			}
		})
	}
}

func TestSSRFRecipeTokenMatchesPayloadLabel(t *testing.T) {
	got := RecipeForFinding(Finding{
		ID: "v-ssrf", Target: "https://t.example/fetch?url=x", CWE: "CWE-918",
	}, "cid123nonce456.oast.pro")
	if got.OOBToken != "cid123nonce456" {
		t.Fatalf("OOB token = %q, want first DNS label", got.OOBToken)
	}
	if !strings.Contains(got.OOBPayload, "cid123nonce456.oast.pro") {
		t.Fatalf("OOB payload = %q", got.OOBPayload)
	}
}

func TestCommandInjectionRecipeIsTimingOnly(t *testing.T) {
	got := RecipeForFinding(Finding{
		ID: "v-cmd", Target: "https://t.example/ping?host=x", CWE: "CWE-78",
	}, "")
	if got.ExploitPayload != "" || got.SuccessSignature != "" {
		t.Fatalf("command injection should not invent a differential payload: %#v", got)
	}
	if got.DelayPayload != "$(sleep 5)" || got.MinDelayMS != 4000 {
		t.Fatalf("timing parameters = %q/%d", got.DelayPayload, got.MinDelayMS)
	}
}

func TestRecipeForFindingTargetSafety(t *testing.T) {
	if got := RecipeForFinding(Finding{ID: "v", Target: ""}, ""); !got.IsZero() {
		t.Fatalf("empty target produced recipe: %#v", got)
	}

	// A URL mentioned in evidence but on an unrelated host is never adopted.
	unrelated := RecipeForFinding(Finding{
		ID:       "v",
		Target:   "juice-shop.local",
		Evidence: "redirected to https://cdn.unrelated.example/script.js",
	}, "")
	if !unrelated.IsZero() {
		t.Fatalf("unrelated host in evidence was adopted: %#v", unrelated)
	}

	// A subdomain of the recorded target is in scope and usable.
	scoped := RecipeForFinding(Finding{
		ID:       "v",
		Target:   "example.com",
		Evidence: "POST https://api.example.com/search?q=x returned 500",
	}, "")
	if scoped.Family != FamilyReflection || !strings.Contains(scoped.URL, "api.example.com") {
		t.Fatalf("scoped URL not derived: %#v", scoped)
	}

	// Fragment is dropped and the named query parameter is the injection point.
	got := RecipeForFinding(Finding{
		ID:          "v-q",
		Target:      "https://t.example/search?page=2&q=hello&sort=asc#results",
		Description: "The q query parameter is concatenated into SQL.",
		CWE:         "CWE-89",
	}, "")
	if strings.Contains(got.URL, "#") {
		t.Fatalf("fragment survived normalization: %q", got.URL)
	}
	u, err := url.Parse(got.URL)
	if err != nil {
		t.Fatal(err)
	}
	if u.Query().Get("q") != "{PAYLOAD}" || u.Query().Get("page") != "2" || u.Query().Get("sort") != "asc" {
		t.Fatalf("query injection point = %q", got.URL)
	}
}

func TestDefaultRecipeReflectionFallback(t *testing.T) {
	r := DefaultRecipe("v1", "https://t.example/search")
	if r.Family != FamilyReflection || r.SuccessSignature == "" || r.ExploitPayload != r.SuccessSignature {
		t.Fatalf("unexpected reflection recipe: %#v", r)
	}
	if r.BenignPayload == r.ExploitPayload {
		t.Fatal("benign control must differ from exploit probe")
	}
	if DefaultRecipe("v1", "not-a-url").IsZero() != true {
		t.Fatal("non-URL target must produce no recipe rather than guess")
	}
}

func TestDifferentialMultipleSignatures(t *testing.T) {
	p := funcProber{fn: func(_ context.Context, req ProbeRequest) (ProbeResponse, error) {
		if strings.Contains(req.URL, "%27") {
			return ProbeResponse{StatusCode: 500, Body: "unterminated quoted string near foo"}, nil
		}
		return ProbeResponse{StatusCode: 200, Body: "ok"}, nil
	}}
	check := &DifferentialCheck{Prober: p}
	v, ev, err := check.Run(context.Background(), Candidate{
		URL:               "https://t.example/search?q={PAYLOAD}",
		ExploitPayload:    "'",
		BenignPayload:     "benign",
		SuccessSignatures: []string{"You have an error in your SQL syntax", "unterminated quoted string"},
	})
	if err != nil || v != VerdictVerified {
		t.Fatalf("v=%q ev=%q err=%v", v, ev, err)
	}
}

func TestSSTIRecipeUsesDeterministicArithmeticProbes(t *testing.T) {
	got := RecipeForFinding(Finding{
		ID: "v-ssti", Target: "https://t.example/hello?name=world", CWE: "CWE-1336",
	}, "")
	if got.Family != FamilySSTI {
		t.Fatalf("family = %q", got.Family)
	}
	a, b := sstiArithmetic("v-ssti")
	wantProduct := sstiExpectedProduct("v-ssti")
	if got.SuccessSignature != wantProduct {
		t.Fatalf("success signature = %q, want %q", got.SuccessSignature, wantProduct)
	}
	if got.ExploitPayload != "" || len(got.ExploitPayloads) == 0 || len(got.ExploitPayloads) > maxExploitPayloads {
		t.Fatalf("unexpected exploit payload plan: %#v", got)
	}
	if strings.Contains(got.BenignPayload, wantProduct) || got.BenignPayload == "" {
		t.Fatalf("benign payload = %q", got.BenignPayload)
	}
	expr := a + "*" + b
	foundWrapper := false
	for _, payload := range got.ExploitPayloads {
		if strings.Contains(payload, wantProduct) {
			t.Fatalf("probe %q already contains the expected product", payload)
		}
		if payload == "{{"+expr+"}}" {
			foundWrapper = true
		}
	}
	if !foundWrapper {
		t.Fatalf("expected double-brace wrapper in %#v", got.ExploitPayloads)
	}
	cand := got.Candidate("v-ssti", "")
	if len(cand.ExploitPayloads) != len(got.ExploitPayloads) {
		t.Fatalf("candidate dropped alternate payloads: %#v", cand)
	}
}

func TestDifferentialTriesAlternatePayloadsAfterBenignControl(t *testing.T) {
	product := sstiExpectedProduct("v-ssti")
	a, b := sstiArithmetic("v-ssti")
	expr := a + "*" + b
	var seen []string
	p := funcProber{fn: func(_ context.Context, req ProbeRequest) (ProbeResponse, error) {
		seen = append(seen, req.URL)
		u, err := url.Parse(req.URL)
		if err == nil && u.Query().Get("name") == "${"+expr+"}" {
			return ProbeResponse{StatusCode: 200, Body: "rendered " + product}, nil
		}
		return ProbeResponse{StatusCode: 200, Body: "hello"}, nil
	}}
	check := &DifferentialCheck{Prober: p}
	recipe := RecipeForFinding(Finding{
		ID: "v-ssti", Target: "https://t.example/hello?name=world", CWE: "CWE-1336",
	}, "")
	v, ev, err := check.Run(context.Background(), recipe.Candidate("v-ssti", ""))
	if err != nil || v != VerdictVerified {
		t.Fatalf("v=%q ev=%q err=%v", v, ev, err)
	}
	if !strings.Contains(ev, "variant 2") {
		t.Fatalf("expected variant 2 evidence, got %q", ev)
	}
	if len(seen) != 3 {
		t.Fatalf("expected benign plus two exploit probes, saw %d: %#v", len(seen), seen)
	}
	if strings.Contains(seen[0], "{{") || strings.Contains(seen[0], "${") {
		t.Fatalf("benign control was sent first with an exploit-shaped request: %q", seen[0])
	}
}

func TestDifferentialBenignControlStopsExploitProbes(t *testing.T) {
	sent := 0
	p := funcProber{fn: func(context.Context, ProbeRequest) (ProbeResponse, error) {
		sent++
		return ProbeResponse{StatusCode: 200, Body: "always 424242"}, nil
	}}
	check := &DifferentialCheck{Prober: p}
	v, _, err := check.Run(context.Background(), Candidate{
		URL:              "https://t.example/?q={PAYLOAD}",
		ExploitPayloads:  []string{"{{1*1}}", "${1*1}"},
		BenignPayload:    "benign",
		SuccessSignature: "424242",
	})
	if err != nil || v != VerdictRefuted {
		t.Fatalf("v=%q err=%v", v, err)
	}
	if sent != 1 {
		t.Fatalf("exploit probes were sent after the benign control contained the signature: %d requests", sent)
	}
}

func TestDifferentialCapsAlternatePayloads(t *testing.T) {
	sent := 0
	p := funcProber{fn: func(context.Context, ProbeRequest) (ProbeResponse, error) {
		sent++
		return ProbeResponse{StatusCode: 200, Body: "clean"}, nil
	}}
	payloads := make([]string, 0, 12)
	for i := 0; i < 12; i++ {
		payloads = append(payloads, "probe-"+string(rune('a'+i)))
	}
	check := &DifferentialCheck{Prober: p}
	v, ev, err := check.Run(context.Background(), Candidate{
		URL:              "https://t.example/?q={PAYLOAD}",
		ExploitPayloads:  payloads,
		BenignPayload:    "benign",
		SuccessSignature: "signature",
	})
	if err != nil || v != VerdictInconclusive {
		t.Fatalf("v=%q ev=%q err=%v", v, ev, err)
	}
	if sent != 1+maxExploitPayloads {
		t.Fatalf("sent %d probes, want benign + %d exploit variants", sent, maxExploitPayloads)
	}
}

func TestOracleInconclusiveCarriesLastStepEvidence(t *testing.T) {
	o := &Oracle{Checks: []Check{
		&TimingCheck{Prober: funcProber{fn: func(context.Context, ProbeRequest) (ProbeResponse, error) {
			return ProbeResponse{Duration: 10 * time.Millisecond}, nil
		}}},
	}}
	res := o.Verify(context.Background(), Candidate{
		URL: "https://t.example/?q={PAYLOAD}", DelayPayload: "sleep 5", MinDelaySignal: 4 * time.Second,
	})
	if res.Verdict != VerdictInconclusive || !strings.Contains(res.Evidence, "no delay signal") {
		t.Fatalf("verdict=%q evidence=%q", res.Verdict, res.Evidence)
	}
}

func TestSSTIRecipeOrdersEngineSpecificProbesFromMetadata(t *testing.T) {
	cases := []struct {
		name         string
		finding      Finding
		wantHint     string
		wantFirst    string
		wantContains string
	}{
		{
			name: "thymeleaf inline",
			finding: Finding{
				ID: "v-thyme", Target: "https://t.example/greet?name=world", CWE: "CWE-1336",
				Title: "Thymeleaf template injection in greeting",
			},
			wantHint:     "thymeleaf",
			wantContains: "[[${",
		},
		{
			name: "smarty math tag",
			finding: Finding{
				ID: "v-smarty", Target: "https://t.example/greet?name=world", Type: "SSTI",
				Description: "Smarty rendering of the supplied name",
			},
			wantHint:     "smarty",
			wantContains: `{math equation="`,
		},
		{
			name: "spring el",
			finding: Finding{
				ID: "v-spel", Target: "https://t.example/greet?name=world", CWE: "CWE-1336",
				Description: "Spring EL expression evaluated in view",
			},
			wantHint:  "spring_el",
			wantFirst: "${",
		},
		{
			name: "erb",
			finding: Finding{
				ID: "v-erb", Target: "https://t.example/greet?name=world", CWE: "CWE-1336",
				Description: "ERB template injection",
			},
			wantHint:  "erb",
			wantFirst: "<%= ",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := RecipeForFinding(tc.finding, "")
			if got.Family != FamilySSTI {
				t.Fatalf("family = %q", got.Family)
			}
			a, b := sstiArithmetic(tc.finding.ID)
			expr := a + "*" + b
			product := sstiExpectedProduct(tc.finding.ID)
			foundHint := false
			for _, hint := range got.EngineHints {
				if hint == tc.wantHint {
					foundHint = true
				}
			}
			if !foundHint {
				t.Fatalf("engine hints = %v, want %q", got.EngineHints, tc.wantHint)
			}
			if len(got.ExploitPayloads) == 0 || len(got.ExploitPayloads) > maxExploitPayloads {
				t.Fatalf("payload count = %d", len(got.ExploitPayloads))
			}
			if tc.wantFirst != "" && !strings.HasPrefix(got.ExploitPayloads[0], tc.wantFirst) {
				t.Fatalf("first payload = %q, want prefix %q", got.ExploitPayloads[0], tc.wantFirst)
			}
			foundContains := tc.wantContains == ""
			for _, payload := range got.ExploitPayloads {
				if strings.Contains(payload, product) {
					t.Fatalf("probe %q leaked expected product", payload)
				}
				if tc.wantContains != "" && strings.Contains(payload, tc.wantContains) && strings.Contains(payload, expr) {
					foundContains = true
				}
			}
			if !foundContains {
				t.Fatalf("payload list %#v lacks %q carrying %q", got.ExploitPayloads, tc.wantContains, expr)
			}
		})
	}
}

func TestSSTIEngineHintsBoundedUniqueAndMetadataOnly(t *testing.T) {
	all := Finding{
		ID: "v-all", Target: "https://t.example/jinja?name=world", CWE: "CWE-1336",
		Title:       "Template injection",
		Description: "jinja2 twig mako erb ejs freemarker velocity smarty thymeleaf Spring EL JSP EL pebble tornado Handlebar Mustache",
	}
	got := RecipeForFinding(all, "")
	if len(got.EngineHints) < 8 {
		t.Fatalf("expected multiple engine hints, got %v", got.EngineHints)
	}
	for _, hint := range got.EngineHints {
		if hint == "handlebar" || hint == "mustache" {
			t.Fatalf("logic-less engine should not be treated as arithmetic-evaluating: %v", got.EngineHints)
		}
	}
	if len(got.ExploitPayloads) != maxExploitPayloads {
		t.Fatalf("payload count = %d, want cap %d", len(got.ExploitPayloads), maxExploitPayloads)
	}
	seen := map[string]bool{}
	for _, payload := range got.ExploitPayloads {
		if seen[payload] {
			t.Fatalf("duplicate payload %q in %#v", payload, got.ExploitPayloads)
		}
		seen[payload] = true
	}

	// Engine names in the target URL alone must not drive hints.
	urlOnly := RecipeForFinding(Finding{
		ID: "v-url", Target: "https://t.example/jinja2/{{7*7}}?name=world", CWE: "CWE-1336",
	}, "")
	if len(urlOnly.EngineHints) != 0 {
		t.Fatalf("target URL produced engine hints: %v", urlOnly.EngineHints)
	}

	// Client-side template injection still falls back to generic reflection,
	// even when a server-side engine is also named.
	csti := RecipeForFinding(Finding{
		ID: "v-csti", Target: "https://t.example/page?q=1", Title: "Angular CSTI with Jinja2 note",
	}, "")
	if csti.Family != FamilyReflection || len(csti.EngineHints) != 0 {
		t.Fatalf("CSTI classification = %q hints=%v", csti.Family, csti.EngineHints)
	}
}
