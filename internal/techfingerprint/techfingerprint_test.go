package techfingerprint

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func detectionByName(t *testing.T, detections []Detection, name string) Detection {
	t.Helper()
	for _, d := range detections {
		if d.Name == name {
			return d
		}
	}
	t.Fatalf("detection %q not found in %+v", name, detections)
	return Detection{}
}

func TestAnalyzeDetectsHeadersCookiesBodyAndURL(t *testing.T) {
	result := Analyze(Input{
		URL: "https://example.test/_next/static/chunk.js?token=do-not-echo#fragment",
		Headers: map[string][]string{
			"Server":         {"nginx/1.25.3"},
			"X-Powered-By":   {"Express"},
			"Set-Cookie":     {"laravel_session=supersecret-cookie-value; Path=/; HttpOnly"},
			"Content-Type":   {"text/html; charset=utf-8"},
			"X-Unrelated":    {"ignored"},
			"X-Request-Id":   {"not-a-technology"},
			"Content-Length": {"1234"},
		},
		Body: []byte(`<html><head>
<meta name="generator" content="WordPress 6.4.2">
<script src="/wp-includes/js/jquery/jquery-3.7.1.min.js"></script>
</head><body><div ng-version="17.3.1"></div></body></html>`),
	})

	nginx := detectionByName(t, result.Detections, "nginx")
	if nginx.Category != CategoryServer || nginx.Version != "1.25.3" || nginx.Confidence != ConfidenceHigh {
		t.Fatalf("nginx detection = %+v", nginx)
	}
	express := detectionByName(t, result.Detections, "Express")
	if express.Category != CategoryFramework || express.Confidence != ConfidenceHigh {
		t.Fatalf("express detection = %+v", express)
	}
	laravel := detectionByName(t, result.Detections, "Laravel")
	if laravel.Category != CategoryFramework || laravel.Confidence != ConfidenceMedium {
		t.Fatalf("laravel detection = %+v", laravel)
	}
	token := detectionByName(t, result.Detections, "Next.js")
	if token.Category != CategoryFramework || token.Confidence != ConfidenceHigh {
		t.Fatalf("next.js detection = %+v", token)
	}
	wordpress := detectionByName(t, result.Detections, "WordPress")
	if wordpress.Category != CategoryCMS || wordpress.Version != "6.4.2" || wordpress.Confidence != ConfidenceHigh {
		t.Fatalf("wordpress detection = %+v", wordpress)
	}
	jquery := detectionByName(t, result.Detections, "jQuery")
	if jquery.Category != CategoryLibrary || jquery.Version != "3.7.1" {
		t.Fatalf("jquery detection = %+v", jquery)
	}
	angular := detectionByName(t, result.Detections, "Angular")
	if angular.Category != CategoryFrontend || angular.Version != "17.3.1" || angular.Confidence != ConfidenceHigh {
		t.Fatalf("angular detection = %+v", angular)
	}

	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	text := string(encoded)
	for _, secret := range []string{"supersecret-cookie-value", "do-not-echo"} {
		if strings.Contains(text, secret) {
			t.Fatalf("result leaked sensitive input %q: %s", secret, text)
		}
	}
	if result.BodyScannedBytes != len(`<html><head>
<meta name="generator" content="WordPress 6.4.2">
<script src="/wp-includes/js/jquery/jquery-3.7.1.min.js"></script>
</head><body><div ng-version="17.3.1"></div></body></html>`) || result.BodyTruncated {
		t.Fatalf("body scan metadata = %+v", result)
	}
}

func TestAnalyzeHeaderArraysCookiesAndGeneratorHeaders(t *testing.T) {
	result := Analyze(Input{
		Headers: map[string][]string{
			"SERVER":         {"Apache/2.4.58 (Ubuntu)"},
			"x-powered-by":   {"PHP/8.2.1", "ASP.NET"},
			"Set-Cookie":     {".AspNetCore.Session=secret-session-value; secure", "PHPSESSID=another-secret; HttpOnly"},
			"X-Generator":    {"Drupal 10 (https://www.drupal.org)"},
			"X-Drupal-Cache": {"HIT"},
			"Link":           {`<https://example.test/wp-json/>; rel="https://api.w.org/"`},
		},
		Body: []byte(`<html><body><div data-v-app></div></body></html>`),
	})

	apache := detectionByName(t, result.Detections, "Apache HTTP Server")
	if apache.Version != "2.4.58" {
		t.Fatalf("apache detection = %+v", apache)
	}
	php := detectionByName(t, result.Detections, "PHP")
	if php.Category != CategoryLanguage || php.Version != "8.2.1" {
		t.Fatalf("php detection = %+v", php)
	}
	aspnetCore := detectionByName(t, result.Detections, "ASP.NET Core")
	if aspnetCore.Category != CategoryFramework || aspnetCore.Confidence != ConfidenceMedium {
		t.Fatalf("asp.net core detection = %+v", aspnetCore)
	}
	drupal := detectionByName(t, result.Detections, "Drupal")
	if drupal.Version != "10" || drupal.Confidence != ConfidenceHigh || len(drupal.Evidence) < 2 {
		t.Fatalf("drupal detection = %+v", drupal)
	}
	wordpress := detectionByName(t, result.Detections, "WordPress")
	if wordpress.Confidence != ConfidenceHigh {
		t.Fatalf("wordpress link-header detection = %+v", wordpress)
	}
	vue := detectionByName(t, result.Detections, "Vue.js")
	if vue.Category != CategoryFrontend || vue.Confidence != ConfidenceMedium {
		t.Fatalf("vue detection = %+v", vue)
	}

	encoded, _ := json.Marshal(result)
	for _, secret := range []string{"secret-session-value", "another-secret"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("result leaked cookie value %q: %s", secret, encoded)
		}
	}
}

func TestAnalyzeEmptyAndUnrelatedInputs(t *testing.T) {
	result := Analyze(Input{})
	if result.Detections == nil {
		t.Fatal("detections must be an empty slice, not nil")
	}
	if len(result.Detections) != 0 || result.BodyScannedBytes != 0 || result.BodyTruncated {
		t.Fatalf("empty input result = %+v", result)
	}

	encoded, err := json.Marshal(result)
	if err != nil || !strings.Contains(string(encoded), `"detections":[]`) {
		t.Fatalf("empty detections JSON = %s err=%v", encoded, err)
	}

	unrelated := Analyze(Input{
		URL: "https://example.test/docs/readme.txt?framework=next.js",
		Headers: map[string][]string{
			"Server":       {"custom"},
			"X-Powered-By": {"something-else"},
			"Set-Cookie":   {"theme=dark; Path=/"},
		},
		Body: []byte(`<html><body><p>This page discusses JavaScript frameworks in prose.</p></body></html>`),
	})
	if len(unrelated.Detections) != 0 {
		t.Fatalf("unrelated content produced detections: %+v", unrelated.Detections)
	}
}

func TestAnalyzeBodyTruncationAndDeterminism(t *testing.T) {
	body := []byte(strings.Repeat("a", MaxBodyBytes) + `<script src="/wp-content/app.js"></script>`)
	first := Analyze(Input{
		URL: "https://example.test/app.js",
		Headers: map[string][]string{
			"Server": {"nginx/1.24.0"},
		},
		Body: body,
	})
	if !first.BodyTruncated || first.BodyScannedBytes != MaxBodyBytes {
		t.Fatalf("body truncation metadata = %+v", first)
	}
	if _, ok := findDetection(first.Detections, "WordPress"); ok {
		t.Fatal("marker beyond the body scan cap should not be detected")
	}
	wordpress := detectionByName(t, Analyze(Input{
		URL:  "https://example.test/wp-includes/app.js",
		Body: []byte(`/wp-includes/`),
	}).Detections, "WordPress")
	if wordpress.Confidence != ConfidenceMedium {
		t.Fatalf("url-marker wordpress = %+v", wordpress)
	}

	second := Analyze(Input{
		URL: "https://example.test/app.js",
		Headers: map[string][]string{
			"Server": {"nginx/1.24.0"},
		},
		Body: body,
	})
	first.Detections = append([]Detection(nil), first.Detections...)
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("Analyze is not deterministic:\nfirst=%+v\nsecond=%+v", first, second)
	}
}

func TestAnalyzeEvidenceBoundsAndSanitization(t *testing.T) {
	longValue := "nginx/1.0.0 " + strings.Repeat("x", 500) + "\n\t\x01tail"
	result := Analyze(Input{Headers: map[string][]string{"Server": {longValue}}})
	nginx := detectionByName(t, result.Detections, "nginx")
	if nginx.Version != "1.0.0" {
		t.Fatalf("nginx version = %q", nginx.Version)
	}
	if len(nginx.Evidence) != 1 {
		t.Fatalf("nginx evidence = %+v", nginx.Evidence)
	}
	value := nginx.Evidence[0].Value
	if len(value) > maxEvidenceValueBytes {
		t.Fatalf("evidence value length = %d, want <= %d", len(value), maxEvidenceValueBytes)
	}
	if strings.ContainsAny(value, "\n\t\r\x01") {
		t.Fatalf("evidence value contains control characters: %q", value)
	}
}

func findDetection(detections []Detection, name string) (Detection, bool) {
	for _, d := range detections {
		if d.Name == name {
			return d, true
		}
	}
	return Detection{}, false
}
