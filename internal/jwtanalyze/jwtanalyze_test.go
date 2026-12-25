package jwtanalyze

import (
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func makeToken(header, payload, signature string) string {
	encode := func(value string) string {
		if value == "" {
			return ""
		}
		return base64.RawURLEncoding.EncodeToString([]byte(value))
	}
	sig := signature
	if sig == "" {
		sig = ""
	} else {
		sig = base64.RawURLEncoding.EncodeToString([]byte(signature))
	}
	return encode(header) + "." + encode(payload) + "." + sig
}

func leadCodes(result Result) map[string]Lead {
	out := make(map[string]Lead, len(result.Leads))
	for _, lead := range result.Leads {
		out[lead.Code] = lead
	}
	return out
}

func TestAnalyzeDecodesSanitizesAndOmitsSensitiveValues(t *testing.T) {
	header := `{"alg":"RS256","typ":"JWT","kid":"key-1","jwk":{"kty":"RSA","n":"secret-modulus"}}`
	payload := `{"iss":"https://user:pass@issuer.example/realm?token=hidden#frag","aud":["api-a","api-b"],"sub":"user-123","jti":"token-9","exp":1700003600,"nbf":1700000000,"iat":1700000000,"role":"admin","admin":true,"password":"s3cr3t-password-987","email":"user@example.test","nested":{"x":"hidden"}}`
	signatureValue := "signature-secret-bytes-123"
	token := makeToken(header, payload, signatureValue)

	result, err := Analyze(Input{
		Token:         "Bearer " + token,
		ReferenceTime: time.Unix(1700001000, 0).UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Header.Algorithm != "RS256" || result.Header.AlgorithmFamily != AlgorithmRSA || result.Header.Type != "JWT" || result.Header.KeyID != "key-1" {
		t.Fatalf("header = %+v", result.Header)
	}
	if !result.Header.EmbeddedKeyMaterial || result.Header.RemoteKeyReference {
		t.Fatalf("header key material flags = %+v", result.Header)
	}
	if !result.SignaturePresent || result.SignatureBytes != len(signatureValue) || result.TokenBytes != len(token) {
		t.Fatalf("token metadata = %+v", result)
	}
	if result.TimeStatus != TimeValid {
		t.Fatalf("time status = %q", result.TimeStatus)
	}
	if result.StandardClaims.Issuer != "https://issuer.example/realm" {
		t.Fatalf("issuer not sanitized: %q", result.StandardClaims.Issuer)
	}
	if !reflect.DeepEqual(result.StandardClaims.Audience, []string{"api-a", "api-b"}) {
		t.Fatalf("audience = %+v", result.StandardClaims.Audience)
	}
	if result.StandardClaims.Subject != "user-123" || result.StandardClaims.JWTID != "token-9" {
		t.Fatalf("subject/jti = %+v", result.StandardClaims)
	}
	if result.StandardClaims.ExpiresAt == nil || *result.StandardClaims.ExpiresAt != 1700003600 || *result.StandardClaims.IssuedAt != 1700000000 {
		t.Fatalf("timestamps = %+v", result.StandardClaims)
	}
	if result.StandardClaims.LifetimeSeconds == nil || *result.StandardClaims.LifetimeSeconds != 3600 {
		t.Fatalf("lifetime = %+v", result.StandardClaims.LifetimeSeconds)
	}
	if !reflect.DeepEqual(result.SensitiveClaimNames, []string{"email", "password"}) {
		t.Fatalf("sensitive names = %+v", result.SensitiveClaimNames)
	}

	claims := map[string]ClaimSummary{}
	for _, claim := range result.Claims {
		claims[claim.Name] = claim
	}
	if claims["role"].Value != "admin" || claims["admin"].Value != "true" {
		t.Fatalf("scalar claim values = %+v", claims)
	}
	if !claims["password"].ValueOmitted || claims["password"].Value != "" || !claims["email"].ValueOmitted {
		t.Fatalf("sensitive claims leaked value: %+v", claims)
	}
	if claims["nested"].Type != "object" || claims["nested"].Value != "" {
		t.Fatalf("nested claim = %+v", claims["nested"])
	}

	codes := leadCodes(result)
	if _, ok := codes[LeadEmbeddedKeyMaterial]; !ok {
		t.Fatalf("missing embedded key material lead: %+v", result.Leads)
	}
	if _, ok := codes[LeadSensitiveClaimName]; !ok {
		t.Fatalf("missing sensitive claim lead: %+v", result.Leads)
	}

	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	text := string(encoded)
	for _, leaked := range []string{
		signatureValue, "signature-secret-bytes-123", "s3cr3t-password-987",
		"user@example.test", "secret-modulus", "token=hidden", "user:pass",
	} {
		if strings.Contains(text, leaked) {
			t.Fatalf("result leaked %q: %s", leaked, text)
		}
	}
	if strings.Contains(text, token) {
		t.Fatalf("result leaked raw token: %s", text)
	}
}

func TestAnalyzeHeaderAndStructureLeads(t *testing.T) {
	cases := []struct {
		name       string
		header     string
		payload    string
		signature  string
		wantLeads  []string
		wantFamily string
	}{
		{
			name:       "alg none with empty signature",
			header:     `{"alg":"none","typ":"JWT"}`,
			payload:    `{"sub":"a"}`,
			signature:  "",
			wantLeads:  []string{LeadAlgNone, LeadEmptySignature},
			wantFamily: AlgorithmNone,
		},
		{
			name:       "missing alg",
			header:     `{"typ":"JWT"}`,
			payload:    `{"sub":"a"}`,
			signature:  "sig",
			wantLeads:  []string{LeadMissingAlg},
			wantFamily: AlgorithmMissing,
		},
		{
			name:       "unknown alg and crit",
			header:     `{"alg":"XS999","crit":["exp"]}`,
			payload:    `{"sub":"a"}`,
			signature:  "sig",
			wantLeads:  []string{LeadUnknownAlg, LeadCriticalHeaderExtension},
			wantFamily: AlgorithmUnknown,
		},
		{
			name:       "remote key reference and suspicious kid",
			header:     `{"alg":"HS256","jku":"https://keys.example/jwks","kid":"../keys/prod.pem"}`,
			payload:    `{"sub":"a"}`,
			signature:  "sig",
			wantLeads:  []string{LeadRemoteKeyReference, LeadSuspiciousKeyID},
			wantFamily: AlgorithmHMAC,
		},
		{
			name:       "x5c embedded material",
			header:     `{"alg":"ES256","x5c":["cert"]}`,
			payload:    `{"sub":"a"}`,
			signature:  "sig",
			wantLeads:  []string{LeadEmbeddedKeyMaterial},
			wantFamily: AlgorithmECDSA,
		},
		{
			name:       "eddsa",
			header:     `{"alg":"EdDSA"}`,
			payload:    `{"sub":"a"}`,
			signature:  "sig",
			wantLeads:  nil,
			wantFamily: AlgorithmEdDSA,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			token := makeToken(tc.header, tc.payload, tc.signature)
			result, err := Analyze(Input{Token: token, ReferenceTime: time.Unix(100, 0).UTC()})
			if err != nil {
				t.Fatal(err)
			}
			if result.Header.AlgorithmFamily != tc.wantFamily {
				t.Fatalf("family = %q, want %q", result.Header.AlgorithmFamily, tc.wantFamily)
			}
			codes := leadCodes(result)
			for _, want := range tc.wantLeads {
				if _, ok := codes[want]; !ok {
					t.Fatalf("missing lead %q in %+v", want, result.Leads)
				}
			}
		})
	}
}

func TestAnalyzeDuplicateKeysAreReportedWithoutLosingSanitization(t *testing.T) {
	result, err := Analyze(Input{
		Token:         makeToken(`{"alg":"HS256","alg":"none"}`, `{"sub":"first","sub":"second","sub":"third"}`, "sig"),
		ReferenceTime: time.Unix(100, 0).UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	codes := leadCodes(result)
	for _, code := range []string{LeadDuplicateHeaderKey, LeadDuplicateClaimKey, LeadAlgNone} {
		if _, ok := codes[code]; !ok {
			t.Fatalf("missing lead %q in %+v", code, result.Leads)
		}
	}
	if result.Header.AlgorithmFamily != AlgorithmNone {
		t.Fatalf("last header value should win: %+v", result.Header)
	}
	for _, lead := range result.Leads {
		if lead.Code == LeadDuplicateClaimKey && !strings.Contains(lead.Message, "sub") {
			t.Fatalf("duplicate claim lead missing name: %+v", lead)
		}
	}
}

func TestAnalyzeTimeStatusesAndLifetime(t *testing.T) {
	cases := []struct {
		name      string
		payload   string
		ref       int64
		wantState string
		wantLeads []string
	}{
		{
			name:      "expired",
			payload:   `{"exp":100}`,
			ref:       200,
			wantState: TimeExpired,
			wantLeads: []string{LeadExpiredToken},
		},
		{
			name:      "not yet valid",
			payload:   `{"exp":400,"nbf":300}`,
			ref:       200,
			wantState: TimeNotYetValid,
			wantLeads: []string{LeadNotYetValidToken},
		},
		{
			name:      "missing expiration",
			payload:   `{"sub":"a"}`,
			ref:       200,
			wantState: TimeMissingExpiration,
			wantLeads: []string{LeadMissingExpiration},
		},
		{
			name:      "invalid timestamp type",
			payload:   `{"exp":"tomorrow"}`,
			ref:       200,
			wantState: TimeInvalidTimestamp,
			wantLeads: []string{LeadInvalidTimestampClaim},
		},
		{
			name:      "excessive lifetime",
			payload:   `{"exp":6000000,"iat":100}`,
			ref:       200,
			wantState: TimeValid,
			wantLeads: []string{LeadExcessiveLifetime},
		},
		{
			name:      "reversed iat exp",
			payload:   `{"exp":50,"iat":100}`,
			ref:       10,
			wantState: TimeValid,
			wantLeads: []string{LeadInconsistentTimestampOrder},
		},
		{
			name:      "nbf after exp",
			payload:   `{"exp":300,"nbf":400}`,
			ref:       200,
			wantState: TimeNotYetValid,
			wantLeads: []string{LeadNotYetValidToken, LeadInconsistentTimestampOrder},
		},
		{
			name:      "fractional numeric date accepted",
			payload:   `{"exp":500.9}`,
			ref:       200,
			wantState: TimeValid,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result, err := Analyze(Input{
				Token:         makeToken(`{"alg":"HS256"}`, tc.payload, "sig"),
				ReferenceTime: time.Unix(tc.ref, 0).UTC(),
			})
			if err != nil {
				t.Fatal(err)
			}
			if result.TimeStatus != tc.wantState {
				t.Fatalf("time status = %q, want %q", result.TimeStatus, tc.wantState)
			}
			codes := leadCodes(result)
			for _, want := range tc.wantLeads {
				if _, ok := codes[want]; !ok {
					t.Fatalf("missing lead %q in %+v", want, result.Leads)
				}
			}
		})
	}
}

func TestAnalyzeAudienceShapesAndPaddedBase64(t *testing.T) {
	encode := func(value string) string {
		return base64.URLEncoding.EncodeToString([]byte(value))
	}
	token := encode(`{"alg":"ES256"}`) + "." + encode(`{"aud":"single","exp":500}`) + "." + encode("sig")
	result, err := Analyze(Input{Token: "  bearer  " + token + "  ", ReferenceTime: time.Unix(100, 0).UTC()})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(result.StandardClaims.Audience, []string{"single"}) {
		t.Fatalf("audience = %+v", result.StandardClaims.Audience)
	}
	if result.Header.AlgorithmFamily != AlgorithmECDSA || !result.SignaturePresent {
		t.Fatalf("result = %+v", result)
	}
}

func TestAnalyzeMalformedInputs(t *testing.T) {
	secret := "sensitive-token-content"
	encodedHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`))
	cases := []struct {
		name  string
		token string
	}{
		{"empty", ""},
		{"whitespace", "   "},
		{"too large", strings.Repeat("a", MaxTokenBytes+1)},
		{"internal whitespace", "abc.def ghi.xyz"},
		{"two segments", encodedHeader + ".e30"},
		{"five segments", "a.b.c.d.e"},
		{"truncated with ellipsis", encodedHeader + "..."},
		{"empty header", "..sig"},
		{"empty payload", encodedHeader + "..sig"},
		{"bad header base64", "@@@.e30.sig"},
		{"bad payload base64", encodedHeader + ".@@@.sig"},
		{"bad signature base64", encodedHeader + ".e30.@@@"},
		{"header not json", makeToken("not json", `{"a":1}`, "sig")},
		{"header array", makeToken(`["alg"]`, `{"a":1}`, "sig")},
		{"payload not json", makeToken(`{"alg":"HS256"}`, "not json", "sig")},
		{"payload trailing data", makeToken(`{"alg":"HS256"}`, `{"a":1} {"b":2}`, "sig")},
		{"secret in header", makeToken(secret, `{"a":1}`, "sig")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Analyze(Input{Token: tc.token})
			if err == nil {
				t.Fatalf("token %q was accepted", tc.name)
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("error leaked token content: %v", err)
			}
		})
	}
}

func TestAnalyzeBoundsAndDeterminism(t *testing.T) {
	var payload strings.Builder
	payload.WriteString(`{"exp":5000000,"iat":100`)
	for i := 0; i < maxClaims+20; i++ {
		payload.WriteString(`,"claim_` + strconv.Itoa(i) + `":"value_` + strconv.Itoa(i) + `"`)
	}
	payload.WriteString("}")
	token := makeToken(`{"alg":"HS256"}`, payload.String(), "sig")

	first, err := Analyze(Input{Token: token, ReferenceTime: time.Unix(200, 0).UTC()})
	if err != nil {
		t.Fatal(err)
	}
	second, err := Analyze(Input{Token: token, ReferenceTime: time.Unix(200, 0).UTC()})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("Analyze is not deterministic")
	}
	if !first.Truncated || len(first.Claims) != maxClaims {
		t.Fatalf("claim cap truncated=%v claims=%d", first.Truncated, len(first.Claims))
	}
	encoded, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"value_0"`) {
		t.Fatalf("sanitized scalar claim value missing: %s", encoded)
	}
	if strings.Contains(string(encoded), token) {
		t.Fatal("raw token leaked")
	}
}

func TestAnalyzeTruncatedTokenErrorIsActionable(t *testing.T) {
	_, err := Analyze(Input{Token: "eyJhbGciOiJSUzI1NiJ9..."})
	if err == nil {
		t.Fatal("truncated token was accepted")
	}
	msg := err.Error()
	if !strings.Contains(msg, "truncated or redacted") || !strings.Contains(msg, "complete compact JWS") {
		t.Fatalf("truncated-token error is not actionable: %v", err)
	}
	if strings.Contains(msg, "eyJ") {
		t.Fatalf("truncated-token error leaked token content: %v", err)
	}
}
