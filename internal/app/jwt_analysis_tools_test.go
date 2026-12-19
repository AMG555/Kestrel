package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"kestrel/internal/authctx"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/jwtanalyze"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

func testJWT(header, payload, signature string) string {
	encode := func(value string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(value))
	}
	return encode(header) + "." + encode(payload) + "." + encode(signature)
}

func TestJWTAnalysisToolDisabledByDefault(t *testing.T) {
	server := mcp.NewServer(zap.NewNop())
	registerJWTAnalysisTools(server, &config.Config{}, zap.NewNop())
	if server.ToolExists(builtin.ToolAnalyzeJWTCapture) {
		t.Fatal("disabled jwt_analysis registered analyze_jwt_capture")
	}
	server2 := mcp.NewServer(zap.NewNop())
	registerJWTAnalysisTools(server2, nil, zap.NewNop())
	if server2.ToolExists(builtin.ToolAnalyzeJWTCapture) {
		t.Fatal("jwt analysis tool registered with nil config")
	}
}

func TestJWTAnalysisToolReturnsRedactedInspection(t *testing.T) {
	server := mcp.NewServer(zap.NewNop())
	cfg := &config.Config{}
	cfg.JWTAnalysis.Enabled = true
	registerJWTAnalysisTools(server, cfg, zap.NewNop())
	if !server.ToolExists(builtin.ToolAnalyzeJWTCapture) {
		t.Fatal("analyze_jwt_capture not registered when enabled")
	}

	signature := "signature-secret-bytes-123"
	password := "s3cr3t-password-987"
	token := testJWT(
		`{"alg":"RS256","typ":"JWT","kid":"key-1","jwk":{"kty":"RSA","n":"secret-modulus"}}`,
		`{"iss":"https://user:pass@issuer.example/realm?token=hidden","aud":"api","sub":"user-1","exp":1700003600,"iat":1700000000,"role":"admin","password":"`+password+`"}`,
		signature,
	)
	result, _, err := server.CallTool(context.Background(), builtin.ToolAnalyzeJWTCapture, map[string]interface{}{
		"token":          "Bearer " + token,
		"reference_time": "2023-11-14T22:35:00Z",
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("analyze result=%#v err=%v text=%s", result, err, toolResultText(result))
	}
	var out struct {
		Provenance         string `json:"provenance"`
		MachineObserved    bool   `json:"machine_observed"`
		NetworkRequestMade bool   `json:"network_request_made"`
		SignatureVerified  bool   `json:"signature_verified"`
		EvaluatedAt        string `json:"evaluated_at"`
		TokenBytes         int    `json:"token_bytes"`
		SignaturePresent   bool   `json:"signature_present"`
		SignatureBytes     int    `json:"signature_bytes"`
		TimeStatus         string `json:"time_status"`
		Counts             struct {
			HeaderParameters    int `json:"header_parameters"`
			Claims              int `json:"claims"`
			SensitiveClaimNames int `json:"sensitive_claim_names"`
			Leads               int `json:"leads"`
		} `json:"counts"`
		Header              jwtanalyze.HeaderSummary  `json:"header"`
		Claims              []jwtanalyze.ClaimSummary `json:"claims"`
		StandardClaims      jwtanalyze.StandardClaims `json:"standard_claims"`
		SensitiveClaimNames []string                  `json:"sensitive_claim_names"`
		Leads               []jwtanalyze.Lead         `json:"leads"`
		Notes               []string                  `json:"notes"`
	}
	if err := json.Unmarshal([]byte(toolResultText(result)), &out); err != nil {
		t.Fatal(err)
	}
	if out.Provenance != "caller_supplied_jwt_capture" || out.MachineObserved || out.NetworkRequestMade || out.SignatureVerified {
		t.Fatalf("unexpected provenance flags: %+v", out)
	}
	if out.EvaluatedAt != "2023-11-14T22:35:00Z" || out.TokenBytes != len(token) || !out.SignaturePresent || out.SignatureBytes != len(signature) {
		t.Fatalf("unexpected metadata: %+v", out)
	}
	if out.TimeStatus != jwtanalyze.TimeValid || out.Header.AlgorithmFamily != jwtanalyze.AlgorithmRSA || out.Header.KeyID != "key-1" {
		t.Fatalf("unexpected analysis: %+v", out)
	}
	if out.StandardClaims.Issuer != "https://issuer.example/realm" || len(out.StandardClaims.Audience) != 1 || out.StandardClaims.Audience[0] != "api" {
		t.Fatalf("standard claims = %+v", out.StandardClaims)
	}
	if out.Counts.HeaderParameters == 0 || out.Counts.Claims < 7 || out.Counts.SensitiveClaimNames != 1 || out.Counts.Leads < 2 {
		t.Fatalf("counts = %+v", out.Counts)
	}
	if len(out.SensitiveClaimNames) != 1 || out.SensitiveClaimNames[0] != "password" || len(out.Notes) == 0 {
		t.Fatalf("sensitive names/notes = %+v / %+v", out.SensitiveClaimNames, out.Notes)
	}
	text := toolResultText(result)
	for _, leaked := range []string{signature, password, "secret-modulus", "token=hidden", "user:pass", token} {
		if strings.Contains(text, leaked) {
			t.Fatalf("tool output leaked %q:\n%s", leaked, text)
		}
	}
	for _, want := range []string{"caller_supplied_jwt_capture", "embedded_key_material_header", "sensitive_claim_name_present", `"issuer":"https://issuer.example/realm"`} {
		if !strings.Contains(text, want) {
			t.Fatalf("tool output missing %q:\n%s", want, text)
		}
	}
}

func TestJWTAnalysisToolRejectsInvalidInput(t *testing.T) {
	server := mcp.NewServer(zap.NewNop())
	cfg := &config.Config{}
	cfg.JWTAnalysis.Enabled = true
	registerJWTAnalysisTools(server, cfg, zap.NewNop())

	cases := []map[string]interface{}{
		{},
		{"token": 42},
		{"token": "   "},
		{"token": strings.Repeat("a", jwtanalyze.MaxTokenBytes+1)},
		{"token": "not-a-jwt"},
		{"token": testJWT(`{"alg":"HS256"}`, `{}`, "sig"), "reference_time": "not-a-time"},
		{"token": testJWT(`{"alg":"HS256"}`, `{}`, "sig"), "reference_time": 42},
	}
	for _, args := range cases {
		res, _, err := server.CallTool(context.Background(), builtin.ToolAnalyzeJWTCapture, args)
		if err != nil || res == nil || !res.IsError {
			t.Fatalf("invalid args accepted: %v result=%#v err=%v", args, res, err)
		}
	}
}

func TestJWTAnalysisToolAuthorizationRequiresAgentExecute(t *testing.T) {
	authorize := mcpToolAuthorizer(nil)
	denied := authctx.WithPrincipal(context.Background(), authctx.NewPrincipal("user", "user", database.RBACScopeAssigned, map[string]bool{"project:write": true}))
	if err := authorize(denied, builtin.ToolAnalyzeJWTCapture, nil); err == nil {
		t.Fatal("analyze_jwt_capture allowed without agent:execute")
	}
	allowed := authctx.WithPrincipal(context.Background(), authctx.NewPrincipal("user", "user", database.RBACScopeAssigned, map[string]bool{"agent:execute": true}))
	if err := authorize(allowed, builtin.ToolAnalyzeJWTCapture, nil); err != nil {
		t.Fatalf("analyze_jwt_capture denied with agent:execute: %v", err)
	}
}
