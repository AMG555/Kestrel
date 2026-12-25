// Package jwtanalyze performs a deterministic, local-only inspection of a
// caller-supplied compact JWS/JWT capture.
//
// It decodes the header and payload base64url segments and reports structural
// metadata, registered claim timestamps, sanitized scalar claims and review
// leads. It never verifies a signature, cracks a secret, contacts a key URL or
// sends any network request, and it never returns the raw token or signature.
//
// Decoded claims are treated as untrusted data, not verified facts: a token
// payload is attacker-controlled until server-side validation is observed.
// Results are leads for scoped testing, not proof of a vulnerability.
package jwtanalyze

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// MaxTokenBytes is the maximum token length analyzed. Larger inputs are
	// refused so analysis and output stay bounded.
	MaxTokenBytes = 16 * 1024

	maxHeaderParameters = 100
	maxClaims           = 200
	maxSensitiveNames   = 50
	maxDuplicateNames   = 20
	maxAudience         = 20
	maxCritical         = 20
	maxNameRunes        = 128
	maxKeyIDRunes       = 256
	maxClaimValueRunes  = 128
	maxStandardRunes    = 256
	maxAlgorithmRunes   = 64

	// maxRecommendedLifetimeSeconds is 30 days. Longer token lifetimes are
	// reported as a review lead, not a vulnerability.
	maxRecommendedLifetimeSeconds = 30 * 24 * 60 * 60
)

// Closed algorithm-family vocabulary.
const (
	AlgorithmHMAC    = "hmac"
	AlgorithmRSA     = "rsa"
	AlgorithmECDSA   = "ecdsa"
	AlgorithmEdDSA   = "eddsa"
	AlgorithmNone    = "none"
	AlgorithmMissing = "missing"
	AlgorithmUnknown = "unknown"
)

// Closed time-status vocabulary relative to the reference time.
const (
	TimeValid             = "valid"
	TimeExpired           = "expired"
	TimeNotYetValid       = "not_yet_valid"
	TimeMissingExpiration = "missing_expiration"
	TimeInvalidTimestamp  = "invalid_timestamp"
)

// Closed lead-category vocabulary.
const (
	CategoryHeader    = "header"
	CategoryClaims    = "claims"
	CategoryLifetime  = "lifetime"
	CategoryStructure = "structure"
)

// Closed confidence vocabulary for leads.
const (
	ConfidenceHigh   = "high"
	ConfidenceMedium = "medium"
	ConfidenceLow    = "low"
)

// Closed lead-code vocabulary.
const (
	LeadAlgNone                    = "alg_none"
	LeadMissingAlg                 = "missing_alg"
	LeadUnknownAlg                 = "unknown_alg"
	LeadEmptySignature             = "empty_signature"
	LeadEmbeddedKeyMaterial        = "embedded_key_material_header"
	LeadRemoteKeyReference         = "remote_key_reference"
	LeadCriticalHeaderExtension    = "critical_header_extension"
	LeadSuspiciousKeyID            = "suspicious_key_id"
	LeadDuplicateHeaderKey         = "duplicate_header_key"
	LeadDuplicateClaimKey          = "duplicate_claim_key"
	LeadSensitiveClaimName         = "sensitive_claim_name_present"
	LeadExpiredToken               = "expired_token"
	LeadNotYetValidToken           = "not_yet_valid_token"
	LeadMissingExpiration          = "missing_expiration"
	LeadInvalidTimestampClaim      = "invalid_timestamp_claim"
	LeadExcessiveLifetime          = "excessive_lifetime"
	LeadInconsistentTimestampOrder = "inconsistent_timestamp_order"
)

// Input is a caller-supplied token capture. ReferenceTime is used for time
// claim status; zero means the current UTC time.
type Input struct {
	Token         string
	ReferenceTime time.Time
}

// HeaderSummary is the bounded, sanitized view of the token header. Header
// parameter values other than the safe fields below (notably jwk/x5c/jku/x5u)
// are never returned; only their presence is reported.
type HeaderSummary struct {
	Algorithm           string   `json:"algorithm,omitempty"`
	AlgorithmFamily     string   `json:"algorithm_family"`
	Type                string   `json:"type,omitempty"`
	ContentType         string   `json:"content_type,omitempty"`
	KeyID               string   `json:"key_id,omitempty"`
	Critical            []string `json:"critical,omitempty"`
	ParameterNames      []string `json:"parameter_names"`
	EmbeddedKeyMaterial bool     `json:"embedded_key_material,omitempty"`
	RemoteKeyReference  bool     `json:"remote_key_reference,omitempty"`
}

// ClaimSummary describes one payload claim. Value is present only for scalar
// claims whose name does not look sensitive, and is bounded, control-stripped
// and URL-sanitized. Sensitive-named claims and object/array values are never
// returned.
type ClaimSummary struct {
	Name         string `json:"name"`
	Type         string `json:"type"`
	Value        string `json:"value,omitempty"`
	ValueOmitted bool   `json:"value_omitted,omitempty"`
}

// StandardClaims holds sanitized registered claims and their time evaluation.
type StandardClaims struct {
	Issuer          string   `json:"issuer,omitempty"`
	Audience        []string `json:"audience"`
	Subject         string   `json:"subject,omitempty"`
	JWTID           string   `json:"jwt_id,omitempty"`
	ExpiresAt       *int64   `json:"expires_at,omitempty"`
	NotBefore       *int64   `json:"not_before,omitempty"`
	IssuedAt        *int64   `json:"issued_at,omitempty"`
	LifetimeSeconds *int64   `json:"lifetime_seconds,omitempty"`
}

// Lead is one deterministic inspection lead. Confidence is a triage hint, not
// proof of exploitability.
type Lead struct {
	Code       string `json:"code"`
	Category   string `json:"category"`
	Confidence string `json:"confidence"`
	Message    string `json:"message"`
}

// Result is the deterministic output of one Analyze call.
type Result struct {
	Header              HeaderSummary  `json:"header"`
	Claims              []ClaimSummary `json:"claims"`
	StandardClaims      StandardClaims `json:"standard_claims"`
	SensitiveClaimNames []string       `json:"sensitive_claim_names"`
	TimeStatus          string         `json:"time_status"`
	Leads               []Lead         `json:"leads"`
	TokenBytes          int            `json:"token_bytes"`
	HeaderJSONBytes     int            `json:"header_json_bytes"`
	PayloadJSONBytes    int            `json:"payload_json_bytes"`
	SignaturePresent    bool           `json:"signature_present"`
	SignatureBytes      int            `json:"signature_bytes"`
	Truncated           bool           `json:"truncated,omitempty"`
}

// Analyze decodes and inspects a compact JWT/JWS token. It performs no network
// I/O, never verifies the signature and never returns the raw token or
// signature bytes.
func Analyze(in Input) (Result, error) {
	ref := in.ReferenceTime
	if ref.IsZero() {
		ref = time.Now().UTC()
	}

	result := Result{
		Header: HeaderSummary{
			ParameterNames:  []string{},
			AlgorithmFamily: AlgorithmMissing,
		},
		Claims:              []ClaimSummary{},
		StandardClaims:      StandardClaims{Audience: []string{}},
		SensitiveClaimNames: []string{},
		TimeStatus:          TimeMissingExpiration,
		Leads:               []Lead{},
	}

	token := strings.TrimSpace(in.Token)
	if len(token) >= 7 && strings.EqualFold(token[:7], "bearer ") {
		token = strings.TrimSpace(token[7:])
	}
	if token == "" {
		return Result{}, errors.New("token is required")
	}
	if len(token) > MaxTokenBytes {
		return Result{}, fmt.Errorf("token exceeds %d bytes", MaxTokenBytes)
	}
	if strings.ContainsAny(token, " \t\r\n") {
		return Result{}, errors.New("token contains whitespace; pass a single compact JWS token")
	}
	result.TokenBytes = len(token)

	if strings.Contains(token, "...") || strings.Contains(token, "…") {
		return Result{}, errors.New("token appears truncated or redacted (contains an ellipsis); pass the complete compact JWS token with 3 dot-separated segments")
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		if len(parts) == 5 {
			return Result{}, errors.New("token is not a compact JWS: got 5 dot-separated segments (encrypted JWE tokens are not decoded)")
		}
		hint := ""
		if len(parts) > 3 {
			hint = " (token may be truncated or redacted; pass the complete compact JWS)"
		}
		return Result{}, fmt.Errorf("token is not a compact JWS: expected 3 dot-separated segments, got %d%s", len(parts), hint)
	}
	if parts[0] == "" {
		return Result{}, errors.New("token header segment is empty")
	}
	if parts[1] == "" {
		return Result{}, errors.New("token payload segment is empty")
	}

	headerBytes, err := decodeBase64URLSegment(parts[0])
	if err != nil {
		return Result{}, errors.New("token header is not valid base64url")
	}
	payloadBytes, err := decodeBase64URLSegment(parts[1])
	if err != nil {
		return Result{}, errors.New("token payload is not valid base64url")
	}
	if parts[2] != "" {
		signature, err := decodeBase64URLSegment(parts[2])
		if err != nil {
			return Result{}, errors.New("token signature is not valid base64url")
		}
		result.SignaturePresent = true
		result.SignatureBytes = len(signature)
	}
	result.HeaderJSONBytes = len(headerBytes)
	result.PayloadJSONBytes = len(payloadBytes)

	headerFields, headerDuplicates, err := decodeJSONObject(headerBytes)
	if err != nil {
		return Result{}, errors.New("token header is not a valid JSON object")
	}
	payloadFields, payloadDuplicates, err := decodeJSONObject(payloadBytes)
	if err != nil {
		return Result{}, errors.New("token payload is not a valid JSON object")
	}

	analyzeHeader(headerFields, headerDuplicates, &result)
	if !result.SignaturePresent {
		result.Leads = append(result.Leads, Lead{
			Code:       LeadEmptySignature,
			Category:   CategoryStructure,
			Confidence: ConfidenceHigh,
			Message:    "Token has an empty signature segment; it is unsigned or malformed. Verify whether the server accepts unsigned tokens.",
		})
	}
	analyzeClaims(payloadFields, payloadDuplicates, ref, &result)
	return result, nil
}

func analyzeHeader(fields map[string]json.RawMessage, duplicates []string, result *Result) {
	names := make([]string, 0, len(fields))
	for name := range fields {
		names = append(names, name)
	}
	sort.Strings(names)
	if len(names) > maxHeaderParameters {
		names = names[:maxHeaderParameters]
		result.Truncated = true
	}
	result.Header.ParameterNames = sanitizeNames(names, maxNameRunes, &result.Truncated)

	alg, algOK := rawString(fields["alg"])
	if algOK {
		trimmed := strings.TrimSpace(alg)
		if trimmed != "" {
			bounded, truncated := sanitizeBounded(trimmed, maxAlgorithmRunes)
			if truncated {
				result.Truncated = true
			}
			result.Header.Algorithm = bounded
		}
	}
	family := classifyAlgorithm(alg, algOK && strings.TrimSpace(alg) != "")
	result.Header.AlgorithmFamily = family
	switch family {
	case AlgorithmNone:
		result.Leads = append(result.Leads, Lead{
			Code:       LeadAlgNone,
			Category:   CategoryHeader,
			Confidence: ConfidenceHigh,
			Message:    "Header algorithm is none; the token is not protected by a signature. Verify whether the server rejects unsigned tokens.",
		})
	case AlgorithmMissing:
		result.Leads = append(result.Leads, Lead{
			Code:       LeadMissingAlg,
			Category:   CategoryHeader,
			Confidence: ConfidenceHigh,
			Message:    "Header has no string alg parameter. Verify how the server selects and enforces the verification algorithm.",
		})
	case AlgorithmUnknown:
		result.Leads = append(result.Leads, Lead{
			Code:       LeadUnknownAlg,
			Category:   CategoryHeader,
			Confidence: ConfidenceLow,
			Message:    "Header algorithm is not a recognized JWS algorithm. Verify whether the server rejects it or accepts a parser-differential variant.",
		})
	}

	if s, ok := rawString(fields["typ"]); ok {
		bounded, truncated := sanitizeBounded(s, maxNameRunes)
		if truncated {
			result.Truncated = true
		}
		result.Header.Type = bounded
	}
	if s, ok := rawString(fields["cty"]); ok {
		bounded, truncated := sanitizeBounded(s, maxNameRunes)
		if truncated {
			result.Truncated = true
		}
		result.Header.ContentType = bounded
	}
	if raw, exists := fields["kid"]; exists {
		if kid, ok := rawString(raw); ok {
			bounded, truncated := sanitizeBounded(kid, maxKeyIDRunes)
			if truncated {
				result.Truncated = true
			}
			result.Header.KeyID = bounded
			if kidLooksSuspicious(kid) {
				result.Leads = append(result.Leads, Lead{
					Code:       LeadSuspiciousKeyID,
					Category:   CategoryHeader,
					Confidence: ConfidenceLow,
					Message:    "Header kid contains path-like, traversal-like or control characters; check whether the server uses kid in a file lookup or query.",
				})
			}
		}
	}
	if raw, exists := fields["crit"]; exists {
		result.Leads = append(result.Leads, Lead{
			Code:       LeadCriticalHeaderExtension,
			Category:   CategoryHeader,
			Confidence: ConfidenceLow,
			Message:    "Header crit requests critical extensions; verify the server understands and enforces every listed extension.",
		})
		if entries, ok := rawStringArray(raw); ok {
			if len(entries) > maxCritical {
				entries = entries[:maxCritical]
				result.Truncated = true
			}
			result.Header.Critical = sanitizeNames(entries, maxNameRunes, &result.Truncated)
		}
	}

	if _, ok := fields["jwk"]; ok {
		result.Header.EmbeddedKeyMaterial = true
	}
	if _, ok := fields["x5c"]; ok {
		result.Header.EmbeddedKeyMaterial = true
	}
	if _, ok := fields["jku"]; ok {
		result.Header.RemoteKeyReference = true
	}
	if _, ok := fields["x5u"]; ok {
		result.Header.RemoteKeyReference = true
	}
	if result.Header.EmbeddedKeyMaterial {
		result.Leads = append(result.Leads, Lead{
			Code:       LeadEmbeddedKeyMaterial,
			Category:   CategoryHeader,
			Confidence: ConfidenceMedium,
			Message:    "Header embeds key material (jwk or x5c) without any verification by this tool; verify the server does not trust token-supplied keys.",
		})
	}
	if result.Header.RemoteKeyReference {
		result.Leads = append(result.Leads, Lead{
			Code:       LeadRemoteKeyReference,
			Category:   CategoryHeader,
			Confidence: ConfidenceMedium,
			Message:    "Header references a remote key or certificate (jku or x5u); it was not fetched. Verify the server allow-lists key origins and schemes.",
		})
	}

	if len(duplicates) > 0 {
		sorted := append([]string(nil), duplicates...)
		sort.Strings(sorted)
		if len(sorted) > maxDuplicateNames {
			sorted = sorted[:maxDuplicateNames]
			result.Truncated = true
		}
		display := sanitizeNames(sorted, maxNameRunes, &result.Truncated)
		result.Leads = append(result.Leads, Lead{
			Code:       LeadDuplicateHeaderKey,
			Category:   CategoryHeader,
			Confidence: ConfidenceMedium,
			Message:    "Header JSON repeats top-level key(s): " + strings.Join(display, ", ") + ". Different parsers can disagree on which value wins.",
		})
	}
}

func analyzeClaims(fields map[string]json.RawMessage, duplicates []string, ref time.Time, result *Result) {
	// Sensitive claim names are collected over all sorted claim names, bounded.
	allNames := make([]string, 0, len(fields))
	for name := range fields {
		allNames = append(allNames, name)
	}
	sort.Strings(allNames)
	sensitive := make([]string, 0)
	seenSensitive := make(map[string]bool)
	for _, name := range allNames {
		if !isSensitiveClaimName(name) {
			continue
		}
		display := sanitizeName(name, maxNameRunes, &result.Truncated)
		if display == "" || seenSensitive[display] {
			continue
		}
		if len(sensitive) >= maxSensitiveNames {
			result.Truncated = true
			break
		}
		seenSensitive[display] = true
		sensitive = append(sensitive, display)
	}
	sort.Strings(sensitive)
	result.SensitiveClaimNames = sensitive

	claimNames := allNames
	if len(claimNames) > maxClaims {
		claimNames = claimNames[:maxClaims]
		result.Truncated = true
	}
	for _, name := range claimNames {
		raw := fields[name]
		display := sanitizeName(name, maxNameRunes, &result.Truncated)
		claim := ClaimSummary{Name: display, Type: jsonValueType(raw)}
		if isSensitiveClaimName(name) {
			claim.ValueOmitted = true
			result.Claims = append(result.Claims, claim)
			continue
		}
		switch claim.Type {
		case "string":
			var value string
			if err := json.Unmarshal(raw, &value); err == nil {
				value = sanitizeURLText(value)
				bounded, truncated := sanitizeBounded(value, maxClaimValueRunes)
				if truncated {
					result.Truncated = true
				}
				claim.Value = bounded
			}
		case "number":
			value := strings.TrimSpace(string(raw))
			bounded, truncated := sanitizeBounded(value, maxClaimValueRunes)
			if truncated {
				result.Truncated = true
			}
			claim.Value = bounded
		case "boolean":
			if strings.TrimSpace(string(raw)) == "true" {
				claim.Value = "true"
			} else {
				claim.Value = "false"
			}
		}
		result.Claims = append(result.Claims, claim)
	}

	if len(sensitive) > 0 {
		result.Leads = append(result.Leads, Lead{
			Code:       LeadSensitiveClaimName,
			Category:   CategoryClaims,
			Confidence: ConfidenceMedium,
			Message:    "Payload has claim name(s) that look like credentials or personal data; their values are omitted: " + strings.Join(sensitive, ", ") + ".",
		})
	}
	if len(duplicates) > 0 {
		sorted := append([]string(nil), duplicates...)
		sort.Strings(sorted)
		if len(sorted) > maxDuplicateNames {
			sorted = sorted[:maxDuplicateNames]
			result.Truncated = true
		}
		display := sanitizeNames(sorted, maxNameRunes, &result.Truncated)
		result.Leads = append(result.Leads, Lead{
			Code:       LeadDuplicateClaimKey,
			Category:   CategoryClaims,
			Confidence: ConfidenceMedium,
			Message:    "Payload JSON repeats top-level claim(s): " + strings.Join(display, ", ") + ". Different parsers can disagree on which value wins.",
		})
	}

	standard := &result.StandardClaims
	if s, ok := rawString(fields["iss"]); ok {
		standard.Issuer = boundedSanitize(sanitizeURLText(s), maxStandardRunes, &result.Truncated)
	}
	if raw, ok := fields["aud"]; ok {
		standard.Audience = parseAudience(raw, &result.Truncated)
	}
	if s, ok := rawString(fields["sub"]); ok {
		standard.Subject = boundedSanitize(s, maxStandardRunes, &result.Truncated)
	}
	if s, ok := rawString(fields["jti"]); ok {
		standard.JWTID = boundedSanitize(s, maxStandardRunes, &result.Truncated)
	}

	invalidTimestamp := false
	standard.ExpiresAt, invalidTimestamp = parseTimestampClaim(fields, "exp", invalidTimestamp)
	standard.NotBefore, invalidTimestamp = parseTimestampClaim(fields, "nbf", invalidTimestamp)
	standard.IssuedAt, invalidTimestamp = parseTimestampClaim(fields, "iat", invalidTimestamp)
	if standard.ExpiresAt != nil && standard.IssuedAt != nil {
		lifetime := *standard.ExpiresAt - *standard.IssuedAt
		standard.LifetimeSeconds = &lifetime
	}

	switch {
	case invalidTimestamp:
		result.TimeStatus = TimeInvalidTimestamp
		result.Leads = append(result.Leads, Lead{
			Code:       LeadInvalidTimestampClaim,
			Category:   CategoryLifetime,
			Confidence: ConfidenceLow,
			Message:    "exp, nbf or iat is not a valid numeric date; verify server clock and parser handling of the claim type.",
		})
	case standard.ExpiresAt == nil:
		result.TimeStatus = TimeMissingExpiration
		result.Leads = append(result.Leads, Lead{
			Code:       LeadMissingExpiration,
			Category:   CategoryLifetime,
			Confidence: ConfidenceLow,
			Message:    "Token has no numeric exp claim. Long-lived or non-expiring sessions increase replay risk; verify whether expiry is enforced elsewhere.",
		})
	case *standard.ExpiresAt <= ref.Unix():
		result.TimeStatus = TimeExpired
		result.Leads = append(result.Leads, Lead{
			Code:       LeadExpiredToken,
			Category:   CategoryLifetime,
			Confidence: ConfidenceLow,
			Message:    "Token is expired at the reference time. This is normal for a stale capture; verify the server rejects expired tokens.",
		})
	case standard.NotBefore != nil && *standard.NotBefore > ref.Unix():
		result.TimeStatus = TimeNotYetValid
		result.Leads = append(result.Leads, Lead{
			Code:       LeadNotYetValidToken,
			Category:   CategoryLifetime,
			Confidence: ConfidenceMedium,
			Message:    "Token nbf is after the reference time. Check server clock tolerances and whether future-dated tokens are accepted.",
		})
	default:
		result.TimeStatus = TimeValid
	}
	if standard.LifetimeSeconds != nil {
		switch {
		case *standard.LifetimeSeconds < 0:
			result.Leads = append(result.Leads, Lead{
				Code:       LeadInconsistentTimestampOrder,
				Category:   CategoryLifetime,
				Confidence: ConfidenceLow,
				Message:    "exp is earlier than iat; verify how the server computes and enforces lifetime.",
			})
		case *standard.LifetimeSeconds > maxRecommendedLifetimeSeconds:
			result.Leads = append(result.Leads, Lead{
				Code:       LeadExcessiveLifetime,
				Category:   CategoryLifetime,
				Confidence: ConfidenceMedium,
				Message:    "Token lifetime (exp minus iat) exceeds 30 days; verify revocation and rotation controls.",
			})
		}
	}
	if standard.NotBefore != nil && standard.ExpiresAt != nil && *standard.NotBefore > *standard.ExpiresAt {
		result.Leads = append(result.Leads, Lead{
			Code:       LeadInconsistentTimestampOrder,
			Category:   CategoryLifetime,
			Confidence: ConfidenceLow,
			Message:    "nbf is later than exp; verify how the server evaluates the validity window.",
		})
	}
}

func parseTimestampClaim(fields map[string]json.RawMessage, key string, alreadyInvalid bool) (*int64, bool) {
	raw, exists := fields[key]
	if !exists {
		return nil, alreadyInvalid
	}
	if jsonValueType(raw) != "number" {
		return nil, true
	}
	seconds, ok := parseNumericDate(raw)
	if !ok {
		return nil, true
	}
	return &seconds, alreadyInvalid
}

func parseNumericDate(raw json.RawMessage) (int64, bool) {
	value := strings.TrimSpace(string(raw))
	if value == "" {
		return 0, false
	}
	if whole, err := strconv.ParseInt(value, 10, 64); err == nil {
		return whole, true
	}
	floatValue, err := strconv.ParseFloat(value, 64)
	if err != nil || math.IsNaN(floatValue) || math.IsInf(floatValue, 0) {
		return 0, false
	}
	if floatValue > math.MaxInt64 || floatValue < math.MinInt64 {
		return 0, false
	}
	return int64(floatValue), true
}

func parseAudience(raw json.RawMessage, truncated *bool) []string {
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		return []string{boundedSanitize(text, maxStandardRunes, truncated)}
	}
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return []string{}
	}
	if len(items) > maxAudience {
		items = items[:maxAudience]
		*truncated = true
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		if value, ok := rawString(item); ok {
			out = append(out, boundedSanitize(value, maxStandardRunes, truncated))
		}
	}
	return out
}

func classifyAlgorithm(alg string, present bool) string {
	if !present {
		return AlgorithmMissing
	}
	switch strings.ToLower(strings.TrimSpace(alg)) {
	case "none":
		return AlgorithmNone
	case "hs256", "hs384", "hs512":
		return AlgorithmHMAC
	case "rs256", "rs384", "rs512", "ps256", "ps384", "ps512":
		return AlgorithmRSA
	case "es256", "es384", "es512", "es256k":
		return AlgorithmECDSA
	case "eddsa":
		return AlgorithmEdDSA
	default:
		return AlgorithmUnknown
	}
}

func kidLooksSuspicious(kid string) bool {
	if kid == "" {
		return false
	}
	if strings.Contains(kid, "..") || strings.ContainsAny(kid, "/\\") {
		return true
	}
	for _, r := range kid {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func isSensitiveClaimName(name string) bool {
	lower := strings.ToLower(name)
	for _, needle := range []string{
		"password", "passwd", "pwd", "secret", "token", "api_key", "apikey",
		"api-key", "private_key", "privatekey", "private-key", "credential",
		"authorization", "cookie", "session_id", "access_key", "accesskey",
		"ssn", "social_security", "credit_card", "card_number", "cvv", "passcode",
		"email", "phone", "address", "birth",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func rawString(raw json.RawMessage) (string, bool) {
	if jsonValueType(raw) != "string" {
		return "", false
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", false
	}
	return value, true
}

func rawStringArray(raw json.RawMessage) ([]string, bool) {
	if jsonValueType(raw) != "array" {
		return nil, false
	}
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, false
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		if value, ok := rawString(item); ok {
			out = append(out, value)
		}
	}
	return out, true
}

func jsonValueType(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "invalid"
	}
	switch trimmed[0] {
	case '{':
		return "object"
	case '[':
		return "array"
	case '"':
		return "string"
	case 't', 'f':
		return "boolean"
	case 'n':
		return "null"
	default:
		return "number"
	}
}

func decodeBase64URLSegment(segment string) ([]byte, error) {
	trimmed := segment
	if idx := strings.IndexByte(segment, '='); idx >= 0 {
		if strings.TrimRight(segment[idx:], "=") != "" {
			return nil, errors.New("misplaced padding")
		}
		trimmed = segment[:idx]
	}
	decoded, err := base64.RawURLEncoding.DecodeString(trimmed)
	if err != nil {
		return nil, err
	}
	return decoded, nil
}

func decodeJSONObject(data []byte) (fields map[string]json.RawMessage, duplicates []string, err error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil {
		return nil, nil, err
	}
	delim, ok := token.(json.Delim)
	if !ok || delim != '{' {
		return nil, nil, errors.New("not an object")
	}
	fields = make(map[string]json.RawMessage)
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return nil, nil, err
		}
		key, ok := keyToken.(string)
		if !ok {
			return nil, nil, errors.New("invalid object key")
		}
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return nil, nil, err
		}
		if _, exists := fields[key]; exists {
			duplicates = append(duplicates, key)
		}
		fields[key] = raw
	}
	endToken, err := decoder.Token()
	if err != nil {
		return nil, nil, err
	}
	if delim, ok := endToken.(json.Delim); !ok || delim != '}' {
		return nil, nil, errors.New("unterminated object")
	}
	var extra json.RawMessage
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, nil, errors.New("trailing data")
	}
	return fields, duplicates, nil
}

func sanitizeName(name string, maxRunes int, truncated *bool) string {
	return boundedSanitize(name, maxRunes, truncated)
}

func sanitizeNames(names []string, maxRunes int, truncated *bool) []string {
	out := make([]string, 0, len(names))
	for _, name := range names {
		out = append(out, sanitizeName(name, maxRunes, truncated))
	}
	return out
}

func boundedSanitize(value string, maxRunes int, truncated *bool) string {
	sanitized, cut := sanitizeBounded(value, maxRunes)
	if cut && truncated != nil {
		*truncated = true
	}
	return sanitized
}

func sanitizeBounded(value string, maxRunes int) (string, bool) {
	value = strings.Map(func(r rune) rune {
		switch {
		case r == '\t' || r == '\r' || r == '\n':
			return ' '
		case unicode.IsControl(r):
			return -1
		default:
			return r
		}
	}, value)
	value = strings.Join(strings.Fields(value), " ")
	if maxRunes <= 0 {
		return "", value != ""
	}
	if utf8.RuneCountInString(value) > maxRunes {
		return truncateRunes(value, maxRunes) + "...", true
	}
	return value, false
}

func sanitizeURLText(value string) string {
	trimmed := strings.TrimSpace(value)
	parsed, err := url.Parse(trimmed)
	if err != nil || !parsed.IsAbs() || parsed.Host == "" {
		return value
	}
	parsed.User = nil
	parsed.RawQuery = ""
	parsed.ForceQuery = false
	parsed.Fragment = ""
	return parsed.String()
}

func truncateRunes(value string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	count := 0
	for index := range value {
		if count == maxRunes {
			return value[:index]
		}
		count++
	}
	return value
}
