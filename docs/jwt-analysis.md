# Passive JWT capture analysis

Passive JWT capture analysis turns a caller-supplied compact JWT/JWS token into
deterministic, redacted structural metadata and review leads — without verifying
a signature, cracking a secret, fetching a key URL or sending a network request.
It is the follow-on to the JavaScript analyzer's JWT secret candidate: where the
script scan reports a token shape, this tool explains what the token header and
claims look like and what deserves scoped testing.

It is opt-in and off by default. With `jwt_analysis.enabled: false` the
`analyze_jwt_capture` tool is not registered. The analyzer is local only: it
never opens a socket, never validates a signature, never creates a finding and
never counts in coverage.

```yaml
jwt_analysis:
  enabled: true
```

## What it inspects

The analyzer accepts a compact JWS/JWT token (three dot-separated base64url
segments), optionally prefixed with `Bearer `. It base64url-decodes the header
and payload JSON objects and reports:

- **Header summary** — algorithm and a closed algorithm family (`hmac`, `rsa`,
  `ecdsa`, `eddsa`, `none`, `missing`, `unknown`), safe parameters `typ`, `cty`,
  `kid`, `crit` entries, the sorted list of header parameter names, and boolean
  presence flags for embedded key material (`jwk`/`x5c`) and remote key
  references (`jku`/`x5u`). Other header parameter values — key material and
  URLs included — are **never returned** and nothing is fetched.
- **Claims summary** — sorted claim names and JSON types. Scalar values
  (string/number/boolean) are returned only when the claim name does not look
  credential- or PII-shaped; those values are bounded, control-stripped and
  URL-sanitized (userinfo, query and fragment removed from absolute URLs).
  Claims named like `password`, `secret`, `token`, `api_key`, `private_key`,
  `credential`, `cookie`, `session_id`, `access_key`, `ssn`, `credit_card`,
  `cvv`, `email`, `phone`, `address`, `birth`, and similar are reported with
  `value_omitted: true` and no value. Object and array values are never echoed;
  only their JSON type is shown.
- **Registered claims and time status** — sanitized `iss`, `aud` (string or
  string array), `sub`, `jti`, and numeric `exp`, `nbf`, `iat` with
  `lifetime_seconds` (exp minus iat). Time status relative to a caller-supplied
  `reference_time` (or server time) is one of `valid`, `expired`,
  `not_yet_valid`, `missing_expiration`, `invalid_timestamp`.
- **Top-level duplicate-key detection** — if the header or payload JSON repeats
  a top-level key, the repeated names are reported as a lead because JSON
  parsers can disagree on which value wins. Nested duplicates are not checked.
- **Review leads** — deterministic hints from a closed vocabulary (below). They
  are leads for scoped testing, not proof of a vulnerability.

The raw token, decoded payload JSON and signature bytes are never returned;
only the signature segment's presence and decoded byte length are reported.

## Leads

| Code | Category | Confidence | Meaning |
| --- | --- | --- | --- |
| `alg_none` | `header` | `high` | Header algorithm is `none`; the token is unsigned. Verify the server rejects unsigned tokens. |
| `missing_alg` | `header` | `high` | Header has no string `alg`; verify how the server selects the algorithm. |
| `unknown_alg` | `header` | `low` | Algorithm is not a recognized JWS value; check for parser-differential acceptance. |
| `empty_signature` | `structure` | `high` | Signature segment is empty (unsigned or malformed token). |
| `embedded_key_material_header` | `header` | `medium` | Header carries `jwk` or `x5c`; verify the server does not trust token-supplied keys. |
| `remote_key_reference` | `header` | `medium` | Header carries `jku` or `x5u`; not fetched, verify key-origin/scheme allow-listing. |
| `critical_header_extension` | `header` | `low` | Header has `crit`; verify every listed extension is understood and enforced. |
| `suspicious_key_id` | `header` | `low` | `kid` contains path-like, traversal-like or control characters. |
| `duplicate_header_key` | `header` | `medium` | Header JSON repeats a top-level key. |
| `duplicate_claim_key` | `claims` | `medium` | Payload JSON repeats a top-level claim. |
| `sensitive_claim_name_present` | `claims` | `medium` | Payload has credential-/PII-shaped claim names; their values are omitted. |
| `expired_token` | `lifetime` | `low` | `exp` is at or before the reference time. Normal for stale captures; verify rejection. |
| `not_yet_valid_token` | `lifetime` | `medium` | `nbf` is after the reference time. |
| `missing_expiration` | `lifetime` | `low` | No numeric `exp` claim. |
| `invalid_timestamp_claim` | `lifetime` | `low` | `exp`, `nbf` or `iat` is not a numeric date. |
| `excessive_lifetime` | `lifetime` | `medium` | `exp - iat` exceeds 30 days; review rotation and revocation. |
| `inconsistent_timestamp_order` | `lifetime` | `low` | `exp < iat`, or `nbf > exp`. |

Confidence is a triage hint about the specificity of the observation, not a
severity or exploitability rating.

## The tool

When `jwt_analysis.enabled: true` the MCP server registers one tool:

| Tool | Permission | Purpose |
| --- | --- | --- |
| `analyze_jwt_capture` | `agent:execute` | Locally decode and inspect a supplied compact JWT/JWS token with no verification or network request. |

It does not require a project-bound conversation because it reads only the token
passed in the tool arguments. Arguments:

| Argument | Type | Notes |
| --- | --- | --- |
| `token` | string, required | Compact JWT/JWS token, at most 16,384 bytes (16 KiB); optional leading `Bearer ` is accepted. Whitespace, malformed base64url, non-JSON segments, non-object JSON, trailing JSON data and tokens that are not three segments are refused (encrypted 5-segment JWE tokens are not decoded). |
| `reference_time` | string, optional | RFC3339 timestamp used to evaluate `exp`/`nbf` time status. Defaults to the current server time; pass it for deterministic replay. |

The response carries `provenance: "caller_supplied_jwt_capture"`,
`machine_observed: false`, `network_request_made: false`,
`signature_verified: false`, `evaluated_at` (UTC RFC3339), token/signature byte
metadata, `time_status`, counts, header/claims/standard-claims summaries,
sensitive claim names, leads and caveats in `notes`.

Trimmed result shape (illustrative; token omitted):

```json
{
  "provenance": "caller_supplied_jwt_capture",
  "machine_observed": false,
  "network_request_made": false,
  "signature_verified": false,
  "evaluated_at": "2023-11-14T22:35:00Z",
  "token_bytes": 312,
  "signature_present": true,
  "signature_bytes": 32,
  "time_status": "valid",
  "counts": {
    "header_parameters": 4,
    "claims": 7,
    "sensitive_claim_names": 1,
    "leads": 2
  },
  "header": {
    "algorithm": "HS256",
    "algorithm_family": "hmac",
    "type": "JWT",
    "key_id": "key-1",
    "parameter_names": ["alg", "jku", "kid", "typ"],
    "remote_key_reference": true
  },
  "claims": [
    {"name": "aud", "type": "string", "value": "api"},
    {"name": "exp", "type": "number", "value": "1700003600"},
    {"name": "iat", "type": "number", "value": "1700000000"},
    {"name": "iss", "type": "string", "value": "https://issuer.example/realm"},
    {"name": "password", "type": "string", "value_omitted": true},
    {"name": "role", "type": "string", "value": "admin"},
    {"name": "sub", "type": "string", "value": "user-123"}
  ],
  "standard_claims": {
    "issuer": "https://issuer.example/realm",
    "audience": ["api"],
    "subject": "user-123",
    "expires_at": 1700003600,
    "issued_at": 1700000000,
    "lifetime_seconds": 3600
  },
  "sensitive_claim_names": ["password"],
  "leads": [
    {
      "code": "remote_key_reference",
      "category": "header",
      "confidence": "medium",
      "message": "Header references a remote key or certificate (jku or x5u); it was not fetched. Verify the server allow-lists key origins and schemes."
    },
    {
      "code": "sensitive_claim_name_present",
      "category": "claims",
      "confidence": "medium",
      "message": "Payload has claim name(s) that look like credentials or personal data; their values are omitted: password."
    }
  ]
}
```

## Bounds and determinism

Tokens longer than 16 KiB are refused. Output is capped at 100 header parameter
names, 200 claims, 50 sensitive claim names, 20 duplicates per section, 20
audience values and 20 `crit` entries; long names, algorithm/key-id/standard
strings and scalar claim values are truncated with `...` and `truncated: true`
is set when any cap or truncation applies. Lists are sorted deterministically.
Repeated calls with the same token and `reference_time` produce identical
output; without `reference_time`, time-status leads depend on the current clock.

## Honest limits

- **Decode is not verification.** A decoded header or claim is attacker-controlled
  and proves nothing about what the server trusts. The tool does not check
  signatures, keys, issuers, audiences, revocation or authorization behaviour.
- **Leads are not findings.** `alg_none`, key references, duplicate keys or long
  lifetimes are hypotheses to test against the real server with scoped requests
  and captured responses; they never create findings or count in coverage.
- **Top-level JSON only.** Duplicate keys are detected only at the top level of
  the header/payload. Nested structures are summarized by type and not
  inspected. Encrypted JWE tokens, nested JWTs, sealed tokens and detached
  payloads are not decoded.
- **No cracking or key fetching.** No secret guessing, dictionary attack, key
  derivation, `jku`/`x5u` fetch or JWKS resolution is performed.
- **Redaction is name-based and bounded.** Sensitive claim names are matched by
  substring patterns and may over- or under-match unusual naming; scalar values
  of ordinary claims are still returned up to the bound. Handle tool output
  accordingly.

## Configuration reference

The setting is read when MCP tools are registered and the tools are
re-registered when configuration is applied through the API. See the
`jwt_analysis:` block in
[Configuration Reference](configuration.md#passive-jwt-capture-analysis) and the
commented block in `config.example.yaml`.

## Verification

Tests cover header/claims decoding and sanitization, sensitive-value
non-disclosure, raw token/signature non-disclosure, algorithm families and
header/structure leads, duplicate top-level keys, time-status and lifetime
evaluation with an explicit reference time, audience shapes and padded base64,
malformed-token refusal without echoing token content, deterministic output,
bounds/truncation flags, disabled-by-default registration, tool argument
validation including `reference_time`, and RBAC:

```bash
go test ./internal/jwtanalyze ./internal/config ./internal/app
```
