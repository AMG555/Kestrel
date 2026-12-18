# Multi-identity access comparison

Broken access control — IDOR, BOLA, missing function-level authorization — is
hard to see from a single authenticated session. Kestrel can send the **same
read-only request as two or more configured identities** and return bounded,
machine-observed response metadata side by side, so an agent or operator gets a
concrete lead instead of guessing.

It is opt-in and off by default. With `identity_testing.enabled: false` the
`compare_identity_access` tool is not registered and no request is made. Even
when enabled, every comparison is scope-enforced and read-only (`GET`/`HEAD`).

```yaml
identity_testing:
  enabled: true
  max_body_bytes: 65536      # optional; default 64 KiB, hard cap 512 KiB
  timeout_seconds: 10        # optional; default 10, hard cap 60
  allow_private: false       # local lab only; cloud metadata stays blocked
  profiles:
    admin:
      session_file: sessions/admin.json    # from `kestrel auth login -auth-state`
    viewer:
      session_file: sessions/viewer.json
    api-client:
      headers:
        Authorization: "Bearer ${KESTREL_API_TOKEN}"  # env expanded at config load
```

Relative `session_file` paths resolve against the config file's directory, like
other saved-session paths. Header values support `${VAR}` environment expansion
at config load so tokens need not be written into `config.yaml`. A profile needs
at least one of `session_file` or `headers`; cookie values are read from the
session file on each call, so a refreshed login takes effect without a restart.
The reserved name `anonymous` always sends no credentials and is not configured.

## Tool

| Tool | Permission | Purpose |
| --- | --- | --- |
| `compare_identity_access` | `project:write` | Send one `GET` (or `HEAD`) request per requested identity to an in-scope URL and compare bounded response metadata. |

Every call requires the current conversation to be bound to a project. The
project's `scope_json` is the destination allowlist (fail-closed: an empty or
malformed scope refuses the call), `exclude` rules always win, cloud metadata
endpoints are always blocked, and loopback/private targets are refused unless
`identity_testing.allow_private: true`. The client uses no environment proxies,
does not follow redirects, and pins the validated DNS answer at dial time.

### Parameters

- `url` — absolute `http`/`https` URL in project scope. Userinfo in the URL is
  refused; configure an identity profile instead.
- `method` — `GET` (default) or `HEAD`. Any other method is refused: the
  comparison is read-only and never submits a form or changes state.
- `identities` — two to four names: configured profile names and/or the reserved
  `anonymous` identity. Names must be unique.

### Observation vocabulary

Each identity reports status code, content type, redirect `Location`, captured
body byte count, body SHA-256, a truncation flag, an error string when the
request failed, duration and a short text preview when the response is textual.
The comparison is a closed vocabulary that **never calls a result a
vulnerability**:

| Observation | Meaning |
| --- | --- |
| `success_differs` | At least one identity received 2xx and at least one did not (across successful requests). |
| `identical_success` | Every identity received 2xx with the same status and body digest. |
| `different_success_responses` | Every identity received 2xx, but status or captured body digest differs. |
| `identical_failure` | Every identity received a non-2xx with the same status and body digest. |
| `different_failure_responses` | Every identity received a non-2xx, with differing status or body digest. |
| `request_error` | At least one identity's request failed (network, timeout, scope, etc.). |

## Safety and secret handling

- **Credentials never leave configuration.** Tool arguments reference profile
  names only. Request headers, cookies, credential values and credential hashes
  are never returned in tool output or error text, and are not logged.
- **No mutation.** Only `GET` and `HEAD` are allowed, no request body is sent,
  redirects are not followed, and forms are never submitted. A `HEAD` result
  has no body preview.
- **Bounded capture.** Only the first `max_body_bytes` of each response body is
  read and hashed, and body digests of truncated responses compare only the
  captured prefix (reported in `notes` and `body_truncated`). Text previews are
  capped at 512 bytes and stripped of binary/control content; non-textual
  responses get no preview.
- **URL redaction.** Returned URLs and redirect locations pass through Kestrel's
  sensitive-query redaction; query secrets are not echoed in output.
- **Honest scope.** The comparison is a lead generator, not a verdict. Differing
  responses can be benign (personalization, caches, feature flags), and
  identical responses do not prove authorization is correct. Confirm ownership
  and the intended access policy before recording a finding, and use the normal
  evidence and proof gates to record what was observed. It does not add entries
  to the [surface coverage](surface-coverage.md) ledger and is not a substitute
  for an operation-level access-control test of write paths.

## Example

```json
// compare_identity_access
{
  "url": "https://app.example.test/api/invoices/42",
  "identities": ["admin", "viewer", "anonymous"]
}
```

A minimal response:

```json
{
  "project_id": "proj-…",
  "url": "https://app.example.test/api/invoices/42",
  "method": "GET",
  "identities": [
    {"identity": "admin", "status_code": 200, "content_type": "application/json", "body_bytes": 84, "body_sha256": "…", "body_preview": "{\"id\":42,\"owner\":\"…\"}"},
    {"identity": "viewer", "status_code": 403, "body_bytes": 9, "body_sha256": "…"},
    {"identity": "anonymous", "status_code": 401, "body_bytes": 12, "body_sha256": "…"}
  ],
  "comparison": {
    "observation": "success_differs",
    "status_equal": false,
    "body_sha256_equal": false,
    "success_identities": ["admin"],
    "non_success_identities": ["viewer", "anonymous"]
  },
  "notes": ["Machine-observed response comparison only: …"]
}
```

## Configuration and verification

See [Configuration Reference](configuration.md#multi-identity-access-comparison)
and the commented `identity_testing:` block in `config.example.yaml`. Settings
are read when the tool is registered, and the tool is re-registered when
configuration is applied through the API.

Tests cover disabled-by-default registration, configured header and saved
cookie-session profiles, reserved `anonymous`, read-only method refusal,
fail-closed scope/exclude/private/metadata refusals, body truncation, redirect
non-following, HEAD handling, per-identity request errors, credential redaction
in output and errors, environment expansion, relative session paths and RBAC:

```bash
go test ./internal/identitytest ./internal/config ./internal/app
```
