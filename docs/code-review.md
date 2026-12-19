# Passive code diff review

Passive code diff review turns a caller-supplied unified diff into deterministic,
redacted review leads about risky added lines — without executing the code,
reading a repository or sending a network request. It is a triage aid for pull
requests and review queues, not a semantic analyzer and not a substitute for
dynamic testing.

It is opt-in and off by default. With `code_review.enabled: false` the
`review_code_diff` tool is not registered. The analyzer is local only: it never
opens a socket, never reads files, never creates a finding and never counts in
coverage.

```yaml
code_review:
  enabled: true
```

## What it reviews

The analyzer parses unified diff headers (`diff --git`, `---`/`+++`, `Binary
files`) and `@@ -old,count +new,count @@` hunks. It reviews **added lines only**;
removed lines, context lines and files outside hunks are counted but never
matched, and line numbers are new-file line numbers. Each added line is matched
against a closed rule catalog:

| Category | Rules | Example signals |
| --- | --- | --- |
| `secrets` | `private_key_block`, `aws_access_key_id`, `github_token`, `credential_url`, `hardcoded_secret_assignment` | Private key headers, provider key shapes, credentials embedded in URLs, quoted assignments to keys named `password`, `secret`, `token`, `api_key`, `private_key` and similar |
| `injection` | `sql_string_interpolation`, `shell_command_execution`, `dynamic_code_execution` | SQL queries built by concatenation/interpolation, shell invocation with untrusted strings, `eval`/`exec`/`new Function` and string timers |
| `xss` | `dom_xss_sink`, `template_unescaped_output` | `innerHTML`/`dangerouslySetInnerHTML`/`document.write`, unescaped template markers |
| `crypto` | `weak_hash_algorithm`, `insecure_cipher_or_mode` | MD5/SHA-1 hashing, DES/RC4/ECB modes |
| `deserialization` | `unsafe_deserialization` | Native object deserialization calls (with a safe-loader exclusion for YAML) |
| `ssrf` | `dynamic_url_fetch` | Outbound HTTP calls whose URL is built from variables, templates or interpolation |
| `file_access` | `dynamic_file_path` | File open/read calls using request data, path concatenation or traversal segments |
| `misconfiguration` | `tls_verification_disabled`, `cors_wildcard`, `debug_mode_enabled` | Disabled certificate verification, wildcard CORS origins, debug mode flags |

Generic secret-like assignments filter out obvious placeholders (environment
expressions, `example`, `changeme`, `redacted`, repeated characters, URLs and
similar). All other rules are regex shapes over a single line; they do not track
dataflow, sanitization, configuration or reachability, so false positives and
false negatives are expected.

Excerpts are bounded to 160 runes and control characters are stripped. Excerpts
for `secrets` rules are **omitted entirely**; other excerpts are redacted for
common credential shapes (credential URLs, known token formats, JWT shapes and
key/value assignments with secret-like keys). The secret value itself is never
returned.

## Confidence vocabulary

| Confidence | Meaning |
| --- | --- |
| `high` | Structural or provider-specific shapes that are rarely ordinary code; still may be test fixtures or public material. |
| `medium` | Common risky API patterns whose exploitability depends on input source and sanitization. |
| `low` | Broad heuristic shapes with a high false-positive rate that need context review. |

Confidence is a triage hint, not evidence of exploitability. Every lead must be
validated in context and, for security claims, through scoped testing with
evidence.

## Bounds and determinism

The supplied diff is capped at 1 MiB (prefix analyzed, `diff_truncated`
reported). Scanning is further bounded to 20,000 added lines, 200 files and 200
leads, with `truncated` reported when a cap is hit; lines longer than 4,096
bytes are truncated before matching. Files, leads and the matched rule catalog
are sorted deterministically, and empty lists are always encoded as `[]`.

## The tool

When `code_review.enabled: true` the MCP server registers one tool:

| Tool | Permission | Purpose |
| --- | --- | --- |
| `review_code_diff` | `agent:execute` | Deterministically review added lines in a caller-supplied unified diff. |

It does not require a project-bound conversation because it reads only the diff
passed in the tool arguments. Arguments:

| Argument | Type | Notes |
| --- | --- | --- |
| `diff` | string, required | Unified diff text, at most 1,048,576 bytes (1 MiB). Empty/whitespace-only input and larger diffs are refused; pass a prefix. Input that contains no diff headers or hunks is refused. |

The response carries `provenance: "caller_supplied_unified_diff"`,
`machine_observed: false`, `network_request_made: false`,
`repository_accessed: false`, `code_executed: false`, byte/hunk/line counts,
per-category and per-confidence counts, file summaries, review leads, the matched
rule catalog with recommendations, and caveats in `notes`.

```json
// review_code_diff
{
  "diff": "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,4 @@\n def login(request):\n-    old()\n+    cursor.execute(\"SELECT * FROM users WHERE id = \" + request.args[\"id\"])\n+    password = \"s3cr3t-value-987654\"\n+    return cursor\n"
}
```

Trimmed result shape:

```json
{
  "provenance": "caller_supplied_unified_diff",
  "machine_observed": false,
  "network_request_made": false,
  "repository_accessed": false,
  "code_executed": false,
  "diff_scanned_bytes": 236,
  "hunks_parsed": 1,
  "counts": {
    "files": 1,
    "added_lines": 3,
    "removed_lines": 1,
    "leads": 2,
    "by_category": {"injection": 1, "secrets": 1},
    "by_confidence": {"medium": 2}
  },
  "files": [
    {"path": "app.py", "added_lines": 3, "removed_lines": 1, "leads": 2}
  ],
  "leads": [
    {"rule_id": "sql_string_interpolation", "category": "injection", "confidence": "medium", "path": "app.py", "line": 2, "excerpt": "cursor.execute(\"SELECT * FROM users WHERE id = \" + request.args[\"id\"])"},
    {"rule_id": "hardcoded_secret_assignment", "category": "secrets", "confidence": "medium", "path": "app.py", "line": 3}
  ],
  "rule_catalog": [
    {"id": "hardcoded_secret_assignment", "title": "Hard-coded secret-like assignment", "category": "secrets", "confidence": "medium", "recommendation": "Move secrets out of source code, rotate exposed values and add secret scanning to CI."},
    {"id": "sql_string_interpolation", "title": "SQL query built with string interpolation", "category": "injection", "confidence": "medium", "recommendation": "Use parameterized queries or an ORM binding instead of concatenating values into SQL."}
  ]
}
```

Exact excerpts reflect whitespace normalization of the matched added line; the
secret-rule lead has no `excerpt` field at all.

## Honest limits

- **Regex heuristics, not SAST.** There is no parser, dataflow, taint tracking or
  type analysis. Encoded, split or framework-specific patterns can be missed, and
  safe code that resembles a risky pattern can match.
- **Added lines only.** The analyzer does not load surrounding files or the
  repository, so it cannot tell whether a variable is attacker-controlled, a
  helper sanitizes it, or a dependency is vulnerable. Review the lead in the full
  diff and codebase.
- **Leads are not findings.** Results never create vulnerability records, never
  satisfy severity evidence gates and never count in coverage or surface
  coverage. Record a finding only after scoped validation with captured
  evidence.
- **Secret matches are not confirmed credentials.** Kestrel does not validate a
  candidate secret or contact any provider, and secret-rule excerpts are never
  included. Rotate anything that looks real rather than assuming it is inert.
- **Bounded input.** Only the first 1 MiB of a diff is scanned; later lines are
  ignored and `diff_truncated` is reported. Binary files have no line content to
  review.

## Configuration reference

The setting is read when MCP tools are registered and the tools are
re-registered when configuration is applied through the API. See the
`code_review:` block in
[Configuration Reference](configuration.md#passive-code-diff-review) and the
commented block in `config.example.yaml`.

## Verification

Tests cover added-line-only matching with new-file line numbers, the rule
catalog and safe-loader exclusions, placeholder filtering, secret-excerpt
omission and excerpt redaction, multiple/binary files and `a/`/`b/` path
handling, empty-input JSON shape, deterministic output, byte/line/lead caps,
malformed input, disabled-by-default registration, tool validation and RBAC:

```bash
go test ./internal/codereview ./internal/config ./internal/app
```
