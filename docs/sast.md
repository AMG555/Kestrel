# Passive source scanning

Passive source scanning turns a configured source tree — or one file supplied
by the local CLI — into deterministic, credential-redacted **review leads**
about risky patterns. It is a triage aid for self-hosted repositories and pull
requests: not a full SAST engine, not proof of exploitability and not a
substitute for dynamic testing.

It is opt-in and off by default. The MCP tool `scan_source` exists only when
`sast.enabled: true`, and it is never registered in hosted demo mode. The CLI
command `kestrel sast` is local and explicit. Both are local only: they never
execute code, never write files, never open a socket and never create a
finding or influence coverage.

```yaml
sast:
  enabled: true
  root: /srv/repos/app     # relative paths resolve against the config file's directory
  max_findings: 200        # default 200, hard cap 500
```

`root` must be an existing directory, not a symlink and not the filesystem
root. With the setting omitted or `enabled: false`, no tool is registered.

## What it scans

Supported source types (`internal/sast`):

| Language | Recognized names |
| --- | --- |
| `python` | `.py`, `.pyw` |
| `javascript` | `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs` |
| `go` | `.go` |
| `java` | `.java`, `.kt`, `.kts` |
| `csharp` | `.cs` |
| `php` | `.php` |
| `ruby` | `.rb` |
| `shell` | `.sh`, `.bash`, `.zsh`, `.ksh` |
| `yaml` | `.yaml`, `.yml` |
| `terraform` | `.tf`, `.tfvars`, `.hcl` |
| `dockerfile` | `Dockerfile`, `*.dockerfile`, `Dockerfile.*` |
| `config` | `.toml`, `.ini`, `.conf`, `.cfg`, `.properties`, `.env`, `.json`, `.env`, `.env.*`, `requirements.txt` |

Directory walks analyze regular files only and skip symlinks. Generated,
dependency, vendor, test-fixture and operator-credential directories are
excluded: `.git`, `.hg`, `.svn`, `.idea`, `.vscode`, `node_modules`, `vendor`,
`third_party`, `dist`, `build`, `target`, `coverage`, `testdata`, `__pycache__`,
`.venv`, `venv`, `bin`, `obj`, `.next`, `.nuxt`, `.cache`, `.ssh`, `.aws`,
`.gnupg`, `.kube`, `.azure` and `.docker`. The `scan_source` tool also refuses
a root-relative request that names or traverses an excluded directory, so an
explicit path cannot bypass the exclusion.

## Rule catalog

Rules are a closed, deterministic set. Every lead carries a `rule_id`,
`category`, `confidence`, relative `path` and `line`, plus a bounded excerpt
(except secret rules). The response includes the matched rule catalog with
recommendations.

| Category | Rules |
| --- | --- |
| `secrets` | `private_key_block`, `aws_access_key_id`, `github_token`, `slack_token`, `google_api_key`, `stripe_secret_key`, `credential_url`, `hardcoded_secret_assignment` |
| `injection` | `sql_string_interpolation`, `shell_command_execution`, `dynamic_code_execution`, `template_dynamic_parse`, `dom_xss_sink`, `nosql_query_injection`, `ldap_injection`, and taint-only `tainted_command_execution`, `tainted_sql_query` |
| `xss` | `dom_xss_sink`, `template_unescaped_output`, and taint-only `tainted_html_sink` |
| `crypto` | `weak_hash_algorithm`, `weak_tls_protocol`, `insecure_cipher_or_mode` |
| `deserialization` | `unsafe_deserialization` |
| `ssrf` | `dynamic_url_fetch`, and taint-only `tainted_http_request` |
| `file_access` | `dynamic_file_path`, and taint-only `tainted_file_path` |
| `misconfiguration` | `csrf_protection_disabled`, `unsafe_redirect`, `tls_verification_disabled`, `jwt_verification_disabled`, `cors_wildcard`, `debug_mode_enabled`, `k8s_privileged_container`, `container_runs_as_root`, `docker_add_remote_url`, `public_ingress_rule`, `public_storage_acl`, `k8s_host_path_mount`, `remote_script_pipe` |

Direct rules match a single line shape. Generic secret-like assignments filter
out obvious placeholders (environment expressions, `example`, `changeme`,
`redacted`, repeated characters, URLs and similar).

### Same-file taint-lite

A conservative second pass links request-data sources to dangerous sinks on the
same file through simple variable assignments:

- **Sources** include Python `request.args`/`form`/`json`/... and `input()`,
  JavaScript `req.query`/`body`/`params`/... and `location`/`URLSearchParams`,
  Go `r.URL.Query()`/`r.FormValue`/`c.Query`/... and `os.Args`, Java
  `request.getParameter`/..., C# `Request.Query`/..., PHP `$_GET`/`$_POST`/...,
  and Ruby `params[...]`/`request.query_parameters`/....
- **Sinks** include command execution, SQL/query execution, HTML sinks,
  file-open APIs and outbound HTTP request APIs.
- Taint propagates through simple assignment and stops when a recognizable
  sanitizer or type conversion (`int`, `strconv.Atoi`, `escape`, `basename`,
  `html.Escape`, `filepath.Base`, ...) appears on the right-hand side.
- The variable map is capped at 128 entries per file. When a direct rule
  already covers the sink's category on the same line, the taint-only rule is
  not duplicated; the direct lead may carry `source` metadata instead.

This is not dataflow analysis: there is no interprocedural tracking, no
framework routing model, no alias or object-field analysis and no
configuration awareness. Treat `source` metadata as a hint that the same file
mentions a request-derived value earlier, not as a proof that the value reaches
the sink unchanged.

## Excerpts and redaction

Secret-category rules never return an excerpt. Other excerpts and taint-source
snippets are trimmed, control characters are removed, whitespace is collapsed
and the text is capped at 160 runes. Common credential shapes are masked before
return (credential URLs, Bearer/Basic/Token authorization values, known token
shapes, JWT shapes and key/value assignments with secret-like keys). Matched
files are never modified and their contents never leave the response except as
bounded excerpts.

## Confidence vocabulary

| Confidence | Meaning |
| --- | --- |
| `high` | Structural or provider-specific shapes that are rarely ordinary code; still may be test fixtures or public material. |
| `medium` | Common risky API patterns whose exploitability depends on input source and sanitization. |
| `low` | Broad heuristic shapes with a high false-positive rate that need context review. |

Confidence is a triage hint, not evidence of exploitability. Validate each lead
in context and, for security claims, through scoped testing with evidence.

## Bounds and determinism

| Bound | Value |
| --- | --- |
| Per-file size | 1 MiB (larger files skipped, `truncated: true`) |
| Aggregate bytes read | 32 MiB (walk stops, `truncated: true`) |
| Files analyzed | 2,000 (`files_truncated: true`) |
| Leads returned | 500 package hard cap; tool default 200 via `EffectiveMaxFindings` |
| Matched line prefix | 4,096 bytes |
| Excerpt | 160 runes |
| Taint-lite variables per file | 128 |
| Listed skipped files | 100 (aggregate counts still cover all skips) |

Unsupported files, binary files, oversize files, unreadable files, symlinks,
excluded directories and cap hits are counted in `summary.skip_reasons` and
listed up to the skipped-file cap. Files, leads, rule catalog and skipped files
are sorted deterministically; empty lists are always encoded as `[]`.

## The MCP tool

When `sast.enabled: true` (and demo mode is off) the MCP server registers one
tool:

| Tool | Permission | Purpose |
| --- | --- | --- |
| `scan_source` | `agent:execute` | Deterministically scan a file or directory beneath the configured `sast.root`. |

Arguments:

| Argument | Type | Notes |
| --- | --- | --- |
| `path` | string, optional | Path relative to `sast.root` (file or directory). Omit to scan the whole root. Absolute paths, `..` escapes, symlinks, control characters, paths over 1,024 bytes, and excluded directories are refused. |

The tool reads only beneath the configured root and returns paths relative to
that root, never absolute host paths. Errors are sanitized to replace the root
with `<scan_root>`. The response carries:

- `provenance: "configured_local_source_tree"`, `machine_observed: true`,
  `repository_accessed: true`, `code_executed: false`,
  `filesystem_written: false`, `network_request_made: false`,
  `scan_scope: "configured_root_only"`;
- `requested_path`, `summary`, `files`, `leads`, `rule_catalog`,
  `skipped_files`, `truncated`, `files_truncated` and `notes`.

Results are review leads: they never create a vulnerability finding, never
satisfy evidence gates and never count toward coverage.

## CLI

The same scanner is available locally without a server, datastore or config
file:

```bash
# Scan a file or directory
kestrel sast ./src

# JSON output for tooling
kestrel sast ./src -sast-json

# Scan one source file from stdin (the name selects the language)
cat app.py | kestrel sast - -sast-name app.py -sast-json

# Bound returned leads (1-500, default 200)
kestrel sast ./src -sast-max-findings 50
```

`-sast-path <path>` is accepted as an alternative to the positional path;
`-sast-stdin` is equivalent to a `-` path. Reading stdin requires
`-sast-name` (a plain file name such as `app.py` or `main.go`) and is capped at
1 MiB. Symlinked paths, the filesystem root and missing paths are usage errors
(exit 2). A scan never executes code, writes files or makes network requests.

JSON output has the same result fields plus `provenance`
(`local_filesystem_scan` or `stdin_single_file`), the same boolean flags and
`input` (`path` or `stdin`). Single-file filesystem scans report the base file
name as the path; directory scans report paths relative to the scanned
directory.

## Hosted demo boundary

The hosted demo is a bounded showcase and never enables source scanning:
`scan_source` is not registered even if a configuration file sets
`sast.enabled: true`, and the CLI command is self-hosted/local only.

## Honest limits

- **Heuristics, not full SAST.** There is no parser, AST, type system,
  interprocedural dataflow or semantic analysis. Encoded, split or
  framework-specific patterns can be missed, and safe code that resembles a
  risky pattern can match.
- **Taint-lite is same-file and assignment-based.** Function calls, return
  values, object fields, framework bindings and cross-file propagation are not
  modeled; a sanitizer-shaped call clears taint even if it does not actually
  sanitize the value in that context.
- **Leads are not findings.** Results never create vulnerability records, never
  satisfy severity evidence gates and never count in coverage or surface
  coverage. Record a finding only after scoped validation with captured
  evidence.
- **Secret matches are not confirmed credentials.** Kestrel does not validate a
  candidate secret or contact any provider, and secret-rule excerpts are never
  included. Rotate anything that looks real rather than assuming it is inert.
- **Bounded coverage.** Excluded directories, unsupported extensions, binary
  files, symlinks and files beyond the caps are not analyzed; a clean result
  means only that the closed rule catalog did not match within the scanned
  bounds, not that the code is secure.

## Verification

Tests cover the fixture corpus, every rule category, same-file taint
propagation/sanitization, excerpt and secret redaction, caps and skip reporting,
root confinement and symlink/excluded-directory refusal, in-memory JSON shape,
fuzz invariants, config defaults, tool registration/validation/RBAC/demo
refusal and CLI path/stdin/JSON/usage behavior:

```bash
go test ./internal/sast ./internal/config ./internal/app ./cmd/server
```

Configuration reference: see the `sast:` block in
[Configuration Reference](configuration.md#passive-source-scanning) and
`config.example.yaml`.
