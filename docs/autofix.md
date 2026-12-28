# Propose-only auto-fix

Propose-only auto-fix turns a caller-supplied unified diff into a reviewable
patch proposal without ever touching the operator's configured source tree.
It is a self-hosted, opt-in workflow: the diff is applied only to a disposable
copy, optional operator-allowlisted test commands may run in that copy, and the
result is stored as a **pending proposal** for a person to approve or reject.

It is not an autonomous fixer. It never edits the source root, never applies a
patch, never commits, pushes or merges, and a reviewer's approve/reject decision
only records a decision and an audit row. It is also not a guarantee that a
patch is correct or secure: verification reflects only the configured commands
that were actually run.

## Configuration

Off by default. With `enabled: false` (or omitted) `propose_fix` is not
registered and the proposal API refuses requests.

```yaml
autofix:
  enabled: true
  root: /srv/repos/app          # existing, non-symlink, non-root directory; relative paths resolve against the config file's directory
  test_commands:                # operator allowlist; empty means no test runs
    - go test ./...
    - go vet ./...
  command_timeout_seconds: 60   # default 60, hard cap 300
  max_files: 5                  # default 5, hard cap 20
  max_patch_bytes: 262144       # default 256 KiB, hard cap 1 MiB
```

| Key | Default | Bounds / notes |
| --- | --- | --- |
| `enabled` | `false` | Must be explicitly true to register the MCP tool or enable the API. |
| `root` | empty | Required when enabled. Rejected if missing, a file, a symlink, the filesystem root, or `"."` resolving to root. Relative paths resolve against the config file directory. |
| `test_commands` | `[]` | At most 10 single-line command lines, each at most 512 bytes, no NUL/CR/LF. Deduplicated and trimmed at load. |
| `command_timeout_seconds` | `60` | Effective range 1-300; values above the cap clamp, negative values are rejected at load. |
| `max_files` | `5` | Effective range 1-20; values above the cap clamp, negative values are rejected at load. |
| `max_patch_bytes` | `262144` | Effective range 1024-1048576 (positive values below 1024 are raised to 1024); negative values are rejected at load. |

`autofix.root` must be an existing directory that is not a symlink and not a
filesystem root. Source trees with more than 5,000 regular files, more than
64 MiB of copied content, or any single file over 4 MiB are refused rather than
partially copied.

## What a proposal does

1. **Parse the diff strictly.** Only unified diffs with `---`/`+++` headers,
   `@@ -old,count +new,count @@` hunks and ` ` / `-` / `+` hunk lines are
   accepted. Line counts must match the hunk headers and hunks must be ordered
   and non-overlapping.
2. **Confine every path.** Paths must be canonical relative slash paths beneath
   `autofix.root`: absolute paths, `~` paths, drive letters, backslashes, `..`
   traversal, empty/dot segments, control characters, paths over 512 bytes and
   non-UTF-8 paths are rejected. File deletion (`+++ /dev/null`), renames
   (`---` and `+++` differ), binary diffs, combined diffs and mode-only git
   metadata are rejected. Creating a new file through `--- /dev/null` is
   allowed only when the target does not already exist.
3. **Exclude sensitive and generated trees.** Copying skips symlinks (never
   followed) and excludes `.git`, `.hg`, `.svn`, `.idea`, `.vscode`,
   `node_modules`, `vendor`, `third_party`, `dist`, `build`, `target`,
   `coverage`, `bin`, `obj`, `.venv`, `venv`, `__pycache__`, `.next`, `.nuxt`,
   `.cache`, `.ssh`, `.aws`, `.gnupg`, `.kube`, `.azure` and `.docker`, plus
   credential-shaped file names (`.env`, `.env.*`, `id_rsa`, `id_dsa`,
   `id_ecdsa`, `id_ed25519`, `.npmrc`, `.netrc`, `.pypirc`,
   `.git-credentials`, `*.pem`, `*.key`, `*.p12`, `*.pfx`). A patch targeting an
   excluded or symlinked path is refused.
4. **Copy to a disposable directory.** When the tool sandbox is enabled the
   copy runs inside a fresh `toolsandbox` directory; otherwise it uses a private
   temporary directory. The copy is removed before the tool returns, including
   on error.
5. **Apply only in the copy.** Existing files must be regular, non-symlink,
   non-binary files within the size bound; context and removal lines must match
   the copy exactly. File hashes, actions and line counts are recorded from the
   patched copy. The configured source root is only read, never written.
6. **Optionally run allowlisted tests** in the disposable copy, then discard
   the copy and return the proposal metadata. Any failure or cleanup path leaves
   the configured source root untouched.

Limits per proposal: 20 files hard cap (default 5), 100 hunks per file, 2,000
changed lines, 2,000 hunk lines per hunk, 1 MiB diff hard cap (default 256 KiB),
4 MiB per file, 64 MiB copied tree, 5,000 copied files.

## Verification is bounded and honest

Configured `test_commands` are an operator allowlist, not a sandbox policy for
arbitrary commands. The caller may select a subset via the tool's `tests`
argument; any command not exactly in the configured allowlist is rejected.
When `test_commands` is empty, or the selection is empty because none are
configured, no test command runs and verification is reported as
`not_configured` with `ran: false`.

Each selected command runs through the system shell (`sh -c` on Unix,
`cmd.exe /C` on Windows) with:

- working directory set to the disposable patched copy;
- a scrubbed environment inherited only for `PATH`, `LANG`, `LC_ALL`, `TZ` and
  `TERM`, plus `HOME`, `TMPDIR`, `TMP` and `TEMP` pointed at a disposable scratch
  directory (ambient credentials and configuration variables are dropped);
- a fresh process group on Unix, killed as a group on timeout or context
  cancellation;
- the configured per-command timeout (default 60 s, hard cap 300 s);
- stdout and stderr drained into one capped buffer (16 KiB), reporting
  `output_truncated` when anything was dropped;
- output, command text and errors credential-redacted before returning or
  storing; disposable paths are replaced with placeholders.

`verification.status` is `passed` only when every command that actually ran
exited 0, `failed` when any ran command exited non-zero or timed out, and
`not_configured` when no command was configured. `ran` and `commands_run` report
what happened; `sandbox_level` reports the tool sandbox level in force (`none`,
`dir`, `read-only` or `full`). A passing result means only that the configured
commands passed in the disposable copy; it is never a claim that the patch is
complete, correct or secure.

## Redaction and persistence

Stored and returned diffs, titles, summaries, review comments, test commands and
captured test output are redacted for common credential shapes: private-key
blocks, URL userinfo, Bearer/Basic/Token authorization values, known cloud/GitHub/
JWT token shapes and secret-like `key=value` assignments. Control characters
(apart from newline/tab) are stripped. The configured absolute source root and
disposable temporary paths are replaced with placeholders in tool output and
errors; no absolute host root path is stored in a proposal.

Proposals are persisted in the `fix_proposals` SQLite table with:

- `id`, `title`, `summary`, redacted `diff`;
- `files_json` (`path`, `action` `modify`/`create`, old/new SHA-256, line counts);
- `verification_json` and `verification_status`;
- `status` (`pending` initially; then `approved` or `rejected` once decided);
- `created_by`, `created_by_user_id`, `reviewer`, `review_comment`,
  `created_at`, `reviewed_at`.

A decision is allowed only while the proposal is `pending`:

```sql
UPDATE fix_proposals SET status = ?, reviewer = ?, review_comment = ?, reviewed_at = ?
WHERE id = ? AND status = 'pending';
```

A second decision returns a conflict. Approving or rejecting never invokes a
patch tool, writes a source file, commits, pushes or merges.

## MCP tool

When `autofix.enabled: true` and hosted demo mode is off, the MCP server
registers one tool:

| Tool | Permission | Purpose |
| --- | --- | --- |
| `propose_fix` | `agent:execute` | Parse and apply a supplied unified diff only to a disposable copy, optionally run allowlisted tests there, and persist a pending proposal. |

Arguments:

| Argument | Type | Notes |
| --- | --- | --- |
| `diff` | string, required | Unified diff with relative paths. Bounded by the effective `max_patch_bytes`. |
| `title` | string, optional | Bounded to 200 bytes; control characters rejected. |
| `summary` | string, optional | Bounded to 4,000 bytes; control characters rejected. |
| `tests` | array of strings, optional | Subset of `autofix.test_commands` to run; omit/empty runs all configured commands; non-allowlisted entries are rejected. |

The sanitized JSON response includes `proposal_id`, `status: "pending"`,
`proposal_only: true`, `applied: false`, `auto_applied: false`,
`committed: false`, `pushed: false`, `merged: false`,
`source_tree_mutated: false`, `network_request_made_by_tool: false`,
`tests_executed_in_disposable_copy`, the redacted `diff` and `diff_truncated`,
`files`, `stats`, `verification`, `verification_status`, and explanatory notes.
If the database is unavailable or a save fails, the tool returns an error and
does not claim a proposal was saved.

The tool itself makes no network request. It reads the configured tree and runs
local allowlisted commands; those commands are not network-isolated by the
process sandbox unless the host provides separate confinement, so configure only
commands you trust accordingly.

## Review API and RBAC

When enabled, authenticated self-hosted deployments expose:

| Method & path | Permission | Behavior |
| --- | --- | --- |
| `GET /api/fix-proposals?status=&page=&page_size=` | `fix_proposal:read` | List proposals newest first (`page_size` 1-100, default 20); invalid status is a 400. |
| `GET /api/fix-proposals/:id` | `fix_proposal:read` | Read one proposal. |
| `POST /api/fix-proposals/:id/approve` | `fix_proposal:write` | Record an approval decision for a pending proposal; optional JSON `{"comment": "..."}`. |
| `POST /api/fix-proposals/:id/reject` | `fix_proposal:write` | Record a rejection decision for a pending proposal; optional JSON `{"comment": "..."}`. |

The authenticated session username is recorded as the reviewer. Non-`all`
sessions are scoped to their own proposals: list/get/approve/reject operate only
on proposals whose `created_by_user_id` matches the session user; foreign or
legacy unowned proposal IDs return `404` (same as unknown ids), and requests
without a session fail closed. An `all`-scoped session may review any proposal.
A decision returns `{"proposal": ..., "proposal_only": true, "applied": false,
"source_tree_mutated": false}`; a second decision returns `409`; an unknown id
returns `404`. Each decision writes an audit row with category `fix_proposal`,
action `approve` or `reject`, resource type `fix_proposal`, and detail fields
`status`, `verification_status`, `applied: false`, `source_tree_mutated: false`.
The API refuses with `403` when autofix is not enabled or when hosted demo mode
is active, and returns `503` if the store is unavailable.

Both permissions are in the permission catalog. System-role seeding grants
`fix_proposal:read` to admin, operator, auditor and viewer via the `*:read`
rule, and `fix_proposal:write` to admin and operator.

## Hosted demo boundary

The hosted demo is a bounded showcase and never exposes auto-fix: the
`propose_fix` tool is not registered in demo mode even if a configuration file
sets `autofix.enabled: true`, `/fix-proposals` is a denied path in the demo
read-only policy, and the handler itself refuses with `403` when demo mode is
active. Arbitrary local source-tree access and command execution are
self-hosted operator capabilities, not demo features.

## Honest limits

- **Propose-only, human-decided.** No patch is applied, committed, pushed or
  merged automatically. An approval is a review record, not execution.
- **No semantic patch safety.** The parser checks unified-diff structure and
  exact context against the disposable copy; it does not prove the resulting
  code compiles, is secure, preserves behavior or is free of conflicts.
- **Tests are only what you configure.** Verification is limited to the
  allowlisted commands run in the disposable copy. No tests configured means
  `not_configured`, never a pass. Timeouts, missing tools and environment
  assumptions can make a command fail independently of the patch.
- **Not a sandbox for arbitrary commands.** Test commands are operator-authored
  shell lines. Environment scrubbing, timeout/output bounds, process-group kill
  and the disposable copy reduce accidental impact, but only configure commands
  you would run yourself. When `toolsandbox` is off, the copy is a private
  temporary directory; when on, the reported `sandbox_level` describes the
  confinement actually applied.
- **Bounded copy.** The entire eligible tree is copied up to the file/byte caps.
  Excluded directories and symlinks are not copied, which may make commands that
  rely on VCS metadata, vendored dependencies or generated build output fail.
- **Redaction is pattern-based.** Common credential shapes are masked, but
  arbitrary secret formats in a diff, title, comment or test output could slip
  through. Review stored proposals and audit logs as you would any other
  sensitive review artifact.
- **No persistence of rejected proposal diffs at decision time.** The record
  remains in the store with its redacted diff and status for audit and review;
  it is not automatically deleted or applied.

## Verification

Tests cover strict diff parsing, malformed/traversal/excluded/deletion/rename/
binary/combined diffs, new-file creation, hunk/newline semantics, context
mismatch, root immutability, bounded copy, symlink refusal, allowlisted test
execution, scrubbed environment, timeout/process-group kill, bounded and
redacted output, fuzz invariants, config defaults/bounds/validation, SQLite
proposal CRUD/pending-only decisions, API pagination/filter/conflict/audit/demo
refusal, RBAC mapping, MCP tool registration/validation/authorization and
end-to-end proposal persistence:

```bash
go test ./internal/autofix ./internal/config ./internal/database ./internal/handler ./internal/app
```

Configuration reference: see the `autofix:` block in
[Configuration Reference](configuration.md#propose-only-auto-fix) and
`config.example.yaml`.
