# Engagement task templates

Kestrel ships a small, embedded catalog of **engagement task templates**: inert
starting points for repeatable authorized work, grouped by a closed category
vocabulary and linked to one another by typed relations. A template carries an
instruction, names existing tool recipes, bundled wordlists, an optional
shipped playbook and scan mode, and may declare relations to other templates.

A template is guidance data — never an executable artifact. It never widens
scope, installs a tool, starts a run or changes a guard. Scope, egress,
approval, budget and RBAC rules apply to every action an operator or agent
takes after reading one.

## Categories

The category vocabulary is closed:

| Category | Scope |
|---|---|
| `recon` | Map the authorized surface and record facts without exploitation. |
| `web` | Review a web surface for common weaknesses and capture evidence candidates. |
| `api` | Inventory declared and observed API endpoints and review their input and boundary handling. |
| `identity` | Review authentication, cookie/token handling and access-control boundaries. |
| `network` | Map reachable network services and review exposed ports and protocols. |
| `cloud` | Review cloud, Kubernetes and container configuration for exposure and hardening gaps. |
| `code` | Review source, dependencies and infrastructure configuration without executing it. |
| `triage` | Consolidate findings, check evidence and verification state, and produce a digest. |
| `retest` | Re-test a previously reported finding and record what changed. |

## What ships

Nine templates are compiled into the binary:

| Template id | Category | What it starts | Recommended recipes / playbook |
|---|---|---|---|
| `recon-surface` | `recon` | In-scope host and endpoint mapping, facts recorded, no exploitation | `subfinder`, `amass`, `tlsx`, `nmap`; `subdomains-common`; playbook `quick-recon`; scan mode `quick` |
| `web-app-baseline` | `web` | Web application review and evidence capture | `gobuster`, `ffuf`, `nuclei`, `nikto`, `http-framework-test`; `paths-common`, `params-common`; playbook `web-assessment`; scan mode `standard` |
| `api-surface-review` | `api` | Declared and observed API surface review | `api-schema-analyzer`, `graphql-scanner`, `arjun`, `ffuf`, `http-framework-test`, `jwt-analyzer`; `api-paths-common`, `params-common`; scan mode `standard` |
| `identity-boundary-review` | `identity` | Login, session and role-boundary review | `http-framework-test`, `jwt-analyzer`, `ffuf`; `api-paths-common`; scan mode `standard` |
| `network-exposure-review` | `network` | Reachable network service and exposure review | `nmap`, `tlsx`, `enum4linux-ng`; `subdomains-common`; scan mode `standard` |
| `cloud-posture-review` | `cloud` | Read-only cloud, Kubernetes and container configuration review | `prowler`, `scout-suite`, `kube-bench`, `trivy`, `checkov`, `terrascan`; scan mode `standard` |
| `source-code-review` | `code` | Source tree or diff review without execution | `semgrep`, `checkov`, `trivy`; scan mode `standard` |
| `findings-triage` | `triage` | Findings digest with evidence/verification state and coverage gaps | playbook `findings-digest`; scan mode `quick` |
| `regression-retest` | `retest` | Re-test of a previously reported finding | `http-framework-test`, `nuclei`; `paths-common`; playbook `regression-retest`; scan mode `quick` |

Recommended names refer to existing registries: the shipped `tools/*.yaml`
recipes, the bundled wordlists (`internal/wordlist`), the shipped playbooks
(`internal/playbook`) and the scan-depth tiers (`internal/scanmode`). Tests pin
every reference against those registries so a rename cannot leave a dangling
recommendation. Recommending a recipe never installs it — Kestrel still does
not bundle a scanner suite.

## Relations

Relations use a closed kind vocabulary and are validated as a set:

- `prerequisite` — the target template should run before this one.
- `follow_up` — the target template is a suggested next step.
- `related` — a non-ordering cross-reference.

A template may not relate to itself, a relation target must exist in the loaded
catalog, duplicate relation entries are rejected, and `prerequisite`/`follow_up`
edges may not form a cycle. `related` edges do not impose ordering.

## Operator templates

Operators can add their own templates as regular `*.json` files named
`<id>.json` in a directory. Loading is strict and fails closed: the whole
directory must consist only of valid, non-symlink `*.json` files (no
subdirectories, dotfiles, stray files or oversize files), each template must
validate against the schema, and an operator template may relate to a shipped
template but may not reuse a built-in id, orphan a relation or introduce a
cycle.

Templates are bounded: at most 64 in the catalog (built-ins included), 64 KiB
per JSON template file, 120-char title, 400-char summary, 4000-char
instruction, 12 tags, 16 recommended entries and 16 relations per template,
with single-line and multiline controls applied to text fields.

```yaml
task_templates:
  enabled: false               # default; true registers the read-only MCP tools
  # dir: data/task_templates  # optional operator directory; relative to this config file
```

With `task_templates.enabled: false` the server reads no operator directory and
registers no task-template MCP tools, so the default MCP tool count is
unchanged. When `enabled: true` the server loads the shipped catalog plus `dir`
at start-up; an unreadable or invalid directory fails start-up closed instead
of silently serving a partial catalog. The directory setting is resolved
against the config file directory.

## Archives

Templates can be exported, inspected and imported as deterministic ZIP
archives containing inert JSON only:

- `manifest.json` — format identifier `kestrelai.task-template-archive`,
  format version `1.0`, archive id, creation time and one item per template
  with its path, template id and content hash;
- `checksums.sha256` — canonical sorted checksums;
- `templates/<id>.json` — one canonical template per file, sorted by id.

Exporting the same template set produces byte-identical archives. Inspection
verifies every bound before returning anything: 2 MiB compressed size, 4 MiB
total extracted size, at most 130 entries, 64 KiB per template, 256 KiB
manifest, 64 KiB checksums; it refuses path traversal or absolute paths,
duplicate entries, unexpected files, symlink entries, unsupported compression,
checksum mismatches, invalid templates, built-in id collisions, relation
cycles and catalog conflicts. Nothing is written by `inspect`.

`import` writes the validated templates atomically into an explicit target
directory. Existing files with identical bytes are reported as unchanged;
different bytes are refused as a conflict unless `-task-template-overwrite` is
given. All files are staged and renamed only after the whole archive
validates, so a rejected archive cannot leave partial imports behind. Stable
error codes (`TTPL_ARCHIVE_REQUIRED`, `TTPL_ARCHIVE_TOO_LARGE`,
`TTPL_ARCHIVE_INVALID`, `TTPL_ARCHIVE_UNSUPPORTED`, `TTPL_ARCHIVE_CHECKSUM`,
`TTPL_ARCHIVE_INVALID_TEMPLATE`, `TTPL_ARCHIVE_CONFLICT`,
`TTPL_ARCHIVE_BUILTIN_COLLISION`, `TTPL_ARCHIVE_INVALID_CATALOG`,
`TTPL_ARCHIVE_IO`) let scripts branch without parsing prose.

## CLI

The CLI works offline against the embedded catalog and any explicit operator
directory, with no server, datastore or config file:

```sh
kestrel task-template list
kestrel task-template list web
kestrel task-template show web-app-baseline
kestrel task-template categories
kestrel task-template list -task-template-dir ./my-templates -task-template-json
kestrel task-template export -task-template-out ./templates.zip
kestrel task-template export web-app-baseline findings-triage -task-template-out ./subset.zip
kestrel task-template inspect ./templates.zip
kestrel task-template import ./templates.zip -task-template-dir ./my-templates
kestrel task-template import ./templates.zip -task-template-dir ./my-templates -task-template-overwrite
```

`export` with no ids exports the whole catalog; with ids it requires the
selected set to be self-contained (all relation targets included) and valid.
`list`/`show`/`categories`/`export` accept `-task-template-dir` to combine the
shipped catalog with an explicit operator directory; `import` requires
`-task-template-dir` as the target. Every action supports
`-task-template-json`; usage errors exit `2`, not-found ids exit `3`, and
export/import/archive failures exit `1`.

## For agents

When `task_templates.enabled` is true, two read-only MCP tools are registered:

| Tool | What it does |
|---|---|
| `list_task_templates` | Lists templates, optionally filtered by a category id, with id, title, category, summary, tags, origin and relations, plus the closed category vocabulary with per-category counts. |
| `get_task_template` | Returns one full template by id with resolved relation targets (title/category/origin), recommended recipes, wordlists, playbook and scan mode. |

Both require `workflow:read`, matching the read-only playbook tools. They
return errors for an unknown category, unknown id or missing id rather than an
empty result. The catalog is loaded once at start-up; changing `enabled` or
`dir` requires a restart to take effect entirely.

## Limits and boundaries

- **Guidance, not execution or proof.** Templates do not run tools, create
  findings, assert coverage or change scope. They are operator-facing starting
  points and agent context, not a scan result.
- **No bundled scanner suite.** Recommended names point at existing Kestrel
  recipes you install and run yourself. Kestrel does not vendor third-party
  scanners or their templates.
- **No external vulnerability database.** Templates carry no CVE/NVD lookup,
  no automatic advisory matching, no CVSS or exploit logic and no external
  network fetch.
- **Out of scope.** WiFi phishing/rogue-AP/jamming, debugger/exploit
  development, Metasploit RPC bridges, C2/ATT&CK expansion and active
  plugin/theme probing are deliberately not template categories.
- **Archives are data, not plugins.** The archive format cannot carry
  executable content; any script, binary or unexpected path is rejected at
  inspection.
- **Operator directory is trusted local state, validated strictly.** The
  directory is read only when explicitly configured and enabled; it is not a
  remote sync target or marketplace.
