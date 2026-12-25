# Passive WordPress surface inventory

Passive WordPress surface inventory turns caller-supplied captures into
deterministic, bounded hints about WordPress version strings, plugin and theme
references, and REST route namespaces — without sending a network request.

It is opt-in and off by default. With `wordpress_surface.enabled: false` the
`analyze_wordpress_capture` tool is not registered. The analyzer is local only:
it never opens a socket, fetches a readme or asset path, executes supplied
content, queries a bundled or external vulnerability database, creates a
finding or counts in coverage. An optional caller-supplied offline advisory
catalog can be correlated with observed versions as a triage hint; there is no
automatic CVE lookup, CVSS calculation or exploit logic.

```yaml
wordpress_surface:
  enabled: true
```

## Inputs and bounds

The tool accepts any combination of the following; at least one non-empty
capture is required, unknown capture/advisory object fields are refused, and
oversized inputs are rejected instead of silently truncated by the tool:

| Argument | Meaning | Tool bounds |
|---|---|---|
| `url` | Optional request URL or path; only the path is inspected for `/wp-content/` plugin/theme references | 2048 bytes; query, fragment and credentials are ignored and never returned |
| `html` | Page HTML capture | 1 MiB |
| `rest_responses` | REST route-index JSON responses (for example a captured `/wp-json/` response) | up to 8 captures, 512 KiB each; non-JSON is counted as unparsed |
| `readmes` | Objects with `slug` and `content` for plugin `readme.txt` captures | up to 16 entries, 256 KiB each |
| `stylesheets` | Objects with `slug` and `content` for theme `style.css` captures | up to 16 entries, 128 KiB each |
| `advisories` | Optional caller-supplied offline advisory rules (`id`, `component`, `kind`, optional `introduced`, `fixed`, `affected_versions`, `severity`, `cwe` and `references`) | up to 256 rules, 32 exact versions and 8 absolute http(s) references per rule; dotted numeric versions only; at least `fixed` or `affected_versions` required |

Slugs are validated against a closed rule: 1–64 letters (normalized to lowercase), digits, dots, underscores or
hyphens, starting with a letter or digit and never containing `..`. A malformed slug in a tool argument is rejected; a malformed
capture inside the Go API is counted in `skipped_captures`.

## What it reports

- **Signals** — closed marker kinds observed in the captures: generator meta,
  `/wp-content/` and `/wp-includes/` references, REST route references, plugin
  readme structure, theme stylesheet structure and REST namespace indexes.
- **Version candidates** — WordPress generator versions from HTML meta tags and
  component versions from readme `Stable tag` / stylesheet `Version` headers,
  each with a bounded source and confidence.
- **Plugins and themes** — deduplicated normalized slugs with status
  (`file_capture_observed`, `page_reference` or `rest_candidate`), confidence
  (`high`, `medium`, `low`), optional sanitized display name, optional version
  and version source, an `ambiguous` flag and up to six bounded evidence
  entries (source, capture index, optional detail).
- **REST namespaces** — normalized namespaces collected from the `namespaces`
  array and route prefixes in REST route-index captures. Core prefixes (`wp`,
  `oembed`, `wp-site-health`, block-editor/library and similar core namespaces)
  are filtered out. Non-core namespaces become deliberately ambiguous,
  low-confidence `rest_candidate` plugin references using the literal
  namespace prefix; no namespace is mapped to a guessed plugin slug.
- **Advisory matches** — when a caller-supplied offline advisory catalog is
  present, each rule is evaluated only against a component/core version that
  was passively observed in the captures. `potentially_affected` means the
  observed dotted numeric version is in the declared range (`>= introduced`
  when set, and `< fixed`) or equals an `affected_versions` entry;
  `not_evaluated` means the component was observed but had no usable numeric
  version (`version_missing` or `version_not_numeric`). Matches include the
  observed version and source, component status, matched range, fixed
  low confidence, and any caller-declared severity, CWE and references.
  Components absent from the captures produce no result; rules outside the
  observed range produce no result. Catalog severity, CWE and references are
  echoed as supplied (references are reduced to scheme, host and path only:
  userinfo, query and fragment are stripped), never verified or scored.
- **Counts and truncation** — scanned byte/capture counts, unparsed REST
  responses, skipped captures/advisories, advisory checks/not-evaluated counts
  and a `truncated` flag. Output is capped at 100 components per kind, 20
  version candidates, 50 REST namespaces, 32 signals, six evidence entries per
  component and 100 advisory matches.

Readme bodies and stylesheet contents are never echoed: only metadata headers
and a sanitized display name/version are returned. Page HTML is not echoed;
only path slugs, generator metadata and marker flags are extracted.

## Honest limits

- **Passive and spoofable.** Generator meta tags, asset paths, readme files and
  REST namespaces can be stale, bundled, inherited from a parent/bundled
  component, left over from another site or deliberately spoofed. A slug
  reference does not prove a plugin or theme is installed or active, and a
  version string does not prove the running version.
- **REST namespaces are shared candidates.** Multiple plugins can register the
  same namespace; the analyzer keeps the literal namespace prefix and marks it
  ambiguous rather than guessing a product. Custom namespaces without a version
  segment may be truncated to two segments.
- **Readme/stylesheet association is caller-supplied.** A capture is associated
  with the slug the caller supplies; the analyzer does not verify that the file
  actually belongs to that slug. A readme or stylesheet capture establishes that
  the supplied file had recognizable metadata, not that it was served by the
  target.
- **Offline advisory correlation is caller-supplied.** The analyzer bundles
  and downloads no vulnerability database and performs no CVE/version lookup.
  Matching only applies rules the operator supplies in that call; rule
  accuracy, severity, CWE and reference URLs are not independently verified.
  Version comparison is dotted numeric (missing segments compare as zero;
  prerelease/build suffixes are `not_evaluated`) and range semantics support
  only `< fixed` with optional `>= introduced` or exact `affected_versions` —
  not full SemVer or ecosystem-specific constraints. A `potentially_affected`
  match is a low-confidence triage hint, not proof of vulnerability, and never
  creates a finding or coverage.
- **No active probing or exploit validation.** The analyzer never requests
  plugin/theme files, enumerates extra REST routes, guesses versions, tests
  exploitability or opens a socket; captures and advisory catalogs must come
  from authorized caller activity. Active verification belongs to separate,
  in-scope agent tools and the verification oracle.
- **Approximate extraction.** HTML asset paths are found with bounded regular
  expressions rather than a full HTML parser; conditional comments, JavaScript
  string concatenation, encoded paths and unusual markup may be missed. REST
  parsing inspects rectangular JSON fields only and counts malformed or
  unrecognized captures as unparsed.

## Tool output and authorization

`analyze_wordpress_capture` requires `agent:execute`, is local-only (exempt
from network command-scope checks), and returns provenance flags
`machine_observed: false`, `network_request_made: false`, `content_executed:
false`, `vulnerability_db_used: false`, `advisory_catalog_used` and
`advisory_catalog_entries`, together with explanatory notes. Results are
passive triage hints and never findings, proof of vulnerability or coverage.

## Verification

Tests cover HTML generator/plugin/theme extraction and duplicate collapsing,
URL path parsing that ignores query/fragment/credentials, REST namespace and
route extraction with core filtering and shared-namespace ambiguity, readme
and stylesheet metadata with parent-template references, combined-evidence
promotion and determinism, size/capture/component caps and malformed input
counts, malformed/traversal slug rejection and label sanitization, empty-result
shape, offline advisory normalization/validation, core/plugin/theme version
correlation with exact and range rules, missing/non-numeric versions, malformed
catalog entries and caps, deterministic ordering, advisory reference
sanitization, disabled-by-default config and tool registration, required
`agent:execute` authorization, invalid argument refusal, provenance flags and
output secrecy.
