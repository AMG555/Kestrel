# Operation-level API inventory, review and test planning

API-focused assessments need a declared denominator: which operations does the
specification say exist, and which of them did the run actually cover? Kestrel
can ingest an OpenAPI 3.x, Swagger 2.0 or Postman Collection v2.1 document from
the project's session workspace into a persisted per-project operation
inventory, report declared
versus covered operations from the agent-reported test coverage ledger, flag
declaration-level attention points for review and derive a deterministic
operation-level test plan tied to that ledger.

It is opt-in and off by default. With `api_testing.enabled: false` none of the
tools below are registered, no workspace file is read and no table is written.
When enabled, ingestion, review and test planning are **local only**: ingestion
reads one bounded, confined workspace file, and the review and planning tools
read only the persisted inventory metadata. None of them makes a network
request or executes a test.

```yaml
api_testing:
  enabled: true
  max_spec_bytes: 1048576   # optional; default 1 MiB, hard cap 4 MiB
  max_operations: 500       # optional; default 500, hard cap 1000
```

## Tools

| Tool | Permission | Purpose |
| --- | --- | --- |
| `ingest_api_spec` | `project:write` | Parse one OpenAPI 3.x, Swagger 2.0 or Postman Collection v2.1 file from the project workspace into a persisted inventory. |
| `list_api_operations` | `project:read` | List declared operations with filters and their agent-reported coverage state. |
| `record_api_operation_test` | `project:write` | Record an agent-reported coverage claim for a declared operation into the project coverage ledger. |
| `get_api_coverage` | `project:read` | Summarize declared, tested, untested, blocked, skipped and not-applicable operation counts. |
| `review_api_spec` | `project:read` | Review ingested inventories for deterministic declaration-level attention points. |
| `plan_api_tests` | `project:read` | Derive a deterministic operation-level test plan from declarations and reconcile it with the coverage ledger. |

Every call requires the current conversation to be bound to a project.

## Ingesting a specification

Stage the file into the workspace first (`kestrel stage openapi.yaml -project
<id>` or `stage_workspace_file`), then call:

```json
// ingest_api_spec
{"path": "openapi.yaml"}
```

The read uses the same confinement rules as workspace staging:

- the path must be relative, with no `..` escape and no symlink component;
- credential paths matched by the security path guard are refused;
- the file must be a regular file and no larger than `api_testing.max_spec_bytes`
  (default 1 MiB, hard cap 4 MiB);
- the file must parse as OpenAPI 3.x (`openapi: 3...`) or Swagger 2.0
  (`swagger: "2.0"`) in YAML or JSON, or as a Postman Collection v2.1 JSON
  document (`info.schema` ending in `/collection/v2.1.0/collection.json`).
  Unsupported Postman collection schema versions are refused explicitly rather
  than treated as OpenAPI.

The parser records only declared metadata and the source SHA-256; **raw
specification bytes are not stored**. For each declared path/method operation
it keeps:

- HTTP method and declared path (including template braces such as
  `/pets/{id}`), in deterministic path then fixed method order
  (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, `OPTIONS`, `TRACE`);
- `operationId`, short `summary`, `tags`, `deprecated`;
- merged path-level and operation-level parameters (operation declarations
  override path declarations with the same name and location), including
  local `$ref` resolution for `components.parameters` (OpenAPI 3.x) and
  `parameters` (Swagger 2.0);
- declared request content types (`requestBody.content` for OpenAPI 3.x,
  `consumes` for a Swagger body/formData operation, with local request-body
  `$ref` resolution);
- effective declared security scheme names and whether authentication is
  declared as required (an explicit empty `security: []`, or an alternative
  empty requirement object `{}`, means anonymous access is allowed and is not
  marked auth-required).

The document's format (`openapi3`, `swagger2` or `postman21`), title, version,
declared base URLs and unresolved base URLs are also persisted. An inventory
keeps one active document per `(project, source)`; re-ingesting the same
workspace path replaces its metadata and operations in place while preserving
the inventory id.

For a Postman Collection v2.1 document, parsing is metadata-only:

- request items are walked recursively through collection folders up to a
  bounded depth; folder names become operation tags and the item name (or
  request description when the name is empty) becomes the short summary;
- request methods use the same fixed ordering and unsupported methods are
  omitted with `truncated: true`;
- URL path templates (`:id` or `{{id}}`) normalize to `{id}`, so exact
  `METHOD /path` matching, review and test planning behave the same as for
  OpenAPI inventories; path parameters are recorded as required;
- query and body field names are recorded as parameters, with `disabled`
  entries skipped and body mode mapped to the conventional request content
  type (or an explicit `Content-Type` header when present);
- collection, folder and request auth type names inherit down the folder tree
  (`noauth` clears inherited auth, an `Authorization` header declares auth
  required when no auth type is named), and only type names are persisted;
- base URLs resolve from structured URL fields or raw `http(s)://`/`{{var}}`
  URLs using enabled collection variables, report unresolved variables in
  `unresolved`, and strip userinfo, query and fragment;
- request bodies, header values, query values, variable values, scripts and
  auth secrets are never persisted, stored or echoed.

Postman-specific bounds also limit folder depth, visited items and collection
variables; hitting a bound sets `truncated: true`.

### Bounds and unresolved references

Parsing is bounded: `max_operations` caps retained operations (hitting it sets
`truncated: true` on the inventory), and tags, parameters, content types,
security schemes, path length and operation text are individually clipped.
Local references that cannot be resolved (missing component, external `$ref`,
unsupported path-item `$ref` or a reference chain over four hops) are counted in
`unresolved_refs` and omitted rather than guessed; a path item whose top-level
`$ref` cannot be resolved is skipped. A truncated inventory is still usable, but
its `operation_count` is a lower bound on the declaration, not the whole
document.

## Declared versus covered operations

Coverage is derived from the same project-scoped
[agent-reported test coverage ledger](surface-coverage.md#agent-reported-depth-ledger-opt-in)
used by `record_test_coverage` / `list_test_coverage`, matched by **exact
canonical key**:

```text
METHOD /declared/path
```

Matching normalizes only method case and surrounding whitespace. A concrete
instance path such as `GET /pets/42` never matches the declared templated
operation `GET /pets/{id}`, and a path suffix or parameter hint does not match
either. This is deliberately strict so a test of one route cannot inflate
coverage for another.

For each declared operation, ledger entries (one per surface × risk area) are
reduced to one closed coverage state:

| State | Meaning |
| --- | --- |
| `tested` | At least one ledger entry for the operation has outcome `tested_clean` or `finding_recorded` (a claim, not proof). |
| `blocked` | No tested outcome; at least one entry is `blocked`. |
| `skipped` | No tested/blocked outcome; at least one entry is `skipped`. |
| `not_applicable` | Only `not_applicable` entries exist. |
| `untested` | No ledger entry matches the operation key. |

Only `tested` counts in `tested_operations`. Blocked, skipped, not-applicable
and unfound operations are reported separately and are never counted as tested.
An untested declaration is never inferred to be covered because an endpoint in
the inventory was discovered or exists in a target.

### Recording operation coverage

`record_api_operation_test` verifies that the method and path name a declared
operation in the selected project inventory (optionally narrowed by
`inventory_id`), then writes one entry to the coverage ledger with surface
`METHOD /path`, `provenance: agent_reported` and a closed risk area and outcome:

```json
// record_api_operation_test
{
  "method": "GET",
  "path": "/pets/{id}",
  "risk_area": "authorization",
  "outcome": "finding_recorded",
  "vulnerability_id": "<recorded finding id in this project>",
  "note": "viewer identity could read another owner's record"
}
```

Outcomes are `tested_clean`, `finding_recorded`, `blocked`, `skipped` and
`not_applicable`. `finding_recorded` requires a `vulnerability_id` that exists
and belongs to the same project; a missing or cross-project finding is refused.
Re-recording the same operation and risk area updates the existing entry.
Entries are reconciled in canonical reports against machine-observed executions
and findings, like every other ledger entry.

The tool only adds a claim about a declared operation; it does not send traffic,
prove the endpoint exists, or replace exploitation and evidence requirements.
Use the normal testing tools and evidence/proof gates to confirm a finding.

## Reviewing a specification

`review_api_spec` inspects the project's persisted inventories and returns
deterministic **declaration-level observations** about what the document says.
It is a specification review aid, not a scanner: observations describe the
document, not the running target, and none is a vulnerability finding. Review
priorities (`high`, `medium`, `low`, `info`) are attention levels for
specification review, not vulnerability severities.

```json
// review_api_spec
{"priority": "high", "limit": 50}
```

Optional filters: `inventory_id`, exact `priority`, exact `rule`, and `limit`
(default 100, max 500). The response carries `provenance: "declaration_review"`,
`machine_observed: false`, summary counts (`by_priority`, `by_rule`),
`truncated` and `observations` ordered by priority, inventory, operation, rule
and parameter.

| Rule | Priority | What the declaration says |
| --- | --- | --- |
| `insecure_base_url` | `medium` | A declared base URL uses plaintext `http`. |
| `unresolved_base_url` | `low` | One or more declared base URLs could not be resolved to an absolute address. |
| `missing_base_url` | `low` | No base URL and no unresolved base URL are declared. |
| `truncated_inventory` | `info` | Parsing hit a configured bound, so operations or metadata are partial. |
| `unresolved_references` | `info` | The document contains local `$ref` values that could not be resolved and were omitted. |
| `auth_not_required` | `medium` on reads, `high` on `POST`/`PUT`/`PATCH`/`DELETE` | The operation declares no required authentication (including an explicit anonymous `security: []`). |
| `deprecated_operation` | `info` | The operation is marked deprecated. |
| `missing_request_body` | `low` | A `POST`/`PUT`/`PATCH` operation declares no request content type or body/form-data parameter. |
| `path_parameter_undeclared` | `medium` | A `{template}` parameter in the path has no declared path parameter. |
| `path_parameter_optional` | `low` | A declared path parameter is marked optional. |
| `path_parameter_unused` | `low` | A declared path parameter does not appear in the path template. |
| `credential_query_parameter` | `medium` | A query parameter name looks credential-like (token, secret, password, API key, session id, and similar). |
| `unrestricted_content_type` | `low` | A declared request content type is `*/*` or a type wildcard. |
| `xml_request_content` | `low` | The operation declares XML request content, so XML parser hardening and entity-expansion checks deserve a look. |

An empty result still returns the review envelope and a note to ingest a
specification first. A clean review means the specification declares no rule
matches; it does not mean the target is secure.

## Planning tests from declarations

`plan_api_tests` turns persisted operation declarations into deterministic test
hypotheses that use the same closed risk-area vocabulary as the
[agent-reported coverage ledger](surface-coverage.md#agent-reported-depth-ledger-opt-in).
It performs no network request and executes nothing. Each planned item carries a
stable `test_id`, `inventory_id`, `source`, canonical `operation`
(`METHOD /path`), `method`, `path`, `risk_area`, `priority`, `objective`,
`trigger`, `checks`, `evidence_to_capture` and the current `coverage_state`
(plus `vulnerability_id` when a finding is linked).

The plan is derived **only** from declared metadata:

| Risk area | Emitted when the declaration shows… |
| --- | --- |
| `authentication` | Authentication is declared required (verify refusal of missing, malformed and lower-role credentials), or a state-changing method declares no required authentication (reconcile that discrepancy). |
| `authorization` | A path or identifier-like query parameter (object-level checks), a state-changing method, or declared authentication (function-level checks). State-changing or identifier-bearing operations are `high`. |
| `injection` | Any declared parameter, request body or form parameter. `high` on state-changing methods, otherwise `medium`. |
| `server_side_request_forgery` | A URL, host, callback, redirect, webhook, proxy or similar parameter name. Always `high`. |
| `file_handling` | A file/path-like parameter, multipart/form-data body, octet-stream body or `file`/`formData` parameter. Always `high`. |
| `xml_external_entity` | XML request content. Always `high`. |
| `deserialization` | YAML, Java-serialized or PHP-serialized request content. Always `high`. |
| `business_logic` | A `POST`/`PUT`/`PATCH`/`DELETE` operation. `medium`. |
| `information_disclosure` | No required authentication is declared. `medium`. |

Options: `inventory_id`, exact `method`, case-insensitive `path` substring,
exact `tag`, `risk_area` (canonical name or the same aliases as
`record_test_coverage`, e.g. `sqli`, `xss`, `ssrf`, `xxe`, `authz`), exact
`priority` (`high`, `medium`, `low`), `include_closed`, and `limit` (default
100, max 500). The response marks `provenance: "declaration_derived_plan"` and
`machine_observed: false`.

### Reconciling plan items with coverage

Each item is matched to the coverage ledger by exact canonical
`METHOD /path` **and** its `risk_area`:

- `untested` and `blocked` items stay open and are included by default;
- `tested_clean`, `finding_recorded`, `skipped` and `not_applicable` items are
  closed and omitted unless `include_closed: true`;
- a `finding_recorded` item carries the linked `vulnerability_id`.

Because coverage entries are agent-reported claims, a closed plan item is a
claim that the risk area was addressed, not machine proof. Recording an outcome
with `record_api_operation_test` records a claim; confirmed findings still need
the normal evidence, verification and calibration gates. Plan items are
hypotheses to consider: a declaration does not prove the endpoint exists, and a
planned test does not prove it is vulnerable.

## Honest semantics

- **Declarations are metadata, not testing.** An operation in the inventory is
  what the specification says. It is not proof that the endpoint exists, is
  reachable, enforces the declared authentication, or was exercised. Review
  observations and planned tests are derived from those declarations only.
- **Coverage is agent-reported, not machine-observed.** Every coverage state
  from this inventory is derived from `agent_reported` ledger claims.
  `get_api_coverage` marks `machine_observed: false` and the reports reconcile
  the claims against machine-observed state. It does not modify or replace the
  host-level machine-observed Surface Coverage ledger.
- **Missing declaration is not missing surface.** Endpoints absent from the
  specification are outside this denominator; use [surface discovery](discovery.md)
  and normal testing for the rest.
- **Unresolved and truncated document elements are disclosed.** Check
  `unresolved_refs` and `truncated` before treating `operation_count` as the
  complete declared API surface.

## Example

```json
// get_api_coverage
{
  "project_id": "proj-…",
  "provenance": "agent_reported",
  "machine_observed": false,
  "inventory_count": 1,
  "summary": {
    "declared_operations": 5,
    "tested_operations": 3,
    "untested_operations": 1,
    "blocked_operations": 1,
    "skipped_operations": 0,
    "not_applicable_operations": 0,
    "operations_with_findings": 1
  },
  "inventories": [
    {
      "inventory_id": "…",
      "source": "specs/openapi.yaml",
      "source_kind": "workspace_file",
      "spec_sha256": "…",
      "operation_count": 5,
      "truncated": false,
      "coverage": {"declared_operations": 5, "tested_operations": 3, "untested_operations": 1, "blocked_operations": 1, "operations_with_findings": 1},
      "untested_operations": [
        {"method": "POST", "path": "/pets", "operation_id": "createPet", "coverage_state": "untested"}
      ]
    }
  ],
  "notes": ["Coverage is derived from the agent-reported test coverage ledger matched by exact canonical `METHOD /path`; it is a claim, not machine-observed proof that an operation exists or was exercised."]
}
```

## Configuration and verification

See [Configuration Reference](configuration.md#operation-level-api-inventory-and-coverage)
and the commented `api_testing:` block in `config.example.yaml`. Settings are
read when the tools are registered, and the tools are re-registered when
configuration is applied through the API.

Tests cover OpenAPI 3.x, Swagger 2.0 and Postman Collection v2.1 operation
parsing, local parameter and request-body `$ref` resolution,
path/operation parameter merging and overrides, Postman folder/auth/URL/path
normalization and secret-free metadata, security requirement semantics,
deterministic ordering, operation/metadata caps
and truncation, unresolved reference counting, confined workspace reads,
database persistence/upsert/filtering/cascade, default-off registration, exact
coverage matching (including concrete-vs-template paths), cross-project finding
refusal, declaration review rules and priorities, operation test planning and
risk-area reconciliation, and RBAC:

```bash
go test ./internal/apispec ./internal/project ./internal/database ./internal/config ./internal/app
```
