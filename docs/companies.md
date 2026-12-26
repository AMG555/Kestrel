# Companies and Cross-Task Asset Hierarchy

Kestrel projects are task-scoped, so an engagement with several applications,
domains or assessment tasks had no first-class way to answer "what belongs to
this client?". A **company** is a read-only grouping layer above projects: it
attaches existing projects, aggregates their assets and vulnerabilities for
callers who can independently read them, and records project membership
changes in the audit log. It never owns or moves the underlying project data,
and deleting a company detaches its projects instead of deleting them.

## Security model

- **Assignment never grants project access.** Being able to read a company
  does not grant `project:read`, `asset:read`, `vulnerability:read` or any
  write permission on attached projects. Every company response is filtered
  through the caller's own permission and resource scope.
- **Visible counts are accessible counts.** `project_count` on a company
  counts only attached projects the caller can independently read; callers
  without `project:read` see `0`. Listing projects, assets or vulnerabilities
  returns only resources the caller can read, and omits a collection entirely
  from the overview when the caller lacks the matching read permission.
- **Attachments and sync are mutations.** Attaching or detaching a project
  requires `company:write` (or `company:delete` for detach) over the company
  **and** independent `project:write` access to the project. Inventory sync
  additionally requires `asset:write` for every asset target. A project can
  belong to at most one company; re-attaching to the same company is
  idempotent.
- **Project-bound conversations stay bound.** The company MCP tools restrict
  overview and asset aggregates to the current conversation's bound project
  when one is set. An explicit `project_id` argument cannot widen that
  boundary.
- **Audited.** Company create/update/delete, attach/detach and sync record
  audit entries with the company ID and outcome. Sync audit details contain
  the source label, optional `connector_id`, payload SHA-256 digest and counts
  — never the payload body, asset field values, connector URL query or bearer
  token.

## RBAC permissions

| Permission | Allows |
| --- | --- |
| `company:read` | List/get companies, list attached projects, read overview and company-scoped assets/vulnerabilities (subject to the matching resource read permission). |
| `company:write` | Create/update companies, attach projects and run offline or configured-connector inventory sync (plus `project:write`/`asset:write` where applicable). |
| `company:delete` | Delete companies and detach projects (plus `project:write` for detach). |

MCP company tools are read-only and require `company:read` plus company
resource access; `query_company_assets` also requires `asset:read`.

## HTTP API

All endpoints require authentication and a `company:*` permission over the
target company. See the built-in OpenAPI spec at `/api/openapi/spec` for
request/response schemas.

| Method and path | Purpose |
| --- | --- |
| `GET /api/companies` | List accessible companies with accessible `project_count` |
| `POST /api/companies` | Create a company (creator becomes owner and is assigned access) |
| `GET /api/companies/:id` | Company metadata with accessible `project_count` |
| `PUT /api/companies/:id` | Update name, slug and description |
| `DELETE /api/companies/:id` | Delete the company; attached projects are detached, not deleted |
| `GET /api/companies/:id/projects` | Attached projects the caller can read |
| `POST /api/companies/:id/projects` | Attach a project (`project_id`) |
| `DELETE /api/companies/:id/projects/:projectId` | Detach a project |
| `GET /api/companies/:id/assets` | Assets in company-attached projects, filtered by the caller's asset access |
| `GET /api/companies/:id/vulnerabilities` | Vulnerabilities in company-attached projects, filtered by the caller's vulnerability access |
| `GET /api/companies/:id/overview` | Aggregated counts, risk breakdowns and accessible projects |
| `POST /api/companies/:id/sync` | Offline inventory sync (disabled by default) |
| `POST /api/companies/:id/sync/connector/:connector` | One-shot fetch from a named configured inventory connector (disabled by default; requires both sync flags) |

## CLI

The command runs offline against the configured SQLite database (except the
explicit connector fetch). Flags follow the subcommand, and `-company-json`
selects machine-readable output.

```bash
./kestrel company list -company-query acme
./kestrel company create -company-name "Acme Labs" -company-slug acme-labs
./kestrel company show acme-labs
./kestrel company update acme-labs -company-description "Primary client"
./kestrel company attach acme-labs <project-id>
./kestrel company overview acme-labs -company-json
./kestrel company detach acme-labs <project-id>
./kestrel company delete acme-labs
./kestrel company sync acme-labs -company-file inventory.json   # or -company-file - for stdin
./kestrel company sync acme-labs -company-connector cmdb        # named connector from config
```

`-company-file` and `-company-connector` are mutually exclusive; exactly one is
required. Connector sync only works while both
`companies.inventory_sync_enabled` and `companies.sync_connectors.enabled` are
true. The CLI has no user identity — it operates with full database access —
and is intended for local administration rather than exposing the database to
remote callers.

## Inventory sync

Inventory sync exists for teams whose asset inventory already lives in a
spreadsheet, CMDB export or script. Both surfaces are off by default, fail
closed while disabled and import the same bounded JSON document shape. The
offline endpoint makes **no network request**; the optional connector fetches
that same payload from one operator-configured HTTP JSON endpoint. Connectors
are one-shot GETs — there is no scheduler, background job, webhook or sync-back
write to the external system.

```yaml
companies:
  inventory_sync_enabled: false   # true exposes POST /api/companies/:id/sync and `kestrel company sync`
  max_sync_bytes: 1048576         # raw payload cap (default 1 MiB, min 1 KiB, hard cap 4 MiB)
  max_sync_assets: 1000           # asset records per payload (default 1000, hard cap 5000)
  max_sync_projects: 100          # project attachments per payload (default 100, hard cap 500)
  sync_connectors:
    enabled: false                # requires inventory_sync_enabled: true as well
    allow_private: false          # permit loopback/private destinations (internal CMDB or local lab)
    allow_insecure_http: false    # permit plain http:// (local lab only; https is the default)
    timeout_seconds: 15           # one fetch timeout (default 15, hard cap 60)
    max_response_bytes: 1048576   # response body cap (default 1 MiB, hard cap 4 MiB)
    connectors:
      cmdb:
        url: https://cmdb.example.test/export
        token_env: KESTREL_CMDB_TOKEN   # optional; sent as Authorization: Bearer <value>
        ca_file: certs/cmdb-ca.pem      # optional PEM bundle, relative to the config file
```

### Offline sync

It imports a caller-supplied JSON document with **no network access**: Kestrel
does not call an external CMDB, cloud API or synchronization service.

Payload shape (unknown fields are rejected by the strict decoder; max 100
source characters, 128-character project IDs):

```json
{
  "source": "offline-cmdb",
  "project_ids": ["project-a"],
  "assets": [
    {
      "project_id": "project-a",
      "host": "portal.example.test",
      "port": 443,
      "protocol": "https",
      "status": "active",
      "title": "Customer portal",
      "environment": "production",
      "criticality": "high",
      "tags": ["external"]
    }
  ]
}
```

Whitelisted asset fields are `project_id`, `host`, `ip`, `port`, `domain`,
`protocol`, `title`, `server`, `country`, `province`, `city`,
`responsible_person`, `department`, `business_system`, `environment`,
`criticality`, `status`, `source`, `source_query` and `tags`. Validation fails
the whole document on invalid values, and every referenced project must exist
and be either already attached to this company or attachable by the caller
(not attached to another company). Assets go through the same deduplication and
validation as the normal asset import. Attachments made by the request are
rolled back if a later attachment or the asset import fails, so a failed sync
does not leave partial membership or asset writes. The response/audit digest is
the SHA-256 of the exact submitted bytes; re-submitting the same payload is
safe and updates matching assets instead of duplicating them.

### Live JSON connectors

A connector is a **named, server-configured** HTTP GET source. The caller
supplies only a configured connector ID — never a URL — to
`POST /api/companies/:id/sync/connector/:connector` or
`kestrel company sync <company> -company-connector <id>`. At most 64
connectors may be configured; IDs must match `[a-z0-9][a-z0-9_-]{0,63}`.

Double opt-in is required: `companies.inventory_sync_enabled` must be true
**and** `companies.sync_connectors.enabled` must be true. Connector
definitions are validated fail-closed when the config loads even while
disabled: URLs must be absolute `https://` (or `http://` only when
`allow_insecure_http: true`), must not embed credentials or fragments and must
not target a cloud metadata endpoint; `token_env` must be an environment
variable name; `ca_file` paths resolve relative to the config file. When both
flags are on at server startup, the connector set is built fail-closed: every
configured `token_env` must currently hold a non-empty visible-ASCII token of
at most 8 KiB and every `ca_file` must be a bounded valid PEM bundle, or
startup fails.

Fetch behavior and limits:

- One bounded GET per request with `Accept: application/json`, a fixed
  `User-Agent`, and optional `Authorization: Bearer <token_env value>` (the
  token is read from the environment per fetch and never stored in config,
  logged, audited or returned).
- `https://` by default with TLS 1.2+ and optional custom CA bundle;
  `allow_insecure_http` is an explicit local-lab opt-in.
- **No redirects** (any 3xx is a failed fetch) and **no environment proxies**.
- The hostname is resolved and every resolved IP is validated before a direct
  dial to that IP: cloud metadata, link-local, unspecified and multicast
  addresses are always refused; loopback, private, shared and non-global
  addresses are refused unless `allow_private: true` is set for an internal
  CMDB or local lab.
- Success requires a 2xx status, an `application/json` (or `+json`) content
  type, a non-empty body within `max_response_bytes` (default 1 MiB, hard cap
  4 MiB) and the normal `max_sync_bytes` payload cap, all within
  `timeout_seconds` (default 15, hard cap 60).
- A payload that omits `source` gets the default source label
  `connector:<id>`; an explicit payload `source` is kept. The response and
  audit record `connector_id` plus the exact payload SHA-256 digest and counts.
- Fetch failures return `502` (CLI runtime error) and parse/permission/apply
  failures fail closed with no partial membership or asset writes. Connector
  errors never include the bearer token, URL query string, upstream response
  body or asset values.

Connector sync is still caller-initiated data import, not independent
observation. It records which projects and assets the configured connector
returned, not whether the assets are live, reachable or in scope, and it never
creates findings or coverage.

## MCP tools

Four read-only tools are registered in every self-hosted server:

- `list_companies` — accessible companies with accessible project counts.
- `get_company` — one accessible company.
- `get_company_overview` — accessible aggregates restricted to the
  conversation's bound project when bound.
- `query_company_assets` — accessible assets inside the company, restricted
  similarly and supporting the `query_assets` filters.

Asset and vulnerability MCP/HTTP reads under a company remain subject to the
caller's independent resource scope; a company role is never a shortcut to
another team's assets.

## Limitations

- Company membership is a single parent company per project.
- Aggregates are bounded (`overview` lists up to 20 projects and caps asset and
  vulnerability counts; list endpoints page or cap as documented in OpenAPI).
- Sync is manual and one-shot: there is no scheduler, background polling job,
  webhook, push/sync-back to the external system, or vendor-specific CMDB
  integration. A connector expects an HTTP JSON endpoint that returns the
  documented payload shape.
- Connector auth is limited to an optional environment-provided bearer token
  and optional custom CA bundle; there is no OAuth flow, mTLS client
  certificate, custom header map or request-body query.
- There is no company-level report export or cross-project scan launcher in
  this release.
