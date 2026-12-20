# Asset Management


Asset management consolidates domains, IP addresses, ports, and services discovered through manual entry, network-space search engines, HTTP APIs, and Agent tasks into a maintainable baseline. It answers three questions: what assets exist, which assets have been assessed, and where risk is concentrated.

> This feature is designed for security testing and attack-surface governance. It is not a replacement for a full enterprise CMDB. Add and scan only systems you own or are explicitly authorized to test.

## Overview

The current React console exposes asset operations in two pages:

- **Assets** (`/assets`): asset count, keyword search, **Add Asset** (host, IP, port, domain, protocol, service), inline **Delete**, and **Export CSV** of the currently loaded rows.
- **OSINT Search** (`/osint`): query FOFA, Shodan, ZoomEye, or Quake (optionally translate a natural-language prompt into provider syntax), view results, and **Import All to Assets** into a selected project or the global inventory.

The richer inventory metadata, filtering, statistics, bulk maintenance, merge, and risk-state fields are available through the HTTP API and Agent tools described below; there are no Overview, advanced-filter, saved-view, or bulk-edit screens in the current console.

Assets can be linked to scans and Agent runs. When an Agent records findings and completes a scan callback, the stored asset exposes related vulnerability counts, risk level, and latest scan time through the API and `query_assets`. The API's statistics endpoint supports 7-, 30-, or 90-day windows and respects the caller's accessible assets.

## Asset fields

An asset can include:

- host, IP address, domain, port, and protocol;
- page title and service or product fingerprint;
- country/region, state/province, and city;
- responsible person, department, business system, environment, and criticality;
- source, source query, and tags;
- active or inactive status;
- project and owner;
- first seen, last seen, created, and updated timestamps;
- latest scan time and linked conversation, task queue, and subtask;
- related vulnerability count and current risk level.

At least one of `host`, `ip`, or `domain` is required.

## Build an asset baseline

### Add an asset manually

Go to **Assets** (`/assets`) and select **+ Add Asset**. The form creates an asset from host, IP, port, domain, protocol, and service fields. Supported target forms accepted by the server/API include:

```text
https://example.com:8443
example.com
192.0.2.10:443
[2001:db8::1]:443
```

The server normalizes URL, domain, IP address, port, and protocol fields. Richer fields (project, tags, title, service fingerprint, location, responsible person, department, business system, environment, criticality, status) can be set through `POST /api/assets/import`, `PUT /api/assets/:id` (or `PUT /api/assets/bulk`), or the agent tools.

### Import assets programmatically

There is no bulk-import form in the current Web console. Submit JSON to `POST /api/assets/import` (up to 100,000 assets per request); see [API Reference](api-reference.md#asset-management-and-bulk-import) and [Recipe 11](api-recipes.md#recipe-11-bulk-import-assets). For spreadsheet-driven workflows, map your columns to the JSON fields below in your own client. Each entry in the request's `assets` array accepts these fields:

| JSON field | Required | Description |
| --- | --- | --- |
| `host` | Conditional | Full URL or host; at least one of `host`, `ip`, or `domain` is required |
| `project_id` | No | ID of an existing project accessible to the caller; leave empty for no project |
| `tags` | No | JSON array of strings; up to 30 tags and 64 characters per tag |
| `ip` | Conditional | Valid IPv4 or IPv6 address |
| `domain` | Conditional | Valid domain; internationalized domains are normalized to Punycode |
| `port` | No | `0-65535`; may be inferred from `host` when it is a URL |
| `protocol` | No | Such as `http`, `https`, or `ssh`; may be inferred from a URL or common port |
| `title` | No | Page title, up to 500 characters |
| `server` | No | Service or product fingerprint |
| `country` / `province` / `city` | No | Location metadata |
| `responsible_person` | No | Responsible person, up to 255 characters |
| `department` | No | Responsible department, up to 255 characters |
| `business_system` | No | Owning business system, up to 255 characters |
| `environment` | No | `production`, `staging`, `testing`, `development`, or `other` |
| `criticality` | No | `critical`, `high`, `medium`, or `low` |
| `status` | No | `active` or `inactive`; defaults to `active` |

The endpoint accepts JSON only. It does not parse XLSX/CSV uploads or accept spreadsheet header aliases; automated clients should send the JSON field names and enum values directly.

Bounds:

- One `/api/assets/import` request may contain up to 100,000 assets.
- Entries in the same request that normalize to the same “target + port + protocol” deduplicate to one record; later entries update that record (counted in `updated`) instead of creating duplicates.
- The server remains responsible for authorization, validation, normalization, deduplication, and transactional writes.
- Existing assets receive non-empty incoming fields and a refreshed last-seen time instead of a duplicate record.
- Bulk import requires `asset:write`. Referenced projects must also be accessible to the current user.
- Do not remove the server-side row limit. Split larger datasets and import them during a low-traffic window.

### Import from network-space search

1. Configure the relevant API key in `config.yaml` (`fofa.api_key`, `zoomeye.api_key`, `quake.api_key`, `shodan.api_key`) or via `FOFA_API_KEY`, `ZOOMEYE_API_KEY`, `QUAKE_API_KEY`, and `SHODAN_API_KEY`. The Settings page has no key form.
2. Open **OSINT Search** (`/osint`) in the sidebar.
3. Select the data source: FOFA, Shodan, ZoomEye, or Quake.
4. Enter a query, choose a quick template, or use **Convert to Syntax** to translate a natural-language prompt.
5. Run the search. Results show host/target, IP, port, protocol, title, server/banner, and country.
6. Choose a project (or Global Inventory) and click **Import All to Assets**. Review the imported count in the notice.

Internet search results are not automatically your assets. Narrow the query with organization domains, certificates, network ranges, or product fingerprints, then verify authorization before importing results. Only results returned in the current search view are imported.

## Normalization and deduplication

Different sources may describe the same target in different forms. The system:

- trims surrounding whitespace;
- normalizes IP addresses, domains, and protocols to lowercase;
- extracts hostname, protocol, and port from URL-like hosts;
- fills default HTTP/HTTPS ports when omitted;
- converts internationalized domains to ASCII/Punycode;
- removes empty or duplicate tags;
- supplies default source and status values.

Assets use “target + port + protocol” as the service-level deduplication key. The preferred target is the domain, followed by the IP address, then the host. As a result, `80/http` and `443/https` on the same host remain separate assets.

When an existing asset is imported again, non-empty incoming fields and the last-seen time are updated. Existing fields omitted by the new record and the original first-seen time are preserved.

## Search, filters, and views

The Assets page has a single keyword search box that covers hosts, IP addresses, domains, titles, services, tags, responsible people, departments, and business systems. The HTTP API (`GET /api/assets` and `GET /api/assets/selection`) additionally supports status and project filters plus advanced combinations:

- risk level and minimum/maximum vulnerability count;
- protocol, port, source, and exact tag;
- scanned, never scanned, or not scanned for 30/60/90 days;
- country/region, state/province, city, responsible person, department, and business system;
- environment, criticality, first-seen and last-seen dates;
- sorting by last seen, latest scan, risk, vulnerability count, first seen, target name, or port.

Sorting by latest scan time in ascending order places never-scanned assets first, making coverage gaps visible. Saved filter views are not implemented in the current console; pass filters directly to the API or agent tools.

The HTTP API and `query_assets` additionally support `max_vulnerabilities`, latest-scan time ranges, and allowlisted creation/update sort fields. HTTP lists allow up to 100 rows per page, while Agent queries allow up to 50.

## Bulk maintenance and export

The Assets page can export the currently loaded rows to CSV (ID, host, IP, port, domain, protocol, service, created time) and delete rows one at a time. Cross-page selection and bulk mutations are available through the HTTP API; `GET /api/assets/selection` resolves the current filters again on the server and is limited to 10,000 assets — narrow the filters when the result exceeds that limit.

Available API actions:

- **Bind project** (`PUT /api/assets/project-binding`): replace the project binding for all selected assets;
- **Bulk edit** (`PUT /api/assets/bulk`): change status, responsible person, department, business system, environment, and criticality, and add or remove tags;
- **Scan links** (`POST /api/assets/scan-links`): record conversation/task links for selected assets;
- **Merge duplicates** (`POST /api/assets/merge`): keep the first selected asset as primary, fill its empty fields from the other records, and union their tags;
- **Batch delete** (`POST /api/assets/batch-delete`): permanently delete the selected assets.

Bulk edit, project binding, and batch delete are all-or-nothing transactions. If any requested asset is missing or outside the caller's scope, the entire operation fails without a partial update.

Merge is only allowed when every duplicate shares a domain, IP address, or Host with the primary asset, and accepts 2-100 selected records. Existing primary values win, tags are unioned subject to the 30-tag limit, and the other records are deleted. It requires both `asset:write` and `asset:delete`; confirm the primary record and the scan history you need to retain before merging.

## Scanning and risk updates

### Scan one asset

Starting a scan for an asset creates a conversation containing the target and asset ID, links the conversation to the asset (for example via `POST /api/assets/scan-links` or the API/client flow), prompts the Agent to inspect exposed services and authorized risks, stores confirmed findings with `record_vulnerability`, and updates scan state with `complete_asset_scan`. The current Assets page has no per-row **Scan** button; start the conversation from the Agent page or API and pass the target.

Scan prompts support `{{asset_id}}`, `{{target}}`, `{{host}}`, `{{ip}}`, `{{domain}}`, and `{{port}}`. Adjust scope, ports, test intensity, and validation methods to match the authorization before starting.

### Batch scans

There is no asset-selection scan launcher in the current React console. Record one subtask queue per asset through the batch task API (or trigger scans from Agent conversations) and link each asset through `POST /api/assets/scan-links`. Batch tasks default to manual scheduling, one concurrent task, and Eino single-Agent mode to limit load on targets and the local host. You must still confirm the test window, request rate, permitted validation methods, and approval requirements.

### Risk calculation

Asset risk is calculated dynamically from open vulnerabilities in the latest linked scan:

- `critical`, `high`, `medium`, `low`, or `info`: an open finding at that level exists;
- `normal`: the asset was scanned and has no open risk;
- `unassessed`: no scan has completed.

Resolved, false-positive, and ignored findings remain in historical counts but no longer increase the current risk level.

## Agent tools

Six built-in tools expose asset operations to Agents:

- `create_asset`: create or deduplicate and update an asset;
- `get_asset`: retrieve full details by ID;
- `query_assets`: filter, sort, and paginate assets;
- `update_asset`: partially update an asset;
- `delete_asset`: delete an asset;
- `complete_asset_scan`: record scan completion.

`query_assets` returns 20 summaries by default and allows at most 50 per page. Use `get_asset` for full details so large inventories do not consume the model context.

Both `create_asset` and `update_asset` accept responsibility and business metadata, and `query_assets` can filter by those fields. Agent writes go through the same normalization, validation, deduplication, and authorization checks as the HTTP API.

## Access control

Asset permissions are separated into:

- `asset:read`: view assets and statistics;
- `asset:write`: create, import, edit, and update scan state;
- `asset:delete`: delete assets.

Server-side authorization considers the asset owner, explicit resource assignments, the linked project, and permission scope (`all`, `assigned`, or `own`). When a conversation is linked to a project, Agent asset queries are restricted to that project and tool arguments cannot widen the boundary.

Asset batch endpoint limits:

- `POST /api/assets/import`: up to 100,000 assets per request;
- `GET /api/assets/selection`: resolve up to 10,000 matching assets;
- `POST /api/assets/scan-links`: up to 10,000 links per request;
- `PUT /api/assets/bulk`: up to 10,000 asset IDs per request;
- `PUT /api/assets/project-binding`: up to 10,000 asset IDs per request;
- `POST /api/assets/batch-delete`: up to 10,000 asset IDs per request;
- `POST /api/assets/merge`: merge 2-100 asset IDs per request.

## Recommended workflow

1. Define an explicitly authorized set of domains, IP addresses, or network ranges.
2. Add a few critical targets manually and verify normalization and deduplication.
3. Use tags to separate production, testing, critical-business, and internet-facing scopes.
4. Configure one or more network-space search engines, begin with narrow queries, and verify ownership.
5. Test scanning and vulnerability callbacks on one low-risk target.
6. Use never-scanned and over-30-day filters to identify coverage gaps.
7. After validating the workflow, expand gradually with small batch tasks.

A small, verified baseline is usually more valuable than a large inventory with unclear ownership and inconsistent sources.
