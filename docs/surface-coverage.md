# Surface coverage ledger

A findings list answers "what is wrong". It does not answer the question a
client asks next: **did you actually test what I told you to test?** An empty
report can mean a clean target or an untouched one, and the difference matters
more than any single finding.

Kestrel derives a host-level coverage ledger from recorded state:

```
GET /api/assets/coverage?project_id=proj-123
```

```json
{
  "declared": 2,
  "declared_tested": 1,
  "observed": 3,
  "with_findings": 1,
  "entries": [
    {"host": "silent.example.test", "declared": true, "state": "untested", "executions": 0, "findings": 0},
    {"host": "app.example.test",    "declared": true, "state": "tested",   "executions": 12, "findings": 1}
  ]
}
```

The same ledger is rendered in the Markdown/JSON/PDF report as **Surface
Coverage**, and as a card on the console overview.

## Where the numbers come from

Nothing here is agent narration. Every count is computed from rows the platform
wrote:

| Signal | Source | What it proves |
| --- | --- | --- |
| Declared host | the project's scope document (`targets` + `domains`) | what the engagement promised to test |
| Execution | recorded tool executions whose arguments address the host | the run actually sent something there |
| Asset | recorded assets (`host` / `domain`) | the run found the host while working |
| Finding | recorded findings whose `target` names the host | something came out of the work |

A wildcard (`*.example.test`) or a CIDR has no single host to mark tested, so it
is not counted in the denominator; the scope engine stays the authority on what
those entries permit. A host that appears only as a *link inside a tool result*
is not counted either — the ledger reads tool **arguments**, because a result
can mention hosts the run never visited.

An argument is not always a URL. A worker with no HTTP tool reaches the target
through a shell command (`curl -sk https://host/login | head`), so a string that
opens with a fetch verb (`curl`, `wget`, `http`, `httpie`, `xh`) is scanned for
the URL it fetches — but only when that URL starts its own shell word. A URL
embedded in a *payload* is still not a visit: without both rules, an
`<img src=https://…>` inside a quoted search term, or a callback URL in a JSON
body passed to `-d`, would show up as a host the run contacted when it was only
data the run sent.

Only arguments that name a destination are read: URL/target fields (`url`,
`target`, `endpoint`, `base_url`, …) and fetch commands. Header values
(`X-Forwarded-For: 127.0.0.1`, `Origin: https://evil.com`), query parameters
(`?host=127.0.0.1`), request bodies and bookkeeping records such as a
`record_vulnerability` call are ignored — otherwise a header-spoofing probe or
an SSRF payload would make the ledger claim the referenced host was tested. A
tool execution refused by the tool guard, egress guard or engagement scope is
also ignored: the call was blocked before it could reach a host, so it proves
neither coverage nor a gap.

## States

The vocabulary is closed, so a reader cannot invent a shade of grey:

| State | Meaning |
| --- | --- |
| `tested` | at least one recorded execution addressed the host |
| `finding only` | no execution recorded, but a finding names the host |
| `untested` | declared in scope, never exercised |
| `discovered` | observed through an asset, not declared |

`declared_tested` counts only hosts with a recorded execution. A finding with no
execution behind it — hand-recorded, imported, or seeded from an earlier
engagement — keeps its row and its `finding only` label, but it does not move
the numerator: a claim is not a test. Entries sort from the biggest gap to the
strongest evidence (`untested`, `finding only`, `discovered`, `tested`), with
declared hosts before discovered ones, so an operator meets the untouched
targets first.

## Agent-reported depth ledger (opt-in)

The host-level ledger above is deliberately machine-observed and host-level. It
cannot say whether an endpoint was tried against a particular risk area, and it
must never take an agent's word for it. When an operator wants endpoint-level
depth, Kestrel offers a **separate, opt-in** ledger for the agent's own claims:

```yaml
test_coverage:
  enabled: false   # default off; no tools and no report block when false
```

With `test_coverage.enabled: true`, two MCP tools are registered:

- `record_test_coverage` logs one entry per `(surface, risk_area)` pair with an
  outcome from a closed vocabulary: `tested_clean`, `finding_recorded`
  (requires `vulnerability_id` of a finding returned by `record_vulnerability`
  in the same project), `blocked`, `skipped` or `not_applicable`. Re-recording
  the same pair updates it instead of adding a duplicate row. Risk areas are a
  closed vocabulary too (`authentication`, `session_management`,
  `authorization`, `injection`, `cross_site_scripting`,
  `cross_site_request_forgery`, `server_side_request_forgery`,
  `xml_external_entity`, `deserialization`, `file_handling`, `business_logic`,
  `cryptography`, `configuration`, `information_disclosure`, `client_side`,
  `other`; common aliases such as `sqli`, `xss`, `authz`, `ssrf`, `xxe` are
  accepted).
- `list_test_coverage` reads the project's entries with optional surface, risk
  area or outcome filters.

Entries are persisted per project and always stamped **`provenance:
agent_reported`**. They are the agent's claims, not proof that a class was
exercised. A report includes the ledger as **Agent-Reported Test Coverage**,
separate from the machine-derived **Surface Coverage** section, and prints a
**machine-observed reconciliation** computed from stored state: completed
non-bookkeeping tool executions, recorded findings, findings linked by an entry,
findings no entry links to, and any linked vulnerability IDs absent from the
report. Those counts are never narrated by the agent. With no entries the
report document and Markdown are unchanged, so leaving the feature off produces
exactly the earlier report shape.

For API-focused runs, the opt-in [operation-level API inventory](api-testing.md)
can map declared OpenAPI/Swagger/Postman operations onto the same ledger by exact
canonical `METHOD /path` key. That is a declared-versus-claimed view: an
operation with no entry stays `untested`, and the ledger's `agent_reported`
provenance and report reconciliation still apply.

## Why it matters

- **A report cannot claim coverage it did not perform.** The denominator is the
  scope file, the numerator is the execution log.
- **An empty report is legible.** "0 findings, 0 of 4 hosts tested" is a very
  different statement from "0 findings, 4 of 4 hosts tested".
- **It is cheap.** One query per section, no extra agent calls, no model
  judgement.

## Limits

The ledger is host-level. It does not claim endpoint-level coverage, and a host
with one execution is labelled `tested` even if the run only fetched `/`. Read
it as a floor on what was touched, not as a measure of depth: pair it with the
run's assessment reasons and, when `test_coverage.enabled` is on, the
agent-reported endpoint x risk-area ledger above, which answers the depth
question with an explicit `agent_reported` label and machine reconciliation.
