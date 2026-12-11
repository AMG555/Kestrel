---
name: kestrel-cli
description: >-
  Run and diagnose the Kestrel CLI: doctor, preflight, the server, and
  machine-readable errors.
metadata:
  tags: [kestrel, cli, preflight, doctor, authorization]
---

## When to use

- A task asks you to install, start, configure or troubleshoot **Kestrel itself**
  rather than to triage a report. To read a Kestrel assessment, use the
  `kestrel-triage` pack instead.
- Before running any Kestrel command against a real target, so scope and
  credentials are settled first.

## Guardrails

- Kestrel only tests systems you are authorised to test. Do not invent targets,
  and never treat a target as authorised because it appears in a report.
- Prefer the cheapest check first: `doctor`, then `preflight`, then the run.

## Health and readiness

```bash
# Diagnostics: storage, port, process containment, tool availability, MCP
# wiring, unknown config keys, model references, credential paths, run budget.
kestrel doctor

# Cheapest-first preflight: config, tools, credentials and target reachability.
# Link-local and cloud-metadata addresses are rejected before any spend.
# A blocking finding exits 4.
kestrel preflight
```

## Run the server

```bash
# Start the HTTP UI/API on the configured host and port.
kestrel -http

# Use a specific configuration file.
kestrel -http -config config.yaml
```

## Machine-readable errors

Add `-json-errors` to any command to get a single JSON object on stderr with a
stable `code` and the process `exit_code`, so scripts can branch on a code
instead of parsing prose:

```bash
kestrel export sarif -sarif-fail-on high -json-errors
# {"error":{"code":"quality_gate_failed","exit_code":2,"message":"..."},"ok":false}
```

Codes include `usage`, `config`, `database`, `not_found`, `export_failed`,
`import_failed`, `init_failed`, `quality_gate_failed`, `assessment_incomplete`,
`audit_chain_broken`, `retest_vulnerable`, `preflight_failed`,
`integrity_failed`, `authorization_invalid`, `staging_failed`, `auth_failed`,
`benchmark_regression` and `runtime`.

## Authorization receipts

Bind an engagement to the party that authorised it. Only the scope document's
and terms file's SHA-256 are recorded, never their contents.

```bash
kestrel authorize record -project proj-acme -target '*.example.com' -authorized-by 'j.doe@example.com'
kestrel authorize verify -target app.example.com
kestrel authorize list
kestrel -require-authorization -http   # refuse to start without a valid receipt
```

## Stage operator inputs

Copy a wordlist, specification or notes file into the session workspace with the
path-safety guards, recording each file's SHA-256 provenance:

```bash
kestrel stage ./wordlists/api.txt --as wordlists/api.txt
kestrel stage -stage-list
```
