# Public demo

The hosted demo exists so someone can run a real assessment before installing
anything. It is the same server, the same tools and the same agent as a
self-hosted install; what differs is the posture around them.

- URL: <https://demo.kestrel.run.place>
- Access: open the URL and select **Enter the demo**. No registration or
  password is needed.

The button signs in to one shared, publicly published demo account. API checks
can sign in with the same published credentials (`admin` / `kestrel-demo-admin`);
they only unlock the demo service and must never be reused on another
deployment. The demo database is ephemeral: data resets when the service is
redeployed.

## Hosted demo vs self-hosted

The demo is a shared showcase running on a small free-tier container. It exists
so a visitor can watch the real agent work; it is deliberately not a full
deployment. Self-host for the complete tool.

| | Hosted demo | Self-hosted |
| --- | --- | --- |
| Compute | shared small container on a free tier; may cold-start | your machine or server; as much CPU/RAM as you give it |
| Storage | ephemeral, resets on redeploy | persistent SQLite database, projects, evidence, history |
| Run size | 60 rounds, 2000-character message, one bounded target | `max_iterations` and message length from your config |
| Budgets | shared hourly per-visitor and global limits, concurrency cap | none beyond your own config |
| Scope | fixed server-side scope (Gin & Juice Shop) | any authorized targets, scope files, API specs |
| Console | read-only API outside the run | full console: projects, assets, findings, traffic, browser, MCP, workflows, exports |
| Model | one channel chosen by the operator, never named | any configured channel, role or provider |
| Evidence | real runs produce captured, re-hashed receipts | same, plus persisting retests and exports |

In short: use the demo to see whether Kestrel is worth installing. Do not use
it for a real engagement — a real engagement needs long runs, your targets, your
tools and a database that stays put.

## What a visitor can do

- Open the seeded project and read its findings, evidence and exports.
- Start a bounded agent run against the project target and watch the tool calls
  stream back.
- Read run history, tool history, the tool catalogue and the API reference.

The target is [Gin & Juice Shop](https://ginandjuice.shop), a site PortSwigger
publishes specifically for security testing. Every request leaves through the
server's egress guard, which refuses any host outside the demo scope.

## What the demo does not reveal

The demo runs a hosted model on the deployment's own key. A visitor never sees
which model, which vendor or which endpoint:

- The handler ignores a client-supplied `aiChannelId` and pins one internal
  channel (the demo guard rewrites the request body).
- `GET /api/config`, channel listing, provider settings, terminal, C2, WebShell,
  user management, MCP and OSINT administration are refused with `403`.
- Local source-tree proposals (`/api/fix-proposals`), source scanning and
  configure-only local execution tools such as auto-fix are not available in
  the demo: the auto-fix tool is never registered and the review API is refused
  with `403`.
- The local MITM interception proxy is never available in the demo: enabling it
  fails startup closed, and `/api/mitm/status` and `/api/mitm/ca.crt` are denied
  with `403` (arbitrary proxy/container execution stays self-hosted).
- `GET /api/monitor/status` returns a reduced demo-safe document — health,
  uptime and the registered tool-recipe count — with runtime internals, storage
  counts, provider diagnostics and run-budget state trimmed on the server.
  Self-hosted deployments return the full operator telemetry.
- `GET /healthz` reports `"demo": true`, `"llm_provider": "hosted demo model"`
  and only a `tools_registered` count instead of the deployment's tool-name
  inventory.
- Every API response, including each SSE frame, passes through a scrubber that
  removes the model id, vendor names, well-known model family names and version
  tails (`claude-sonnet-4-2025-01-24` is removed as one token), the channel id
  and the inference host. The scrubber also collapses the placeholder when two
  identifiers were adjacent.
- The prompt can still be attacked. The scrubber is the backstop, not the
  argument: if the model names itself, the name is removed before it reaches the
  client.

This is defence in depth, not a proof. Treat the demo as a demonstration of the
workflow, not as a hardened multi-tenant service.

## Limits

| Limit | Default | Environment variable |
| --- | --- | --- |
| Runs per visitor per hour | 6 | `KESTREL_DEMO_PER_IP_PER_HOUR` |
| Runs globally per hour | 40 | `KESTREL_DEMO_GLOBAL_PER_HOUR` |
| Concurrent runs | 2 | `KESTREL_DEMO_CONCURRENT` |
| Message characters | 2000 | `KESTREL_DEMO_MAX_MESSAGE_CHARS` |
| Agent rounds per run | 60 | `KESTREL_DEMO_MAX_ITERATIONS` |
| Identical read-only answers before a repeat is refused | 3 | `KESTREL_DEMO_LOOP_GUARD` |

Exceeding a budget returns `429` with an explanation; it does not silently drop
the request. Runs are bounded server-side as well: `kestrel demo` lowers the
agent loop to 60 rounds even though the shipped configuration allows thousands,
so a single run cannot be turned into an unbounded scan or an hour's budget. If a
visitor's prompt does hit the ceiling, the run ends with a sentence they can act
on instead of the engine's internal loop error.

Everything outside starting a run is read-only. The write allow-list is
`/auth/login`, `/auth/logout`, `/eino-agent*`, `/conversations`, agent
cancellation and HITL decisions. In particular a visitor cannot create projects
or findings, change settings, or reach a shell.

## Deployment

The public service runs `kestrel demo -http` with these variables set on the
host (never in the repository):

```
KESTREL_DEMO_ENABLED=1
KESTREL_DEMO_CHANNEL=demo
KESTREL_DEMO_AI_BASE_URL=https://<inference-endpoint>/v1
KESTREL_DEMO_AI_MODEL=<model-id>
KESTREL_DEMO_AI_KEY=<key>
KESTREL_DEMO_HIDE_TOKENS=<vendor>,<model-id>
KESTREL_DEMO_SCOPE_HOSTS=ginandjuice.shop
KESTREL_DEMO_TARGET=https://ginandjuice.shop
KESTREL_DEMO_TARGET_NAME=Gin & Juice Shop
```

`kestrel demo` enables the demo posture by itself; `KESTREL_DEMO_ENABLED=0` opts
a local operator back out. With no key the demo keeps the operator's configured
channel, which is what a local tour wants. With no `-scope-file` the target
becomes the scope: the host is extracted from `KESTREL_DEMO_TARGET` and the
policy is fail-closed, so the demo cannot be pointed at a third party.

`demo.ConfigureChannel` installs the channel from the environment and makes it
the default. The key exists only in the running process.

## Local demo

```bash
# Seeded demo against a local Juice Shop on :3000
docker compose -f docker-compose.demo.yml up
# or
./kestrel demo
```

For a real target, prefer a lab the tool can start for you:

```bash
kestrel labs up juice-shop
kestrel scan --lab juice-shop
```

The demo seed is illustrative: the findings that ship with it were captured
against the deliberately vulnerable target and are labelled as such in the UI.
A fresh run in the public demo is real, and may find nothing — an honest empty
result is a feature, not a bug.

## Verifying the posture

```bash
BASE=https://demo.kestrel.run.place

curl -s "$BASE/healthz" | jq '{demo, llm_provider}'
# {"demo": true, "llm_provider": "hosted demo model"}

TOKEN=$(curl -s -X POST "$BASE/api/auth/login" \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"kestrel-demo-admin"}' | jq -r .token)

curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $TOKEN" "$BASE/api/config"
# 403
```

If either check fails, the demo is misconfigured: stop it rather than serving a
deployment that names its model or exposes its settings.
