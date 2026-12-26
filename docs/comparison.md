# How Kestrel compares

Kestrel is not the only way to run AI-assisted security testing. This page
describes the alternatives fairly and states where Kestrel fits — and where it
does not. Names of other products are mentioned only for factual comparison; no
affiliation or endorsement is implied.

## At a glance

| Dimension | Kestrel | Enterprise pentest SaaS | Ad-hoc scripts + LLM | Other agentic security tools |
| --- | --- | --- | --- | --- |
| Hosting | Self-hosted single Go binary or Docker; SQLite; embedded React UI | Vendor cloud | Your workstation | Varies: cloud, local CLI or self-hosted |
| License | AGPL-3.0, clean-room implementation | Proprietary subscription | Whatever you build | Mixed; some are AGPL-3.0 |
| Data and evidence | Stays on your machine; content-addressed SHA-256 captures, append-only hash-chained audit log, optional Ed25519 provenance signatures | Vendor-managed | Wherever scripts write it | Often local; audit and evidence depth varies |
| Scope enforcement | Fail-closed egress guard in Kestrel's HTTP transports, DNS pinning, IMDS block, static command-scope checks, optional authorization receipts, and an opt-in hardened profile requiring process isolation, filesystem/network-confined tool subprocesses and a fail-closed scope (off by default); external processes outside the sandbox still need matching network isolation | Platform controls | Usually prompt-level only | Usually prompt- or app-level |
| Tool model | MCP federation and shell; management/reporting tools built in, scanners supplied by you, plus an offline catalog of inert engagement task templates recommending existing recipes/wordlists/playbooks | Bundled scanner suite | Whatever you wire up | Often bundled or tightly coupled tool packs |
| Verification | Non-LLM differential/timing/OAST oracle; provenance gate refuses unsupported evidence; latest verdict shown in the console | Varies | Manual | Varies |
| Traffic capture | Opt-in in-process HTTP recorder (replay/HAR), optional browser network metadata, opt-in saved-session cookie injection for authenticated browser capture and metadata-only export, Burp/browser extension integration, and an opt-in self-hosted loopback-only MITM proxy with a local CA, fail-closed scope guard and redacted capture (off by default; never enabled in the hosted demo) | Request logs and dashboards | Ad-hoc `curl -v` output | Some ship a MITM proxy, browser extension capture or both |
| Reporting | One canonical document drives Markdown, PDF, HTML, JSON and OASIS SARIF 2.1.0; CEF and STIX 2.1 | Vendor templates | Rebuilt per script | Usually Markdown/JSON; SARIF support varies |
| CI/CD | Three-way SARIF gate, GitHub Action, bundles and headless CLI | Platform integrations | Custom | Varies |
| Cost | Infrastructure + your model/tool costs | Per-seat or per-scan subscription | Infrastructure + model/tool costs | Infrastructure + model/tool costs |
| Model routing | Multiple OpenAI-compatible and Anthropic Claude channels; per-run channel selection, per-worker channels and deterministic worker rotation, with optional ordered Eino failover | Vendor-managed model choice | Keys and routing in your own scripts | Varies; multiple providers and failover are common |

## Kestrel versus enterprise pentest SaaS

**Choose SaaS if** you want a fully managed scanner suite, vendor-maintained
test catalogues, turnaround SLAs and no infrastructure to run. Kestrel does not
bundle a scanner suite or a threat-intelligence subscription.

**Choose Kestrel if** you need client data, evidence and audit logs to stay on
your own infrastructure, you want to use tools and models you already pay for,
or you need deliverables that survive a scope or billing dispute. Kestrel's
differentiators are the cryptographic audit chain, SHA-256 evidence binding,
authorization receipts, fail-closed network scope and a single canonical report
document that cannot drift between Markdown, PDF, JSON and SARIF.

## Kestrel versus ad-hoc scripts plus an LLM

Prompting a model to run `curl` and writing the output to a Markdown file is
fast to start. Kestrel adds the properties that make results usable in a
professional engagement:

- evidence is bound to the exact tool execution that produced it and re-hashed;
- an unverified guess is not silently converted into a high or critical record;
- the in-process HTTP client refuses off-scope destinations, spawned tool arguments are checked against the scope, and external processes should run under matching network isolation;
- every action is recorded in an append-only, hash-chained audit log;
- runs, findings, assets, coverage and reports live in one durable project
  database instead of scattered files;
- retests, near-duplicate merging, CI gates and SARIF exports are built in.

The trade-off is setup: Kestrel is a server application with a database, RBAC
and configuration, not a single shell alias.

## Kestrel versus other agentic security tools

The agentic security space includes open-source projects under a range of
licences, including **AGPL-3.0** projects, as well as commercial agents. Kestrel
studied the public documentation of other agentic security tools and
reimplemented useful ideas clean-room under AGPL-3.0; it contains no code,
prompts, assets or prose from those projects. See
[Attribution & Licensing](attribution.md) for the boundary and the specific
concepts involved.

**Where Kestrel is deliberately different:**

- **Licence:** AGPL-3.0, with the clean-room record published in the
  repository.
- **Evidence and audit posture:** content-addressed receipts, a hash-chained
  audit log with optional Ed25519 provenance signatures, authorization receipts
  and an explicit proof-strength signal on exports.
- **Honest completeness:** every run is complete or *incomplete* with named
  reasons, and a findings-free incomplete run fails CI rather than passing as
  clean.
- **Write-time calibration:** the server refuses or caps findings whose own
  evidence admits blocked, unconfirmed or configuration-only validation.
- **Single canonical report document:** SARIF, Markdown, PDF, HTML and JSON are
  renderers of one document, not parallel exporters.
- **Model routing under operator control:** workers in `deep` and `supervisor`
  runs can use per-worker `channel`/`model`/`effort` settings or rotate across
  configured `ai.channels` deterministically. Unknown channel references fail
  the run closed; strict mode keeps failover off; the hosted demo remains a
  bounded single-channel showcase.
- **Packaged engagement templates:** a closed category vocabulary, embedded
  task templates that point at existing tool recipes, bundled wordlists,
  playbooks and scan modes, typed prerequisite/follow-up/related relations and
  deterministic checksummed archives — offline via `kestrel task-template` and
  opt-in to the agent through read-only tools. They are inert guidance: no
  bundled scanner suite and no external vulnerability database.

**Where other agentic security tools can be ahead:** if you want a prebuilt
scanning toolchain shipped in the box, an interception proxy enabled out of the
box, vendor-specific or scheduled live sync integrations to external
CMDB/asset inventories, a hosted or community template marketplace, optional
native-binary analysis sidecars, one-click installer assets, a managed cloud
service or automatic source-code patching as the primary UX, another tool may
fit better today. Kestrel can run an opt-in loopback-only local MITM proxy with
its own CA and capture traffic in process, inject a saved login session into
the live browser for authenticated capture, record browser network metadata,
ship declarative tool recipes, bundled wordlists and an offline engagement
task-template catalog with checksummed archives, and orchestrate scanners you
install; it does not bundle a scanner suite, sync templates from a remote
service or enable interception by default. Its company/project hierarchy groups
projects under a company with independent access filtering, and its inventory
sync supports both an opt-in offline caller-supplied JSON import and opt-in
one-shot HTTP JSON GET connectors to operator-configured endpoints with
SSRF/metadata guards, no redirects/proxies and optional environment-provided
bearer auth; it does not ship vendor-specific CMDB connectors, scheduled
polling or sync-back writes to an external asset system. Its focus is
authorized, evidence-driven testing with tools and egress controls you own.

## What both share

Across the category, the common ideas are not unique to any project: a planner
that splits work, evidence-bound findings, approval gates, budgets, MCP tool
federation and SARIF export. Kestrel's implementation, data model, tests and
documentation are its own. If you find a concrete improvement in another project
that is compatible with AGPL-3.0 and clean-room practice, contributions are
welcome — see [Contributing Guide](contributing-guide.md).
