# Frequently asked questions

Short, direct answers about Kestrel — what it is, how it differs from a scanner
or a full pentest, how the hosted demo relates to self-hosting, and how to
evaluate it honestly.

## What is Kestrel?

Kestrel is an open-source, self-hosted **pentest workbench for small security
teams**. An AI agent (single, plan-execute or supervisor mode) drives the
reconnaissance and web-testing tools you configure through MCP or the shell,
then binds every finding to captured evidence, records an append-only audit
trail, enforces fail-closed scope for its HTTP transports and exports audit-ready reports in Markdown,
JSON, PDF, HTML and OASIS SARIF 2.1.0.

It is written in Go with an embedded React console and SQLite storage, so a
single binary or Docker container runs the server, database, agent runtime and
UI.

## Is Kestrel free and open source?

Yes. Kestrel is licensed under **AGPL-3.0** (see [LICENSE](../LICENSE) and
[NOTICE](../NOTICE)). It is an independent clean-room project; the lineage and
licensing boundary are recorded in [Attribution & Licensing](attribution.md).

## Does Kestrel replace a penetration tester?

No. Kestrel automates bounded reconnaissance, web testing, evidence capture,
bookkeeping and reporting. It is decision support and a workbench: findings,
severities and proof levels still need human review, and authorization must come
from the target owner. See the disclaimers in the
[README](../README.md#disclaimers), [Security Model](security-model.md) and
[Benchmarks and live evaluation](benchmarks.md).

## Does it bundle its own vulnerability scanners?

Kestrel's core intentionally ships management and orchestration tools rather
than a monolithic scanner suite. The agent executes the tools **you** register
and authorize — generally through external MCP servers or the shell — and
ingests outputs from Nmap, Nuclei and Burp when you already have results. A
catalog of tool recipes and MCP servers lives in [`mcp-servers/`](../mcp-servers)
and [`tools/`](../tools). Built-in labs let you start a local deliberately
vulnerable app for onboarding and testing.

## Which AI models and providers are supported?

Kestrel has a two-dialect LLM layer: OpenAI-compatible endpoints (OpenAI,
DeepSeek, local servers such as Ollama/vLLM through their `/v1` endpoint) and
Anthropic Claude through Eino's native Messages API. There is no separate
Ollama provider and no offline rule-based stub; agent runs require a working
channel. Models are configured per channel and per sub-agent role, and
`<provider>:<model-id>` pins the request dialect. Credentials can stay out of
`config.yaml` by omitting `provider`, using a `model: openai:...` or
`model: claude:...` prefix with an empty `api_key`, and exporting
`OPENAI_API_KEY` or `ANTHROPIC_API_KEY` before starting Kestrel (request-time
only, never persisted). Other config fields do not perform generic `${VAR}`
expansion. See [Configuration Reference](configuration.md),
[INSTALL.md](../INSTALL.md#configure-a-real-ai-channel) and the quick start in
the [README](../README.md#llm-configuration). The hosted demo uses one
operator-chosen model and never discloses its identity.

## What is the hosted demo, and why is it not the full tool?

The public demo at <https://demo.kestrel.run.place> (open it and select
**Enter the demo** — no account is needed) runs the real agent on a hosted model
against one fixed, published-for-testing target so you can watch it plan, call
tools and bind evidence. It runs on a free-tier container with ephemeral
storage, bounded rounds, shared hourly budgets, a fixed target and a read-only
console outside the run.

**Self-host for any real work**: unlimited configurations, your targets, long
runs, persistent projects, evidence bundles, retests, exports, MCP tools and
browser sessions. The exact difference is documented in [Public demo](demo.md).

## How does Kestrel check whether a finding is real?

Three deterministic, non-LLM layers work together:

1. **Provenance gate** — `record_vulnerability` refuses evidence that does not
   appear in this run's recorded tool output, requires demonstrated impact for
   `critical`, refuses critical claims supported only by refused or redirect
   responses, and refuses or caps unconfirmed or configuration-only claims.
2. **Content-addressed evidence** — the producing execution's output is bound
   automatically as a SHA-256 receipt. Exports re-hash it and flag tampered
   bytes. See [Finding evidence and provenance](finding-evidence.md).
3. **Independent verification** — a non-LLM oracle (`kestrel verify`) performs
   differential, timing and out-of-band checks; only an observed positive signal
   is `verified`. See the CLI reference for `kestrel verify`.

In the live benchmark, "captured" and "verified" mean stored bytes re-hash plus
independent live re-testing as recorded in the per-finding mapping — not a human
manually reproducing every step.

These gates prove traceability of observed bytes and, for `verified`, a specific
observed oracle signal; they do **not** make the model's interpretation, impact,
severity or test coverage infallible. False positives, missed checks and variable
planning quality remain possible depending on the model, target and configured
tools, so human review is still required. See
[Finding evidence and provenance](finding-evidence.md#limits-of-the-gate).

## Can it test authenticated applications?

Yes. You can record a real login session with `kestrel auth login` (credentials
from the environment; only cookies are saved `0600`), validate it before a run,
and feed the cookie jar to web tools via the `${KESTREL_AUTH_COOKIES}` template
placeholder. Authenticated findings still pass the same provenance and scope
gates. No credentials are stored in the session file.

## Does Kestrel enforce scope and authorization?

Yes. Scope is enforced fail-closed in Kestrel's HTTP transports, with
CIDR/domain boundaries, DNS pinning, default blocking of cloud metadata
endpoints (`169.254.169.254`) and link-local addresses. Spawned CLI tools also
pass a static argument scope guard; because external processes open their own
sockets, hard isolation should add a network namespace or container egress
policy. Optional **authorization receipts**
record who approved what, against byte-exact scope terms, with expiry and
revocation; a run can refuse to start without a valid receipt. See
[Security Model](security-model.md) and [Security Hardening](security-hardening.md).

## Does it integrate with CI/CD and security tooling?

Yes. Kestrel exports OASIS SARIF 2.1.0 with a three-way quality gate (0 = clean,
2 = gated findings, 3 = incomplete assessment), plus CEF, STIX 2.1, Markdown,
PDF, HTML permalinks and content-addressed evidence bundles. A composite GitHub
Action is included, and the CLI is scriptable for GitHub Actions, GitLab CI and
other pipelines. See the [README](../README.md#cicd-and-headless-quality-gate) and
[API Reference](api-reference.md).

## Is it safe to run agents against targets?

Kestrel is a high-privilege security automation system and should be treated as
one. It includes command execution, MCP tool access, RBAC, HITL approvals,
reversible cleanup, credential-path denial, egress guards, per-run spend limits
and chatty-output framing to reduce prompt injection. Only run it against
systems you are legally authorized to test; see the
[Disclaimers](../README.md#disclaimers) and [Security Hardening](security-hardening.md).

## How does Kestrel compare with other tools?

See [How Kestrel compares](comparison.md) for an honest comparison against
enterprise SaaS platforms, ad-hoc script + LLM setups and other agentic security
tools, including where Kestrel is not the right choice.

## Where can I see the benchmark results?

The [benchmarks overview](benchmarks.md) summarizes the blind 8/22 baseline, the
disclosed targeted 21/22 gap-closure run, the 200-target read-only sweep and the
deterministic capability corpus, with links to every raw record and caveat.
