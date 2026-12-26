# Documentation

Kestrel's documentation is split by intent: start quickly, learn the concepts,
operate it safely, integrate it with your tooling and verify its claims. For
LLM/agent ingestion, use [`llms.txt`](../llms.txt) (concise index) or
[`llms-full.txt`](../llms-full.txt) (all docs concatenated). For the short
project overview, see the [README](../README.md).

**New here? Start with the [Install and Run Guide](../INSTALL.md)** — verified
source, prebuilt archive, Docker/Compose, first login, TLS, AI channel and
upgrade steps.

## Choose a path

- **Install and run**: [Install and Run Guide](../INSTALL.md) → [Deployment](deployment.md) → [Configuration](configuration.md) → [Troubleshooting](troubleshooting.md)
- **Try the hosted demo**: [Public demo posture](demo.md)
- **Run in production**: [Configuration Profiles](configuration-profiles.md) → [Security Hardening](security-hardening.md) → [Runbooks](runbooks.md) → [Audit and Monitoring](audit-and-monitoring.md)
- **Integrate and automate**: [API Reference](api-reference.md) → [API Recipes](api-recipes.md) → [MCP Federation](mcp-federation.md) → [CLI Reference](cli-reference.md)
- **Contribute code**: [Developer Guide](developer-guide.md) → [Testing](testing.md) → [Contributing](contributing-guide.md)

## Getting oriented

- [FAQ](faq.md) — is Kestrel free, does it replace a tester, how does the demo differ, how is evidence proven?
- [How Kestrel compares](comparison.md) — enterprise SaaS, ad-hoc scripts + LLM and other agentic security tools
- [Features](features.md) — the full capability inventory
- [Benchmarks and live evaluation](benchmarks.md) — honest results, methodology and caveats
- [Attribution & Licensing](attribution.md) — clean-room lineage and AGPL-3.0 boundary

## Concepts and orchestration

- [Architecture](architecture.md) · [Security Model](security-model.md) · [RBAC](rbac.md)
- [Agents and Roles](agent-and-role-guide.md) · [Skills](skills-guide.md) · [Eino Multi-Agent](MULTI_AGENT_EINO.md)
- [Workflows](workflow-graph.md) · [Tool Execution Governance](tool-execution-governance.md) · [Tool Call Blocking](tool-call-guard.md) · [HITL Best Practices](hitl-best-practices.md) · [HITL Interception Policy](interception.md)

## Feature guides

- [Asset Management](asset-management.md) · [Companies and Cross-Task Asset Hierarchy](companies.md) · [Surface Coverage](surface-coverage.md) · [Discovery Graph](discovery.md) · [Task Exploration Graph](exploration.md) · [Passive Technology Fingerprinting](tech-fingerprinting.md) · [Passive JavaScript Capture Analysis](js-analysis.md) · [Passive JWT Capture Analysis](jwt-analysis.md) · [Passive Reflection Context Analysis](reflection-analysis.md) · [Passive HTTP Hardening Header Analysis](header-analysis.md) · [Passive WordPress Surface Inventory](wordpress-surface.md) · [Passive Code Diff Review](code-review.md) · [Passive Source Scan](sast.md) · [Propose-Only Auto-Fix](autofix.md) · [Local MITM Proxy](mitm.md) · [Lossless Tool-Output Token Optimization](token-optimization.md) · [API Inventory, Review & Test Planning](api-testing.md) · [Multi-Identity Access Comparison](identity-testing.md) · [Email Alerts](email-alerts.md) · [Finding Evidence](finding-evidence.md) · [Finding Merge](finding-merge.md) · [Repeat-Call Guard](loop-guard.md) · [Web Search](web-search.md) · [Trace Search](trace-search.md) · [Knowledge Base](knowledge-base.md) · [Robot / Chatbot](robot.md) · [Vision](VISION.md)
- [WebShell](webshell.md) · [C2](c2.md) · [MCP Federation](mcp-federation.md) · [Outbound Traffic Log](traffic-log.md) · [Local MITM Proxy](mitm.md) · [Live Browser](live-browser.md) · [Bundled Wordlists](wordlists.md) · [Engagement Task Templates](task-templates.md)

## Operations and reference

- [Deployment](deployment.md) · [Configuration](configuration.md) · [Configuration Profiles](configuration-profiles.md)
- [Security Hardening](security-hardening.md) · [Audit and Monitoring](audit-and-monitoring.md) · [Runbooks](runbooks.md)
- [CLI Command Reference](cli-reference.md) · [API Reference](api-reference.md) · [API Recipes](api-recipes.md) · [Troubleshooting](troubleshooting.md)

## Development, evaluation and release

- [Developer Guide](developer-guide.md) · [Plugin Development](plugin-development.md) · [Frontend i18n](frontend-i18n.md)
- [Testing](testing.md) · [Live Evaluation](live-evaluation.md) · [Ten-Target Live Evaluation](live-evaluation-10-sites.md) · [65-Target Live Evaluation](live-evaluation-65-targets.md) · [100-Target Live Evaluation](live-evaluation-100-targets.md) · [200-Target Live Evaluation](live-evaluation-200-targets.md)
- [Public Demo](demo.md) · [Contributing](contributing-guide.md) · [Release Process](release-process.md) · [Attribution & Licensing](attribution.md)
