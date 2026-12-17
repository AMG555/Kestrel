# GitHub repository setup and visibility guide

This guide is for the repository owner. Everything that lives in the repository
is already committed (README, docs, LICENSE, `CITATION.cff`, issue templates,
CI, OpenGraph assets). The remaining steps are the public **GitHub repository
settings** that only an authenticated owner can change.

> **Why these steps matter:** the README and `docs/` explain the project, but
> GitHub's About panel, topics, social preview and releases are what show up in
> GitHub search, Google results and shared links. Fill them in once and the
> project becomes discoverable without changing any code.

## 1. Quick checklist

- [ ] Set **Description** and **Website** in the About panel.
- [ ] Add the 20 **Topics** listed below.
- [ ] Upload the **Social preview** image (`docs/assets/social-preview.png`).
- [ ] Verify GitHub detects the license as **Apache-2.0** (it already does).
- [ ] Keep **Issues** and **Discussions** enabled; disable **Wiki** so people
      read the versioned docs in `docs/`.
- [ ] Create or update a **Release** for the current tagged version.
- [ ] Pin the repository on your profile/org page.
- [ ] Optionally protect `main` and require the CI check.

## 2. About panel — exact values to paste

Open `https://github.com/AMG555/Kestrel` and click the gear icon next to
**About** (or use the `gh` commands in section 8).

### Description

Recommended (short, keyword-rich, fits every GitHub surface):

```text
Open-source, self-hosted AI pentest workbench: evidence-bound findings, fail-closed scope, audit trail, MCP tools and SARIF reports.
```

Alternate if you want a shorter line:

```text
Self-hosted AI pentest workbench with evidence-bound findings, audit trail and SARIF exports for small security teams.
```

Do **not** add marketing claims that the repo cannot back (for example "beats
tool X" or "full autonomous exploitation"). The bench record in
[`docs/benchmarks.md`](benchmarks.md) is deliberately bounded and honest.

### Website

Recommended:

```text
https://kestrel-production-c9009f55.up.railway.app
```

That is the live hosted demo. The README and [`docs/demo.md`](demo.md) state
plainly that it is a bounded showcase and self-hosting is the full tool. If you
later publish a dedicated landing page or GitHub Pages site, replace the Website
field with that URL.

### Topics (exactly 20)

Topics are case-insensitive lowercase tags; GitHub allows up to 20. Keep the
existing 14 and add the 6 new ones:

```text
ai
ai-agents
appsec
audit
bug-bounty
devsecops
go
mcp
open-source
penetration-testing
pentest
rbac
react
red-team
sarif
security
security-tools
self-hosted
sqlite
vulnerability-management
```

### Social preview

Upload this repository file in **Settings → General → Social preview**:

```text
docs/assets/social-preview.png
```

It is a 1280×640 dark card with the Kestrel logo, title, badges and console
screenshot. The same image is served at `og-image.png` (1200×630) with
OpenGraph/Twitter metadata injected by `web/dist/index.html`, so links pasted in
Slack, X, Discord, LinkedIn and Reddit unfurl cleanly when pointing at the demo
URL.

## 3. Repository features

In **Settings → General → Features**:

| Feature | Recommended | Why |
| --- | --- | --- |
| Issues | **On** | Bug reports and feature requests; templates already exist in `.github/ISSUE_TEMPLATE/` |
| Discussions | **On** | Good for questions, show-and-tell and design proposals without cluttering issues |
| Wiki | **Off** | Docs are versioned in `docs/` and generated into `llms.txt` / `llms-full.txt`; a separate wiki would drift |
| Projects | **Off** (unless you use it) | Keep the repo focused; enable later if you want a public roadmap board |
| Sponsorship | Optional | Only if you actually want to accept sponsors |

Keep the repository **public** and leave **Preserve this repository** off unless
you have an archival reason.

## 4. Default branch and pull requests

In **Settings → General** and **Settings → Branches**:

- Default branch: `main`.
- Merge button: enable **Squash merging** and/or **Rebase merging**; disable
  merge commits if you want linear history.
- Enable **Automatically delete head branches**.
- Optional protection for `main`:
  - Require a pull request before merging (even 0 required approvals is fine for
    a solo maintainer).
  - Require status checks to pass: select the `CI Quality Gate` checks from
    `.github/workflows/ci.yml`.
  - Do not block administrators if you need to push urgent fixes.

## 5. License verification

`LICENSE` is the canonical Apache License 2.0 text and GitHub's API already
reports:

```json
{"key": "apache-2.0", "name": "Apache License 2.0", "spdx_id": "Apache-2.0"}
```

After any future edit to `LICENSE`, verify with:

```bash
curl -s https://api.github.com/repos/AMG555/Kestrel \
  | python3 -c "import sys,json; d=json.load(sys.stdin); print(d['license'])"
```

If it ever shows `NOASSERTION` again, the license file was probably truncated or
had a non-canonical appendix added; restore the canonical Apache-2.0 text and
keep project copyright in `NOTICE`.

## 6. Releases and tags

Existing tags are `v0.1.0`, `v1.0.0`, `v2.0.0`, `v2.1.0` and `v2.2.0`. To make
the latest state visible on the Releases page:

1. Open **Releases → Draft a new release**.
2. Pick the existing `v2.2.0` tag (or create a new tag such as `v2.2.1` from
   `main`).
3. Title: `Kestrel 2.2.0 — AI pentest workbench`
4. Summary: copy the relevant section from `CHANGELOG.md`, and link to
   [`docs/benchmarks.md`](benchmarks.md) and [`docs/demo.md`](demo.md).
5. Check **Set as the latest release**.

A release gives the project a changelog entry, a downloadable source archive
and another indexed page on GitHub.

## 7. Pin the repository and share it

- On your GitHub profile (or organization page), click **Customize your pins**
  and pin `AMG555/Kestrel`.
- In the repo's **About** panel, confirm the Website link points to the demo or
  your landing page.
- When posting the demo URL, mention what it is: *"Live bounded showcase of the
  real agent; self-host for the full workbench."* That matches `docs/demo.md`
  and avoids misleading visitors.

## 8. Optional: configure with GitHub CLI

If you are signed in with `gh auth login` on your own machine, these commands
set the About fields in one pass:

```bash
gh repo edit AMG555/Kestrel \
  --description "Open-source, self-hosted AI pentest workbench: evidence-bound findings, fail-closed scope, audit trail, MCP tools and SARIF reports." \
  --homepage "https://kestrel-production-c9009f55.up.railway.app" \
  --add-topic ai \
  --add-topic ai-agents \
  --add-topic appsec \
  --add-topic audit \
  --add-topic bug-bounty \
  --add-topic devsecops \
  --add-topic go \
  --add-topic mcp \
  --add-topic open-source \
  --add-topic penetration-testing \
  --add-topic pentest \
  --add-topic rbac \
  --add-topic react \
  --add-topic red-team \
  --add-topic sarif \
  --add-topic security \
  --add-topic security-tools \
  --add-topic self-hosted \
  --add-topic sqlite \
  --add-topic vulnerability-management
```

If your `gh` version supports the feature flags, you can also run:

```bash
gh repo edit AMG555/Kestrel --enable-issues --enable-discussions --enable-wiki=false
```

Otherwise toggle those in **Settings → General → Features**. Social preview
upload is done in the web UI at **Settings → General → Social preview**.

Verify the result:

```bash
curl -s https://api.github.com/repos/AMG555/Kestrel \
  | python3 -c "import sys,json; d=json.load(sys.stdin); print({k:d.get(k) for k in ('description','homepage','topics','license','has_discussions','has_issues','has_wiki')})"
```

## 9. What is already done in the repository

You do not need to redo these; they are committed so the repository is ready the
moment the About fields are filled:

- README hero, demo notice, TOC, quick start, screenshots, FAQ and benchmark
  table.
- Detailed docs in `docs/` including `docs/faq.md`, `docs/comparison.md`,
  `docs/benchmarks.md`, `docs/features.md` and `docs/cli-reference.md`.
- `llms.txt` and `llms-full.txt` for AI/agent indexing.
- SEO/OpenGraph/Twitter/JSON-LD metadata, `robots.txt`, `sitemap.xml` and a
  branded `og-image.png` served by the demo deployment.
- Canonical Apache-2.0 `LICENSE` (GitHub detects `Apache-2.0`), `NOTICE`,
  `CITATION.cff`, `SECURITY.md`, `CONTRIBUTING.md` and issue/PR templates.
