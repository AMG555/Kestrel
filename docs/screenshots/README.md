# Screenshots

This directory holds UI stills used in the root README, taken from the Kestrel
v2.5.0 product demo (`docs/assets/kestrel-demo.mp4`).

## Naming convention

| File | Content |
|------|---------|
| `dashboard.png` | Command center — findings, evidence verification, assessment activity and guardrails |
| `agent-chat.png` | Agent run — security intent, live execution stream and run guardrails |
| `finding-detail.png` | Evidence-bound finding — captured output, SHA-256 receipt, independent verification and proof strength |
| `report-audit.png` | Canonical report formats and append-only hash-chained audit trail |

The UI stills are 1280 × 730 (console viewport crop); `report-audit.png` is
1280 × 720. When the console or demo changes, refresh these stills so they match
the current release version, license and logo asset.

## How to update

1. Re-render the demo stills from the current release source.
2. Check that the sidebar logo matches `web/public/kestrel.svg` exactly.
3. Save the stills here using the names above.
4. Update the README Screenshots section:

```markdown
## Screenshots

Stills from the [60-second product demo](docs/assets/kestrel-demo.mp4), rendered
for Kestrel v2.5.0.

| Dashboard | Agent run |
| :---: | :---: |
| ![Dashboard: findings, evidence verification, assessment activity and guardrails](docs/screenshots/dashboard.png) | ![Agent run: security intent, live execution stream and run guardrails](docs/screenshots/agent-chat.png) |

| Evidence-bound finding | Reports and audit trail |
| :---: | :---: |
| ![Evidence-bound finding: captured output, SHA-256 receipt, independent verification and proof-gated severity](docs/screenshots/finding-detail.png) | ![Canonical report formats and append-only hash-chained audit trail](docs/screenshots/report-audit.png) |
```

5. Commit: `git add docs/screenshots/ README.md && git commit -m "docs: refresh UI stills"`
