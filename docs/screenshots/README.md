# Screenshots

This directory holds UI screenshots used in the root README.

## Naming convention

| File | Content |
|------|---------|
| `dashboard.png` | Main dashboard — stats, activity, platform state |
| `agent-chat.png` | Agent console — intent, tool/skill picker, execution stream |
| `vulnerabilities.png` | Vulnerability list with severity and verification state |
| `audit-log.png` | Append-only audit log table |

## How to add

1. Run Kestrel locally: `make all && ./build/kestrel`
2. Navigate to the page you want to screenshot
3. Take a screenshot at **1280 × 800** or wider
4. Save as a PNG to this directory using the name above
5. Update the README Screenshots section:

```markdown
## Screenshots

| Dashboard | Agent console |
| :---: | :---: |
| ![Dashboard: stats, activity and platform state](docs/screenshots/dashboard.png) | ![Agent console: intent, tool picker and execution stream](docs/screenshots/agent-chat.png) |

| Findings | Audit log |
| :---: | :---: |
| ![Findings: severity, verification state and lifecycle controls](docs/screenshots/vulnerabilities.png) | ![Audit log: append-only audit table](docs/screenshots/audit-log.png) |
```

6. Commit: `git add docs/screenshots/ README.md && git commit -m "docs: add UI screenshots"`
