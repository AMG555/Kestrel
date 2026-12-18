# Frontend i18n

## Current status

The React console in `web/src` is **English-only**. There is no translation
runtime, no `data-i18n` layer and no `web/static/i18n/` files in the current
tree. Earlier design notes that referenced those files were stale; this page
records the actual state so contributors do not look for a layer that is not
wired.

The backend API, CLI and report formats are language-neutral. The only
localised artifacts are user-supplied assets (CSV/XLSX import and export) and
project content.

## Adding translations later

If a frontend i18n layer is introduced, keep it small and testable:

1. Add one translation source (for example `web/src/i18n/en.json`) and a typed
   helper, instead of scattering string tables across pages.
2. Keep keys stable and semantic; update every language together.
3. Preserve readable English defaults in source so a missing key never renders
   blank.
4. Cover navigation, auth, findings, agent runs, approvals and error states
   first, then the long-tail operator pages.
5. Add a test that renders the shell with each language and checks key labels.

## Common pitfalls

- Missing keys only in one language.
- Dynamic sentences built from hardcoded fragments instead of placeholders.
- Labels that fit in one language but overflow buttons or tables in another.
- Documenting a translation layer that does not exist in the tree.
