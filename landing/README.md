# Kestrel landing page

Static, dependency-free landing page for <https://kestrel.run.place>. No build
step: the files in this directory are the deployed site.

## Preview locally

```bash
python3 -m http.server 4173 --directory landing
# open http://127.0.0.1:4173/
```

## Checks

```bash
node --test landing/landing.test.mjs
```

The checks cover canonical metadata, structured data matching the visible FAQ,
CTA targets, local asset references, safe external links, headers and
honest-demo wording. Keep the hosted demo at <https://demo.kestrel.run.place>
as a bounded showcase: it is not the full tool.

## Deploy

Upload this directory as a static site. `robots.txt`, `sitemap.xml` and
`_headers` are included. Do not add model names, vendor keys or deployment host
details for the hosted demo here.
