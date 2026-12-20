import assert from 'node:assert/strict'
import { readFileSync, existsSync, statSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const root = dirname(fileURLToPath(import.meta.url))
const read = (name) => readFileSync(join(root, name), 'utf8')
const html = read('index.html')
const css = read('styles.css')
const js = read('app.js')

test('landing page declares the canonical kestrel.run.place URL and metadata', () => {
  const flat = html.replace(/\s+/g, ' ')
  assert.match(html, /^<!DOCTYPE html>/)
  assert.match(html, /<title>Kestrel — Self-Hosted AI Pentest Workbench<\/title>/)
  assert.match(flat, /<meta name="description" content="[^"]+"/)
  assert.match(html, /<link rel="canonical" href="https:\/\/kestrel\.run\.place\/"/)
  assert.match(html, /<meta property="og:url" content="https:\/\/kestrel\.run\.place\/"/)
  assert.match(html, /<meta property="og:image" content="https:\/\/kestrel\.run\.place\/og-image\.png"/)
  assert.equal((html.match(/<h1\b/g) || []).length, 1)
})

test('landing page keeps honest links to the bounded demo and self-host paths', () => {
  assert.match(html, /href="https:\/\/demo\.kestrel\.run\.place\/"/)
  assert.match(html, /href="https:\/\/github\.com\/AMG555\/Kestrel"/)
  assert.match(html, /href="https:\/\/github\.com\/AMG555\/Kestrel\/blob\/main\/INSTALL\.md"/)
  assert.match(html, /bounded showcase/i)
  assert.match(html, /Not the full tool/)
  assert.match(html, /never named/i)
  assert.match(html, /Authorized security testing only/)
  assert.doesNotMatch(html, /KESTREL_DEMO_AI|api_key|sk-[a-zA-Z0-9]{8,}/)
  assert.doesNotMatch(html, /\bTODO\b|\bFIXME\b|lorem ipsum/i)
})

test('all local landing assets and links are present', () => {
  const localRefs = new Set()
  for (const match of html.matchAll(/(?:src|href)="(\/[^"#?]*)(?:[?#][^"]*)?"/g)) {
    const path = match[1]
    if (path === '/') continue
    localRefs.add(path)
  }
  assert.ok(localRefs.size >= 4, 'expected local asset references')
  for (const path of localRefs) {
    const file = join(root, path.slice(1))
    assert.ok(existsSync(file), `missing local asset ${path}`)
    assert.ok(statSync(file).size > 0, `empty local asset ${path}`)
  }
  assert.ok(existsSync(join(root, 'robots.txt')))
  assert.ok(existsSync(join(root, 'sitemap.xml')))
  assert.match(read('robots.txt'), /Sitemap: https:\/\/kestrel\.run\.place\/sitemap\.xml/)
  assert.match(read('sitemap.xml'), /<loc>https:\/\/kestrel\.run\.place\/<\/loc>/)
})

test('landing page stays self-contained and uses safe external links', () => {
  assert.doesNotMatch(html, /<script[^>]+src="https?:/)
  assert.doesNotMatch(html, /<link[^>]+href="https?:\/\/[^"]+"[^>]+rel="stylesheet"/)
  assert.doesNotMatch(css, /@import\s+url\(["']?https?:/)
  assert.doesNotMatch(css, /url\(["']?https?:/)
  for (const match of html.matchAll(/<a\b[^>]*target="_blank"[^>]*>/g)) {
    assert.match(match[0], /rel="noreferrer"/, `external link without rel=noreferrer: ${match[0]}`)
  }
  for (const match of html.matchAll(/<a\b[^>]*href="(http:[^"]+)"/g)) {
    assert.fail(`insecure external link: ${match[1]}`)
  }
})

test('landing page interactions reference real elements and headers are locked down', () => {
  const copyTargets = [...html.matchAll(/data-copy-target="([^"]+)"/g)].map((m) => m[1])
  assert.deepEqual(copyTargets, ['cmd-source', 'cmd-docker'])
  for (const id of copyTargets) {
    assert.match(html, new RegExp(`id="${id}"`))
  }
  assert.match(js, /aria-expanded/)
  assert.match(js, /navigator\.clipboard/)
  const headers = read('_headers')
  assert.match(headers, /Content-Security-Policy: default-src 'self'/)
  assert.match(headers, /X-Frame-Options: DENY/)
  assert.match(headers, /X-Content-Type-Options: nosniff/)
  assert.match(headers, /Referrer-Policy: strict-origin-when-cross-origin/)
})
