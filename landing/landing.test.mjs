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

const decode = (value) =>
  value
    .replace(/<[^>]+>/g, ' ')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/\s+/g, ' ')
    .trim()

const jsonLd = [...html.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)]
  .map((m) => JSON.parse(m[1]))
  .flatMap((entry) => entry['@graph'] || [entry])
const node = (type) => jsonLd.find((entry) => entry['@type'] === type)

test('landing page declares the canonical kestrel.run.place URL and metadata', () => {
  const flat = html.replace(/\s+/g, ' ')
  assert.match(html, /^<!DOCTYPE html>/)
  assert.match(html, /<title>Kestrel — Open-Source Self-Hosted AI Pentest Workbench<\/title>/)
  assert.match(flat, /<meta name="description" content="[^"]+"/)
  assert.match(flat, /<meta name="robots" content="index, follow, max-image-preview:large, max-snippet:-1, max-video-preview:-1"/)
  assert.match(flat, /<meta name="author" content="Kestrel Contributors"/)
  assert.match(html, /<link rel="canonical" href="https:\/\/kestrel\.run\.place\/"/)
  assert.match(html, /<link rel="sitemap" type="application\/xml" href="\/sitemap\.xml"/)
  assert.match(html, /<link rel="alternate" type="text\/plain" title="Kestrel llms\.txt"/)
  assert.match(html, /<meta property="og:url" content="https:\/\/kestrel\.run\.place\/"/)
  assert.match(html, /<meta property="og:locale" content="en_US"/)
  assert.match(html, /<meta property="og:image" content="https:\/\/kestrel\.run\.place\/og-image\.png"/)
  assert.match(flat, /<meta property="og:image:alt" content="[^"]+"/)
  assert.match(flat, /<meta name="twitter:card" content="summary_large_image"/)
  assert.match(html, /<meta name="twitter:image:alt" content="[^"]+"/)
  assert.equal((html.match(/<h1\b/g) || []).length, 1)
  const description = html.match(/<meta\s+name="description"\s+content="([^"]+)"/)[1]
  assert.ok(description.length >= 100 && description.length <= 170, `description length ${description.length}`)
  const imgs = [...html.matchAll(/<img\b[^>]*>/g)]
  assert.ok(imgs.length > 0)
  for (const img of imgs) {
    assert.match(img[0], /\balt="[^"]*"/)
    assert.match(img[0], /\bwidth="\d+"/)
    assert.match(img[0], /\bheight="\d+"/)
  }
})

test('landing page structured data matches the product and visible FAQ', () => {
  assert.equal(jsonLd.length >= 6, true)
  const canonical = 'https://kestrel.run.place/'
  const repo = 'https://github.com/AMG555/Kestrel'
  const website = node('WebSite')
  assert.equal(website.url, canonical)
  assert.equal(website.inLanguage, 'en')
  const webpage = node('WebPage')
  assert.equal(webpage.url, canonical)
  assert.equal(webpage.isPartOf['@id'], website['@id'])
  const app = node('SoftwareApplication')
  assert.equal(app.name, 'Kestrel')
  assert.equal(app.url, canonical)
  assert.equal(app.codeRepository, repo)
  assert.equal(app.downloadUrl, `${repo}/releases`)
  assert.equal(app.license, 'https://www.gnu.org/licenses/agpl-3.0.html')
  assert.equal(app.isAccessibleForFree, true)
  assert.equal(app.offers.price, '0')
  assert.ok(app.sameAs.includes(repo))
  assert.ok(app.sameAs.includes('https://demo.kestrel.run.place/'))
  assert.ok(app.featureList.length >= 8)
  const source = node('SoftwareSourceCode')
  assert.equal(source.codeRepository, repo)
  assert.equal(source.license, app.license)
  assert.equal(source.targetProduct['@id'], app['@id'])

  const visibleFaq = [
    ...html.matchAll(/<details\b[^>]*>\s*<summary>([\s\S]*?)<\/summary>\s*<p>([\s\S]*?)<\/p>\s*<\/details>/g),
  ].map((match) => ({ question: decode(match[1]), answer: decode(match[2]) }))
  const schemaFaq = node('FAQPage').mainEntity.map((entry) => ({
    question: decode(entry.name),
    answer: decode(entry.acceptedAnswer.text),
  }))
  assert.ok(visibleFaq.length >= 10)
  assert.deepEqual(schemaFaq, visibleFaq)
  assert.ok(visibleFaq.some(({ question }) => /self-hosted/i.test(question)))
  assert.ok(visibleFaq.some(({ question }) => /CI\/CD/i.test(question)))
})

test('landing page anchors resolve and stay self-contained', () => {
  const ids = new Set([...html.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]))
  for (const match of html.matchAll(/href="#([^"]+)"/g)) {
    assert.ok(ids.has(match[1]), `missing anchor target #${match[1]}`)
  }
  assert.ok(ids.has('audience'))
  assert.ok(ids.has('faq'))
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
  assert.match(headers, /Strict-Transport-Security: max-age=31536000/)
})
