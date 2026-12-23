import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const webRoot = join(dirname(fileURLToPath(import.meta.url)), '..', '..')
const read = (name) => readFileSync(join(webRoot, name), 'utf8')
const html = read('index.html')
const head = html.split('</head>')[0]

test('demo shell declares crawlable metadata and canonical URLs', () => {
  const flat = html.replace(/\s+/g, ' ')
  assert.match(html, /^<!DOCTYPE html>/)
  const title = html.match(/<title>(.*?)<\/title>/s)?.[1] || ''
  assert.equal(title, 'Kestrel Live Demo — Self-Hosted AI Pentest Workbench')
  assert.ok(title.length <= 65, `title length ${title.length}`)
  const description = html.match(/<meta\s+name="description"\s+content="([^"]+)"/)?.[1] || ''
  assert.ok(description.length >= 100 && description.length <= 170, `description length ${description.length}`)
  assert.match(
    flat,
    /<meta name="robots" content="index, follow, max-image-preview:large, max-snippet:-1, max-video-preview:-1"/,
  )
  assert.match(html, /<link rel="canonical" href="https:\/\/demo\.kestrel\.run\.place\/"/)
  assert.match(html, /<link rel="sitemap" type="application\/xml" href="\/sitemap\.xml"/)
  assert.match(html, /<link rel="alternate" type="text\/plain" title="Kestrel llms\.txt"/)
  assert.match(html, /<link rel="alternate" type="text\/plain" title="Kestrel llms-full\.txt"/)
  assert.match(flat, /<meta property="og:locale" content="en_US"/)
  assert.match(flat, /<meta property="og:title" content="Kestrel Live Demo — Self-Hosted AI Pentest Workbench"/)
  assert.match(flat, /<meta property="og:image" content="https:\/\/demo\.kestrel\.run\.place\/og-image\.png"/)
  assert.match(flat, /<meta property="og:image:alt" content="[^"]+"/)
  assert.match(flat, /<meta name="twitter:card" content="summary_large_image"/)
  assert.match(flat, /<meta name="twitter:image:alt" content="[^"]+"/)
  assert.equal((html.match(/<h1\b/g) || []).length, 2, 'one loading heading and one noscript fallback heading')
})

test('demo shell structured data is valid and does not leak hosted model details', () => {
  const nodes = [...html.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)]
    .map((match) => JSON.parse(match[1]))
    .flatMap((entry) => entry['@graph'] || [entry])
  const node = (type) => nodes.find((entry) => entry['@type'] === type)
  const canonical = 'https://demo.kestrel.run.place/'
  const landing = 'https://kestrel.run.place/'
  const repo = 'https://github.com/AMG555/Kestrel'

  const app = node('SoftwareApplication')
  assert.equal(app.name, 'Kestrel')
  assert.equal(app.url, landing)
  assert.ok(app.sameAs.includes(repo))
  assert.ok(app.sameAs.includes(canonical))
  assert.equal(app.codeRepository, repo)
  assert.equal(app.offers.price, '0')
  assert.equal(app.isAccessibleForFree, true)
  assert.equal(app.license, 'https://www.gnu.org/licenses/agpl-3.0.html')
  assert.match(app.softwareRequirements, /C compiler/)
  assert.match(app.softwareRequirements, /Node\.js 22\+ only to rebuild the console/)
  assert.ok(app.featureList.some((item) => /single-agent, plan-execute and supervisor/.test(item)))
  assert.ok(app.featureList.every((item) => !/deep and supervisor/i.test(item)))

  const source = node('SoftwareSourceCode')
  assert.equal(source.codeRepository, repo)
  assert.equal(source.targetProduct['@id'], app['@id'])
  const page = node('WebPage')
  assert.equal(page.url, canonical)
  assert.equal(page.isPartOf['@id'], `${landing}#website`)
  assert.equal(page.about['@id'], app['@id'])
  assert.equal(node('FAQPage'), undefined, 'FAQPage schema belongs on the page that visibly renders the FAQ')

  assert.doesNotMatch(head, /KESTREL_DEMO_AI|OPENAI_API_KEY|ANTHROPIC_API_KEY|api_key|sk-[a-zA-Z0-9]{8,}/)
  assert.doesNotMatch(head, /\b(OpenAI|Anthropic|Ollama|vLLM|LM Studio)\b/i)
})

test('demo robots and sitemap advertise the canonical host only', () => {
  const robots = read('public/robots.txt')
  const sitemap = read('public/sitemap.xml')
  assert.match(robots, /User-agent: \*/)
  assert.match(robots, /Allow: \//)
  assert.match(robots, /Disallow: \/api\//)
  assert.match(robots, /Disallow: \/r\//)
  assert.match(robots, /Sitemap: https:\/\/demo\.kestrel\.run\.place\/sitemap\.xml/)
  assert.match(sitemap, /<loc>https:\/\/demo\.kestrel\.run\.place\/<\/loc>/)
  assert.match(sitemap, /<lastmod>2026-12-23<\/lastmod>/)
  assert.doesNotMatch(sitemap, /https:\/\/kestrel\.run\.place\//)
})
