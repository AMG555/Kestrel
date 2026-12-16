// A deliberately small Markdown renderer for agent output.
//
// The transcript is model prose: headings, lists, fenced code, bold and inline
// code. Rendering it as flat text made a finished report look like a draft, and
// pulling in a full Markdown library plus a sanitiser is a lot of surface for
// four constructs. This builds React nodes, so model output can never inject
// HTML, and anything it does not understand is shown verbatim rather than
// dropped.

function inline(text, keyBase) {
  const parts = String(text).split(/(\*\*[^*]+\*\*|`[^`]+`)/g)
  return parts.filter(Boolean).map((part, i) => {
    const key = `${keyBase}-${i}`
    if (part.startsWith('**') && part.endsWith('**') && part.length > 4) {
      return <strong key={key}>{part.slice(2, -2)}</strong>
    }
    if (part.startsWith('`') && part.endsWith('`') && part.length > 2) {
      return <code key={key} className="md-inline">{part.slice(1, -1)}</code>
    }
    return <span key={key}>{part}</span>
  })
}

export function Markdown({ text }) {
  const lines = String(text ?? '').split('\n')
  const blocks = []
  let para = []
  let list = null // { ordered: bool, items: [] }
  let fence = null // { lang, lines: [] }

  const flushPara = () => {
    if (para.length) {
      blocks.push({ kind: 'p', text: para.join(' ') })
      para = []
    }
  }
  const flushList = () => {
    if (list) {
      blocks.push({ kind: 'list', ...list })
      list = null
    }
  }
  const flush = () => { flushPara(); flushList() }

  for (const raw of lines) {
    const line = raw.replace(/\s+$/, '')
    if (fence) {
      if (/^\s*```/.test(line)) {
        blocks.push({ kind: 'code', lang: fence.lang, text: fence.lines.join('\n') })
        fence = null
      } else {
        fence.lines.push(raw)
      }
      continue
    }
    const open = line.match(/^\s*```(\S*)/)
    if (open) { flush(); fence = { lang: open[1] || '', lines: [] }; continue }

    if (/^\s*$/.test(line)) { flush(); continue }

    const heading = line.match(/^\s{0,3}(#{1,6})\s+(.*)$/)
    if (heading) {
      flush()
      blocks.push({ kind: 'h', level: heading[1].length, text: heading[2] })
      continue
    }
    if (/^\s{0,3}([-*_])\s*(\1\s*){2,}$/.test(line)) {
      flush()
      blocks.push({ kind: 'hr' })
      continue
    }
    const bullet = line.match(/^\s*([-*+])\s+(.*)$/)
    const numbered = line.match(/^\s*\d+[.)]\s+(.*)$/)
    if (bullet || numbered) {
      flushPara()
      const ordered = !!numbered
      if (!list || list.ordered !== ordered) { flushList(); list = { ordered, items: [] } }
      list.items.push(bullet ? bullet[2] : numbered[1])
      continue
    }
    if (line.startsWith('    ') && !para.length) {
      // Indented continuation is common in model output; keep it readable.
      para.push(line.trim())
      continue
    }
    flushList()
    para.push(line.trim())
  }
  if (fence) blocks.push({ kind: 'code', lang: fence.lang, text: fence.lines.join('\n') })
  flush()

  return (
    <div className="md">
      {blocks.map((b, i) => {
        switch (b.kind) {
          case 'code':
            return (
              <pre key={i} className="md-code">
                <code>{b.text}</code>
              </pre>
            )
          case 'h': {
            const Tag = b.level <= 1 ? 'h3' : b.level === 2 ? 'h4' : 'h5'
            return <Tag key={i} className="md-h">{inline(b.text, i)}</Tag>
          }
          case 'hr':
            return <hr key={i} className="md-hr" />
          case 'list': {
            const Tag = b.ordered ? 'ol' : 'ul'
            return (
              <Tag key={i} className="md-list">
                {b.items.map((item, j) => <li key={j}>{inline(item, `${i}-${j}`)}</li>)}
              </Tag>
            )
          }
          default:
            return <p key={i} className="md-p">{inline(b.text, i)}</p>
        }
      })}
    </div>
  )
}
