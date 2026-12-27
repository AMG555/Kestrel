import { useState, useEffect } from 'react'
import { useParams, Link } from 'react-router-dom'
import { api } from '../api.js'

const NODE_COLORS = {
  target: '#3b82d4', exploit: '#f97316', poc: '#eab308', chain: '#8b5cf6',
  finding: '#ef4444', vulnerability: '#ef4444', auth: '#06b6d4',
  infra: '#64748b', business: '#64748b', note: '#94a3b8', missing: '#94a3b8',
}

const EDGE_TYPES = [
  'leads_to', 'depends_on', 'enables', 'exploits',
  'discovered_on', 'contains', 'part_of', 'supports',
]

const CATEGORIES = [
  'finding', 'target', 'exploit', 'poc', 'chain', 'auth', 'infra', 'business', 'note',
]

function nodeKey(n) {
  return n.fact_key || n.id
}

function normalizeNodes(rawNodes) {
  return (rawNodes || []).map(n => ({
    ...n,
    node_type: n.node_type || n.type || 'note',
    node_name: n.node_name || n.label || n.summary || n.fact_key || n.id,
    risk_score: n.risk_score || 0,
  }))
}

function normalizeEdges(rawEdges) {
  return (rawEdges || []).map(e => ({
    ...e,
    source_node_id: e.source_node_id || e.source,
    target_node_id: e.target_node_id || e.target,
    edge_type: e.edge_type || e.type,
  }))
}

export default function AttackChainPage() {
  const { id } = useParams()
  const [project, setProject]   = useState(null)
  const [nodes, setNodes]       = useState([])
  const [edges, setEdges]       = useState([])
  const [loading, setLoading]   = useState(true)
  const [error, setError]       = useState('')
  const [addNodeForm, setAddNodeForm] = useState(null)
  const [addEdgeForm, setAddEdgeForm] = useState(null)
  const [saving, setSaving]     = useState(false)
  const [promoting, setPromoting] = useState(false)
  const [promoteNotice, setPromoteNotice] = useState(null)

  const handleAutoPromote = async () => {
    const sid = window.prompt("Enter the conversation ID whose attack chain should be promoted into this project:")
    if (sid === null) return
    if (!sid.trim()) {
      setError('A conversation ID is required to promote an attack chain.')
      return
    }
    setPromoting(true)
    setPromoteNotice(null)
    setError('')
    try {
      const res = await api.promoteAttackChain(id, sid.trim())
      setPromoteNotice(
        `Auto-promoted successfully: ${res.facts_created || 0} facts created, ` +
        `${res.facts_updated || 0} updated, ${res.edges_created || 0} edges created.`
      )
      load()
    } catch (err) {
      setError(`Auto-promote failed: ${err.message}`)
    } finally {
      setPromoting(false)
    }
  }

  const load = () => {
    setLoading(true)
    Promise.all([api.getProject(id), api.getAttackChain(id)])
      .then(([pd, cd]) => {
        setProject(pd.project || pd)
        setNodes(normalizeNodes(cd.nodes))
        setEdges(normalizeEdges(cd.edges))
        setLoading(false)
      })
      .catch(e => { setError(e.message); setLoading(false) })
  }

  useEffect(() => { load() }, [id])

  const handleAddNode = async (e) => {
    e.preventDefault()
    setSaving(true)
    setError('')
    try {
      await api.addChainNode(id, {
        fact_key: addNodeForm.fact_key.trim(),
        category: addNodeForm.category || 'note',
        summary: addNodeForm.summary.trim(),
        confidence: addNodeForm.confidence || 'tentative',
      })
      setAddNodeForm(null)
      load()
    } catch (err) {
      setError(err.message)
    } finally {
      setSaving(false)
    }
  }

  const handleAddEdge = async (e) => {
    e.preventDefault()
    setSaving(true)
    setError('')
    try {
      await api.addChainEdge(id, {
        source_fact_key: addEdgeForm.source_fact_key,
        target_fact_key: addEdgeForm.target_fact_key,
        edge_type: addEdgeForm.edge_type || 'leads_to',
        confidence: addEdgeForm.confidence || 'tentative',
      })
      setAddEdgeForm(null)
      load()
    } catch (err) {
      setError(err.message)
    } finally {
      setSaving(false)
    }
  }

  // Simple layered layout for SVG rendering
  const inDegree = {}
  nodes.forEach(n => { inDegree[n.id] = 0 })
  edges.forEach(e => { inDegree[e.target_node_id] = (inDegree[e.target_node_id] || 0) + 1 })

  const layers = []
  const assigned = {}
  let queue = nodes.filter(n => inDegree[n.id] === 0).map(n => n.id)
  while (queue.length > 0) {
    layers.push([...queue])
    queue.forEach(nid => { assigned[nid] = true })
    const next = []
    edges.forEach(e => {
      if (assigned[e.source_node_id] && !assigned[e.target_node_id]) {
        if (!next.includes(e.target_node_id)) next.push(e.target_node_id)
      }
    })
    queue = next
  }
  nodes.forEach(n => { if (!assigned[n.id]) { layers.push([n.id]) } })

  const positions = {}
  const NW = 150, NH = 48, HGAP = 170, VGAP = 90, PAD = 40
  layers.forEach((layer, li) => {
    const y = PAD + li * (NH + VGAP)
    layer.forEach((nid, ni) => {
      const x = PAD + ni * (NW + HGAP)
      positions[nid] = { x, y }
    })
  })

  const svgW = Math.max(...Object.values(positions).map(p => p.x + NW + PAD), 400)
  const svgH = Math.max(...Object.values(positions).map(p => p.y + NH + PAD), 200)

  return (
    <div>
      <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 20 }}>
        <Link to="/projects" style={{ color: 'var(--muted)', fontSize: 13, textDecoration: 'none' }}>← Projects</Link>
        <h2 style={{ margin: 0 }}>Attack Chain — {project?.name || '…'}</h2>
      </div>

      {error && <div className="error-banner" style={{ marginBottom: 12 }}>{error}</div>}
      {promoteNotice && (
        <div style={{ background: '#064e3b33', border: '1px solid #059669', color: '#6ee7b7', padding: '10px 14px', borderRadius: '6px', marginBottom: 12, fontSize: '13px' }}>
          {promoteNotice}
        </div>
      )}

      {/* Controls */}
      <div style={{ display: 'flex', gap: 8, marginBottom: 16 }}>
        <button onClick={() => setAddNodeForm({ fact_key: '', category: 'finding', summary: '', confidence: 'tentative' })}>+ Add Node</button>
        {nodes.length >= 2 && (
          <button onClick={() => setAddEdgeForm({ source_fact_key: '', target_fact_key: '', edge_type: 'leads_to', confidence: 'tentative' })}>+ Add Edge</button>
        )}
        <button
          onClick={handleAutoPromote}
          disabled={promoting}
          style={{ background: '#7c3aed', color: '#ffffff', border: 'none', borderRadius: '4px', padding: '6px 12px', cursor: promoting ? 'not-allowed' : 'pointer', fontWeight: 500 }}
        >
          {promoting ? 'Promoting...' : '⚡ Auto-Promote Session'}
        </button>
      </div>

      {addNodeForm && (
        <form onSubmit={handleAddNode} style={{
          background: 'var(--surface)', border: '1px solid var(--border)',
          borderRadius: 8, padding: 14, marginBottom: 16,
          display: 'grid', gridTemplateColumns: '1.2fr 1fr 2fr 1fr', gap: 10,
        }}>
          <div>
            <label htmlFor="chain-fact-key" style={{ fontSize: 11, color: 'var(--muted)' }}>Fact Key *</label>
            <input id="chain-fact-key" value={addNodeForm.fact_key} required
              onChange={e => setAddNodeForm(f => ({ ...f, fact_key: e.target.value }))}
              style={{ width: '100%', marginTop: 4 }} placeholder="finding/sqli-login" />
          </div>
          <div>
            <label htmlFor="chain-category" style={{ fontSize: 11, color: 'var(--muted)' }}>Category</label>
            <select id="chain-category" value={addNodeForm.category}
              onChange={e => setAddNodeForm(f => ({ ...f, category: e.target.value }))}
              style={{ width: '100%', marginTop: 4 }}>
              {CATEGORIES.map(t => (
                <option key={t} value={t}>{t}</option>
              ))}
            </select>
          </div>
          <div>
            <label htmlFor="chain-summary" style={{ fontSize: 11, color: 'var(--muted)' }}>Summary *</label>
            <input id="chain-summary" value={addNodeForm.summary} required
              onChange={e => setAddNodeForm(f => ({ ...f, summary: e.target.value }))}
              style={{ width: '100%', marginTop: 4 }} placeholder="Short description of the node" />
          </div>
          <div>
            <label htmlFor="chain-confidence" style={{ fontSize: 11, color: 'var(--muted)' }}>Confidence</label>
            <select id="chain-confidence" value={addNodeForm.confidence}
              onChange={e => setAddNodeForm(f => ({ ...f, confidence: e.target.value }))}
              style={{ width: '100%', marginTop: 4 }}>
              <option value="tentative">tentative</option>
              <option value="confirmed">confirmed</option>
            </select>
          </div>
          <div style={{ gridColumn: 'span 4', display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
            <button type="button" onClick={() => setAddNodeForm(null)}>Cancel</button>
            <button type="submit" disabled={saving} className="primary">{saving ? 'Adding…' : 'Add Node'}</button>
          </div>
        </form>
      )}

      {addEdgeForm && (
        <form onSubmit={handleAddEdge} style={{
          background: 'var(--surface)', border: '1px solid var(--border)',
          borderRadius: 8, padding: 14, marginBottom: 16,
          display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 10,
        }}>
          <div>
            <label htmlFor="chain-source" style={{ fontSize: 11, color: 'var(--muted)' }}>Source Node *</label>
            <select id="chain-source" value={addEdgeForm.source_fact_key} required
              onChange={e => setAddEdgeForm(f => ({ ...f, source_fact_key: e.target.value }))}
              style={{ width: '100%', marginTop: 4 }}>
              <option value="">-- select --</option>
              {nodes.map(n => <option key={n.id} value={nodeKey(n)}>{n.node_name} ({n.node_type})</option>)}
            </select>
          </div>
          <div>
            <label htmlFor="chain-target" style={{ fontSize: 11, color: 'var(--muted)' }}>Target Node *</label>
            <select id="chain-target" value={addEdgeForm.target_fact_key} required
              onChange={e => setAddEdgeForm(f => ({ ...f, target_fact_key: e.target.value }))}
              style={{ width: '100%', marginTop: 4 }}>
              <option value="">-- select --</option>
              {nodes.map(n => <option key={n.id} value={nodeKey(n)}>{n.node_name} ({n.node_type})</option>)}
            </select>
          </div>
          <div>
            <label htmlFor="chain-edge-type" style={{ fontSize: 11, color: 'var(--muted)' }}>Edge Type</label>
            <select id="chain-edge-type" value={addEdgeForm.edge_type}
              onChange={e => setAddEdgeForm(f => ({ ...f, edge_type: e.target.value }))}
              style={{ width: '100%', marginTop: 4 }}>
              {EDGE_TYPES.map(t => <option key={t} value={t}>{t}</option>)}
            </select>
          </div>
          <div>
            <label htmlFor="chain-edge-confidence" style={{ fontSize: 11, color: 'var(--muted)' }}>Confidence</label>
            <select id="chain-edge-confidence" value={addEdgeForm.confidence}
              onChange={e => setAddEdgeForm(f => ({ ...f, confidence: e.target.value }))}
              style={{ width: '100%', marginTop: 4 }}>
              <option value="tentative">tentative</option>
              <option value="confirmed">confirmed</option>
            </select>
          </div>
          <div style={{ gridColumn: 'span 4', display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
            <button type="button" onClick={() => setAddEdgeForm(null)}>Cancel</button>
            <button type="submit" disabled={saving} className="primary">{saving ? 'Adding…' : 'Add Edge'}</button>
          </div>
        </form>
      )}

      {loading ? (
        <div style={{ color: 'var(--muted)', padding: 24 }}>Loading…</div>
      ) : nodes.length === 0 ? (
        <div style={{ color: 'var(--muted)', padding: 24, textAlign: 'center' }}>
          No nodes yet. Add the first fact node to start the attack chain.
        </div>
      ) : (
        <div style={{ background: 'var(--surface)', border: '1px solid var(--border)', borderRadius: 8, overflowX: 'auto', padding: 12 }}>
          <svg width={svgW} height={svgH}>
            <defs>
              <marker id="arrowhead" markerWidth="10" markerHeight="7" refX="9" refY="3.5" orient="auto">
                <polygon points="0 0, 10 3.5, 0 7" fill="var(--muted)" />
              </marker>
            </defs>

            {edges.map(e => {
              const sp = positions[e.source_node_id]
              const tp = positions[e.target_node_id]
              if (!sp || !tp) return null
              const x1 = sp.x + NW / 2, y1 = sp.y + NH
              const x2 = tp.x + NW / 2, y2 = tp.y
              return (
                <g key={e.id}>
                  <line x1={x1} y1={y1} x2={x2} y2={y2}
                    stroke="var(--border)" strokeWidth={1.5} markerEnd="url(#arrowhead)" />
                  <text x={(x1 + x2) / 2 + 4} y={(y1 + y2) / 2}
                    fontSize={9} fill="var(--muted)">{e.edge_type}</text>
                </g>
              )
            })}

            {nodes.map(n => {
              const pos = positions[n.id]
              if (!pos) return null
              const color = NODE_COLORS[n.node_type] || '#94a3b8'
              const label = n.node_name || n.fact_key || n.id
              return (
                <g key={n.id}>
                  <rect x={pos.x} y={pos.y} width={NW} height={NH} rx={6}
                    fill={color + '22'} stroke={color} strokeWidth={1.5} />
                  <text x={pos.x + NW / 2} y={pos.y + 14}
                    fontSize={9} fontWeight={700} fill={color} textAnchor="middle">
                    {(n.node_type || 'note').toUpperCase()}
                  </text>
                  <text x={pos.x + NW / 2} y={pos.y + 29}
                    fontSize={11} fill="var(--text)" textAnchor="middle">
                    {label.length > 18 ? label.slice(0, 17) + '…' : label}
                  </text>
                  {n.risk_score > 0 && (
                    <text x={pos.x + NW - 6} y={pos.y + 14}
                      fontSize={9} fill={color} textAnchor="end" fontWeight={700}>
                      {n.risk_score}
                    </text>
                  )}
                </g>
              )
            })}
          </svg>
        </div>
      )}

      {/* Node list table */}
      {nodes.length > 0 && (
        <div style={{ marginTop: 20 }}>
          <h3 style={{ fontSize: 14, marginBottom: 10 }}>Nodes ({nodes.length})</h3>
          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12 }}>
            <thead>
              <tr style={{ background: 'var(--surface)', borderBottom: '1px solid var(--border)' }}>
                {['Type', 'Fact Key', 'Summary', 'Confidence'].map(h => (
                  <th key={h} style={{ padding: '6px 10px', textAlign: 'left', color: 'var(--muted)', fontWeight: 600 }}>{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {nodes.map(n => (
                <tr key={n.id} style={{ borderBottom: '1px solid var(--border)' }}>
                  <td style={{ padding: '6px 10px' }}>
                    <span style={{ color: NODE_COLORS[n.node_type] || '#94a3b8', fontWeight: 600 }}>{n.node_type}</span>
                  </td>
                  <td style={{ padding: '6px 10px', fontFamily: 'monospace', fontSize: 11 }}>{nodeKey(n)}</td>
                  <td style={{ padding: '6px 10px' }}>{n.summary || n.node_name}</td>
                  <td style={{ padding: '6px 10px', color: 'var(--muted)' }}>{n.confidence || '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
