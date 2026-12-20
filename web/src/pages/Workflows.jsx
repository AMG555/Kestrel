import { useState, useEffect } from 'react'
import { api } from '../api.js'

const DEFAULT_GRAPH = {
  nodes: [
    { id: 'start-1', type: 'start', label: 'Start', position: { x: 120, y: 60 }, config: {} },
    {
      id: 'output-1',
      type: 'output',
      label: 'Output',
      position: { x: 120, y: 180 },
      config: {
        output_key: 'result',
        source_binding: { from: 'inputs', field: 'message' },
      },
    },
  ],
  edges: [
    { id: 'edge-1', source: 'start-1', target: 'output-1' },
  ],
  config: { schema_version: 1 },
}

const NODE_COLORS = {
  start: '#0ea5e9',
  tool: '#f59e0b',
  agent: '#3b82d4',
  condition: '#8b5cf6',
  hitl: '#ef4444',
  output: '#22c55e',
  end: '#64748b',
}

function parseGraphJSON(raw) {
  try {
    const graph = typeof raw === 'string' ? JSON.parse(raw) : raw
    if (!graph || typeof graph !== 'object' || !Array.isArray(graph.nodes)) {
      return { graph: null, error: 'Graph JSON must be an object with a nodes array.' }
    }
    return { graph, error: '' }
  } catch {
    return { graph: null, error: 'Graph JSON is not valid JSON.' }
  }
}

function WorkflowCanvas({ graph }) {
  if (!graph || !Array.isArray(graph.nodes) || graph.nodes.length === 0) return null
  const nodes = graph.nodes
  const edges = Array.isArray(graph.edges) ? graph.edges : []

  const nodeMap = {}
  nodes.forEach(n => { nodeMap[n.id] = n })

  const W = 160, H = 48, PAD_X = 80, PAD_Y = 48

  const posOf = (n) => ({
    x: (n.position?.x || 0) + PAD_X,
    y: (n.position?.y || 0) + PAD_Y,
  })

  const svgW = Math.max(...nodes.map(n => (n.position?.x || 0) + W + 2 * PAD_X), 400)
  const svgH = Math.max(...nodes.map(n => (n.position?.y || 0) + H + 2 * PAD_Y), 300)

  return (
    <svg width={svgW} height={svgH} style={{ overflow: 'visible' }}>
      {edges.map((e, i) => {
        const s = nodeMap[e.source], t = nodeMap[e.target]
        if (!s || !t) return null
        const sp = posOf(s), tp = posOf(t)
        const x1 = sp.x + W / 2, y1 = sp.y + H
        const x2 = tp.x + W / 2, y2 = tp.y
        const my = (y1 + y2) / 2
        const branch = e.label || e.config?.branch || ''
        return (
          <g key={e.id || i}>
            <path d={`M${x1},${y1} C${x1},${my} ${x2},${my} ${x2},${y2}`}
              stroke="var(--border)" strokeWidth={2} fill="none" markerEnd="url(#arrow)" />
            {branch && (
              <text x={(x1 + x2) / 2} y={my} fontSize={10} fill="var(--muted)" textAnchor="middle">{branch}</text>
            )}
          </g>
        )
      })}

      {nodes.map(n => {
        const { x, y } = posOf(n)
        const color = NODE_COLORS[n.type] || '#94a3b8'
        return (
          <g key={n.id}>
            <rect x={x} y={y} width={W} height={H} rx={6}
              fill={color + '22'} stroke={color} strokeWidth={1.5} />
            <text x={x + W / 2} y={y + 16} fontSize={10} fill={color} textAnchor="middle" fontWeight={600}>
              {(n.type || 'unknown').toUpperCase()}
            </text>
            <text x={x + W / 2} y={y + 32} fontSize={11} fill="var(--text)" textAnchor="middle">
              {n.label || n.id}
            </text>
          </g>
        )
      })}

      <defs>
        <marker id="arrow" markerWidth={8} markerHeight={8} refX={6} refY={3} orient="auto">
          <path d="M0,0 L0,6 L8,3 z" fill="var(--muted)" />
        </marker>
      </defs>
    </svg>
  )
}

export default function WorkflowsPage() {
  const [workflows, setWorkflows]   = useState([])
  const [loading, setLoading]       = useState(true)
  const [error, setError]           = useState('')
  const [showForm, setShowForm]     = useState(false)
  const [form, setForm]             = useState({
    id: '',
    name: '',
    description: '',
    graphStr: JSON.stringify(DEFAULT_GRAPH, null, 2),
  })
  const [graphErr, setGraphErr]     = useState('')
  const [saving, setSaving]         = useState(false)
  const [selected, setSelected]     = useState(null)

  const load = () => {
    setLoading(true)
    api.listWorkflows().then(d => { setWorkflows(d.workflows || []); setLoading(false) })
      .catch(e => { setError(e.message); setLoading(false) })
  }

  useEffect(() => { load() }, [])

  const handleCreate = async (e) => {
    e.preventDefault()
    const parsed = parseGraphJSON(form.graphStr)
    if (parsed.error) { setGraphErr(parsed.error); return }
    setGraphErr('')
    setSaving(true)
    setError('')
    try {
      await api.createWorkflow({
        id: form.id.trim(),
        name: form.name.trim(),
        description: form.description,
        graph: parsed.graph,
      })
      setShowForm(false)
      setForm({
        id: '',
        name: '',
        description: '',
        graphStr: JSON.stringify(DEFAULT_GRAPH, null, 2),
      })
      load()
    } catch (err) {
      setError(err.message)
    } finally {
      setSaving(false)
    }
  }

  const handleDelete = async (id) => {
    if (!confirm('Delete this workflow?')) return
    setError('')
    await api.deleteWorkflow(id).catch(e => setError(e.message))
    if (selected?.id === id) setSelected(null)
    load()
  }

  const selectedGraph = selected ? parseGraphJSON(selected.graph_json) : null

  return (
    <div>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20 }}>
        <h2 style={{ margin: 0 }}>Workflows</h2>
        <button onClick={() => setShowForm(v => !v)}>{showForm ? 'Cancel' : '+ New Workflow'}</button>
      </div>
      <p style={{ color: 'var(--muted)', fontSize: 13, marginTop: -12, marginBottom: 20 }}>
        Graph-based workflow definitions managed as JSON, with a read-only preview. To run a workflow,
        bind it to an AI testing role (<code>workflow_id</code> in <code>roles/*.yaml</code> or the role API)
        and chat with that role. Use <code>POST /api/workflows/validate</code> and{' '}
        <code>POST /api/workflows/dry-run</code> to test a graph without running tools or models.
      </p>

      {error && <div className="error-banner" style={{ marginBottom: 12 }}>{error}</div>}

      {showForm && (
        <form onSubmit={handleCreate} style={{
          background: 'var(--surface)', border: '1px solid var(--border)',
          borderRadius: 8, padding: 16, marginBottom: 20, display: 'grid', gap: 10,
        }}>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
            <div>
              <label style={{ fontSize: 12, color: 'var(--muted)' }}>ID *</label>
              <input value={form.id} onChange={e => setForm(f => ({ ...f, id: e.target.value }))}
                required maxLength={128}
                placeholder="e.g. daily-recon"
                style={{ width: '100%', marginTop: 4 }} />
              <div style={{ fontSize: 11, color: 'var(--muted)', marginTop: 4 }}>
                Start with a letter or digit; use letters, digits, underscores or hyphens (max 128 bytes).
              </div>
            </div>
            <div>
              <label style={{ fontSize: 12, color: 'var(--muted)' }}>Name *</label>
              <input value={form.name} onChange={e => setForm(f => ({ ...f, name: e.target.value }))}
                required style={{ width: '100%', marginTop: 4 }} />
            </div>
          </div>
          <div>
            <label style={{ fontSize: 12, color: 'var(--muted)' }}>Description</label>
            <input value={form.description} onChange={e => setForm(f => ({ ...f, description: e.target.value }))}
              style={{ width: '100%', marginTop: 4 }} />
          </div>
          <div>
            <label style={{ fontSize: 12, color: 'var(--muted)' }}>Graph JSON</label>
            <textarea value={form.graphStr} onChange={e => setForm(f => ({ ...f, graphStr: e.target.value }))}
              rows={10} style={{ width: '100%', marginTop: 4, fontFamily: 'monospace', fontSize: 11 }} />
            {graphErr && <div style={{ color: 'var(--danger)', fontSize: 11, marginTop: 4 }}>{graphErr}</div>}
          </div>
          <div style={{ textAlign: 'right' }}>
            <button type="submit" disabled={saving} className="primary">{saving ? 'Creating…' : 'Create Workflow'}</button>
          </div>
        </form>
      )}

      <div style={{ display: 'grid', gridTemplateColumns: selected ? '300px 1fr' : '1fr', gap: 16 }}>
        <div style={{ display: 'grid', gap: 10, alignContent: 'start' }}>
          {loading ? <div style={{ color: 'var(--muted)' }}>Loading…</div>
          : workflows.length === 0 ? <div style={{ color: 'var(--muted)', textAlign: 'center', padding: 24 }}>No workflows yet.</div>
          : workflows.map(w => (
            <div key={w.id} onClick={() => setSelected(w)}
              style={{
                background: 'var(--surface)', border: `1px solid ${selected?.id === w.id ? 'var(--accent)' : 'var(--border)'}`,
                borderRadius: 8, padding: '12px 14px', cursor: 'pointer',
              }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4 }}>
                <span style={{ fontWeight: 600, fontSize: 13 }}>{w.name}</span>
                <span style={{ fontSize: 11, color: w.enabled ? '#22c55e' : 'var(--muted)' }}>
                  {w.enabled ? 'enabled' : 'disabled'}
                </span>
              </div>
              <div style={{ fontSize: 11, color: 'var(--muted)', fontFamily: 'monospace', marginBottom: 4 }}>{w.id}</div>
              {w.description && <div style={{ fontSize: 11, color: 'var(--muted)', marginBottom: 8 }}>{w.description}</div>}
              {w.validation_error && (
                <div style={{ fontSize: 11, color: 'var(--danger)', marginBottom: 8 }}>
                  Invalid graph: {w.validation_error}
                </div>
              )}
              <div style={{ display: 'flex', gap: 6 }}>
                <button onClick={e => { e.stopPropagation(); handleDelete(w.id) }}
                  style={{ fontSize: 11, padding: '3px 10px', color: 'var(--danger)' }}>Delete</button>
              </div>
            </div>
          ))}
        </div>

        {selected && (
          <div style={{ background: 'var(--surface)', border: '1px solid var(--border)', borderRadius: 8, padding: 16 }}>
            <h3 style={{ margin: '0 0 4px' }}>{selected.name}</h3>
            <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 12 }}>
              ID <code style={{ fontSize: 11 }}>{selected.id}</code> · version {selected.version}
            </div>
            {selected.description && (
              <div style={{ fontSize: 13, color: 'var(--muted)', marginBottom: 12 }}>{selected.description}</div>
            )}
            {selected.validation_error && (
              <div className="error-banner" style={{ marginBottom: 12 }}>
                Invalid graph: {selected.validation_error}
              </div>
            )}
            {selectedGraph.error ? (
              <div style={{ color: 'var(--danger)', fontSize: 12 }}>{selectedGraph.error}</div>
            ) : (
              <div style={{ overflowX: 'auto' }}>
                <WorkflowCanvas graph={selectedGraph.graph} />
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  )
}
