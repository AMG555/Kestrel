import { useState, useEffect, useCallback } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api.js'
import { useDialogFocus } from '../lib/useDialogFocus.js'

const STATUS_BADGE = {
  completed: 'badge-resolved',
  failed: 'badge-critical',
  running: 'badge-medium',
  pending: 'badge-info',
  cancelled: 'badge-info',
}

export default function ToolExecutionsPage() {
  const [execs, setExecs]       = useState([])
  const [total, setTotal]       = useState(0)
  const [loading, setLoading]   = useState(true)
  const [error, setError]       = useState('')
  const [filter, setFilter]     = useState({ tool_name: '', status: '' })
  const [tools, setTools]       = useState([])
  const [inspectItem, setInspectItem] = useState(null)
  const closeInspect = useCallback(() => setInspectItem(null), [])
  const dialogRef = useDialogFocus(!!inspectItem, closeInspect)

  const load = useCallback(() => {
    setLoading(true)
    const q = { limit: 100 }
    if (filter.tool_name) q.tool_name = filter.tool_name
    if (filter.status) q.status = filter.status
    api.listToolExecutions(q)
      .then(d => { setExecs(d.executions || []); setTotal(d.total || 0); setLoading(false) })
      .catch(e => { setError(e.message); setLoading(false) })
  }, [filter])

  useEffect(() => {
    api.listTools().then(d => setTools(d.tools || []))
  }, [])

  useEffect(() => { load() }, [load])

  return (
    <div>
      <header className="page-head">
        <div>
          <h1 className="page-title">Tool Executions</h1>
          <p className="page-sub">Complete audit trail of every security tool invocation.</p>
        </div>
        <div className="head-actions">
          <button className="btn" onClick={load} disabled={loading}>
            {loading ? 'Refreshing…' : '↻ Refresh'}
          </button>
        </div>
      </header>

      <div className="card exec-filters">
        <div className="exec-filter">
          <label className="field-label" htmlFor="exec-tool-filter">Tool</label>
          <select id="exec-tool-filter" value={filter.tool_name}
            onChange={e => setFilter(f => ({ ...f, tool_name: e.target.value }))}>
            <option value="">All tools</option>
            {tools.map(t => <option key={t.name} value={t.name}>{t.name}</option>)}
          </select>
        </div>
        <div className="exec-filter">
          <label className="field-label" htmlFor="exec-status-filter">Status</label>
          <select id="exec-status-filter" value={filter.status}
            onChange={e => setFilter(f => ({ ...f, status: e.target.value }))}>
            <option value="">All statuses</option>
            <option value="completed">Completed</option>
            <option value="failed">Failed</option>
            <option value="running">Running</option>
            <option value="pending">Pending</option>
          </select>
        </div>
      </div>

      {error && <div className="error-banner mb-16" role="alert">{error}</div>}

      {loading ? (
        <div className="card exec-empty">Loading…</div>
      ) : execs.length === 0 ? (
        <div className="card exec-empty">No tool executions recorded yet.</div>
      ) : (
        <>
          <div className="tool-count-row">
            <span>{total} execution{total !== 1 ? 's' : ''}</span>
          </div>
          <div className="card exec-card">
            <table className="exec-table">
              <thead>
                <tr>
                  {['Tool', 'Status', 'Duration', 'Output', 'Session', 'Started', 'Action'].map(h => (
                    <th key={h}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {execs.map((e) => (
                  <tr key={e.id}>
                    <td><strong>{e.tool_name}</strong></td>
                    <td>
                      <span className={`badge ${STATUS_BADGE[e.status] || 'badge-info'}`}>{e.status}</span>
                    </td>
                    <td className="muted">{e.duration_ms > 0 ? `${e.duration_ms}ms` : '—'}</td>
                    <td className="muted">
                      {e.output_bytes > 0 ? `${(e.output_bytes / 1024).toFixed(1)} KB` : '—'}
                      {e.output_truncated && <span className="muted" title="Truncated"> ✂</span>}
                    </td>
                    <td>
                      {e.session_id ? (
                        <Link className="exec-session" to={`/sessions/${e.session_id}`}>
                          {e.session_id.slice(0, 10)}…
                        </Link>
                      ) : '—'}
                    </td>
                    <td className="exec-time">{new Date(e.started_at).toLocaleString()}</td>
                    <td>
                      <button className="btn" onClick={() => setInspectItem(e)}>Inspect</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}

      {inspectItem && (
        <div
          className="modal-backdrop"
          onClick={e => { if (e.target === e.currentTarget) closeInspect() }}
        >
          <div
            className="modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="exec-modal-title"
            tabIndex={-1}
            ref={dialogRef}
          >
            <div className="modal-head">
              <h2 className="modal-title" id="exec-modal-title">
                {inspectItem.tool_name} — Execution Details
              </h2>
              <button className="modal-close" onClick={closeInspect} aria-label="Close execution details">✕</button>
            </div>
            <div className="modal-body">
              <div className="exec-detail-grid">
                <div><span>Status:</span> <strong>{inspectItem.status}</strong></div>
                <div><span>Duration:</span> <strong>{inspectItem.duration_ms || 0}ms</strong></div>
                <div><span>Started:</span> <strong>{new Date(inspectItem.started_at).toLocaleTimeString()}</strong></div>
              </div>

              {inspectItem.arguments_json && inspectItem.arguments_json !== '{}' && (
                <div>
                  <div className="section-title">Arguments JSON</div>
                  <pre className="exec-pre">
                    {(() => {
                      try {
                        return JSON.stringify(JSON.parse(inspectItem.arguments_json), null, 2)
                      } catch {
                        return inspectItem.arguments_json
                      }
                    })()}
                  </pre>
                </div>
              )}

              {inspectItem.result && (
                <div>
                  <div className="section-title">Execution Output</div>
                  <pre className="exec-pre">{inspectItem.result}</pre>
                </div>
              )}

              {inspectItem.error && (
                <div className="error-banner">
                  <strong>Error:</strong> {inspectItem.error}
                </div>
              )}
            </div>
            <div className="modal-foot">
              <button className="btn" onClick={closeInspect}>Close</button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
