import { useState, useEffect, useContext, useCallback } from 'react'
import { api } from '../api'
import { HealthCtx } from '../App.jsx'
import { categoryLabel, filterTools, toolCommandLine } from '../lib/tools.js'
import { useDialogFocus } from '../lib/useDialogFocus.js'

const CATEGORIES = [
  { id: '', label: 'All Categories' },
  { id: 'reconnaissance', label: 'Reconnaissance' },
  { id: 'scanning', label: 'Port & Service Scanning' },
  { id: 'content_discovery', label: 'Content & Directory Fuzzing' },
  { id: 'vulnerability_audit', label: 'Vulnerability Audit' },
  { id: 'cloud_container', label: 'Cloud & Container' },
  { id: 'binary_reversing', label: 'Binary & Reverse Engineering' },
  { id: 'credential_assessment', label: 'Credential Assessment' },
  { id: 'general_security', label: 'General Utilities' },
]

export default function Tools() {
  const health = useContext(HealthCtx) || {}
  const demo = !!health.demo
  const [tools, setTools] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [search, setSearch] = useState('')
  const [category, setCategory] = useState('')
  const [selectedTool, setSelectedTool] = useState(null)
  const [executing, setExecuting] = useState(false)
  const [execResult, setExecResult] = useState(null)
  const [execArgs, setExecArgs] = useState({})
  const closeDetail = useCallback(() => setSelectedTool(null), [])
  const dialogRef = useDialogFocus(!!selectedTool, closeDetail)

  const loadTools = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      // The catalog endpoint is paginated (20 per page by default). Load every
      // page so the search box filters the full catalog rather than page one.
      const base = { page_size: 100 }
      if (category) base.category = category
      const all = []
      for (let page = 1; page <= 20; page++) {
        const data = await api.listToolCatalog({ ...base, page })
        const batch = data.tools || []
        all.push(...batch)
        const totalPages = data.total_pages || 1
        if (page >= totalPages || batch.length === 0) break
      }
      setTools(all)
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }, [category])

  useEffect(() => { loadTools() }, [loadTools])

  const filtered = filterTools(tools, search)

  function openDetail(tool) {
    setSelectedTool(tool)
    setExecResult(null)
    const initialArgs = {}
    if (tool.parameters) {
      tool.parameters.forEach(p => {
        if (p.default !== undefined) initialArgs[p.name] = p.default
      })
    }
    setExecArgs(initialArgs)
  }

  async function runQuickTest() {
    if (!selectedTool) return
    setExecuting(true)
    setExecResult(null)
    try {
      const res = await api.executeTool(selectedTool.name, execArgs)
      setExecResult(res)
    } catch (err) {
      setExecResult({ error: err.message })
    } finally {
      setExecuting(false)
    }
  }

  return (
    <div>
      <header className="page-head">
        <div>
          <h1 className="page-title">Tools Catalog</h1>
          <p className="page-sub">
            Declarative security tool recipes with flag parameters, input schemas and role scoping.
            Kestrel orchestrates the tools you install; it does not ship scanner binaries.
          </p>
        </div>
        <div className="head-actions">
          <button className="btn" onClick={loadTools} disabled={loading}>
            {loading ? 'Refreshing…' : 'Refresh'}
          </button>
        </div>
      </header>

      <div className="card tool-toolbar">
        <div className="tool-search">
          <label htmlFor="tool-search" className="field-label">Search recipes</label>
          <input
            id="tool-search"
            type="search"
            placeholder="Search by name, command or description (nmap, nuclei, sqlmap, ffuf…)"
            value={search}
            onChange={e => setSearch(e.target.value)}
          />
        </div>
        <div className="tool-chips" role="group" aria-label="Filter by category">
          {CATEGORIES.map(cat => (
            <button
              key={cat.id}
              type="button"
              className={`chip${category === cat.id ? ' active' : ''}`}
              aria-pressed={category === cat.id}
              onClick={() => setCategory(cat.id)}
            >
              {cat.label}
            </button>
          ))}
        </div>
      </div>

      <div className="tool-count-row">
        <span>Showing <strong>{filtered.length}</strong> tool recipe{filtered.length === 1 ? '' : 's'}</span>
        <span className="muted">Declarative schemas · role-scoped</span>
      </div>

      {error && (
        <div className="error-banner mb-16" role="alert">{error}</div>
      )}

      {loading ? (
        <div className="card empty-line">Loading tool recipes…</div>
      ) : filtered.length === 0 ? (
        <div className="card empty-line">
          No tool recipes matched your criteria.
          {search && <> <button className="btn" onClick={() => setSearch('')}>Clear search</button></>}
        </div>
      ) : (
        <div className="tool-grid">
          {filtered.map(tool => (
            <button
              type="button"
              key={tool.name}
              className="tool-card"
              onClick={() => openDetail(tool)}
              aria-label={`View ${tool.name} recipe`}
            >
              <div>
                <div className="tool-card-head">
                  <h2 className="tool-name">{tool.name}</h2>
                  <span className="badge badge-info tool-cat">{categoryLabel(tool.category)}</span>
                </div>
                <code className="tool-command">{toolCommandLine(tool) || tool.name}</code>
                <p className="tool-desc">{tool.short_description || 'No description provided.'}</p>
              </div>
              <div className="tool-card-foot">
                <span>{tool.parameters ? tool.parameters.length : 0} parameter{tool.parameters?.length === 1 ? '' : 's'}</span>
                <span className="view">View schema →</span>
              </div>
            </button>
          ))}
        </div>
      )}

      {selectedTool && (
        <div
          className="modal-backdrop"
          onClick={e => { if (e.target === e.currentTarget) closeDetail() }}
        >
          <div className="modal" role="dialog" aria-modal="true" aria-labelledby="tool-modal-title" tabIndex={-1} ref={dialogRef}>
            <div className="modal-head">
              <div>
                <h2 className="modal-title" id="tool-modal-title">Recipe: {selectedTool.name}</h2>
                <span className="muted" style={{ fontSize: 12, textTransform: 'capitalize' }}>
                  {categoryLabel(selectedTool.category)}
                </span>
              </div>
              <button className="modal-close" onClick={closeDetail} aria-label="Close recipe details">✕</button>
            </div>

            <div className="modal-body">
              <div>
                <div className="field-label">Command template</div>
                <code className="code-banner">{toolCommandLine(selectedTool) || selectedTool.name}</code>
              </div>

              <div>
                <div className="field-label">Description</div>
                <div className="tool-description">
                  {selectedTool.description || selectedTool.short_description || 'No description available.'}
                </div>
              </div>

              <div>
                <div className="field-label" style={{ marginBottom: 8 }}>
                  Parameter specification ({selectedTool.parameters ? selectedTool.parameters.length : 0})
                </div>
                {selectedTool.parameters && selectedTool.parameters.length > 0 ? (
                  <div className="tool-params">
                    <table>
                      <thead>
                        <tr>
                          <th>Name</th>
                          <th>Flag / format</th>
                          <th>Type</th>
                          <th>Required</th>
                          <th>Description</th>
                        </tr>
                      </thead>
                      <tbody>
                        {selectedTool.parameters.map(p => (
                          <tr key={p.name}>
                            <td style={{ color: 'var(--accent)', fontWeight: 550 }}>{p.name}</td>
                            <td style={{ fontFamily: 'var(--mono)' }}>{p.flag || p.format || '-'}</td>
                            <td>{p.type}</td>
                            <td>
                              {p.required
                                ? <span className="badge badge-critical">Yes</span>
                                : <span className="muted">No</span>}
                            </td>
                            <td className="muted">{p.description}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <p className="empty-line">No parameters defined for this recipe.</p>
                )}
              </div>

              {demo ? (
                <div className="verify-panel">
                  Tool execution is disabled in the public demo. Self-host Kestrel to run tool recipes
                  against your own authorized scope.
                </div>
              ) : (
                <div>
                  <div className="field-label" style={{ marginBottom: 8 }}>Quick test execution</div>
                  <div className="tool-test-grid">
                    {(selectedTool.parameters || []).map(p => (
                      <div key={p.name}>
                        <label htmlFor={`arg-${p.name}`} style={{ display: 'block', fontSize: 11.5, marginBottom: 4 }}>
                          {p.name} {p.required && <span style={{ color: 'var(--danger)' }} aria-hidden="true">*</span>}
                        </label>
                        <input
                          id={`arg-${p.name}`}
                          type="text"
                          placeholder={p.description ? p.description.slice(0, 30) + '…' : ''}
                          value={execArgs[p.name] || ''}
                          onChange={e => setExecArgs({ ...execArgs, [p.name]: e.target.value })}
                        />
                      </div>
                    ))}
                  </div>
                  <button className="primary" onClick={runQuickTest} disabled={executing}>
                    {executing ? 'Executing…' : 'Run tool test'}
                  </button>

                  {execResult && (
                    <div style={{ marginTop: 12 }}>
                      <div className="field-label">Execution output</div>
                      <pre
                        className="tool-output"
                        style={{ color: execResult.error ? 'var(--danger)' : 'var(--text)', marginTop: 4 }}
                      >
                        {execResult.error || JSON.stringify(execResult, null, 2)}
                      </pre>
                    </div>
                  )}
                </div>
              )}
            </div>

            <div className="modal-foot">
              <button className="btn" onClick={closeDetail}>Close</button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
