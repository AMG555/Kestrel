import { useState, useEffect, useContext } from 'react'
import { useNavigate } from 'react-router-dom'
import { api } from '../api.js'
import { HealthCtx } from '../App.jsx'
import { parseScope, splitList } from '../lib/projects.js'

const STATUS_BADGE = { active: 'badge-active', archived: 'badge-info', completed: 'badge-resolved' }

export default function ProjectsPage() {
  const health = useContext(HealthCtx) || {}
  const demo = !!health.demo
  const [projects, setProjects] = useState([])
  const [loading, setLoading]   = useState(true)
  const [error, setError]       = useState('')
  const [showForm, setShowForm] = useState(false)
  const [form, setForm]         = useState({ name: '', description: '', scope: '', exclude: '', notes: '' })
  const [saving, setSaving]     = useState(false)
  const navigate = useNavigate()

  const load = () => {
    setLoading(true)
    api.listProjects().then(d => { setProjects(d.projects || []); setLoading(false) })
      .catch(e => { setError(e.message); setLoading(false) })
  }

  useEffect(() => { load() }, [])

  const handleCreate = async (e) => {
    e.preventDefault()
    setSaving(true)
    setError('')
    try {
      const scope = {
        targets: splitList(form.scope),
        exclude: splitList(form.exclude),
        notes: form.notes.trim(),
      }
      await api.createProject({
        name: form.name,
        description: form.description,
        scope_json: JSON.stringify(scope),
      })
      setForm({ name: '', description: '', scope: '', exclude: '', notes: '' })
      setShowForm(false)
      load()
    } catch (err) {
      setError(err.message)
    } finally {
      setSaving(false)
    }
  }

  const handleDelete = async (id) => {
    if (!confirm('Delete this project and all its data?')) return
    await api.deleteProject(id).catch(e => setError(e.message))
    load()
  }

  return (
    <div>
      <header className="page-head">
        <div>
          <h1 className="page-title">Projects</h1>
          <p className="page-sub">Engagements, recorded scope and the runs that belong to them.</p>
        </div>
        {!demo && (
          <div className="head-actions">
            <button className="btn primary" onClick={() => setShowForm(v => !v)}>
              {showForm ? 'Cancel' : '+ New Project'}
            </button>
          </div>
        )}
      </header>

      {error && <div className="error-banner mb-16" role="alert">{error}</div>}

      {showForm && !demo && (
        <form onSubmit={handleCreate} className="card project-form">
          <div className="form-row">
            <div>
              <label className="field-label" htmlFor="project-name">Name *</label>
              <input id="project-name" value={form.name}
                onChange={e => setForm(f => ({ ...f, name: e.target.value }))}
                required placeholder="Project name" />
            </div>
            <div>
              <label className="field-label" htmlFor="project-scope">
                Scope targets (comma-separated domains/IPs/URLs)
              </label>
              <input id="project-scope" value={form.scope}
                onChange={e => setForm(f => ({ ...f, scope: e.target.value }))}
                placeholder="example.com, https://app.example.com" />
            </div>
          </div>
          <div className="form-row">
            <div>
              <label className="field-label" htmlFor="project-exclude">Exclusions (comma-separated, optional)</label>
              <input id="project-exclude" value={form.exclude}
                onChange={e => setForm(f => ({ ...f, exclude: e.target.value }))}
                placeholder="staging.example.com" />
            </div>
            <div>
              <label className="field-label" htmlFor="project-notes">Scope notes (optional)</label>
              <input id="project-notes" value={form.notes}
                onChange={e => setForm(f => ({ ...f, notes: e.target.value }))}
                placeholder="Authorized by SOW-2026-14; no destructive tests" />
            </div>
          </div>
          <div>
            <label className="field-label" htmlFor="project-description">Description</label>
            <textarea id="project-description" value={form.description} rows={2}
              onChange={e => setForm(f => ({ ...f, description: e.target.value }))}
              placeholder="Optional description" />
          </div>
          <div className="project-form-actions">
            <button type="button" className="btn" onClick={() => setShowForm(false)}>Cancel</button>
            <button type="submit" disabled={saving} className="btn primary">
              {saving ? 'Creating…' : 'Create Project'}
            </button>
          </div>
        </form>
      )}

      {loading ? (
        <div className="card project-empty">Loading…</div>
      ) : projects.length === 0 ? (
        <div className="card project-empty">No projects yet. Create one to get started.</div>
      ) : (
        <div className="project-list">
          {projects.map(p => {
            const scope = parseScope(p.scope_json)
            const hasScope = scope && (scope.targets.length > 0 || scope.exclude.length > 0 || scope.notes)
            return (
              <div key={p.id} className="card project-card">
                {p.pinned && <span title="Pinned" aria-label="Pinned">📌</span>}
                <div className="project-main">
                  <div className="project-name">{p.name}</div>
                  {p.description && <div className="project-desc">{p.description}</div>}
                  {hasScope ? (
                    <div className="project-scope">
                      {scope.targets.length > 0 && <div>Scope: {scope.targets.join(', ')}</div>}
                      {scope.exclude.length > 0 && <div>Exclude: {scope.exclude.join(', ')}</div>}
                      {scope.notes && <div>Notes: {scope.notes}</div>}
                    </div>
                  ) : (
                    <div className="project-scope">No scope targets recorded.</div>
                  )}
                </div>
                <div className="project-actions">
                  <span className={`badge ${STATUS_BADGE[p.status || 'active'] || 'badge-info'}`}>
                    {p.status || 'active'}
                  </span>
                  <button
                    className="btn"
                    onClick={() => navigate(`/agent?project=${p.id}`)}
                    title="Run agent on this project"
                  >
                    ▶ Agent
                  </button>
                  <button
                    className="btn"
                    onClick={() => navigate(`/conversations?project=${p.id}`)}
                    title="View sessions for this project"
                  >
                    Runs
                  </button>
                  {!demo && (
                    <button
                      className="btn"
                      onClick={() => navigate(`/projects/${p.id}/attack-chain`)}
                      title="View project attack chain"
                    >
                      Attack Chain
                    </button>
                  )}
                  {!demo && (
                    <button
                      className="btn"
                      onClick={() => handleDelete(p.id)}
                    >
                      Delete
                    </button>
                  )}
                </div>
              </div>
            )
          })}
        </div>
      )}
    </div>
  )
}
