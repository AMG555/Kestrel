import { useState, useEffect, useContext } from 'react'
import { useNavigate } from 'react-router-dom'
import { api } from '../api.js'
import { HealthCtx } from '../App.jsx'

const STATUS_COLORS = { active: '#22c55e', archived: '#94a3b8', completed: '#3b82f6' }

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

  const parseScope = (raw) => {
    if (!raw) return null
    try {
      const parsed = JSON.parse(raw)
      if (Array.isArray(parsed)) return { targets: parsed, exclude: [], notes: '' }
      if (parsed && typeof parsed === 'object') {
        return {
          targets: Array.isArray(parsed.targets) ? parsed.targets : [],
          exclude: Array.isArray(parsed.exclude) ? parsed.exclude : [],
          notes: parsed.notes || '',
        }
      }
    } catch {
      return { targets: [String(raw)], exclude: [], notes: '' }
    }
    return null
  }

  const splitList = (value) => (value || '').split(',').map(s => s.trim()).filter(Boolean)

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

  const badge = (status) => (
    <span style={{
      fontSize: 11, padding: '2px 8px', borderRadius: 10,
      background: (STATUS_COLORS[status] || '#94a3b8') + '22',
      color: STATUS_COLORS[status] || '#94a3b8', fontWeight: 600,
    }}>{status}</span>
  )

  return (
    <div>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20 }}>
        <h2 style={{ margin: 0 }}>Projects</h2>
        {!demo && (
          <button onClick={() => setShowForm(v => !v)}>
            {showForm ? 'Cancel' : '+ New Project'}
          </button>
        )}
      </div>

      {error && <div className="error-banner" style={{ marginBottom: 12 }}>{error}</div>}

      {showForm && !demo && (
        <form onSubmit={handleCreate} style={{
          background: 'var(--surface)', border: '1px solid var(--border)',
          borderRadius: 8, padding: 16, marginBottom: 20,
          display: 'grid', gap: 10,
        }}>
          <div className="form-row" style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
            <div>
              <label style={{ fontSize: 12, color: 'var(--muted)' }}>Name *</label>
              <input value={form.name} onChange={e => setForm(f => ({ ...f, name: e.target.value }))}
                required style={{ width: '100%', marginTop: 4 }} placeholder="Project name" />
            </div>
            <div>
              <label htmlFor="project-scope" style={{ fontSize: 12, color: 'var(--muted)' }}>Scope targets (comma-separated domains/IPs/URLs)</label>
              <input id="project-scope" value={form.scope} onChange={e => setForm(f => ({ ...f, scope: e.target.value }))}
                style={{ width: '100%', marginTop: 4 }} placeholder="example.com, https://app.example.com" />
            </div>
          </div>
          <div className="form-row" style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
            <div>
              <label htmlFor="project-exclude" style={{ fontSize: 12, color: 'var(--muted)' }}>Exclusions (comma-separated, optional)</label>
              <input id="project-exclude" value={form.exclude} onChange={e => setForm(f => ({ ...f, exclude: e.target.value }))}
                style={{ width: '100%', marginTop: 4 }} placeholder="staging.example.com" />
            </div>
            <div>
              <label htmlFor="project-notes" style={{ fontSize: 12, color: 'var(--muted)' }}>Scope notes (optional)</label>
              <input id="project-notes" value={form.notes} onChange={e => setForm(f => ({ ...f, notes: e.target.value }))}
                style={{ width: '100%', marginTop: 4 }} placeholder="Authorized by SOW-2026-14; no destructive tests" />
            </div>
          </div>
          <div>
            <label htmlFor="project-description" style={{ fontSize: 12, color: 'var(--muted)' }}>Description</label>
            <textarea id="project-description" value={form.description} onChange={e => setForm(f => ({ ...f, description: e.target.value }))}
              rows={2} style={{ width: '100%', marginTop: 4 }} placeholder="Optional description" />
          </div>
          <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
            <button type="submit" disabled={saving} className="primary">
              {saving ? 'Creating…' : 'Create Project'}
            </button>
          </div>
        </form>
      )}

      {loading ? (
        <div style={{ color: 'var(--muted)', padding: 24 }}>Loading…</div>
      ) : projects.length === 0 ? (
        <div style={{ color: 'var(--muted)', padding: 24, textAlign: 'center' }}>
          No projects yet. Create one to get started.
        </div>
      ) : (
        <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0, 1fr)', gap: 12 }}>
          {projects.map(p => {
            const scope = parseScope(p.scope_json)
            const hasScope = scope && (scope.targets.length > 0 || scope.exclude.length > 0 || scope.notes)
            return (
            <div key={p.id} style={{
              background: 'var(--surface)', border: '1px solid var(--border)',
              borderRadius: 8, padding: '14px 16px',
              display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap',
              minWidth: 0, maxWidth: '100%',
            }}>
              {p.pinned && <span title="Pinned" style={{ fontSize: 14 }}>📌</span>}
              <div style={{ flex: '1 1 220px', minWidth: 0, overflowWrap: 'anywhere' }}>
                <div style={{ fontWeight: 600, fontSize: 14, marginBottom: 2 }}>{p.name}</div>
                {p.description && (
                  <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 4 }}>{p.description}</div>
                )}
                {hasScope ? (
                  <div style={{ fontSize: 11, color: 'var(--muted)' }}>
                    {scope.targets.length > 0 && <div>Scope: {scope.targets.join(', ')}</div>}
                    {scope.exclude.length > 0 && <div>Exclude: {scope.exclude.join(', ')}</div>}
                    {scope.notes && <div>Notes: {scope.notes}</div>}
                  </div>
                ) : (
                  <div style={{ fontSize: 11, color: 'var(--muted)' }}>No scope targets recorded.</div>
                )}
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                {badge(p.status || 'active')}
                <button
                  onClick={() => navigate(`/agent?project=${p.id}`)}
                  style={{ fontSize: 12, background: 'var(--surface2)', color: 'var(--accent)' }}
                  title="Run agent on this project"
                >
                  ▶ Agent
                </button>
                <button
                  onClick={() => navigate(`/conversations?project=${p.id}`)}
                  style={{ fontSize: 12 }}
                  title="View sessions for this project"
                >
                  Runs
                </button>
                {!demo && (
                  <button
                    onClick={() => navigate(`/projects/${p.id}/attack-chain`)}
                    style={{ fontSize: 12 }}
                    title="View project attack chain"
                  >
                    Attack Chain
                  </button>
                )}
                {!demo && (
                  <button
                    onClick={() => handleDelete(p.id)}
                    style={{ fontSize: 12, color: 'var(--danger)' }}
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
