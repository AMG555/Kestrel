import { useState, useEffect } from 'react'
import { api } from '../api.js'
import { buildRolePayload, permissionOptions, scopeOptions } from '../lib/roles.js'

export default function RolesPage() {
  const [roles, setRoles] = useState([])
  const [permissions, setPermissions] = useState([])
  const [scopes, setScopes] = useState(['all', 'assigned', 'own'])
  const [error, setError] = useState('')
  const [showForm, setShowForm] = useState(false)
  const [form, setForm] = useState({ name: '', description: '', scope: 'assigned', permissions: [] })
  const [saving, setSaving] = useState(false)

  const load = () => {
    api.listRoles().then(d => setRoles(d.roles || [])).catch(err => setError(err.message))
  }

  useEffect(() => {
    load()
    api.rbacMetadata()
      .then(d => {
        setPermissions(permissionOptions(d))
        setScopes(scopeOptions(d))
      })
      .catch(err => setError(err.message))
  }, [])

  const togglePermission = (key) =>
    setForm(f => ({
      ...f,
      permissions: f.permissions.includes(key)
        ? f.permissions.filter(x => x !== key)
        : [...f.permissions, key],
    }))

  const create = async () => {
    setSaving(true)
    setError('')
    try {
      await api.createRole(buildRolePayload(form))
      setShowForm(false)
      setForm({ name: '', description: '', scope: 'assigned', permissions: [] })
      load()
    } catch (err) { setError(err.message) }
    finally { setSaving(false) }
  }

  const deleteRole = async (id) => {
    if (!confirm('Delete this role?')) return
    await api.deleteRole(id).catch(err => setError(err.message))
    load()
  }

  return (
    <div>
      <div className="flex items-center justify-between mb-16">
        <h1 style={{ fontSize: 20, fontWeight: 700 }}>Roles</h1>
        <button className="primary" onClick={() => setShowForm(s => !s)}>+ Add Role</button>
      </div>

      {error && <div className="error-msg mb-16">{error}</div>}

      {showForm && (
        <div className="card mb-16">
          <div style={{ fontWeight: 600, marginBottom: 12 }}>New Role</div>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 180px', gap: 12, marginBottom: 12 }}>
            <div>
              <label htmlFor="role-name" style={{ display: 'block', color: 'var(--muted)', fontSize: 12, marginBottom: 4 }}>Name*</label>
              <input id="role-name" value={form.name} onChange={e => setForm(f => ({ ...f, name: e.target.value }))} />
            </div>
            <div>
              <label htmlFor="role-description" style={{ display: 'block', color: 'var(--muted)', fontSize: 12, marginBottom: 4 }}>Description</label>
              <input id="role-description" value={form.description} onChange={e => setForm(f => ({ ...f, description: e.target.value }))} />
            </div>
            <div>
              <label htmlFor="role-scope" style={{ display: 'block', color: 'var(--muted)', fontSize: 12, marginBottom: 4 }}>Scope</label>
              <select id="role-scope" value={form.scope} onChange={e => setForm(f => ({ ...f, scope: e.target.value }))}>
                {scopes.map(s => <option key={s} value={s}>{s}</option>)}
              </select>
            </div>
          </div>
          <div style={{ marginBottom: 12 }}>
            <div style={{ color: 'var(--muted)', fontSize: 12, marginBottom: 6 }}>
              Permissions ({form.permissions.length} selected)
            </div>
            <div style={{ maxHeight: 260, overflowY: 'auto', display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(260px, 1fr))', gap: 4 }}>
              {permissions.map(p => (
                <label key={p.key} title={p.description} style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12, cursor: 'pointer' }}>
                  <input type="checkbox" checked={form.permissions.includes(p.key)}
                    onChange={() => togglePermission(p.key)} />
                  <code style={{ fontSize: 11 }}>{p.key}</code>
                </label>
              ))}
            </div>
          </div>
          <div className="flex gap-8">
            <button className="primary" onClick={create} disabled={saving || !form.name.trim()}>{saving ? 'Saving…' : 'Create'}</button>
            <button onClick={() => setShowForm(false)}>Cancel</button>
          </div>
        </div>
      )}

      <div className="card" style={{ padding: 0 }}>
        <table>
          <thead>
            <tr><th>Name</th><th>Description</th><th>Scope</th><th>Permissions</th><th>Type</th><th></th></tr>
          </thead>
          <tbody>
            {(roles || []).length === 0 && <tr><td colSpan={6} style={{ color: 'var(--muted)', textAlign: 'center', padding: 24 }}>No roles.</td></tr>}
            {(roles || []).map(r => (
              <tr key={r.id}>
                <td style={{ fontWeight: 600 }}>{r.name}</td>
                <td style={{ color: 'var(--muted)', fontSize: 12 }}>{r.description || '—'}</td>
                <td><span className="badge badge-medium">{r.scope}</span></td>
                <td style={{ fontSize: 11 }}>{(r.permissions || []).join(', ') || '—'}</td>
                <td>
                  <span className={`badge ${r.is_system ? 'badge-info' : 'badge-medium'}`}>
                    {r.is_system ? 'system' : 'custom'}
                  </span>
                </td>
                <td>
                  {!r.is_system && (
                    <button style={{ padding: '3px 8px', fontSize: 11 }} onClick={() => deleteRole(r.id)}>Delete</button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}
