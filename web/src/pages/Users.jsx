import { useState, useEffect, useContext } from 'react'
import { api } from '../api.js'
import { AuthCtx } from '../App.jsx'

export default function UsersPage() {
  const { user: me } = useContext(AuthCtx)
  const [users, setUsers] = useState([])
  const [roles, setRoles] = useState([])
  const [error, setError] = useState('')
  const [showForm, setShowForm] = useState(false)
  const [form, setForm] = useState({ username: '', password: '', email: '', display_name: '', roles: [] })
  const [saving, setSaving] = useState(false)

  const load = () => {
    Promise.all([api.listUsers(), api.listRoles()])
      .then(([ud, rd]) => { setUsers(ud.users || []); setRoles(rd.roles || []) })
      .catch(err => setError(err.message))
  }

  useEffect(load, [])

  const createUser = async () => {
    setSaving(true)
    setError('')
    try {
      await api.createUser(form)
      setShowForm(false)
      setForm({ username: '', password: '', email: '', display_name: '', roles: [] })
      load()
    } catch (err) { setError(err.message) }
    finally { setSaving(false) }
  }

  const toggleRole = async (u, roleId) => {
    setError('')
    const has = (u.roles || []).includes(roleId)
    try {
      if (has) await api.revokeRole(u.id, roleId)
      else await api.assignRole(u.id, roleId)
      load()
    } catch (err) { setError(err.message) }
  }

  const deleteUser = async (id) => {
    if (!confirm('Delete this user?')) return
    await api.deleteUser(id).catch(err => setError(err.message))
    load()
  }

  const toggleActive = async (u) => {
    const next = !(u.enabled !== undefined ? u.enabled : u.is_active)
    await api.updateUser(u.id, { enabled: next, is_active: next }).catch(err => setError(err.message))
    load()
  }

  return (
    <div>
      <div className="flex items-center justify-between mb-16">
        <h1 style={{ fontSize: 20, fontWeight: 700 }}>Users</h1>
        <button className="primary" onClick={() => setShowForm(s => !s)}>+ Add User</button>
      </div>

      {error && <div className="error-msg mb-16">{error}</div>}

      {showForm && (
        <div className="card mb-16">
          <div style={{ fontWeight: 600, marginBottom: 12 }}>New User</div>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2,1fr)', gap: 12 }}>
            {[['Username*', 'username'], ['Password*', 'password'], ['Email', 'email'], ['Display Name', 'display_name']].map(([label, key]) => (
              <div key={key}>
                <label htmlFor={`user-${key}`} style={{ display: 'block', color: 'var(--muted)', fontSize: 12, marginBottom: 4 }}>{label}</label>
                <input id={`user-${key}`} type={key === 'password' ? 'password' : 'text'} value={form[key]}
                  onChange={e => setForm(f => ({ ...f, [key]: e.target.value }))} />
              </div>
            ))}
          </div>
          {roles.length > 0 && (
            <div style={{ marginTop: 12 }}>
              <div style={{ color: 'var(--muted)', fontSize: 12, marginBottom: 6 }}>Roles</div>
              <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap' }}>
                {roles.map(r => (
                  <label key={r.id} style={{ display: 'flex', alignItems: 'center', gap: 5, fontSize: 12 }}>
                    <input type="checkbox" checked={form.roles.includes(r.id)}
                      onChange={e => setForm(f => ({
                        ...f,
                        roles: e.target.checked ? [...f.roles, r.id] : f.roles.filter(id => id !== r.id),
                      }))} />
                    {r.name}
                  </label>
                ))}
              </div>
            </div>
          )}
          <div className="flex gap-8 mt-16">
            <button className="primary" onClick={createUser} disabled={saving || !form.username || !form.password}>{saving ? 'Saving…' : 'Create'}</button>
            <button onClick={() => setShowForm(false)}>Cancel</button>
          </div>
        </div>
      )}

      <div className="card" style={{ padding: 0 }}>
        <table>
          <thead>
            <tr><th>Username</th><th>Display Name</th><th>Email</th><th>Roles</th><th>Status</th><th>Must Change Pwd</th><th></th></tr>
          </thead>
          <tbody>
            {(users || []).length === 0 && <tr><td colSpan={7} style={{ color: 'var(--muted)', textAlign: 'center', padding: 24 }}>No users.</td></tr>}
            {(users || []).map(u => (
              <tr key={u.id}>
                <td style={{ fontWeight: 600 }}>{u.username}</td>
                <td>{u.display_name || '—'}</td>
                <td style={{ color: 'var(--muted)' }}>{u.email || '—'}</td>
                <td>
                  <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                    {roles.map(r => {
                      const active = (u.roles || []).includes(r.id)
                      return (
                        <button key={r.id} type="button" onClick={() => toggleRole(u, r.id)}
                          className={`badge badge-button ${active ? 'badge-active' : 'badge-info'}`}
                          style={{ cursor: 'pointer', opacity: active ? 1 : 0.55 }}
                          title={active ? `Remove ${r.name} role` : `Assign ${r.name} role`}
                          aria-pressed={active}>
                          {r.name}
                        </button>
                      )
                    })}
                  </div>
                </td>
                <td>
                  <button key={u.id} type="button" className={`badge badge-button badge-${(u.enabled !== undefined ? u.enabled : u.is_active) ? 'active' : 'info'}`}
                    style={{ cursor: 'pointer' }} onClick={() => toggleActive(u)}
                    aria-label={`${(u.enabled !== undefined ? u.enabled : u.is_active) ? 'Deactivate' : 'Activate'} ${u.username}`}>
                    {(u.enabled !== undefined ? u.enabled : u.is_active) ? 'active' : 'inactive'}
                  </button>
                </td>
                <td style={{ color: u.must_change_password ? 'var(--warn)' : 'var(--muted)', fontSize: 12 }}>
                  {u.must_change_password ? 'Yes' : 'No'}
                </td>
                <td>
                  {u.id !== me?.id && (
                    <button style={{ padding: '3px 8px', fontSize: 11 }} onClick={() => deleteUser(u.id)}>Delete</button>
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
