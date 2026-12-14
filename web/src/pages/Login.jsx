import { useState, useContext } from 'react'
import { useNavigate, useLocation } from 'react-router-dom'
import { AuthCtx } from '../App.jsx'

function Point({ children }) {
  return (
    <div className="auth-point">
      <svg className="ic" width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor"
        strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <circle cx="12" cy="12" r="9" />
        <path d="m8.5 12 2.4 2.4L15.5 9.8" />
      </svg>
      <div>{children}</div>
    </div>
  )
}

export default function LoginPage() {
  const { login } = useContext(AuthCtx)
  const navigate = useNavigate()
  const location = useLocation()
  const from = location.state?.from?.pathname || '/'

  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)

  const handleSubmit = async (e) => {
    e.preventDefault()
    setError('')
    setLoading(true)
    try {
      const d = await login(username, password)
      if (d.must_change_password) navigate('/change-password', { replace: true })
      else navigate(from, { replace: true })
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="auth">
      <section className="auth-brand">
        <div className="brand-row">
          <div className="mark" aria-hidden="true">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor"
              strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
              <path d="M4 20 12 4l3 7 5-2-6 11-2.2-5.2z" />
            </svg>
          </div>
          <div className="name">Kestrel</div>
        </div>

        <div>
          <h1>Security operations,<br />under one roof.</h1>
          <p className="lead">
            Plan an engagement, run it with an agent that works from a live
            asset graph, verify what it finds, and hand over a report that
            stands up to scrutiny.
          </p>
          <div className="auth-points">
            <Point><b>Autonomous, scoped execution</b><span>Every action is checked against the engagement scope and the authorization you supplied.</span></Point>
            <Point><b>Verified findings, honest coverage</b><span>Findings carry a verdict and a provenance, so an empty report cannot be mistaken for a clean target.</span></Point>
            <Point><b>One canonical report</b><span>The same facts render as Markdown, SARIF, HTML, PDF or JSON, and gate your pipeline.</span></Point>
          </div>
        </div>

        <p className="auth-legal">
          Authorized use only. Sign in only to assess systems you own or are
          explicitly permitted to test. All tool executions are written to an
          append-only audit trail.
        </p>
      </section>

      <section className="auth-panel">
        <div className="auth-card">
          <h2>Sign in</h2>
          <p className="sub">Use the credentials issued for your account.</p>

          <form onSubmit={handleSubmit}>
            <div className="auth-field">
              <label htmlFor="username">Username</label>
              <input
                id="username" type="text" autoComplete="username" autoFocus
                value={username} placeholder="admin"
                onChange={e => setUsername(e.target.value)}
              />
            </div>
            <div className="auth-field">
              <label htmlFor="password">Password</label>
              <input
                id="password" type="password" autoComplete="current-password"
                value={password}
                onChange={e => setPassword(e.target.value)}
              />
            </div>

            {error && <div className="error-msg" style={{ marginBottom: 14 }}>{error}</div>}

            <button type="submit" className="primary" disabled={loading} style={{ width: '100%', padding: '11px 0', fontSize: 14 }}>
              {loading ? 'Signing in…' : 'Sign in'}
            </button>
          </form>
        </div>
      </section>
    </div>
  )
}
