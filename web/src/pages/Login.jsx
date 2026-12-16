import { useState, useContext } from 'react'
import { useNavigate, useLocation } from 'react-router-dom'
import { AuthCtx, HealthCtx } from '../App.jsx'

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
  const health = useContext(HealthCtx) || {}
  const demo = !!health.demo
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
          <img className="mark-img" src="/kestrel.svg" alt="" width="34" height="34" />
          <div className="name">Kestrel</div>
        </div>

        <div>
          <h1>The pentest workbench<br />that keeps the receipts.</h1>
          <p className="lead">
            Run the tools you already trust, capture what came back, and hand
            over a report whose every claim can be re-checked.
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
          <h2>{demo ? 'Try the live demo' : 'Sign in'}</h2>
          <p className="sub">
            {demo
              ? 'One click opens the shared demo account. No registration, no email.'
              : 'Use the credentials issued for your account.'}
          </p>

          {demo && (
            <div className="auth-demo">
              <p>
                The demo runs the real agent on a hosted model against a published test
                target. It is read-only outside a bounded run and does not name its model.
              </p>
              <button
                className="primary auth-demo-button"
                disabled={loading}
                onClick={async () => {
                  setError('')
                  setLoading(true)
                  try {
                    const d = await login('admin', 'kestrel-demo-admin')
                    navigate(d.must_change_password ? '/change-password' : '/', { replace: true })
                  } catch (err) {
                    setError(err.message)
                  } finally {
                    setLoading(false)
                  }
                }}
              >
                {loading ? 'Opening…' : 'Enter the demo'}
              </button>
              <div className="auth-demo-alt">Shared credentials: admin / kestrel-demo-admin</div>
            </div>
          )}

          {error && <div className="error-msg" style={{ marginBottom: 14 }}>{error}</div>}

          {!demo && (<form onSubmit={handleSubmit}>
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

            <button type="submit" className="primary" disabled={loading} style={{ width: '100%', padding: '11px 0', fontSize: 14 }}>
              {loading ? 'Signing in…' : 'Sign in'}
            </button>
          </form>)}
        </div>
      </section>
    </div>
  )
}
