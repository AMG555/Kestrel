import { useState, useContext } from 'react'
import { useNavigate, useLocation } from 'react-router-dom'
import { AuthCtx, HealthCtx } from '../App.jsx'

const REPO = 'https://github.com/AMG555/Kestrel'
const DOCS = {
  home: `${REPO}#readme`,
  benchmark: `${REPO}/blob/main/docs/benchmarks.md`,
  compare: `${REPO}/blob/main/docs/comparison.md`,
  demo: `${REPO}/blob/main/docs/demo.md`,
  faq: `${REPO}/blob/main/docs/faq.md`,
  llms: '/llms.txt',
}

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

function PublicLinks({ compact = false }) {
  return (
    <nav className={compact ? 'auth-links auth-links-compact' : 'auth-links'} aria-label="Kestrel public links">
      <a href={REPO} target="_blank" rel="noreferrer">GitHub</a>
      <a href={DOCS.home} target="_blank" rel="noreferrer">Documentation</a>
      <a href={DOCS.benchmark} target="_blank" rel="noreferrer">Benchmarks</a>
      <a href={DOCS.compare} target="_blank" rel="noreferrer">How it compares</a>
      <a href={DOCS.faq} target="_blank" rel="noreferrer">FAQ</a>
      <a href={DOCS.llms} target="_blank" rel="noreferrer">llms.txt</a>
    </nav>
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
          <span className="auth-license">AGPL-3.0</span>
        </div>

        <div>
          <h1>Authorized AI pentesting.<br />Every claim checkable.</h1>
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

        <div style={{ display: 'grid', gap: 12 }}>
          <PublicLinks />
          <p className="auth-legal">
            Authorized use only. Sign in only to assess systems you own or are
            explicitly permitted to test. All tool executions are written to an
            append-only audit trail.
          </p>
        </div>
      </section>

      <section className="auth-panel">
        <div className="auth-card">
          <div className="auth-mobile-head">
            <div className="brand-row">
              <img className="mark-img" src="/kestrel.svg" alt="" width="32" height="32" />
              <div className="name">Kestrel</div>
              <span className="auth-license">AGPL-3.0</span>
            </div>
            <h1>Authorized AI pentesting.<br />Every claim checkable.</h1>
            <p>
              Open-source, self-hosted AI pentest workbench: evidence-bound findings,
              fail-closed scope, audit trail and SARIF reports.
            </p>
          </div>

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

          <div className="auth-secondary">
            <a href={REPO} target="_blank" rel="noreferrer">Self-host from GitHub</a>
            <span aria-hidden="true">·</span>
            {demo && <a href={DOCS.demo} target="_blank" rel="noreferrer">What the demo allows</a>}
            {demo && <span aria-hidden="true">·</span>}
            <a href={DOCS.benchmark} target="_blank" rel="noreferrer">Benchmark results</a>
          </div>

          <div className="auth-mobile-links">
            <PublicLinks compact />
          </div>
        </div>
      </section>
    </div>
  )
}
