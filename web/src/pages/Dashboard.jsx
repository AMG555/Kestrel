import { useState, useEffect, useContext } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api.js'
import { HealthCtx } from '../App.jsx'

function Metric({ label, value, to, tone }) {
  const inner = (
    <div className="metric">
      <div className="metric-value" style={tone ? { color: tone } : undefined}>{value ?? '—'}</div>
      <div className="metric-label">{label}</div>
    </div>
  )
  return to ? <Link to={to} className="metric-link">{inner}</Link> : inner
}

// A compact 7-day bar strip. The previous version rotated the date labels 45°
// inside a fixed-height card, so an empty week rendered as a flat line with
// unreadable axis text; here every day is drawn, with empty days as a stub.
function Trend({ trend }) {
  const points = Array.isArray(trend) ? trend : []
  if (points.length === 0) return null
  const max = Math.max(...points.map(t => t.count || 0), 1)
  const total = points.reduce((sum, t) => sum + (t.count || 0), 0)
  return (
    <div className="trend-wrap">
      <div className="trend">
        {points.map(t => {
          const count = t.count || 0
          return (
            <div key={t.day} className="trend-col" title={`${t.day}: ${count} tool execution(s)`}>
              <div
                className={count > 0 ? 'trend-bar' : 'trend-bar is-empty'}
                style={{ height: `${count > 0 ? Math.max(8, Math.round((count / max) * 52)) : 3}px` }}
              />
              <div className="trend-day">{t.day?.slice(5)}</div>
            </div>
          )
        })}
      </div>
      <div className="trend-total">{total} execution{total === 1 ? '' : 's'} in the last 7 days</div>
    </div>
  )
}

function Row({ k, v }) {
  return <tr><td className="row-key">{k}</td><td>{v ?? '—'}</td></tr>
}

// Surface coverage answers the question a report reader asks first: which
// declared hosts were actually exercised, and which produced something? It is
// computed from recorded executions, assets and findings, never from the
// agent's own summary, so an empty report stays visibly empty.
function Coverage({ project, coverage, error }) {
  if (error) return <div className="card"><div className="section-title">Surface coverage</div><div className="empty-line">{error}</div></div>
  if (!coverage) return null
  const entries = coverage.entries || []
  const declared = coverage.declared || 0
  const tested = coverage.declared_tested || 0
  const pct = declared ? Math.round((tested / declared) * 100) : 0
  const shown = entries.slice(0, 8)
  return (
    <div className="card">
      <div className="section-title">Surface coverage{project?.name ? ` · ${project.name}` : ''}</div>
      {declared > 0 ? (
        <div className="coverage-bar" role="img" aria-label={`${tested} of ${declared} declared hosts exercised`}>
          <div className="coverage-bar-fill" style={{ width: `${pct}%` }} />
        </div>
      ) : null}
      <div className="coverage-summary">
        {declared > 0
          ? `${tested} of ${declared} declared host${declared === 1 ? '' : 's'} exercised (${pct}%) · ${coverage.with_findings || 0} with findings`
          : 'No scope targets declared, so coverage has no denominator.'}
      </div>
      {shown.length === 0
        ? <div className="empty-line">No hosts recorded yet. Run an assessment to build the ledger.</div>
        : (
          <table className="coverage-table">
            <thead><tr><th>Host</th><th>State</th><th className="num">Calls</th><th className="num">Findings</th></tr></thead>
            <tbody>
              {shown.map(e => (
                <tr key={e.host}>
                  <td className="mono">{e.host}</td>
                  <td>
                    <span className={`badge ${e.state === 'tested' ? 'badge-active' : e.state === 'untested' ? 'badge-high' : 'badge-info'}`}>{e.state}</span>
                  </td>
                  <td className="num">{e.executions || 0}</td>
                  <td className="num">{e.findings || 0}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      {entries.length > shown.length && (
        <div className="coverage-more">and {entries.length - shown.length} more host{entries.length - shown.length === 1 ? '' : 's'} in the report ledger</div>
      )}
    </div>
  )
}

export default function Dashboard() {
  const health = useContext(HealthCtx) || {}
  const demo = !!health.demo
  const [stats, setStats] = useState(null)
  const [info, setInfo]   = useState(null)
  const [runs, setRuns]   = useState([])
  const [error, setError] = useState('')
  const [coverage, setCoverage] = useState(null)
  const [coverageProject, setCoverageProject] = useState(null)
  const [coverageError, setCoverageError] = useState('')

  useEffect(() => {
    api.stats()
      .then(setStats)
      .catch(err => setError(err.message))
    // Runtime and database counters are operator information; the public demo
    // does not serve them, so the request is not made there at all.
    if (!demo) api.systemInfo().then(setInfo).catch(() => {})
    // The demo hides operator panels, so the page fills with the thing a visitor
    // came for: the runs that already happened here.
    if (demo) api.listConversations({ limit: 3 }).then(d => setRuns(d.conversations || [])).catch(() => {})
    // The coverage ledger is per project; show the most recently updated one.
    api.listProjects()
      .then(d => {
        const list = (d.projects || []).slice().sort((a, b) => {
          const at = new Date(a.updated_at || a.created_at || 0).getTime()
          const bt = new Date(b.updated_at || b.created_at || 0).getTime()
          return bt - at
        })
        const project = list[0]
        if (!project) return
        setCoverageProject(project)
        return api.coverage(project.id).then(setCoverage)
      })
      .catch(err => setCoverageError(err.message))
  }, [demo])

  const sys = info?.system || {}
  const db = info?.database || {}
  const openCritical = stats?.critical_vulns ?? 0
  const openHigh = stats?.high_vulns ?? 0

  return (
    <div>
      <header className="page-head">
        <div>
          <div className="page-title">Overview</div>
          <div className="page-sub">
            {demo
              ? 'A real agent, a real target, and the same report it produces for a client.'
              : 'Activity and platform state at a glance.'}
          </div>
        </div>
        {health?.status && <span className="badge badge-active">{health.status}</span>}
      </header>

      {error && <div className="error-banner mb-16">{error}</div>}

      {demo && (
        <div className="card start-card">
          <div>
            <div className="start-eyebrow">Start here</div>
            <div className="start-title">Run an assessment and watch every request it makes.</div>
            <p className="start-copy">
              The agent maps the target, tests what it finds, and records only what it can show you.
              Each run is bounded; findings land in <Link to="/vulns">Vulnerabilities</Link> with the
              request and response that prove them.
            </p>
          </div>
          <div className="start-actions">
            <Link to="/agent" className="btn primary">Open the agent</Link>
            <Link to="/vulns" className="btn">See findings</Link>
          </div>
        </div>
      )}

      <div className="metric-strip">
        <Metric label="Projects" value={stats?.projects} to="/projects" />
        <Metric label="Runs" value={stats?.agent_sessions} to="/conversations" />
        <Metric label="Tool executions" value={stats?.tool_executions} to="/tool-executions" />
        <Metric label="Findings" value={stats?.vulnerabilities} to="/vulns" />
        <Metric label="Critical open" value={openCritical} to="/vulns" tone={openCritical ? 'var(--critical)' : undefined} />
        <Metric label="High open" value={openHigh} to="/vulns" tone={openHigh ? 'var(--high)' : undefined} />
      </div>

      <Coverage project={coverageProject} coverage={coverage} error={coverageError} />

      <div className="two-col dash-pair">
        <div className="card">
          <div className="section-title">Tool executions, last 7 days</div>
          {stats?.tool_exec_trend?.some(t => (t.count || 0) > 0)
            ? <Trend trend={stats.tool_exec_trend} />
            : <div className="empty-line">No tool executions yet. Run an assessment to see the trail.</div>}
        </div>

        <div className="card">
          <div className="section-title">Platform</div>
          <table>
            <tbody>
              <Row k="Version" v={health?.version} />
              <Row k="Status" v={health?.status && <span className="badge badge-active">{health.status}</span>} />
              <Row k="Agent modes" v={health?.agent_modes?.join(', ')} />
              <Row k="Approval modes" v={health?.hitl_modes?.join(', ')} />
              <Row
                k="Model"
                v={demo ? (health?.llm_provider || 'hosted (undisclosed)') : health?.llm_provider}
              />
            </tbody>
          </table>
        </div>
      </div>

      {demo && runs.length > 0 && (
        <div className="card mt-16">
          <div className="section-title">Recent runs</div>
          <div className="recent-runs">
            {runs.map(r => (
              <Link key={r.id} to={`/conversations?session=${r.id}`} className="recent-run">
                <span className="recent-run-title">{r.title}</span>
                <span className="recent-run-when">{new Date(r.createdAt).toLocaleString()}</span>
              </Link>
            ))}
          </div>
        </div>
      )}

      {!demo && (
        <div className="two-col mt-16">
          <div className="card">
            <div className="section-title">Runtime</div>
            <table>
              <tbody>
                <Row k="Uptime" v={info ? `${Math.floor((sys.uptime_secs || 0) / 60)} min` : undefined} />
                <Row k="Memory alloc" v={sys.memory_alloc_mb != null ? `${sys.memory_alloc_mb.toFixed(1)} MB` : undefined} />
                <Row k="Goroutines" v={sys.goroutines} />
                <Row k="CPU / OS" v={sys.num_cpu ? `${sys.num_cpu} · ${sys.os}/${sys.arch}` : undefined} />
                <Row k="Go version" v={sys.go_version} />
              </tbody>
            </table>
          </div>
          <div className="card">
            <div className="section-title">Data</div>
            <table>
              <tbody>
                <Row k="Database size" v={db.size_mb != null ? `${db.size_mb.toFixed(1)} MB` : undefined} />
                <Row k="Users" v={db.users} />
                <Row k="Assets" v={db.assets} />
                <Row k="Findings" v={db.vulnerabilities} />
                <Row k="Sessions" v={db.sessions} />
              </tbody>
            </table>
          </div>
        </div>
      )}

      <div className="foot-note">
        Authorized use only. Kestrel records every tool execution to an append-only audit trail;
        the agent refuses targets outside the engagement scope.
      </div>
    </div>
  )
}
