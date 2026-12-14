import { useState, useEffect } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api.js'

function StatCard({ label, value, color, to, accent }) {
  const inner = (
    <div className={`stat${accent ? ' accent' : ''}${to ? ' hover' : ''}`}>
      <div className="stat-value" style={color ? { color } : undefined}>{value ?? '—'}</div>
      <div className="stat-label">{label}</div>
    </div>
  )
  if (to) return <Link to={to} style={{ textDecoration: 'none', color: 'inherit' }}>{inner}</Link>
  return inner
}

function TrendBar({ trend }) {
  if (!Array.isArray(trend) || trend.length === 0) {
    return <div style={{ color: 'var(--muted)', fontSize: 12 }}>No data in the last 7 days.</div>
  }
  const max = Math.max(...trend.map(t => t.count || 0), 1)
  return (
    <div style={{ display: 'flex', alignItems: 'flex-end', gap: 5, height: 56 }}>
      {trend.map(t => (
        <div key={t.day} style={{ flex: 1, display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 3 }}>
          <div style={{
            width: '100%',
            background: 'linear-gradient(180deg, var(--accent), color-mix(in srgb, var(--accent) 45%, transparent))',
            height: `${Math.round(((t.count || 0) / max) * 44)}px`,
            borderRadius: '4px 4px 0 0', minHeight: 3,
          }} title={`${t.day}: ${t.count}`} />
          <div style={{ fontSize: 8.5, color: 'var(--faint)', transform: 'rotate(-45deg)', whiteSpace: 'nowrap' }}>
            {t.day?.slice(5)}
          </div>
        </div>
      ))}
    </div>
  )
}

function fmtUptime(secs) {
  if (!secs && secs !== 0) return '—'
  const s = Math.floor(secs)
  const d = Math.floor(s / 86400)
  const h = Math.floor((s % 86400) / 3600)
  const m = Math.floor((s % 3600) / 60)
  if (d > 0) return `${d}d ${h}h`
  if (h > 0) return `${h}h ${m}m`
  return `${m}m ${s % 60}s`
}

function Row({ k, v }) {
  return <tr><td style={{ color: 'var(--muted)', width: 150 }}>{k}</td><td>{v ?? '—'}</td></tr>
}

export default function Dashboard() {
  const [stats, setStats]   = useState(null)
  const [info, setInfo]     = useState(null)   // /system/info — runtime, DB, provider
  const [health, setHealth] = useState(null)   // /healthz — version, modes, tool names
  const [error, setError]   = useState('')

  useEffect(() => {
    Promise.all([
      api.stats(),
      api.systemInfo().catch(() => null),
      api.health().catch(() => null),
    ]).then(([s, i, h]) => { setStats(s); setInfo(i); setHealth(h) })
      .catch(err => setError(err.message))
  }, [])

  const sys = info?.system || {}
  const db = info?.database || {}
  const provider = info?.provider || {}
  const pausedRuns = Array.isArray(info?.budget?.paused_runs) ? info.budget.paused_runs : []
  const tools = Array.isArray(health?.tools) ? health.tools : []
  const registeredTools = info?.tools?.registered_count ?? (tools.length || undefined)

  return (
    <div>
      <header className="page-head">
        <div>
          <div className="page-title">Dashboard</div>
          <div className="page-sub">Activity and platform state at a glance.</div>
        </div>
        {health?.status && <span className="badge badge-active">{health.status}</span>}
      </header>

      {error && <div className="error-banner mb-16">{error}</div>}

      {/* Primary stats row */}
      <div className="stat-grid" style={{ marginBottom: 16 }}>
        <StatCard label="Projects"        value={stats?.projects}        to="/projects" accent />
        <StatCard label="Agent Sessions"  value={stats?.agent_sessions}  color="var(--medium)" to="/sessions" />
        <StatCard label="Tool Executions" value={stats?.tool_executions} to="/tool-executions" />
        <StatCard label="Assets"          value={stats?.assets}          color="var(--success)" to="/assets" />
        <StatCard label="Vulnerabilities" value={stats?.vulnerabilities} color="var(--danger)" to="/vulns" />
        <StatCard label="Tools Available" value={stats?.tools_available ?? registeredTools} color="var(--accent)" />
      </div>

      {/* Alert row */}
      {(stats?.hitl_pending > 0 || stats?.critical_vulns > 0 || stats?.high_vulns > 0 || pausedRuns.length > 0) && (
        <div className="stat-grid" style={{ marginBottom: 20 }}>
          {stats?.hitl_pending > 0 && (
            <StatCard label="Pending Approvals" value={stats.hitl_pending} color="var(--warn)" to="/hitl" />
          )}
          {stats?.critical_vulns > 0 && (
            <StatCard label="Critical (open)" value={stats.critical_vulns} color="var(--danger)" to="/vulns" />
          )}
          {stats?.high_vulns > 0 && (
            <StatCard label="High (open)" value={stats.high_vulns} color="var(--high)" to="/vulns" />
          )}
          {pausedRuns.length > 0 && (
            <StatCard label="Runs paused (budget)" value={pausedRuns.length} color="var(--warn)" />
          )}
        </div>
      )}

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16 }}>
        {/* Tool trend */}
        <div className="card">
          <div className="section-title">Tool Executions — last 7 days</div>
          <TrendBar trend={stats?.tool_exec_trend} />
        </div>

        {/* Platform */}
        <div className="card">
          <div className="section-title">Platform</div>
          <table>
            <tbody>
              <Row k="Version" v={health?.version} />
              <Row k="Status" v={health?.status && <span className="badge badge-active">{health.status}</span>} />
              <Row k="Agent modes" v={health?.agent_modes?.join(', ')} />
              <Row k="HITL modes" v={health?.hitl_modes?.join(', ')} />
              <Row k="LLM provider" v={health?.llm_provider} />
            </tbody>
          </table>
        </div>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16, marginTop: 16 }}>
        {/* Runtime */}
        <div className="card">
          <div className="section-title">Runtime</div>
          <table>
            <tbody>
              <Row k="Uptime" v={fmtUptime(sys.uptime_secs)} />
              <Row k="Memory alloc" v={sys.memory_alloc_mb != null ? `${sys.memory_alloc_mb.toFixed(1)} MB` : undefined} />
              <Row k="Goroutines" v={sys.goroutines} />
              <Row k="CPU / OS" v={sys.num_cpu ? `${sys.num_cpu} · ${sys.os}/${sys.arch}` : undefined} />
              <Row k="Go version" v={sys.go_version} />
              <Row k="Provider failures" v={Array.isArray(provider.recent_failures) ? provider.recent_failures.length : undefined} />
            </tbody>
          </table>
        </div>

        {/* Data */}
        <div className="card">
          <div className="section-title">Data</div>
          <table>
            <tbody>
              <Row k="Database size" v={db.size_mb != null ? `${db.size_mb.toFixed(1)} MB` : undefined} />
              <Row k="Users" v={db.users} />
              <Row k="Assets" v={db.assets} />
              <Row k="Vulnerabilities" v={db.vulnerabilities} />
              <Row k="Sessions" v={db.sessions} />
              <Row k="Audit log entries" v={db.audit_logs} />
            </tbody>
          </table>
        </div>
      </div>

      {/* Tools grid */}
      {tools.length > 0 && (
        <div className="card mt-16">
          <div className="flex items-center justify-between" style={{ marginBottom: 12 }}>
            <div className="section-title" style={{ margin: 0 }}>Available Tools</div>
            <span className="badge badge-medium">{registeredTools} registered</span>
          </div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, maxHeight: 150, overflowY: 'auto' }}>
            {tools.map(t => (
              <div key={t} style={{
                padding: '4px 12px', background: 'var(--surface2)',
                borderRadius: 999, fontSize: 12, border: '1px solid var(--border)',
              }}>{t}</div>
            ))}
          </div>
        </div>
      )}

      <div className="card mt-16" style={{ borderColor: 'color-mix(in srgb, var(--warn) 40%, transparent)' }}>
        <div style={{ fontWeight: 600, color: 'var(--warn)', marginBottom: 6 }}>Authorized use only</div>
        <div style={{ color: 'var(--muted)', fontSize: 13, lineHeight: 1.6 }}>
          Kestrel is an authorized security operations platform. Use only on systems you own or are
          explicitly permitted to test. All tool executions are logged to an append-only audit trail.
        </div>
      </div>
    </div>
  )
}
