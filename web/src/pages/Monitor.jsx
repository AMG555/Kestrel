import { useState, useEffect, useCallback, useContext } from 'react'
import { api } from '../api'
import { HealthCtx } from '../App.jsx'

function formatUptime(seconds) {
  if (!seconds) return '0s'
  const d = Math.floor(seconds / 86400)
  const h = Math.floor((seconds % 86400) / 3600)
  const m = Math.floor((seconds % 3600) / 60)
  const s = Math.floor(seconds % 60)
  const parts = []
  if (d > 0) parts.push(`${d}d`)
  if (h > 0) parts.push(`${h}h`)
  if (m > 0) parts.push(`${m}m`)
  parts.push(`${s}s`)
  return parts.join(' ')
}

function Metric({ label, value, hint, tone }) {
  return (
    <div className="metric">
      <div className={`metric-value${tone ? ` ${tone}` : ''}`}>{value}</div>
      <div className="metric-label">{label}</div>
      {hint && <div className="metric-hint">{hint}</div>}
    </div>
  )
}

function Row({ k, v, mono, tone }) {
  return (
    <tr>
      <td className="row-key">{k}</td>
      <td className={`monitor-value${mono ? ' mono' : ''}`} style={tone ? { color: tone } : undefined}>{v ?? '—'}</td>
    </tr>
  )
}

export default function Monitor() {
  const health = useContext(HealthCtx) || {}
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [autoRefresh, setAutoRefresh] = useState(true)
  const [lastUpdated, setLastUpdated] = useState(null)
  const [error, setError] = useState(null)

  const fetchStatus = useCallback(async (showLoading = true) => {
    if (showLoading) setLoading(true)
    try {
      const res = await api.getMonitorStatus()
      setData(res)
      setError(null)
      setLastUpdated(new Date().toLocaleTimeString())
    } catch (err) {
      setError(err.message)
    } finally {
      if (showLoading) setLoading(false)
    }
  }, [])

  useEffect(() => { fetchStatus() }, [fetchStatus])

  useEffect(() => {
    if (!autoRefresh) return
    const timer = setInterval(() => { fetchStatus(false) }, 5000)
    return () => clearInterval(timer)
  }, [autoRefresh, fetchStatus])

  const demo = !!(data?.demo || health.demo)
  const status = (data?.status || 'unknown').toLowerCase()
  const healthy = status === 'healthy' || status === 'ok'

  return (
    <div>
      <header className="page-head">
        <div>
          <h1 className="page-title">Telemetry &amp; Health</h1>
          <p className="page-sub">
            {demo
              ? 'Reduced public-demo health: status, uptime and registered tool recipes.'
              : 'Live runtime, database and process health for this Kestrel server.'}
          </p>
        </div>
        <div className="head-actions telemetry-meta">
          <label className="check-inline">
            <input
              type="checkbox"
              checked={autoRefresh}
              onChange={e => setAutoRefresh(e.target.checked)}
            />
            Auto-refresh (5s)
          </label>
          <button className="btn" onClick={() => fetchStatus(true)} disabled={loading}>
            {loading ? 'Refreshing…' : 'Refresh now'}
          </button>
        </div>
      </header>

      {error && (
        <div className="error-banner mb-16" role="alert">
          Could not refresh telemetry: {error}
        </div>
      )}

      <div className="metric-strip">
        <Metric
          label="Health status"
          value={<><span className="health-dot" aria-hidden="true" />{status.toUpperCase()}</>}
          hint={lastUpdated ? `Last checked ${lastUpdated}` : 'Waiting for first sample'}
          tone={healthy ? 'ok' : 'warn'}
        />
        <Metric
          label="Process uptime"
          value={formatUptime(data?.system?.uptime_secs)}
          hint="Continuous server execution"
        />
        {!demo && (
          <Metric
            label="Active goroutines"
            value={data?.system?.goroutines ?? '—'}
            hint="Concurrent runtime workers"
          />
        )}
        <Metric
          label="Tool recipes"
          value={data?.tools?.registered_count ?? '—'}
          hint="Executors registered"
          tone="ok"
        />
        {demo && (
          <Metric
            label="Telemetry scope"
            value="Reduced"
            hint="Operator details stay on self-hosted instances"
          />
        )}
      </div>

      {demo ? (
        <div className="card telemetry-demo-card">
          <div className="section-title">Public demo telemetry</div>
          <p className="page-sub">
            The hosted demo returns only health, uptime and registered tool count. Runtime
            internals, storage counts, provider diagnostics and run budgets are omitted on
            the server, not merely hidden in the console. Self-host Kestrel for full
            telemetry and the complete tool.
          </p>
          <div className="start-actions telemetry-demo-actions">
            <a className="btn" href="https://github.com/AMG555/Kestrel" target="_blank" rel="noreferrer">
              Self-host Kestrel
            </a>
          </div>
        </div>
      ) : (
        <div className="two-col">
          <div className="card">
            <div className="section-title">Go runtime</div>
            <table>
              <tbody>
                <Row k="Operating system" v={data?.system ? `${data.system.os} (${data.system.arch})` : undefined} />
                <Row k="Go toolchain" v={data?.system?.go_version} mono />
                <Row k="CPU cores" v={data?.system?.num_cpu != null ? `${data.system.num_cpu} logical` : undefined} />
                <Row
                  k="Heap memory allocated"
                  v={data?.system?.memory_alloc_mb != null ? `${data.system.memory_alloc_mb.toFixed(2)} MB` : undefined}
                  tone="var(--accent)"
                />
                <Row
                  k="System memory reserved"
                  v={data?.system?.memory_sys_mb != null ? `${data.system.memory_sys_mb.toFixed(2)} MB` : undefined}
                />
              </tbody>
            </table>
          </div>

          <div className="card">
            <div className="section-title">Storage &amp; entity inventory</div>
            <table>
              <tbody>
                <Row
                  k="SQLite database file"
                  v={data?.database?.size_mb != null
                    ? `${data.database.size_mb.toFixed(2)} MB (${(data.database.size_bytes || 0).toLocaleString()} bytes)`
                    : undefined}
                  tone="var(--warn)"
                />
                <Row k="Users" v={data?.database?.users} />
                <Row k="Projects" v={data?.database?.projects} />
                <Row k="Assets tracked" v={data?.database?.assets} />
                <Row k="Vulnerabilities" v={data?.database?.vulnerabilities} tone="var(--critical)" />
                <Row k="Agent sessions" v={data?.database?.sessions} />
                <Row k="Tool executions" v={data?.database?.tool_executions} />
                <Row k="Audit log entries" v={data?.database?.audit_logs} />
              </tbody>
            </table>
          </div>
        </div>
      )}

      <div className="foot-note telemetry-foot">
        {loading && !data
          ? 'Loading telemetry…'
          : demo
            ? 'Public demo: health, uptime and registered tool count only. Counts come from the server’s own runtime.'
            : 'Counts come from the server’s own database and runtime.'}
      </div>
    </div>
  )
}
