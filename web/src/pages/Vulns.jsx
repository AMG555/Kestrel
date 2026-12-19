import { Fragment, useState, useEffect, useContext } from 'react'
import { api } from '../api.js'
import { HealthCtx } from '../App.jsx'

const MAX_SHOWN_CAPTURE = 4000

// EvidencePanel shows what proves a finding: the content-addressed artifacts
// the provenance gate bound to it, with each hash re-checked server-side. When
// there are none it says so rather than letting an empty panel look clean.
function EvidencePanel({ state, error, onRetry, verification, verificationError }) {
  const verdict = verification?.verdict || ''
  const verificationBlock = verificationError ? (
    <div className="verify-panel refuted">Could not read verification: {verificationError}</div>
  ) : verification ? (
    <div className={`verify-panel ${verdict}`}>
      <span className={`badge badge-${verdict === 'verified' ? 'active' : verdict === 'refuted' ? 'critical' : 'high'}`}>
        {verdict}
      </span>
      <span>
        <strong>Non-LLM oracle:</strong> {verification.evidence || 'no evidence text recorded'}
        {verification.method ? ` · method ${verification.method}` : ''}
        {verification.observed_at ? ` · ${new Date(verification.observed_at).toLocaleString()}` : ''}
      </span>
    </div>
  ) : (
    <div className="verify-panel">
      No oracle verification recorded yet. A captured receipt proves what was observed;
      verification re-derives the signal independently without a language model.
    </div>
  )
  if (error) {
    return (
      <div className="evidence-panel">
        {verificationBlock}
        <div className="evidence-empty">Could not read the evidence: {error}</div>
        <button className="btn" onClick={onRetry}>Retry</button>
      </div>
    )
  }
  if (!state) return <div className="evidence-panel">{verificationBlock}<div className="evidence-empty">Reading the capture…</div></div>
  const items = state.evidence || []
  if (items.length === 0) {
    return (
      <div className="evidence-panel">
        {verificationBlock}
        <div className="evidence-empty">
          No capture is bound to this finding. It was recorded before receipts existed, or the
          provenance gate did not match a recorded execution, so its proof strength stays
          <strong> reported</strong>.
        </div>
      </div>
    )
  }
  return (
    <div className="evidence-panel">
      {verificationBlock}
      <div className="evidence-head">
        <span className="evidence-label">Bound evidence</span>
        <span className="evidence-note">
          Each hash below was re-computed from the stored bytes just now.
        </span>
      </div>
      {items.map(e => {
        const content = e.content || ''
        const shown = content.length > MAX_SHOWN_CAPTURE ? content.slice(0, MAX_SHOWN_CAPTURE) : content
        return (
          <div className="evidence-item" key={e.id}>
            <div className="evidence-meta">
              <span className="badge badge-info">{e.role}</span>
              <span className="evidence-kind">{e.kind}</span>
              <span className="evidence-origin">{e.origin}</span>
              <span className="evidence-size">{e.size.toLocaleString()} B</span>
              <span className={e.verified ? 'evidence-ok' : 'evidence-bad'}>
                {e.verified ? 'hash verified' : 'hash mismatch'}
              </span>
            </div>
            <div className="evidence-line">
              <code>sha256 {e.sha256.slice(0, 24)}…</code>
              {e.source_execution_id && <code>from execution {e.source_execution_id.slice(0, 8)}…</code>}
            </div>
            {e.note && <div className="evidence-caption">{e.note}</div>}
            {shown && <pre className="evidence-capture">{shown}</pre>}
            {content.length > MAX_SHOWN_CAPTURE && (
              <div className="evidence-caption">capture truncated for display; the hash covers all {e.size.toLocaleString()} bytes</div>
            )}
          </div>
        )
      })}
    </div>
  )
}

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info']
const STATUSES = ['open', 'confirmed', 'in_progress', 'fixed', 'resolved', 'accepted_risk', 'false_positive', 'ignored', 'out_of_scope', 'blocked_by_constraints']
const CONFIDENCES = ['low', 'medium', 'high']

export default function VulnsPage() {
  const health = useContext(HealthCtx) || {}
  const demo = !!health.demo
  const [vulns, setVulns] = useState([])
  const [total, setTotal] = useState(0)
  const [page, setPage] = useState(1)
  const [loading, setLoading] = useState(true)
  const [filters, setFilters] = useState({ severity: '', status: '', confidence: '', target: '' })
  const [targets, setTargets] = useState([])
  const [error, setError] = useState('')
  const [showForm, setShowForm] = useState(false)
  const [form, setForm] = useState({ title: '', severity: 'medium', description: '', target: '', recommendation: '' })
  const [saving, setSaving] = useState(false)
  const PAGE_SIZE = 25
  const [editing, setEditing] = useState(null)
  const [retestingId, setRetestingId] = useState(null)
  const [retestResult, setRetestResult] = useState(null)
  const [openId, setOpenId] = useState('')
  const [evidence, setEvidence] = useState({})
  const [evidenceError, setEvidenceError] = useState({})
  const [verification, setVerification] = useState({})
  const [verificationError, setVerificationError] = useState({})
  const [verifyingId, setVerifyingId] = useState(null)

  const loadEvidence = (id) => {
    setEvidenceError(e => ({ ...e, [id]: '' }))
    setVerificationError(e => ({ ...e, [id]: '' }))
    api.evidence(id)
      .then(d => setEvidence(e => ({ ...e, [id]: d })))
      .catch(err => setEvidenceError(e => ({ ...e, [id]: err.message })))
    api.verification(id)
      .then(d => setVerification(v => ({ ...v, [id]: d.verification })))
      .catch(err => setVerificationError(e => ({ ...e, [id]: err.message })))
  }

  const toggleEvidence = (id) => {
    if (openId === id) {
      setOpenId('')
      return
    }
    setOpenId(id)
    if (!evidence[id] || !(id in verification)) loadEvidence(id)
  }

  const runVerification = async (id) => {
    setVerifyingId(id)
    setError('')
    setOpenId(id)
    if (!evidence[id]) {
      setEvidenceError(e => ({ ...e, [id]: '' }))
      api.evidence(id)
        .then(d => setEvidence(e => ({ ...e, [id]: d })))
        .catch(err => setEvidenceError(e => ({ ...e, [id]: err.message })))
    }
    try {
      const res = await api.verifyVuln(id, {})
      const result = res?.result || {}
      setVerification(v => ({
        ...v,
        [id]: {
          verdict: result.verdict,
          method: result.method,
          evidence: result.evidence,
          observed_at: result.observed_at,
        },
      }))
      setVerificationError(e => ({ ...e, [id]: '' }))
    } catch (err) {
      setVerificationError(e => ({ ...e, [id]: err.message }))
    } finally {
      setVerifyingId(null)
    }
  }

  const loadTargets = () => {
    api.vulnFilterOptions()
      .then(d => setTargets(d.targets || []))
      .catch(() => {})
  }

  const load = () => {
    setLoading(true)
    api.listVulns({ ...filters, limit: PAGE_SIZE, page })
      .then(d => {
        setVulns(d.vulnerabilities || [])
        setTotal(d.total || 0)
        setError('')
        setLoading(false)
      })
      .catch(err => { setError(err.message); setLoading(false) })
  }

  const setFilter = (key, value) => {
    setPage(1)
    setFilters(f => ({ ...f, [key]: value }))
  }

  useEffect(loadTargets, [])
  useEffect(load, [filters.severity, filters.status, filters.confidence, filters.target, page])

  const retest = async (id, title) => {
    setRetestingId(id)
    setRetestResult(null)
    setError('')
    try {
      const res = await api.retestVuln(id)
      setRetestResult({
        id,
        title,
        is_resolved: res.is_resolved,
        status: res.status,
        message: res.message,
        exit_code: res.exit_code,
      })
      load()
    } catch (err) {
      setError('Retest failed: ' + err.message)
    } finally {
      setRetestingId(null)
    }
  }

  const create = async () => {
    setSaving(true)
    try {
      await api.createVuln(form)
      setShowForm(false)
      setForm({ title: '', severity: 'medium', description: '', target: '', recommendation: '' })
      load()
      loadTargets()
    } catch (err) { setError(err.message) }
    finally { setSaving(false) }
  }

  const update = async (id, data) => {
    await api.updateVuln(id, data).catch(err => setError(err.message))
    setEditing(null)
    load()
  }

  const del = async (id) => {
    if (!confirm('Delete vulnerability?')) return
    await api.deleteVuln(id).catch(err => setError(err.message))
    load()
  }

  const exportCSV = () => {
    if (!vulns || vulns.length === 0) {
      setError('No vulnerabilities to export')
      return
    }
    const headers = ['ID', 'Title', 'Severity', 'Confidence', 'Status', 'Target', 'Description', 'Recommendation', 'Created At']
    const rows = vulns.map(v => [
      `"${v.id || ''}"`,
      `"${(v.title || '').replace(/"/g, '""')}"`,
      `"${v.severity || ''}"`,
      `"${v.confidence || ''}"`,
      `"${v.status || ''}"`,
      `"${(v.target || '').replace(/"/g, '""')}"`,
      `"${(v.description || '').replace(/"/g, '""')}"`,
      `"${(v.recommendation || '').replace(/"/g, '""')}"`,
      `"${v.created_at || ''}"`,
    ])
    const csvContent = [headers.join(','), ...rows.map(r => r.join(','))].join('\n')
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `kestrel_vulnerabilities_${new Date().toISOString().slice(0, 10)}.csv`
    a.click()
    URL.revokeObjectURL(url)
  }

  const exportReport = async () => {
    try {
      const token = localStorage.getItem('kestrel_token') || ''
      const params = new URLSearchParams({ mode: 'summary', group_by: 'conversation' })
      Object.entries(filters).forEach(([k, v]) => { if (v) params.set(k, v) })
      const res = await fetch(`/api/vulnerabilities/export?${params}`, {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      })
      if (!res.ok) throw new Error(`Export failed (${res.status})`)
      const data = await res.json()
      const content = data.files?.[0]?.content || '# Vulnerability Report\nNo findings.'
      const blob = new Blob([content], { type: 'text/markdown;charset=utf-8;' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `vulnerability_report_${new Date().toISOString().slice(0, 10)}.md`
      a.click()
      URL.revokeObjectURL(url)
    } catch (err) {
      setError('Report export failed: ' + err.message)
    }
  }

  const exportSARIF = async () => {
    try {
      const res = await api.exportSarif(filters)
      if (!res.ok) throw new Error(`SARIF export failed (${res.status})`)
      const blob = await res.blob()
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `kestrel_findings_${new Date().toISOString().slice(0, 10)}.sarif`
      a.click()
      URL.revokeObjectURL(url)
    } catch (err) {
      setError('SARIF export failed: ' + err.message)
    }
  }

  const downloadPoC = async (id, title, format = 'python') => {
    try {
      const res = await api.exportPoC(id, format)
      if (!res.ok) throw new Error(`PoC export failed (${res.status})`)
      const blob = await res.blob()
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      const ext = (format === 'bash' || format === 'sh') ? 'sh' : 'py'
      const cleanTitle = (title || id).toLowerCase().replace(/[^a-z0-9_-]/g, '_').slice(0, 30)
      a.download = `poc_${cleanTitle}.${ext}`
      a.click()
      URL.revokeObjectURL(url)
    } catch (err) {
      setError('PoC download failed: ' + err.message)
    }
  }

  const downloadNuclei = async (id, title) => {
    try {
      const res = await api.exportNuclei(id)
      if (!res.ok) throw new Error(`Nuclei export failed (${res.status})`)
      const blob = await res.blob()
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      const cleanTitle = (title || id).toLowerCase().replace(/[^a-z0-9_-]/g, '_').slice(0, 30)
      a.download = `nuclei_${cleanTitle}.yaml`
      a.click()
      URL.revokeObjectURL(url)
    } catch (err) {
      setError('Nuclei template download failed: ' + err.message)
    }
  }

  return (
    <div>
      <header className="page-head">
        <div>
          <div className="page-title">Findings <span className="page-count">({total})</span></div>
          <div className="page-sub">
            Each finding carries the evidence behind it. Export the same facts as a report or SARIF.
          </div>
        </div>
        <div className="head-actions">
          <button onClick={exportCSV} title="Export the current list as CSV">CSV</button>
          <button onClick={exportReport} title="Export the current findings as a Markdown report">Report</button>
          <button onClick={exportSARIF} title="Export an OASIS SARIF 2.1.0 report">SARIF</button>
          {!demo && <button className="primary" onClick={() => setShowForm(s => !s)}>New finding</button>}
        </div>
      </header>

      {error && <div className="error-msg mb-16">{error}</div>}
      {retestResult && (
        <div
          className="card mb-16"
          style={{
            borderLeft: `4px solid ${retestResult.is_resolved ? 'var(--success)' : 'var(--danger)'}`,
            padding: '10px 14px',
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
          }}
        >
          <div>
            <strong>Retest result for {retestResult.title}:</strong>{' '}
            <span style={{ color: retestResult.is_resolved ? 'var(--success)' : 'var(--danger)', fontWeight: 600 }}>
              {retestResult.is_resolved ? 'RESOLVED / FIXED' : 'STILL VULNERABLE'}
            </span>
            <div style={{ fontSize: 12, color: 'var(--muted)', marginTop: 2 }}>{retestResult.message}</div>
          </div>
          <button style={{ padding: '2px 8px', fontSize: 12 }} onClick={() => setRetestResult(null)}>✕</button>
        </div>
      )}

      {showForm && !demo && (
        <div className="card mb-16">
          <div style={{ fontWeight: 600, marginBottom: 12 }}>New Vulnerability</div>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
            <div style={{ gridColumn: '1/-1' }}>
              <label style={{ display: 'block', color: 'var(--muted)', fontSize: 12, marginBottom: 4 }}>Title</label>
              <input value={form.title} onChange={e => setForm(f => ({ ...f, title: e.target.value }))} />
            </div>
            <div>
              <label style={{ display: 'block', color: 'var(--muted)', fontSize: 12, marginBottom: 4 }}>Severity</label>
              <select value={form.severity} onChange={e => setForm(f => ({ ...f, severity: e.target.value }))}>
                {SEVERITIES.map(s => <option key={s} value={s}>{s}</option>)}
              </select>
            </div>
            <div>
              <label style={{ display: 'block', color: 'var(--muted)', fontSize: 12, marginBottom: 4 }}>Target</label>
              <input value={form.target} onChange={e => setForm(f => ({ ...f, target: e.target.value }))} />
            </div>
            <div style={{ gridColumn: '1/-1' }}>
              <label style={{ display: 'block', color: 'var(--muted)', fontSize: 12, marginBottom: 4 }}>Description</label>
              <textarea rows={3} value={form.description} onChange={e => setForm(f => ({ ...f, description: e.target.value }))} />
            </div>
          </div>
          <div className="flex gap-8 mt-16">
            <button className="primary" onClick={create} disabled={saving || !form.title}>{saving ? 'Saving…' : 'Create'}</button>
            <button onClick={() => setShowForm(false)}>Cancel</button>
          </div>
        </div>
      )}

      <div className="card" style={{ padding: 0 }}>
        <div style={{ padding: '10px 14px', borderBottom: '1px solid var(--border)', display: 'flex', flexWrap: 'wrap', gap: 12 }}>
          <select
            style={{ width: 260, maxWidth: '100%' }}
            value={filters.target}
            onChange={e => setFilter('target', e.target.value)}
            aria-label="Filter by target"
            title="Show findings for one target"
          >
            <option value="">All targets</option>
            {Array.from(new Set([...targets, ...(filters.target ? [filters.target] : [])])).map(t => (
              <option key={t} value={t} title={t}>{t}</option>
            ))}
          </select>
          <select style={{ width: 140 }} value={filters.severity} onChange={e => setFilter('severity', e.target.value)} aria-label="Filter by severity">
            <option value="">All severities</option>
            {SEVERITIES.map(s => <option key={s} value={s}>{s}</option>)}
          </select>
          <select style={{ width: 140 }} value={filters.status} onChange={e => setFilter('status', e.target.value)} aria-label="Filter by status">
            <option value="">All statuses</option>
            {STATUSES.map(s => <option key={s} value={s}>{s}</option>)}
          </select>
          <select style={{ width: 140 }} value={filters.confidence} onChange={e => setFilter('confidence', e.target.value)} aria-label="Filter by confidence">
            <option value="">All confidence</option>
            {CONFIDENCES.map(s => <option key={s} value={s}>{s}</option>)}
          </select>
        </div>
        <div className="table-scroll-hint">Swipe horizontally to see every column</div>
        <div className="table-scroll">
        <table className="vuln-table">
          <thead>
            <tr>
              <th className="col-title">Finding</th>
              <th className="col-sev">Severity</th>
              <th className="col-conf">Confidence</th>
              <th className="col-status">Status</th>
              <th className="col-target">Target</th>
              <th className="col-date">Recorded</th>
              <th className="col-actions">Actions</th>
            </tr>
          </thead>
          <tbody>
            {(vulns || []).length === 0 && (
              <tr>
                <td colSpan={7} className="vuln-empty">
                  {loading
                    ? 'Loading findings…'
                    : (filters.severity || filters.status || filters.confidence || filters.target)
                      ? 'No findings match the selected filters.'
                      : 'No findings yet. Start an assessment and every proven issue lands here with the request and response behind it.'}
                </td>
              </tr>
            )}
            {(vulns || []).map(v => (
              <Fragment key={v.id}>
              <tr>
                <td className="col-title">
                  <button
                    className="vuln-title-button"
                    onClick={() => toggleEvidence(v.id)}
                    title="Show the capture behind this finding"
                    aria-expanded={openId === v.id}
                  >
                    <span className="vuln-title" title={v.title}>{v.title}</span>
                    <span className="vuln-expand" aria-hidden="true">{openId === v.id ? '▾' : '▸'}</span>
                  </button>
                  {v.type && <div className="vuln-meta">{v.type}</div>}
                </td>
                <td><span className={`badge badge-${v.severity}`}>{v.severity}</span></td>
                <td>
                  {v.confidence
                    ? <span className="vuln-meta" title="analysis-only confidence">{v.confidence}</span>
                    : <span className="vuln-meta">—</span>}
                </td>
                <td>
                  {demo ? (
                    <span className="vuln-meta">{v.status}</span>
                  ) : (
                    <select
                      value={v.status}
                      className="status-select"
                      onChange={e => update(v.id, { severity: v.severity, status: e.target.value, description: v.description, recommendation: v.recommendation })}
                    >
                      {STATUSES.map(s => <option key={s} value={s}>{s}</option>)}
                    </select>
                  )}
                </td>
                <td className="col-target"><div className="vuln-target" title={v.target || ''}>{v.target || '—'}</div></td>
                <td className="col-date">{new Date(v.created_at).toLocaleDateString()}</td>
                <td className="col-actions">
                  <div className="row-actions">
                    {!demo && (
                      <button
                        className="icon-button"
                        onClick={() => runVerification(v.id)}
                        disabled={verifyingId === v.id}
                        title="Run the non-LLM verification oracle with the conservative default recipe"
                        aria-label="Verify with the non-LLM oracle"
                      >{verifyingId === v.id ? '…' : 'Verify'}</button>
                    )}
                    {!demo && (
                      <button
                        className="icon-button"
                        onClick={() => retest(v.id, v.title)}
                        disabled={retestingId === v.id}
                        title="Re-run the generated proof against the target"
                        aria-label="Retest"
                      >{retestingId === v.id ? '…' : '↻'}</button>
                    )}
                    <button
                      className="icon-button"
                      onClick={() => downloadPoC(v.id, v.title, 'python')}
                      title="Download a standalone Python proof of concept"
                      aria-label="Download proof of concept"
                    >PoC</button>
                    <button
                      className="icon-button"
                      onClick={() => downloadNuclei(v.id, v.title)}
                      title="Download a Nuclei regression template"
                      aria-label="Download Nuclei template"
                    >Nuclei</button>
                    {!demo && (
                      <button
                        className="icon-button danger"
                        onClick={() => del(v.id)}
                        title="Delete this finding"
                        aria-label="Delete"
                      >✕</button>
                    )}
                  </div>
                </td>
              </tr>
              {openId === v.id && (
                <tr className="evidence-row">
                  <td colSpan={7}>
                    <EvidencePanel
                      state={evidence[v.id]}
                      error={evidenceError[v.id]}
                      onRetry={() => loadEvidence(v.id)}
                      verification={verification[v.id]}
                      verificationError={verificationError[v.id]}
                    />
                  </td>
                </tr>
              )}
              </Fragment>
            ))}
          </tbody>
        </table>
        </div>
        {total > PAGE_SIZE && (
          <div className="pager" role="navigation" aria-label="Findings pagination">
            <span className="pager-info">
              Showing {(page - 1) * PAGE_SIZE + 1}–{Math.min(page * PAGE_SIZE, total)} of {total}
            </span>
            <div className="pager-actions">
              <button onClick={() => setPage(p => Math.max(1, p - 1))} disabled={page <= 1 || loading}>Previous</button>
              <span className="pager-page">Page {page} of {Math.max(1, Math.ceil(total / PAGE_SIZE))}</span>
              <button onClick={() => setPage(p => p + 1)} disabled={page >= Math.ceil(total / PAGE_SIZE) || loading}>Next</button>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
