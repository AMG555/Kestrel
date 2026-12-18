import { useState, useEffect, useRef, useContext } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { api, streamAgentRun } from '../api.js'
import { HealthCtx } from '../App.jsx'

// Presets are the fastest path from "what is this" to a useful run: one click
// fills a prompt that is already scoped, legal and specific, instead of asking
// a first-time visitor to invent one.
const PRESETS = [
  {
    label: 'Full assessment',
    intent: 'Assess the target in this project for the OWASP Top 10. Map the application first, then test the most promising areas, and record only findings you can demonstrate with a request and response.',
  },
  {
    label: 'Authentication and sessions',
    intent: 'Focus on authentication and session handling for the target in this project: login flow, session lifecycle, password reset, token handling and access control between two accounts. Prove access-control issues by comparing two accounts.',
  },
  {
    label: 'Injection',
    intent: 'Test the target in this project for injection: SQL, reflected and stored XSS, template injection, and command injection. Use boolean and time-based proofs where the response differs, and quote both the baseline and the payload.',
  },
  {
    label: 'Exposed material',
    intent: 'Look for exposed secrets and key material for the target in this project: well-known discovery paths, JavaScript bundles, source maps, configuration endpoints and token issuance. If a document publishes private key material, prove what it unlocks.',
  },
]

function eventText(ev) {
  if (ev.content) return ev.content
  if (ev.message) return ev.message
  if (ev.data) {
    if (typeof ev.data === 'string') return ev.data
    return JSON.stringify(ev.data, null, 2)
  }
  return ''
}

function tone(type) {
  if (type === 'tool_result') return 'var(--success)'
  if (type === 'tool_call') return 'var(--warn)'
  if (type === 'error') return 'var(--danger)'
  if (type === 'done' || type === 'final' || type === 'response') return 'var(--accent)'
  return 'var(--muted)'
}

export default function AgentPage() {
  const health = useContext(HealthCtx) || {}
  const demo = !!health.demo
  const [searchParams, setSearchParams] = useSearchParams()
  const [projects, setProjects] = useState([])
  const [projectID, setProjectID] = useState(searchParams.get('project') || '')
  const [intent, setIntent] = useState(searchParams.get('intent') || '')
  const [mode, setMode] = useState('single')
  const [events, setEvents] = useState([])
  const [running, setRunning] = useState(false)
  const [error, setError] = useState('')
  const [toolCount, setToolCount] = useState(null)
  const [sessionID, setSessionID] = useState(null)
  const [showTools, setShowTools] = useState(false)
  const abortRef = useRef(null)
  const logRef = useRef(null)
  const intentRef = useRef(null)
  const sessionIDRef = useRef(null)

  useEffect(() => {
    api.listProjects().then(d => {
      const list = d.projects || []
      setProjects(list)
      if (!projectID && list.length) setProjectID(list[0].id)
    }).catch(() => {})
    api.listTools().then(d => setToolCount((d.tools || []).length)).catch(() => {})
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  useEffect(() => {
    if (logRef.current) logRef.current.scrollTop = logRef.current.scrollHeight
  }, [events])

  const choosePreset = (preset) => {
    setIntent(preset.intent)
    const next = {}
    if (preset.intent) next.intent = preset.intent
    if (projectID) next.project = projectID
    setSearchParams(next, { replace: true })
    intentRef.current?.focus()
  }

  const run = async () => {
    if (!intent.trim() || running) return
    setEvents([])
    sessionIDRef.current = null
    setSessionID(null)
    setError('')
    setRunning(true)
    const controller = new AbortController()
    abortRef.current = controller
    try {
      const multi = mode !== 'single'
      await streamAgentRun(
        {
          message: intent,
          projectId: projectID || undefined,
          // The server chooses the channel; the demo forces its own and this
          // field is never rendered.
          ...(multi ? { orchestration: mode } : {}),
        },
        {
          endpoint: multi ? '/multi-agent/stream' : '/eino-agent/stream',
          signal: controller.signal,
          onEvent: (ev) => {
            setEvents(prev => [...prev, ev])
            if (ev.conversation_id && !sessionIDRef.current) {
              sessionIDRef.current = ev.conversation_id
              setSessionID(ev.conversation_id)
            }
            if (ev.type === 'done' || ev.type === 'error') {
              setRunning(false)
              if (ev.type === 'error') {
                const detail = ev.data?.error || ev.message
                if (detail) setError(String(detail).split('\n')[0])
              }
            }
          },
          onDone: () => setRunning(false),
        },
      )
    } catch (err) {
      if (err.name !== 'AbortError') setError(err.message)
    } finally {
      setRunning(false)
      abortRef.current = null
    }
  }

  const cancel = () => {
    abortRef.current?.abort()
    setRunning(false)
  }

  const copyLog = () => {
    const text = events.map(e => `[${e.type}] ${eventText(e)}`).join('\n\n')
    navigator.clipboard?.writeText(text)
  }

  const selectedProject = projects.find(p => p.id === projectID)

  return (
    <div>
      <header className="page-head">
        <div>
          <div className="page-title">Agent</div>
          <div className="page-sub">
            Describe the assessment. The agent plans, acts, and records what it can prove.
          </div>
        </div>
        {demo && <span className="badge badge-medium">bounded demo run</span>}
      </header>

      <div className="card run-card">
        <div className="preset-row">
          <span className="preset-label">Start with</span>
          {PRESETS.map(p => (
            <button key={p.label} className="chip" onClick={() => choosePreset(p)} disabled={running}>
              {p.label}
            </button>
          ))}
        </div>

        <label className="field-label" htmlFor="intent">What should the agent do?</label>
        <textarea
          id="intent"
          ref={intentRef}
          rows={3}
          value={intent}
          onChange={e => setIntent(e.target.value)}
          onKeyDown={e => { if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) run() }}
          placeholder="Assess this project's target: map it, test the OWASP Top 10, and prove each finding."
        />

        <div className="run-controls">
          <div className="run-field">
            <label className="field-label" htmlFor="project">Project</label>
            <select id="project" value={projectID} onChange={e => setProjectID(e.target.value)}>
              <option value="">No project (ad-hoc)</option>
              {projects.map(p => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select>
          </div>
          {!demo && (
            <div className="run-field run-field-narrow">
              <label className="field-label" htmlFor="mode">Agent</label>
              <select id="mode" value={mode} onChange={e => setMode(e.target.value)}>
                <option value="single">Single agent</option>
                <option value="deep">Deep (multi-agent)</option>
                <option value="plan_execute">Plan and execute</option>
                <option value="supervisor">Supervisor</option>
              </select>
            </div>
          )}
          <div className="run-actions">
            <button className="primary run-button" onClick={run} disabled={running || !intent.trim()}>
              {running ? 'Running…' : 'Run assessment'}
            </button>
            {running && <button className="danger" onClick={cancel}>Stop</button>}
          </div>
        </div>

        {selectedProject && (
          <div className="run-scope">
            Target scope: <strong>{selectedProject.name}</strong>
            {selectedProject.scope_json ? ' — the agent is limited to the targets recorded in the project.' : ''}
          </div>
        )}
        {demo && (
          <div className="run-scope">
            The public demo runs a hosted model with a per-visitor limit and a fixed scope; run Kestrel
            locally for unrestricted assessments.
          </div>
        )}
        {error && <div className="error-msg">{error}</div>}
      </div>

      <div className="card stream-card">
        <div className="stream-head">
          <span className="stream-title">Run log</span>
          <div className="stream-actions">
            {toolCount != null && (
              <button className="link-button" onClick={() => setShowTools(v => !v)}>
                {showTools ? 'Hide' : 'Show'} {toolCount} tools
              </button>
            )}
            {sessionID && <Link className="link-button" to={`/sessions/${sessionID}`}>Open session</Link>}
            {events.length > 0 && <button className="link-button" onClick={copyLog}>Copy</button>}
            {events.length > 0 && <button className="link-button" onClick={() => setEvents([])}>Clear</button>}
          </div>
        </div>

        {showTools && (
          <div className="tool-drawer">
            The agent can call {toolCount} tools (HTTP, browser, DNS, file, shell in a local install).
            In this demo the scope and the read-only server decide what is allowed.
          </div>
        )}

        <div className="stream-log" ref={logRef}>
          {events.length === 0 && !running && (
            <div className="stream-empty">
              <div className="stream-empty-title">Nothing has run yet.</div>
              <div>
                Pick a preset, choose a project, and press <strong>Run assessment</strong>. Every request
                the agent makes appears here as it happens.
              </div>
            </div>
          )}
          {running && events.length === 0 && (
            <div className="stream-empty">
              <div className="stream-empty-title">Starting…</div>
              <div>The first tool call usually appears within a few seconds.</div>
            </div>
          )}
          {events.map((ev, i) => {
            const text = eventText(ev)
            if (!text) return null
            return (
              <div key={i} className="stream-row">
                <span className="stream-type" style={{ color: tone(ev.type) }}>{ev.type}</span>
                <pre className="stream-text">{text}</pre>
              </div>
            )
          })}
        </div>
      </div>
    </div>
  )
}
