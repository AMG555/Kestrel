import React, { useCallback, useEffect, useRef, useState } from 'react'
import { api } from '../api.js'

// Live Browser is the "watch it happen, and take the wheel" surface: the agent
// drives a real Chromium page, the console streams that page, and an operator
// can take over input. It is one session shared by both, not two browsers.

const KEYS = ['Enter', 'Tab', 'Escape', 'Backspace', 'Delete', 'ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight']

export default function LiveBrowser() {
  const [state, setState] = useState({ loading: true, enabled: false, available: false, reason: '', sessions: [] })
  const [selected, setSelected] = useState('')
  const [url, setUrl] = useState('')
  const [text, setText] = useState('')
  const [snapshot, setSnapshot] = useState(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState('')
  const [streamNonce, setStreamNonce] = useState(0)
  const [frame, setFrame] = useState('')
  const [network, setNetwork] = useState({ loading: false, enabled: false, reason: '', entries: [], total: 0, dropped: 0 })
  const frameRef = useRef(null)

  const load = useCallback(async () => {
    try {
      const data = await api.browserList()
      setState({ loading: false, ...data, sessions: data.sessions || [] })
      setSelected(prev => {
        if (prev && (data.sessions || []).some(s => s.id === prev)) return prev
        return data.sessions && data.sessions.length ? data.sessions[0].id : ''
      })
    } catch (err) {
      setState(prev => ({ ...prev, loading: false, available: false, reason: err.message }))
    }
  }, [])

  useEffect(() => { load() }, [load])

  useEffect(() => {
    const id = setInterval(load, 4000)
    return () => clearInterval(id)
  }, [load])

  const current = state.sessions.find(s => s.id === selected) || null

  const refreshSnapshot = useCallback(async (id) => {
    if (!id) return
    try {
      setSnapshot(await api.browserSnapshot(id))
      setError('')
    } catch (err) {
      setError(err.message)
    }
  }, [])

  useEffect(() => {
    setSnapshot(null)
    setText('')
    if (!current || !current.id) return
    setUrl(current.url === 'about:blank' ? '' : current.url)
    refreshSnapshot(current.id)
    const id = setInterval(() => refreshSnapshot(current.id), 5000)
    return () => clearInterval(id)
  }, [current && current.id, refreshSnapshot])

  // Poll the session's captured request metadata when enabled. This is
  // read-only observation of traffic the page made itself; headers, cookies
  // and bodies are never captured.
  useEffect(() => {
    const id = current && current.id
    if (!id) {
      setNetwork({ loading: false, enabled: false, reason: '', entries: [], total: 0, dropped: 0 })
      return undefined
    }
    let cancelled = false
    setNetwork({ loading: true, enabled: false, reason: '', entries: [], total: 0, dropped: 0 })
    const tick = async () => {
      try {
        const data = await api.browserNetwork(id, { limit: 100 })
        if (!cancelled) setNetwork({ ...data, loading: false })
      } catch (err) {
        if (!cancelled) setNetwork(prev => ({ ...prev, loading: false, reason: err.message }))
      }
    }
    tick()
    const timer = setInterval(tick, 2500)
    return () => { cancelled = true; clearInterval(timer) }
  }, [current && current.id])

  // Poll viewport frames at a few a second. A blob URL keeps the bearer token
  // in a header instead of a query string, and the previous URL is released so
  // a long watch does not accumulate blobs.
  useEffect(() => {
    const id = current && current.id
    if (!id) { setFrame(''); return undefined }
    let cancelled = false
    let timer = null
    let live = ''
    const tick = async () => {
      try {
        const next = await api.browserFrame(id)
        if (cancelled) { if (next) URL.revokeObjectURL(next); return }
        if (next) {
          if (live) URL.revokeObjectURL(live)
          live = next
          setFrame(next)
        }
      } catch {
        // A failed frame is transient; the next poll retries.
      }
      if (!cancelled) timer = setTimeout(tick, 250)
    }
    tick()
    return () => {
      cancelled = true
      if (timer) clearTimeout(timer)
      if (live) URL.revokeObjectURL(live)
    }
  }, [current && current.id, streamNonce])

  const run = async (label, fn) => {
    setBusy(label)
    setError('')
    try {
      await fn()
      await load()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy('')
    }
  }

  const create = () => run('create', async () => {
    const created = await api.browserCreate({})
    setSelected(created.id)
    setStreamNonce(n => n + 1)
  })

  const navigate = () => run('navigate', async () => {
    if (!current) return
    let target = url.trim()
    if (target && !/^https?:\/\//i.test(target)) target = 'https://' + target
    await api.browserNavigate(current.id, target)
    refreshSnapshot(current.id)
  })

  const takeOver = (who) => run('control', async () => {
    if (!current) return
    const status = await api.browserControl(current.id, who)
    setState(prev => ({ ...prev, sessions: prev.sessions.map(s => s.id === status.id ? status : s) }))
  })

  const send = (event) => run('input', async () => {
    if (!current) return
    await api.browserInput(current.id, event)
  })

  const close = () => run('close', async () => {
    if (!current) return
    await api.browserClose(current.id)
    setSelected('')
  })

  const sendText = () => {
    if (!text) return
    send({ type: 'type', text })
    setText('')
  }

  // Map a click on the rendered frame back to CSS pixels of the captured
  // viewport, which is what the DevTools input API expects.
  const framePoint = (e) => {
    const img = frameRef.current
    if (!img || !current) return { x: 0, y: 0 }
    const rect = img.getBoundingClientRect()
    const vw = current.viewport_width || 1280
    const vh = current.viewport_height || 800
    const x = Math.round((e.clientX - rect.left) * (vw / rect.width))
    const y = Math.round((e.clientY - rect.top) * (vh / rect.height))
    return { x: Math.max(0, Math.min(vw, x)), y: Math.max(0, Math.min(vh, y)) }
  }

  const onFrameClick = (e) => {
    if (!current || current.controller !== 'operator') return
    const { x, y } = framePoint(e)
    send({ type: 'click', x, y })
  }

  const onFrameWheel = (e) => {
    if (!current || current.controller !== 'operator') return
    e.preventDefault()
    const { x, y } = framePoint(e)
    send({ type: 'scroll', x, y, delta_x: Math.round(e.deltaX), delta_y: Math.round(e.deltaY) })
  }

  const operator = current && current.controller === 'operator'

  return (
    <div>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
        <div>
          <h2 style={{ marginBottom: 4 }}>Live Browser</h2>
          <div style={{ color: 'var(--muted)', fontSize: 13 }}>
            One Chromium page the agent and you share. Take control to drive it yourself; hand it back when done.
          </div>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          <button onClick={load} disabled={!!busy}>Refresh</button>
          <button className="primary" onClick={create} disabled={!!busy || !state.available}>
            {busy === 'create' ? 'Starting…' : 'New session'}
          </button>
        </div>
      </div>

      {error && <div className="card" style={{ marginTop: 12, borderColor: 'var(--danger)', color: 'var(--danger)' }}>{error}</div>}

      {!state.loading && !state.available && (
        <div className="card" style={{ marginTop: 12 }}>
          <div style={{ fontWeight: 600, marginBottom: 6 }}>Live browser is unavailable</div>
          <div style={{ color: 'var(--muted)', fontSize: 13 }}>
            {state.reason || 'The server reports no browser backend.'}
          </div>
          <div style={{ color: 'var(--faint)', fontSize: 12, marginTop: 8 }}>
            Enable <code>browser.enabled</code> and provide a Chromium binary (or <code>browser.remote_url</code>),
            then restart the server.
          </div>
        </div>
      )}

      {state.available && (
        <div style={{ display: 'grid', gridTemplateColumns: '260px minmax(0, 1fr)', gap: 14, marginTop: 14 }}>
          <div className="card" style={{ padding: 10 }}>
            <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 8 }}>
              Sessions ({state.sessions.length})
            </div>
            {state.sessions.length === 0 && (
              <div style={{ color: 'var(--faint)', fontSize: 12 }}>No sessions. Start one to watch a run.</div>
            )}
            {state.sessions.map(s => (
              <button
                key={s.id}
                onClick={() => { setSelected(s.id); setStreamNonce(n => n + 1) }}
                style={{
                  display: 'block', width: '100%', textAlign: 'left', marginBottom: 6,
                  borderColor: s.id === selected ? 'var(--accent)' : undefined,
                }}
              >
                <div style={{ fontFamily: 'monospace', fontSize: 11 }}>{s.id.slice(0, 10)}…</div>
                <div style={{ fontSize: 12, color: 'var(--muted)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                  {s.title || s.url || 'about:blank'}
                </div>
                <div style={{ fontSize: 11, color: 'var(--faint)', marginTop: 2 }}>
                  {s.controller === 'operator' ? 'operator driving' : 'agent driving'}
                  {s.conversation_id ? ' · ' + s.conversation_id.slice(0, 8) : ''}
                </div>
              </button>
            ))}
          </div>

          <div className="card" style={{ padding: 12 }}>
            {!current && (
              <div style={{ color: 'var(--muted)', fontSize: 13 }}>Select or start a session.</div>
            )}
            {current && (
              <>
                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 10 }}>
                  <input
                    value={url}
                    onChange={e => setUrl(e.target.value)}
                    onKeyDown={e => { if (e.key === 'Enter') navigate() }}
                    placeholder="https://target.example/path"
                    style={{ flex: '1 1 320px', padding: '8px' }}
                  />
                  <button className="primary" onClick={navigate} disabled={!!busy || operator}>
                    {busy === 'navigate' ? 'Opening…' : 'Go'}
                  </button>
                  {operator ? (
                    <button onClick={() => takeOver('agent')} disabled={!!busy}>Hand back to agent</button>
                  ) : (
                    <button onClick={() => takeOver('operator')} disabled={!!busy}>Take control</button>
                  )}
                  <button className="danger" onClick={close} disabled={!!busy}>Close</button>
                </div>

                <div style={{
                  position: 'relative', background: '#000', borderRadius: 6, overflow: 'hidden',
                  border: operator ? '1px solid var(--warning, #d9a300)' : '1px solid var(--border)',
                  cursor: operator ? 'crosshair' : 'default',
                }}>
                  {frame ? (
                    <img
                      ref={frameRef}
                      src={frame}
                      alt="live browser frame"
                      onClick={onFrameClick}
                      onWheel={onFrameWheel}
                      style={{ display: 'block', width: '100%', height: 'auto' }}
                    />
                  ) : (
                    <div style={{ padding: 40, textAlign: 'center', color: 'var(--muted)', fontSize: 13 }}>
                      waiting for the first frame…
                    </div>
                  )}
                </div>

                <div style={{ display: 'flex', gap: 14, fontSize: 12, color: 'var(--muted)', margin: '8px 0' }}>
                  <span>{operator ? 'You are driving' : 'Agent is driving'}</span>
                  <span>{current.viewport_width}×{current.viewport_height}</span>
                  <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    {current.url}
                  </span>
                </div>

                {operator && (
                  <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center', marginBottom: 10 }}>
                    <input
                      value={text}
                      onChange={e => setText(e.target.value)}
                      onKeyDown={e => { if (e.key === 'Enter') sendText() }}
                      placeholder="type into the focused field"
                      style={{ flex: '1 1 220px', padding: '7px' }}
                    />
                    <button onClick={sendText} disabled={!!busy || !text}>Type</button>
                    {KEYS.map(k => (
                      <button key={k} onClick={() => send({ type: 'key', key: k })} disabled={!!busy}>{k}</button>
                    ))}
                  </div>
                )}

                <details open={!operator} style={{ marginTop: 4 }}>
                  <summary style={{ cursor: 'pointer', fontSize: 12, color: 'var(--muted)' }}>
                    Page text (what the agent reads)
                  </summary>
                  <pre style={{
                    whiteSpace: 'pre-wrap', fontSize: 12, maxHeight: 220, overflow: 'auto',
                    background: 'var(--surface2)', padding: 10, borderRadius: 6, marginTop: 8,
                  }}>
                    {snapshot ? (snapshot.text || '(empty)') : 'loading…'}
                  </pre>
                  {snapshot && (
                    <div style={{ fontSize: 11, color: 'var(--faint)', marginTop: 4 }}>
                      {snapshot.title} — {snapshot.url}
                    </div>
                  )}
                </details>

                <details style={{ marginTop: 8 }}>
                  <summary style={{ cursor: 'pointer', fontSize: 12, color: 'var(--muted)' }}>
                    Network activity {network.enabled ? `(${network.entries ? network.entries.length : 0})` : ''}
                  </summary>
                  {network.loading ? (
                    <div style={{ fontSize: 12, color: 'var(--faint)', marginTop: 8 }}>Loading network activity…</div>
                  ) : !network.enabled ? (
                    <div style={{ fontSize: 12, color: 'var(--faint)', marginTop: 8 }}>
                      {network.reason || 'Browser network capture is disabled (set browser.network_capture: true and restart the server).'}
                    </div>
                  ) : (!network.entries || network.entries.length === 0) ? (
                    <div style={{ fontSize: 12, color: 'var(--faint)', marginTop: 8 }}>
                      No requests captured yet. Navigate or interact with the page to observe its traffic.
                    </div>
                  ) : (
                    <>
                      <div className="table-scroll" style={{
                        marginTop: 8, maxHeight: 260, overflowX: 'auto', overflowY: 'auto',
                        border: '1px solid var(--border)', borderRadius: 6,
                      }}>
                        <table style={{ fontSize: 11, fontFamily: 'var(--mono)' }}>
                          <thead>
                            <tr>
                              <th style={{ textAlign: 'left', padding: '6px 8px' }}>Method</th>
                              <th style={{ textAlign: 'left', padding: '6px 8px' }}>Status</th>
                              <th style={{ textAlign: 'left', padding: '6px 8px' }}>Type</th>
                              <th style={{ textAlign: 'left', padding: '6px 8px' }}>URL</th>
                              <th style={{ textAlign: 'right', padding: '6px 8px' }}>ms</th>
                            </tr>
                          </thead>
                          <tbody>
                            {network.entries.map(e => (
                              <tr key={e.sequence} style={{ borderTop: '1px solid var(--border)' }}>
                                <td style={{ padding: '5px 8px', whiteSpace: 'nowrap' }}>{e.method}</td>
                                <td style={{
                                  padding: '5px 8px', whiteSpace: 'nowrap',
                                  color: e.state === 'failed' ? 'var(--danger)' : e.status >= 400 ? 'var(--warn)' : 'var(--muted)',
                                }}>
                                  {e.state === 'failed' ? 'failed' : (e.status || '…')}
                                </td>
                                <td style={{ padding: '5px 8px', whiteSpace: 'nowrap', color: 'var(--muted)' }}>{e.resource_type || 'other'}</td>
                                <td style={{ padding: '5px 8px', wordBreak: 'break-all', minWidth: 220 }} title={e.error_text || e.mime_type || e.url}>{e.url}</td>
                                <td style={{ padding: '5px 8px', textAlign: 'right', whiteSpace: 'nowrap', color: 'var(--muted)' }}>
                                  {e.state === 'pending' ? '…' : e.duration_ms}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                      <div style={{ fontSize: 11, color: 'var(--faint)', marginTop: 4 }}>
                        {network.total} observed{network.dropped > 0 ? ` · ${network.dropped} evicted by the per-session cap` : ''}
                        {' · '}metadata only; headers, cookies and bodies are not captured.
                      </div>
                    </>
                  )}
                </details>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  )
}
