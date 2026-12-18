import { useState, useEffect, useContext } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { api } from '../api.js'
import { Markdown } from '../markdown.jsx'
import { HealthCtx } from '../App.jsx'

const ROLE_COLOR = {
  user: 'var(--accent)',
  assistant: 'var(--success)',
  system: 'var(--muted)',
  tool: 'var(--warn)',
}

// Run history is the record of every agent run: what was asked, what the agent
// said, and which tools it called. It replaces the old Sessions page, which
// queried an endpoint the server stopped serving.
export default function ConversationsPage() {
  const health = useContext(HealthCtx) || {}
  const demo = !!health.demo
  const [searchParams] = useSearchParams()
  const [conversations, setConversations] = useState([])
  const [selected, setSelected] = useState(null)
  const [messages, setMessages] = useState([])
  const [loading, setLoading] = useState(true)
  const [loadingMsgs, setLoadingMsgs] = useState(false)
  const [error, setError] = useState('')

  const load = () => {
    setLoading(true)
    setError('')
    const projectID = searchParams.get('project') || ''
    api.listConversations(projectID ? { project_id: projectID } : undefined)
      .then(d => {
        const list = d.conversations || []
        setConversations(list)
        setLoading(false)
        const wanted = searchParams.get('session')
        if (wanted) {
          const match = list.find(c => c.id === wanted)
          if (match) selectConv(match)
        }
      })
      .catch(e => { setError(e.message); setLoading(false) })
  }

  useEffect(() => { load() }, [searchParams])

  const selectConv = async (conv) => {
    setSelected(conv)
    setMessages([])
    setLoadingMsgs(true)
    api.getConversation(conv.id)
      .then(d => { setMessages(d.messages || []); setLoadingMsgs(false) })
      .catch(() => setLoadingMsgs(false))
  }

  const handleDelete = async (id) => {
    if (!confirm('Delete this run and its messages?')) return
    await api.deleteConversation(id).catch(e => setError(e.message))
    if (selected?.id === id) setSelected(null)
    load()
  }

  return (
    <div>
      <header className="page-head">
        <div>
          <div className="page-title">Run history</div>
          <div className="page-sub">Every agent run with its messages and tool trail.</div>
        </div>
        {demo && <span className="badge badge-info">{conversations.length} run{conversations.length === 1 ? '' : 's'}</span>}
      </header>

      {error && <div className="error-banner mb-16">{error}</div>}
      {searchParams.get('project') && (
        <div className="mb-16" style={{ fontSize: 12, color: 'var(--muted)' }}>
          Filtered to one project. <Link to="/conversations">Show all runs</Link>
        </div>
      )}

      <div className="runs-layout">
        <div className="card runs-list">
          <div className="runs-list-head">
            {loading ? 'Loading…' : `${conversations.length} run${conversations.length === 1 ? '' : 's'}`}
          </div>
          {!loading && conversations.length === 0 && (
            <div className="runs-empty">No runs yet. Start one from the Agent page.</div>
          )}
          <div className="runs-scroll">
            {conversations.map(c => (
              <button
                key={c.id}
                className={`run-item${selected?.id === c.id ? ' active' : ''}`}
                onClick={() => selectConv(c)}
              >
                <span className="run-title">{c.title || 'Untitled run'}</span>
                <span className="run-meta">
                  {c.agentMode || 'single'} · {new Date(c.createdAt).toLocaleDateString()}
                </span>
              </button>
            ))}
          </div>
        </div>

        <div className="card runs-detail">
          {!selected ? (
            <div className="runs-placeholder">Select a run to read its transcript.</div>
          ) : (
            <>
              <div className="runs-detail-head">
                <div>
                  <div className="runs-detail-title">{selected.title || 'Untitled run'}</div>
                  <div className="run-meta">
                    {selected.agentMode || 'single'} · started {new Date(selected.createdAt).toLocaleString()}
                  </div>
                </div>
                {!demo && (
                  <button className="link-button" onClick={() => handleDelete(selected.id)}>Delete</button>
                )}
              </div>
              <div className="runs-messages">
                {loadingMsgs ? (
                  <div className="runs-placeholder">Loading transcript…</div>
                ) : messages.length === 0 ? (
                  <div className="runs-placeholder">This run has no messages.</div>
                ) : messages.map((m, i) => (
                  <div key={i} className="msg" style={{ borderLeftColor: ROLE_COLOR[m.role] || 'var(--border)' }}>
                    <div className="msg-role" style={{ color: ROLE_COLOR[m.role] || 'var(--muted)' }}>
                      {m.role}
                    </div>
                    <div className="msg-body">
                      {m.role === 'assistant' ? <Markdown text={m.content} /> : m.content}
                    </div>
                  </div>
                ))}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  )
}
