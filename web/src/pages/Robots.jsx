import React, { useEffect, useState } from 'react'
import { api } from '../api'

const ADAPTERS = [
  { key: 'wechat', label: 'Personal WeChat (iLink)' },
  { key: 'wecom', label: 'WeCom' },
  { key: 'dingtalk', label: 'DingTalk' },
  { key: 'lark', label: 'Lark' },
  { key: 'telegram', label: 'Telegram' },
  { key: 'slack', label: 'Slack' },
  { key: 'discord', label: 'Discord' },
  { key: 'qq', label: 'QQ Bot' },
]

export default function Robots() {
  const [status, setStatus] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  async function loadStatus() {
    setLoading(true)
    setError('')
    try {
      const data = await api.getRobotsConfig()
      setStatus(data || {})
    } catch (err) {
      setError(err.message || 'Failed to load robot configuration status')
      setStatus(null)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadStatus()
  }, [])

  return (
    <div style={{ padding: '24px', maxWidth: '1000px', margin: '0 auto' }}>
      <div style={{ marginBottom: '24px' }}>
        <h1 style={{ margin: 0, fontSize: '26px', fontWeight: 700, display: 'flex', alignItems: 'center', gap: '10px' }}>
          <span>🤖</span> Alert Bots & Chat Channels
        </h1>
        <p style={{ margin: '6px 0 0', color: '#94a3b8', fontSize: '14px' }}>
          Read-only status for chat-bot adapters, plus where to configure adapters and outbound notification webhooks.
        </p>
      </div>

      <div style={{
        background: '#0f172a',
        border: '1px solid #1e293b',
        borderRadius: '10px',
        padding: '20px',
        marginBottom: '24px',
        color: '#cbd5e1',
        fontSize: '13px',
        lineHeight: 1.6,
      }}>
        <strong style={{ color: '#f8fafc' }}>No console editor here.</strong> This page does not edit
        chat-bot credentials or notification webhook endpoints, and it never displays secrets.
        Configure chat bots under <code>robots.*</code> (YAML or <code>PUT /api/robots/config</code>,
        which saves and restarts the connections) and outbound alert webhooks under <code>security.webhook_*</code>
        (with <code>kestrel notify show</code> / <code>kestrel notify test</code> for verification).
        See <code>docs/robot.md</code> and <code>docs/security-hardening.md</code>.
      </div>

      <div style={{ background: '#0f172a', border: '1px solid #1e293b', borderRadius: '10px', padding: '20px', marginBottom: '24px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px' }}>
          <h2 style={{ margin: 0, fontSize: '16px', color: '#f8fafc', fontWeight: 600 }}>
            Chat-Bot Adapters
          </h2>
          <button
            type="button"
            onClick={loadStatus}
            disabled={loading}
            style={{
              background: '#1e293b',
              color: '#38bdf8',
              border: '1px solid #334155',
              padding: '6px 12px',
              borderRadius: '6px',
              cursor: loading ? 'not-allowed' : 'pointer',
              fontSize: '12px',
            }}
          >
            {loading ? 'Loading...' : 'Refresh'}
          </button>
        </div>

        {error && (
          <div style={{
            padding: '12px 16px',
            borderRadius: '8px',
            marginBottom: '16px',
            background: '#7f1d1d33',
            border: '1px solid #dc2626',
            color: '#fca5a5',
            fontSize: '13px',
          }}>
            {error}
          </div>
        )}

        {!error && (
          <div style={{ overflowX: 'auto' }}>
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '13px' }}>
              <thead>
                <tr style={{ textAlign: 'left', color: '#94a3b8' }}>
                  <th style={{ padding: '8px 12px', borderBottom: '1px solid #1e293b' }}>Adapter</th>
                  <th style={{ padding: '8px 12px', borderBottom: '1px solid #1e293b' }}>Config key</th>
                  <th style={{ padding: '8px 12px', borderBottom: '1px solid #1e293b' }}>State</th>
                </tr>
              </thead>
              <tbody>
                {ADAPTERS.map(adapter => {
                  const entry = status && status[adapter.key]
                  const enabled = Boolean(entry && entry.enabled)
                  return (
                    <tr key={adapter.key}>
                      <td style={{ padding: '8px 12px', borderBottom: '1px solid #111827', color: '#e2e8f0' }}>{adapter.label}</td>
                      <td style={{ padding: '8px 12px', borderBottom: '1px solid #111827', color: '#94a3b8' }}>
                        <code>robots.{adapter.key}</code>
                      </td>
                      <td style={{ padding: '8px 12px', borderBottom: '1px solid #111827' }}>
                        <span style={{
                          display: 'inline-block',
                          padding: '2px 8px',
                          borderRadius: '999px',
                          fontSize: '12px',
                          background: enabled ? '#064e3b' : '#1e293b',
                          color: enabled ? '#6ee7b7' : '#94a3b8',
                          border: `1px solid ${enabled ? '#059669' : '#334155'}`,
                        }}>
                          {enabled ? 'enabled' : 'disabled'}
                        </span>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div style={{ background: '#0f172a', border: '1px solid #1e293b', borderRadius: '10px', padding: '20px' }}>
        <h2 style={{ margin: '0 0 10px', fontSize: '16px', color: '#f8fafc', fontWeight: 600 }}>
          Outbound Notification Webhooks
        </h2>
        <p style={{ margin: 0, color: '#cbd5e1', fontSize: '13px', lineHeight: 1.6 }}>
          Kestrel posts finding and run events to one endpoint configured with
          {' '}<code>security.webhook_url</code>, optionally signed with <code>security.webhook_secret</code> or
          {' '}<code>security.webhook_secret_file</code> and filtered with <code>security.webhook_events</code>.
          The endpoint is refused when it resolves to loopback, private, or link-local space unless
          {' '}<code>security.webhook_allow_private</code> is set for a local lab. Test it with
          {' '}<code>kestrel notify test</code>.
        </p>
      </div>
    </div>
  )
}
