// Centralised API client — wraps fetch with auth header injection.
const BASE = '/api'

function getToken() {
  return localStorage.getItem('kestrel_token') || ''
}

async function request(method, path, body) {
  const headers = { 'Content-Type': 'application/json' }
  const token = getToken()
  if (token) headers['Authorization'] = `Bearer ${token}`

  const res = await fetch(`${BASE}${path}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  })

  if (res.status === 401) {
    localStorage.removeItem('kestrel_token')
    window.location.href = '/login'
    return
  }

  const text = await res.text()
  let data
  try { data = JSON.parse(text) } catch { data = { message: text } }

  if (!res.ok) {
    throw new Error(data.error || data.message || `HTTP ${res.status}`)
  }
  return data
}

export const api = {
  login:          (u, p)  => request('POST', '/auth/login', { username: u, password: p }),
  logout:         ()      => request('POST', '/auth/logout'),
  me:             ()      => request('GET',  '/auth/me'),
  changePassword: (cur, nw) => request('POST', '/auth/change-password', { current_password: cur, new_password: nw }),

  // Dashboard
  stats: async () => {
    try {
      return await request('GET', '/dashboard/stats')
    } catch {
      // Fallback aggregate from specific statistics endpoints
      const [vulnStats, assetStats, projectsRes, hitlRes, sessRes, execRes, toolsRes] = await Promise.all([
        request('GET', '/vulnerabilities/stats').catch(() => ({})),
        request('GET', '/assets/stats?days=7').catch(() => ({})),
        request('GET', '/projects?limit=1').catch(() => ({ total: 0 })),
        request('GET', '/hitl/pending').catch(() => ({ total: 0, items: [] })),
        request('GET', '/sessions?limit=1').catch(() => ({ total: 0 })),
        request('GET', '/tool-executions?limit=1').catch(() => ({ total: 0 })),
        request('GET', '/tools').catch(() => ({ tools: [] })),
      ])
      const bySev = vulnStats?.by_severity || {}
      const byStat = vulnStats?.by_status || {}
      const pendingCount = Array.isArray(hitlRes) ? hitlRes.length : (hitlRes?.total ?? hitlRes?.items?.length ?? 0)
      const trendData = Array.isArray(assetStats?.trend) ? assetStats.trend : []
      return {
        projects: projectsRes?.total || 0,
        agent_sessions: sessRes?.total || (sessRes?.sessions?.length || 0),
        tool_executions: execRes?.total || (execRes?.executions?.length || 0),
        assets: assetStats?.total || 0,
        vulnerabilities: vulnStats?.total || 0,
        vulns_total: vulnStats?.total || 0,
        critical_vulns: bySev['critical'] || 0,
        vulns_critical: bySev['critical'] || 0,
        high_vulns: bySev['high'] || 0,
        vulns_high: bySev['high'] || 0,
        tools_available: toolsRes?.tools?.length || 0,
        hitl_pending: pendingCount,
        vulns_by_severity: bySev,
        vulns_by_status: byStat,
        tool_exec_trend: trendData,
        vulns_trend_7d: trendData,
      }
    }
  },
  systemInfo:     ()      => request('GET',  '/system/info'),
  health:         ()      => request('GET',  '/healthz'),

  // Users
  listUsers:      ()      => request('GET',  '/rbac/users'),
  createUser:     (d)     => request('POST', '/rbac/users', d),
  updateUser:     (id, d) => request('PUT',  `/rbac/users/${id}`, d),
  deleteUser:     (id)    => request('DELETE', `/rbac/users/${id}`),
  assignRole:     (uid, rid) => request('POST', `/rbac/users/${uid}/roles/${rid}`),
  revokeRole:     (uid, rid) => request('DELETE', `/rbac/users/${uid}/roles/${rid}`),

  // Roles
  listRoles:      ()      => request('GET',  '/rbac/roles'),
  rbacMetadata:   ()      => request('GET',  '/rbac/metadata'),
  createRole:     (d)     => request('POST', '/rbac/roles', d),
  updateRole:     (id, d) => request('PUT',  `/rbac/roles/${id}`, d),
  deleteRole:     (id)    => request('DELETE', `/rbac/roles/${id}`),

  // Assets
  listAssets:     (q)     => request('GET',  `/assets?${new URLSearchParams(q || {})}`),
  coverage:       (projectId) => request('GET', `/assets/coverage?project_id=${encodeURIComponent(projectId)}`),
  createAsset:    (d)     => request('POST', '/assets/import', { assets: [d] }),
  deleteAsset:    (id)    => request('DELETE', `/assets/${id}`),

  // Vulnerabilities
  listVulns:      (q)     => request('GET',  `/vulnerabilities?${new URLSearchParams(q || {})}`),
  vulnFilterOptions: ()   => request('GET', '/vulnerabilities/filter-options'),
  evidence:       (id)    => request('GET',  `/vulnerabilities/${id}/evidence?include_content=true`),
  verification:   (id)    => request('GET',  `/vulnerabilities/${id}/verification`),
  verifyVuln:     (id, recipe) => request('POST', `/vulnerabilities/${id}/verify`, recipe || {}),
  createVuln:     (d)     => request('POST', '/vulnerabilities', d),
  updateVuln:     (id, d) => request('PATCH', `/vulnerabilities/${id}`, d),
  deleteVuln:     (id)    => request('DELETE', `/vulnerabilities/${id}`),
  exportSarif:    (q)     => {
    const token = getToken()
    const query = new URLSearchParams(q || {}).toString()
    return fetch(`${BASE}/vulnerabilities/export/sarif${query ? '?' + query : ''}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    })
  },
  exportPoC:      (id, format = 'python') => {
    const token = getToken()
    return fetch(`${BASE}/vulnerabilities/${id}/export/poc?format=${format}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    })
  },
  exportNuclei:   (id) => {
    const token = getToken()
    return fetch(`${BASE}/vulnerabilities/${id}/export/nuclei`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    })
  },
  bulkStatusVulns:(ids, status, reason) => request('POST', '/vulnerabilities/batch-status', { ids, status, reason: reason || '' }),
  retestVuln:     (id, body) => request('POST', `/vulnerabilities/${id}/retest`, body || {}),
  retestHistory:  (id) => request('GET',  `/vulnerabilities/${id}/retests`),

  // Tools
  listTools:      ()      => request('GET',  '/tools'),
  executeTool:    (name, args) => request('POST', `/tools/${name}/execute`, { arguments: args }),

  // Terminal
  execTerminal:   (d)     => request('POST', '/terminal/run', d),

  // Live browser: the console streams frames from /browser/:id/stream, which
  // an <img> can load only with a query token, so the stream URL is built here.
  browserList:    ()      => request('GET',  '/browser'),
  browserCreate:  (d)     => request('POST', '/browser', d),
  browserGet:     (id)    => request('GET',  `/browser/${id}`),
  browserClose:   (id)    => request('DELETE', `/browser/${id}`),
  browserNavigate:(id, u) => request('POST', `/browser/${id}/navigate`, { url: u }),
  browserSnapshot:(id)    => request('GET',  `/browser/${id}/snapshot`),
  browserNetwork: (id, q) => request('GET',  `/browser/${id}/network?${new URLSearchParams(q || {})}`),
  browserControl: (id, c) => request('POST', `/browser/${id}/control`, { controller: c }),
  browserInput:   (id, e) => request('POST', `/browser/${id}/input`, e),
  // Frames are fetched with the auth header and turned into a blob URL: an
  // <img> cannot send the bearer token, and putting it in the query string
  // would leak it into access logs and history.
  browserFrame: async (id) => {
    const res = await fetch(`${BASE}/browser/${id}/frame`, {
      headers: { Authorization: `Bearer ${getToken()}` },
    })
    if (res.status === 401) {
      localStorage.removeItem('kestrel_token')
      window.location.href = '/login'
      return ''
    }
    if (!res.ok) throw new Error(`frame HTTP ${res.status}`)
    return URL.createObjectURL(await res.blob())
  },

  // Audit
  listAudit:      (q)     => request('GET',  `/audit/logs?${new URLSearchParams(q || {})}`),
  auditSummary:   ()      => request('GET',  '/audit/summary'),
  exportAuditLogs:(format = 'csv') => {
    const token = getToken()
    return fetch(`${BASE}/audit/logs/export?format=${encodeURIComponent(format)}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    })
  },

  // ToolGuard config
  getToolGuardConfig:    ()  => request('GET', '/tool-guard/config'),
  updateToolGuardConfig: (d) => request('PUT', '/tool-guard/config', d),

  // Token usage stats
  tokenUsageStats: () => request('GET', '/stats/token-usage'),

  // Agent
  runAgent:       (d)     => request('POST', '/eino-agent', d),

  // Agent sessions

  // Tool executions
  listToolExecutions:  (q)       => request('GET',   `/tool-executions?${new URLSearchParams(q || {})}`),

  // Projects
  listProjects:        (q)           => request('GET',    `/projects?${new URLSearchParams(q || {})}`),
  createProject:       (d)           => request('POST',   '/projects', d),
  getProject:          (id)          => request('GET',    `/projects/${id}`),
  updateProject:       (id, d)       => request('PUT',    `/projects/${id}`, d),
  deleteProject:       (id)          => request('DELETE', `/projects/${id}`),
  listProjectFacts:    (id)          => request('GET',    `/projects/${id}/facts`),
  upsertProjectFact:   (id, d)       => request('POST',   `/projects/${id}/facts`, d),
  deleteProjectFact:   (pid, fid)    => request('DELETE', `/projects/${pid}/facts/${fid}`),
  getAttackChain:      (id, view = 'full') => request('GET', `/projects/${id}/attack-chain${view ? `?view=${encodeURIComponent(view)}` : ''}`),
  addChainNode:        (id, d)       => request('POST',   `/projects/${id}/attack-chain/nodes`, d),
  addChainEdge:        (id, d)       => request('POST',   `/projects/${id}/attack-chain/edges`, d),

  // Batch task queues (backed by /batch-tasks on server)
  listQueues:          (q)           => request('GET',    `/batch-tasks?${new URLSearchParams(q || {})}`),
  createQueue:         (d)           => request('POST',   '/batch-tasks', {
    title: d.title,
    tasks: (Array.isArray(d.tasks)
      ? d.tasks
      : Array.isArray(d.intents)
        ? d.intents
        : String(d.intents || '').split('\n')
    ).map(s => String(s).trim()).filter(Boolean),
    agentMode: d.agent_mode || d.agentMode || 'single',
    // The queue API accepts '', off, human, audit_agent and review_edit. Keep
    // the legacy UI aliases working without sending unsupported values.
    hitlPolicy: (() => {
      const policy = d.hitl_mode || d.hitlPolicy || ''
      if (policy === 'auto') return ''
      if (policy === 'require_approval') return 'human'
      return policy
    })(),
    concurrency: d.concurrency || 1,
    scheduleMode: d.scheduleMode || 'manual',
    cronExpr: d.cronExpr || '',
  }),
  getQueue:            (id)          => request('GET',    `/batch-tasks/${id}`),
  runQueue:            (id)          => request('POST',   `/batch-tasks/${id}/start`),
  cancelQueue:         (id)          => request('POST',   `/batch-tasks/${id}/pause`),
  deleteQueue:         (id)          => request('DELETE', `/batch-tasks/${id}`),

  // HITL approvals (/hitl/decision expects { interruptId, decision: 'approve'|'reject', comment })
  listPendingHITL:     ()            => request('GET',    '/hitl/pending'),
  decideHITL:          (id, decision, comment = '') => {
    const dec = (decision === 'approved' || decision === 'approve') ? 'approve' : 'reject'
    return request('POST', '/hitl/decision', {
      interruptId: id,
      decision: dec,
      comment: typeof comment === 'string' ? comment : '',
    })
  },

  // Conversations
  listConversations:   (q)           => request('GET',    `/conversations?${new URLSearchParams(q || {})}`),
  createConversation:  (d)           => request('POST',   '/conversations', d),
  updateConversation:  (id, d)       => request('PUT',    `/conversations/${id}`, d),
  deleteConversation:  (id)          => request('DELETE', `/conversations/${id}`),
  getConversation:     (id)          => request('GET',    `/conversations/${id}`),

  // External MCP servers
  listMCPServers:      ()            => request('GET',    '/external-mcp'),
  upsertMCPServer:     (d)           => request('PUT',    `/external-mcp/${encodeURIComponent(d.name)}`, d),
  deleteMCPServer:     (id)          => request('DELETE', `/external-mcp/${encodeURIComponent(id)}`),
  resetCircuit:        (id)          => request('POST',   `/external-mcp/${encodeURIComponent(id)}/start`),

  // Workflows
  listWorkflows:       ()            => request('GET',    '/workflows'),
  createWorkflow:      (d)           => request('POST',   '/workflows', d),
  getWorkflow:         (id)          => request('GET',    `/workflows/${id}`),
  updateWorkflow:      (id, d)       => request('PUT',    `/workflows/${id}`, d),
  deleteWorkflow:      (id)          => request('DELETE', `/workflows/${id}`),
  validateWorkflow:    (d)           => request('POST',   '/workflows/validate', d),
  dryRunWorkflow:      (d)           => request('POST',   '/workflows/dry-run', d),
  getWorkflowRun:      (runId)       => request('GET',    `/workflows/runs/${runId}`),

  // Agent Skills
  // The endpoint paginates (default 20), but the registry renders every pack
  // at once, so ask for the full list explicitly — otherwise the last packs
  // silently vanish from the UI.
  listSkills:            ()              => request('GET',    '/skills?limit=1000'),
  getSkill:              (id)            => request('GET',    `/skills/${encodeURIComponent(id)}`),
  createSkill:           (d)             => request('POST',   '/skills', d),
  updateSkill:           (id, d)         => request('PUT',    `/skills/${encodeURIComponent(id)}`, d),
  deleteSkill:           (id)            => request('DELETE', `/skills/${encodeURIComponent(id)}`),
  listSkillPackageFiles: (id)            => request('GET',    `/skills/${encodeURIComponent(id)}/files`),
  getSkillPackageFile:   (id, path)      => request('GET',    `/skills/${encodeURIComponent(id)}/file?path=${encodeURIComponent(path)}`),
  putSkillPackageFile:   (id, path, content) => request('PUT', `/skills/${encodeURIComponent(id)}/file`, { path, content }),
  getSkillStats:         ()              => request('GET',    '/skills/stats'),
  clearSkillStats:       ()              => request('DELETE', '/skills/stats'),
  clearSkillStatsByName: (id)            => request('DELETE', `/skills/${encodeURIComponent(id)}/stats`),

  // Knowledge base
  listKnowledgeItems:    (q)             => request('GET',    `/knowledge/items?${new URLSearchParams(q || {})}`),
  getKnowledgeItem:      (id)            => request('GET',    `/knowledge/items/${id}`),
  createKnowledgeItem:   (d)             => request('POST',   '/knowledge/items', d),
  updateKnowledgeItem:   (id, d)         => request('PUT',    `/knowledge/items/${id}`, d),
  deleteKnowledgeItem:   (id)            => request('DELETE', `/knowledge/items/${id}`),
  searchKnowledge:       (query, limit)  => request('POST',   '/knowledge/search', { query, limit: limit || 10 }),
  getKnowledgeStats:     ()              => request('GET',    '/knowledge/stats'),
  getKnowledgeCategories:()              => request('GET',    '/knowledge/categories'),

  // Tool recipes catalog
  listToolCatalog:     (q)           => request('GET',    `/tools/catalog?${new URLSearchParams(q || {})}`),
  getToolCatalogItem:  (name)        => request('GET',    `/tools/catalog/${name}`),

  // Robots & Webhooks
  getRobotsConfig:     ()            => request('GET',    '/robots/config'),

  // Attack chain auto-promotion
  promoteAttackChain:  (pid, sid)    => request('POST',   `/projects/${pid}/attack-chain/promote`, { session_id: sid }),

  // System Monitor & Telemetry
  getMonitorStatus:    ()            => request('GET',    '/monitor/status'),

  // OpenAPI Spec
  getOpenApiSpec:      ()            => request('GET',    '/openapi/spec'),

  // C2 Emulation
  listC2Listeners:     ()            => request('GET',    '/c2/listeners'),
  createC2Listener:    (d)           => request('POST',   '/c2/listeners', d),
  listC2Beacons:       ()            => request('GET',    '/c2/beacons'),
  queueC2Task:         (id, d)       => request('POST',   `/c2/beacons/${id}/tasks`, d),

  // OSINT & Cyberspace Reconnaissance
  parseOsintQuery:     (d)           => request('POST',   '/osint/parse', d),
  searchOsint:         (d)           => request('POST',   '/osint/search', d),
  importOsintAssets:   (d)           => request('POST',   '/osint/import-assets', d),

  // WebShell Post-Exploitation Probes
  listWebshells:       ()            => request('GET',    '/webshell/connections'),
  createWebshell:      (d)           => request('POST',   '/webshell/connections', d),
  deleteWebshell:      (id)          => request('DELETE', `/webshell/connections/${id}`),
  probeWebshell:       (id)          => request('POST',   `/webshell/${id}/probe`),
  execWebshell:        (id, d)       => request('POST',   `/webshell/${id}/exec`, d),
}

export { request }

// Streaming agent execution over server-sent events.
//
// This used to open a WebSocket to /api/agent/stream, an endpoint the server
// never registered, so the Run button failed without saying why. The server's
// stream is POST /api/eino-agent/stream with `data: {json}` frames, so the
// client reads the body with fetch and parses those frames itself.
export async function streamAgentRun(payload, { onEvent, onDone, signal, endpoint = '/eino-agent/stream' } = {}) {
  const token = getToken()
  const res = await fetch(`/api${endpoint}`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    body: JSON.stringify(payload),
    signal,
  })
  if (!res.ok) {
    let message = `HTTP ${res.status}`
    try { const body = await res.json(); message = body.error || body.message || message } catch { /* not JSON */ }
    throw new Error(message)
  }
  if (!res.body) throw new Error('This browser cannot stream responses.')
  const reader = res.body.getReader()
  const decoder = new TextDecoder()
  let buffer = ''
  for (;;) {
    const { value, done } = await reader.read()
    if (done) break
    buffer += decoder.decode(value, { stream: true })
    let idx
    while ((idx = buffer.indexOf('\n\n')) >= 0) {
      const frame = buffer.slice(0, idx)
      buffer = buffer.slice(idx + 2)
      for (const line of frame.split('\n')) {
        if (!line.startsWith('data:')) continue
        const raw = line.slice(5).trim()
        if (!raw) continue
        try { onEvent?.(JSON.parse(raw)) } catch { /* keep-alive frame */ }
      }
    }
  }
  onDone?.()
}
