import { useState, useEffect, createContext, useContext } from 'react'
import { BrowserRouter, Routes, Route, Navigate, Link, useLocation, useNavigate, useParams } from 'react-router-dom'
import { api } from './api.js'
import LoginPage from './pages/Login.jsx'
import Dashboard from './pages/Dashboard.jsx'
import AgentPage from './pages/Agent.jsx'
import AssetsPage from './pages/Assets.jsx'
import VulnsPage from './pages/Vulns.jsx'
import AuditPage from './pages/Audit.jsx'
import UsersPage from './pages/Users.jsx'
import RolesPage from './pages/Roles.jsx'
import KnowledgePage from './pages/Knowledge.jsx'
import ChangePasswordPage from './pages/ChangePassword.jsx'
import ProjectsPage from './pages/Projects.jsx'
import BatchTasksPage from './pages/BatchTasks.jsx'
import AttackChainPage from './pages/AttackChain.jsx'
import WorkflowsPage from './pages/Workflows.jsx'
import HITLPage from './pages/HITL.jsx'
import ConversationsPage from './pages/Conversations.jsx'
import ToolExecutionsPage from './pages/ToolExecutions.jsx'
import SettingsPage from './pages/Settings.jsx'
import SkillsPage from './pages/Skills.jsx'
import ToolsPage from './pages/Tools.jsx'
import RobotsPage from './pages/Robots.jsx'
import TerminalPage from './pages/Terminal.jsx'
import MonitorPage from './pages/Monitor.jsx'
import ApiDocsPage from './pages/ApiDocs.jsx'
import C2Page from './pages/C2.jsx'
import OsintPage from './pages/Osint.jsx'
import WebshellPage from './pages/Webshell.jsx'
import LiveBrowserPage from './pages/LiveBrowser.jsx'

// ── Auth context ────────────────────────────────────────────────────────────
export const AuthCtx = createContext(null)
// HealthCtx carries the unauthenticated /healthz document. The demo uses it to
// hide the parts of the console it does not allow and to say so plainly.
export const HealthCtx = createContext(null)

function AuthProvider({ children }) {
  const [user, setUser] = useState(null)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    // A link can carry an operator's session token (?token=…) so a shared
    // console URL opens signed in. It is consumed once and removed from the
    // address bar and history immediately, because a token left in a URL leaks
    // through a screenshot, a copied link or a Referer header.
    const params = new URLSearchParams(window.location.search)
    const queryToken = params.get('token')
    if (queryToken) {
      localStorage.setItem('kestrel_token', queryToken)
      params.delete('token')
      const query = params.toString()
      window.history.replaceState({}, '', window.location.pathname + (query ? '?' + query : '') + window.location.hash)
    }
    const token = localStorage.getItem('kestrel_token')
    if (!token) { setLoading(false); return }
    api.me().then(d => {
      setUser(d)
      setLoading(false)
    }).catch(() => {
      localStorage.removeItem('kestrel_token')
      setLoading(false)
    })
  }, [])

  const login = async (username, password) => {
    const d = await api.login(username, password)
    localStorage.setItem('kestrel_token', d.token)
    setUser({ id: d.user_id, username: d.username, display_name: d.display_name, must_change_password: d.must_change_password })
    return d
  }

  const logout = async () => {
    await api.logout().catch(() => {})
    localStorage.removeItem('kestrel_token')
    setUser(null)
  }

  const [health, setHealth] = useState(null)
  useEffect(() => {
    api.health().then(setHealth).catch(() => setHealth(null))
  }, [])

  return (
    <AuthCtx.Provider value={{ user, setUser, login, logout, loading }}>
      <HealthCtx.Provider value={health}>{children}</HealthCtx.Provider>
    </AuthCtx.Provider>
  )
}

// ── Protected route ─────────────────────────────────────────────────────────
function Protected({ children }) {
  const { user, loading } = useContext(AuthCtx)
  const location = useLocation()
  if (loading) return <div style={{ padding: 32, color: 'var(--muted)' }}>Loading…</div>
  if (!user) return <Navigate to="/login" state={{ from: location }} replace />
  if (user.must_change_password && location.pathname !== '/change-password')
    return <Navigate to="/change-password" replace />
  return children
}

// ── Sidebar nav ─────────────────────────────────────────────────────────────
// Inline stroke icons replace the emoji glyphs: they inherit currentColor, so a
// nav item's icon tints with its active/hover state without any extra CSS.
const ICONS = {
  dashboard: <><rect x="3" y="3" width="7" height="7" rx="1.6" /><rect x="14" y="3" width="7" height="7" rx="1.6" /><rect x="3" y="14" width="7" height="7" rx="1.6" /><rect x="14" y="14" width="7" height="7" rx="1.6" /></>,
  agent: <><rect x="4" y="8" width="16" height="11" rx="3" /><path d="M12 4v4M9 13h.01M15 13h.01" /></>,
  sessions: <path d="M4 7h16M4 12h16M4 17h10" />,
  wrench: <path d="M14.7 6.3a4 4 0 0 0-5.4 5.4L4 17l3 3 5.3-5.3a4 4 0 0 0 5.4-5.4l-2.3 2.3-2-2z" />,
  chat: <path d="M20 15a3 3 0 0 1-3 3H8l-4 3V6a3 3 0 0 1 3-3h10a3 3 0 0 1 3 3z" />,
  batch: <><rect x="3.5" y="4.5" width="17" height="15" rx="2" /><path d="M8 9h8M8 13h8M8 17h5" /></>,
  workflow: <><circle cx="6" cy="6" r="2.4" /><circle cx="18" cy="18" r="2.4" /><path d="M6 8.4V15a3 3 0 0 0 3 3h6.6M18 15.6V9a3 3 0 0 0-3-3H8.4" /></>,
  approve: <><circle cx="12" cy="12" r="9" /><path d="m8.5 12 2.4 2.4L15.5 9.8" /></>,
  projects: <path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z" />,
  assets: <><path d="M12 3 20 7.5v9L12 21l-8-4.5v-9z" /><path d="M4 7.5 12 12l8-4.5M12 12v9" /></>,
  vulns: <><path d="M12 3 5 6v5c0 4.4 3 8.2 7 10 4-1.8 7-5.6 7-10V6z" /><path d="m9.3 12 1.9 1.9 3.5-3.6" /></>,
  knowledge: <><path d="M4 5.5A2.5 2.5 0 0 1 6.5 3H20v15H6.5A2.5 2.5 0 0 0 4 20.5z" /><path d="M4 20.5A2.5 2.5 0 0 1 6.5 18H20v3H6.5" /></>,
  skills: <><circle cx="12" cy="12" r="8.5" /><circle cx="12" cy="12" r="4" /><circle cx="12" cy="12" r="1" /></>,
  tools: <><path d="M4 6h10M18 6h2M4 12h4M12 12h8M4 18h8M16 18h4" /><circle cx="16" cy="6" r="2" /><circle cx="10" cy="12" r="2" /><circle cx="14" cy="18" r="2" /></>,
  terminal: <><rect x="3" y="4" width="18" height="16" rx="2" /><path d="m7 9 3 3-3 3M13 15h4" /></>,
  osint: <><circle cx="12" cy="12" r="9" /><path d="M3 12h18M12 3c2.6 2.7 2.6 15.3 0 18M12 3c-2.6 2.7-2.6 15.3 0 18" /></>,
  webshell: <path d="M8 8l-4 4 4 4M16 8l4 4-4 4M13 6l-2 12" />,
  browser: <><rect x="3" y="4" width="18" height="16" rx="2" /><path d="M3 8h18M7 6h.01M10 6h.01" /></>,
  bot: <><path d="M12 3v3M6 9h12a2 2 0 0 1 2 2v6a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-6a2 2 0 0 1 2-2z" /><path d="M9 14h.01M15 14h.01" /></>,
  telemetry: <path d="M3 12h4l2-6 4 14 2-8h6" />,
  c2: <><path d="M5 12a9 9 0 0 1 14-7M19 12a9 9 0 0 1-14 7" /><circle cx="12" cy="12" r="2" /><path d="M12 12 4 4M20 20l-8-8" /></>,
  docs: <><path d="M6 3h8l4 4v14H6z" /><path d="M14 3v4h4M9 12h6M9 16h6" /></>,
  audit: <><path d="M4 5h16M4 12h16M4 19h10" /><circle cx="18" cy="19" r="2" /></>,
  users: <><circle cx="12" cy="8" r="3.5" /><path d="M5 20a7 7 0 0 1 14 0" /></>,
  roles: <><circle cx="8" cy="12" r="3.5" /><path d="M11.5 12H21l-2 2M17 12v2.4" /></>,
  settings: <><circle cx="12" cy="12" r="3" /><path d="M12 3v3M12 18v3M4.2 7.5l2.6 1.5M17.2 15l2.6 1.5M4.2 16.5l2.6-1.5M17.2 9l2.6-1.5" /></>,
}

function Icon({ name }) {
  return (
    <svg className="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor"
      strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      {ICONS[name] || ICONS.dashboard}
    </svg>
  )
}

// Grouped so the console reads as a workflow, not an alphabet soup of features.
const NAV = [
  { group: 'Operate' },
  { to: '/',                label: 'Dashboard',     icon: 'dashboard' },
  { to: '/agent',           label: 'Agent',         icon: 'agent' },
  { to: '/tool-executions', label: 'Tool History',  icon: 'wrench' },
  { to: '/conversations',   label: 'Run history',   icon: 'chat' },
  { to: '/batch',           label: 'Batch Tasks',   icon: 'batch' },
  { to: '/workflows',       label: 'Workflows',     icon: 'workflow' },
  { to: '/hitl',            label: 'Approvals',     icon: 'approve' },
  { group: 'Findings' },
  { to: '/projects',        label: 'Projects',        icon: 'projects' },
  { to: '/assets',          label: 'Assets',          icon: 'assets' },
  { to: '/vulns',           label: 'Vulnerabilities', icon: 'vulns' },
  { to: '/knowledge',       label: 'Knowledge',       icon: 'knowledge' },
  { group: 'Capability' },
  { to: '/skills',          label: 'Skills',         icon: 'skills' },
  { to: '/tools-catalog',   label: 'Tools Catalog',  icon: 'tools' },
  { to: '/terminal',        label: 'Terminal',       icon: 'terminal' },
  { to: '/osint',           label: 'OSINT Search',   icon: 'osint' },
  { to: '/webshell',        label: 'WebShell',       icon: 'webshell' },
  { to: '/browser',         label: 'Live Browser',   icon: 'browser' },
  { group: 'Signals' },
  { to: '/robots',          label: 'Alert Bots',     icon: 'bot' },
  { to: '/monitor',         label: 'Telemetry',      icon: 'telemetry' },
  { to: '/c2',              label: 'C2 Emulation',   icon: 'c2' },
  { group: 'Admin' },
  { to: '/api-docs',        label: 'API Docs',       icon: 'docs' },
  { to: '/audit',           label: 'Audit Logs',     icon: 'audit' },
  { to: '/users',           label: 'Users',          icon: 'users' },
  { to: '/roles',           label: 'Roles',          icon: 'roles' },
  { to: '/settings',        label: 'Settings',       icon: 'settings' },
]

// DEMO_NAV is the part of the console the public demo actually permits. The
// server refuses everything else with a 403, and a menu that leads to a refusal
// is worse than a menu that is short.
const DEMO_NAV = new Set([
  '/', '/agent', '/tool-executions', '/conversations',
  '/projects', '/vulns', '/tools-catalog', '/monitor', '/api-docs',
])

function Sidebar({ open, onClose }) {
  const { user, logout } = useContext(AuthCtx)
  const health = useContext(HealthCtx)
  const demo = !!health?.demo
  const location = useLocation()
  const navigate = useNavigate()

  const handleLogout = async () => {
    await logout()
    navigate('/login')
  }

  // Conversations replaced the old session views; keep this for old links.
  const isActive = (to) => {
    if (to === '/conversations') return location.pathname === '/conversations'
    if (to === '/projects') return location.pathname === '/projects' || location.pathname.startsWith('/projects/')
    return location.pathname === to
  }

  return (
    <aside id="primary-sidebar" className={`sidebar${open ? ' open' : ''}`}>
      <div className="sidebar-brand">
        <img className="mark-img" src="/kestrel.svg" alt="" width="30" height="30" />
        <div style={{ flex: 1 }}>
          <div className="name">Kestrel</div>
          <div className="tag">{demo ? 'Public demo' : 'Security Operations'}</div>
        </div>
        <button className="sidebar-close" onClick={onClose} aria-label="Close navigation">✕</button>
      </div>

      <nav className="sidebar-nav" aria-label="Primary navigation">
        {NAV.filter(item => !demo || item.group || DEMO_NAV.has(item.to)).map((item, i) =>
          item.group ? (
            <div key={`group-${i}`} className="nav-group">{item.group}</div>
          ) : (
            <Link key={item.to} to={item.to} onClick={onClose}
              className={`nav-item${isActive(item.to) ? ' active' : ''}`}
              aria-current={isActive(item.to) ? 'page' : undefined}>
              <Icon name={item.icon} />
              <span>{item.label}</span>
            </Link>
          )
        )}
      </nav>

      <div className="sidebar-foot">
        <div className="sidebar-user">
          <span className="dot" />
          <span>{user?.username || 'operator'}</span>
        </div>
        <button className="ghost" onClick={handleLogout} style={{ width: '100%' }}>Sign out</button>
      </div>
    </aside>
  )
}

// Old links (agent log, tool history, approvals) point at /sessions/:id.
function SessionRedirect() {
  const { id } = useParams()
  return <Navigate to={`/conversations?session=${encodeURIComponent(id)}`} replace />
}

function Layout({ children }) {
  const health = useContext(HealthCtx)
  const location = useLocation()
  const demo = !!health?.demo
  const [navOpen, setNavOpen] = useState(false)

  useEffect(() => { setNavOpen(false) }, [location.pathname, location.search])

  useEffect(() => {
    if (!navOpen) return
    const onKey = (e) => { if (e.key === 'Escape') setNavOpen(false) }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [navOpen])

  // The server enforces the demo allow-list with 403s; the route guard keeps
  // the console from leading a visitor to a dead end with a raw error.
  const demoBlocked = demo && !DEMO_NAV.has(location.pathname)

  return (
    <div className="app-shell">
      <a className="skip-link" href="#main-content">Skip to content</a>
      <header className="mobile-bar">
        <button className="mobile-menu-button" onClick={() => setNavOpen(true)}
          aria-label="Open navigation" aria-expanded={navOpen}
          aria-controls="primary-sidebar">
          <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor"
            strokeWidth="1.8" strokeLinecap="round" aria-hidden="true">
            <path d="M4 7h16M4 12h16M4 17h16" />
          </svg>
        </button>
        <img className="mark-img" src="/kestrel.svg" alt="" width="24" height="24" />
        <span className="mobile-brand">Kestrel</span>
      </header>
      {navOpen && <div className="sidebar-backdrop" onClick={() => setNavOpen(false)} aria-hidden="true" />}
      <Sidebar open={navOpen} onClose={() => setNavOpen(false)} />
      <main id="main-content" className="main">
        {demo && (
          <div className="demo-strip">
            <span className="demo-pill">Demo</span>
            <span>
              Hosted showcase on a shared free tier: one bounded run at a time (60 rounds,
              2 000 characters), fixed scope, read-only console, data resets on redeploy.
              <strong> Self-host Kestrel for the full tool.</strong>
            </span>
            <Link to="/agent">Start an assessment</Link>
          </div>
        )}
        {demoBlocked ? (
          <div className="card" style={{ maxWidth: 620 }}>
            <div className="section-title">Not available in the public demo</div>
            <p className="start-copy" style={{ marginTop: 8 }}>
              This view is disabled on the shared hosted showcase. Self-host Kestrel to
              run the full console, including this page.
            </p>
            <div className="start-actions" style={{ marginTop: 16 }}>
              <Link to="/" className="btn primary">Back to overview</Link>
              <a className="btn" href="https://github.com/AMG555/Kestrel" target="_blank" rel="noreferrer">
                Self-host Kestrel
              </a>
            </div>
          </div>
        ) : children}
      </main>
    </div>
  )
}

// ── Root App ─────────────────────────────────────────────────────────────────
export default function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route path="/change-password" element={<Protected><ChangePasswordPage /></Protected>} />
          <Route path="/" element={<Protected><Layout><Dashboard /></Layout></Protected>} />
          <Route path="/agent" element={<Protected><Layout><AgentPage /></Layout></Protected>} />
          <Route path="/assets" element={<Protected><Layout><AssetsPage /></Layout></Protected>} />
          <Route path="/vulns" element={<Protected><Layout><VulnsPage /></Layout></Protected>} />
          <Route path="/audit" element={<Protected><Layout><AuditPage /></Layout></Protected>} />
          <Route path="/users" element={<Protected><Layout><UsersPage /></Layout></Protected>} />
          <Route path="/roles" element={<Protected><Layout><RolesPage /></Layout></Protected>} />
          <Route path="/knowledge" element={<Protected><Layout><KnowledgePage /></Layout></Protected>} />
          <Route path="/skills" element={<Protected><Layout><SkillsPage /></Layout></Protected>} />
          <Route path="/tools-catalog" element={<Protected><Layout><ToolsPage /></Layout></Protected>} />
          <Route path="/robots" element={<Protected><Layout><RobotsPage /></Layout></Protected>} />
          <Route path="/terminal" element={<Protected><Layout><TerminalPage /></Layout></Protected>} />
          <Route path="/osint" element={<Protected><Layout><OsintPage /></Layout></Protected>} />
          <Route path="/webshell" element={<Protected><Layout><WebshellPage /></Layout></Protected>} />
          <Route path="/browser" element={<Protected><Layout><LiveBrowserPage /></Layout></Protected>} />
          <Route path="/monitor" element={<Protected><Layout><MonitorPage /></Layout></Protected>} />
          <Route path="/c2" element={<Protected><Layout><C2Page /></Layout></Protected>} />
          <Route path="/api-docs" element={<Protected><Layout><ApiDocsPage /></Layout></Protected>} />
          <Route path="/projects" element={<Protected><Layout><ProjectsPage /></Layout></Protected>} />
          <Route path="/projects/:id/attack-chain" element={<Protected><Layout><AttackChainPage /></Layout></Protected>} />
          <Route path="/batch" element={<Protected><Layout><BatchTasksPage /></Layout></Protected>} />
          <Route path="/workflows" element={<Protected><Layout><WorkflowsPage /></Layout></Protected>} />
          <Route path="/hitl" element={<Protected><Layout><HITLPage /></Layout></Protected>} />
          <Route path="/conversations" element={<Protected><Layout><ConversationsPage /></Layout></Protected>} />
          {/* The session views called /api/sessions, which the server has not
              served for some time; the same records live under /conversations. */}
          <Route path="/sessions" element={<Navigate to="/conversations" replace />} />
          <Route path="/sessions/:id" element={<SessionRedirect />} />
          <Route path="/tool-executions" element={<Protected><Layout><ToolExecutionsPage /></Layout></Protected>} />
          <Route path="/settings" element={<Protected><Layout><SettingsPage /></Layout></Protected>} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </AuthProvider>
    </BrowserRouter>
  )
}
