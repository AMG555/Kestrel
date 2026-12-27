package config

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"kestrel/internal/apispec"
	"kestrel/internal/atomicfile"
	"kestrel/internal/autofix"
	"kestrel/internal/budget"
	"kestrel/internal/interception"
	"kestrel/internal/inventoryconnector"
	"kestrel/internal/mitm"
	"kestrel/internal/pathguard"
	"kestrel/internal/termout"
	"kestrel/internal/testingwindow"
	"kestrel/internal/toolguard"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Version     string                `yaml:"version,omitempty" json:"version,omitempty"` // Version displayed in the frontend, e.g. v1.3.3
	Server      ServerConfig          `yaml:"server"`
	Log         LogConfig             `yaml:"log"`
	MCP         MCPConfig             `yaml:"mcp"`
	AI          AIConfig              `yaml:"ai,omitempty" json:"ai,omitempty"`
	OpenAI      OpenAIConfig          `yaml:"openai,omitempty" json:"openai,omitempty"`
	FOFA        FofaConfig            `yaml:"fofa,omitempty" json:"fofa,omitempty"`
	ZoomEye     SpaceSearchConfig     `yaml:"zoomeye,omitempty" json:"zoomeye,omitempty"`
	Quake       SpaceSearchConfig     `yaml:"quake,omitempty" json:"quake,omitempty"`
	Shodan      SpaceSearchConfig     `yaml:"shodan,omitempty" json:"shodan,omitempty"`
	Agent       AgentConfig           `yaml:"agent"`
	Hitl        HitlConfig            `yaml:"hitl,omitempty" json:"hitl,omitempty"`
	ToolGuard   *toolguard.Config     `yaml:"tool_guard,omitempty" json:"tool_guard,omitempty"`
	Security    SecurityConfig        `yaml:"security"`
	Database    DatabaseConfig        `yaml:"database"`
	Auth        AuthConfig            `yaml:"auth"`
	Audit       AuditConfig           `yaml:"audit,omitempty" json:"audit,omitempty"`
	Monitor     MonitorConfig         `yaml:"monitor,omitempty" json:"monitor,omitempty"`
	Storage     StorageConfig         `yaml:"storage,omitempty" json:"storage,omitempty"`
	ExternalMCP ExternalMCPConfig     `yaml:"external_mcp,omitempty"`
	Knowledge   KnowledgeConfig       `yaml:"knowledge,omitempty"`
	C2          C2Config              `yaml:"c2,omitempty" json:"c2,omitempty"`                 // Built-in C2 attack-lab module switch; disabled by default (opt-in)
	Robots      RobotsConfig          `yaml:"robots,omitempty" json:"robots,omitempty"`         // Bot configuration for WeCom/DingTalk/Feishu/Telegram/Slack etc.
	RolesDir    string                `yaml:"roles_dir,omitempty" json:"roles_dir,omitempty"`   // Role configuration file directory (new method)
	Roles       map[string]RoleConfig `yaml:"roles,omitempty" json:"roles,omitempty"`           // Backward compatible: supports defining roles in main config file
	SkillsDir   string                `yaml:"skills_dir,omitempty" json:"skills_dir,omitempty"` // Skills configuration file directory
	AgentsDir   string                `yaml:"agents_dir,omitempty" json:"agents_dir,omitempty"` // Multi-agent sub-Agent Markdown definition directory (*.md, YAML front matter)
	MultiAgent  MultiAgentConfig      `yaml:"multi_agent,omitempty" json:"multi_agent,omitempty"`
	Project     ProjectConfig         `yaml:"project,omitempty" json:"project,omitempty"`
	// TestCoverage gates the agent-reported endpoint/component x risk-area
	// coverage ledger tools. Off by default so an unconfigured build exposes no
	// extra tool and reports exactly as before. Entries are always labelled
	// agent_reported and reconciled against machine-observed executions and
	// findings; they never replace the host-level machine-observed ledger.
	TestCoverage TestCoverageConfig `yaml:"test_coverage,omitempty" json:"test_coverage,omitempty"`
	// Discovery gates the opt-in bounded surface crawler and exploration graph.
	// Off by default: with enabled=false no discovery tool is registered and no
	// request is made. The crawler enforces the project scope_json allowlist and
	// blocks private/IMDS targets unless discovery.allow_private is explicitly set.
	Discovery DiscoveryConfig `yaml:"discovery,omitempty" json:"discovery,omitempty"`
	// Exploration gates the opt-in persistent per-task exploration graph and
	// intent queue. Off by default: with enabled=false no exploration tool is
	// registered and no graph row is written. Nodes record goals, intents, facts,
	// findings and hints with lineage edges and anchors to shared project
	// resources; the graph is coordination metadata, not proof of testing.
	Exploration ExplorationConfig `yaml:"exploration,omitempty" json:"exploration,omitempty"`
	// Interception configures the additive approval-policy layer over HITL:
	// ordered allow/deny rules, a bounded per-task turbo exception and a
	// project target-scope gate. Off by default; when disabled every HITL
	// decision behaves exactly as before. Rules are only consulted for a tool
	// call that already requires approval and never widen the existing guard.
	Interception interception.Config `yaml:"interception,omitempty" json:"interception,omitempty"`
	// TechFingerprint gates optional passive, local-only HTTP technology
	// fingerprinting. Off by default: with enabled=false analyze_http_fingerprint
	// is not registered and crawl_surface records no technology hints. No
	// network request is made by the analyzer; when discovery is also enabled a
	// crawl may attach passive detections to the response nodes it already
	// fetched. Detections are spoofable hints, not proof or findings.
	TechFingerprint TechFingerprintConfig `yaml:"tech_fingerprint,omitempty" json:"tech_fingerprint,omitempty"`
	// JSAnalysis gates optional passive, local-only static analysis of supplied
	// JavaScript captures (candidate endpoints, query parameter names, source-map
	// references and redacted secret-candidate indicators). Off by default: with
	// enabled=false analyze_javascript_capture is not registered and
	// crawl_surface records no JavaScript analysis attributes. No network
	// request is made and source maps are never fetched.
	JSAnalysis JSAnalysisConfig `yaml:"js_analysis,omitempty" json:"js_analysis,omitempty"`
	// JWTAnalysis gates optional passive, local-only inspection of a
	// caller-supplied compact JWT/JWS capture. Off by default: with
	// enabled=false analyze_jwt_capture is not registered. No signature is
	// verified, no network request is made and tokens/signatures are never
	// returned; results are leads, not findings or coverage.
	JWTAnalysis JWTAnalysisConfig `yaml:"jwt_analysis,omitempty" json:"jwt_analysis,omitempty"`
	// ReflectionAnalysis gates optional passive, local-only classification of
	// a caller-supplied probe reflection in a supplied response capture. Off by
	// default: with enabled=false analyze_reflection_capture is not registered.
	// No network request is made and nothing is executed; results are leads,
	// not findings or coverage.
	ReflectionAnalysis ReflectionAnalysisConfig `yaml:"reflection_analysis,omitempty" json:"reflection_analysis,omitempty"`
	// HeaderAnalysis gates optional passive, local-only HTTP hardening header
	// analysis. Off by default: with enabled=false analyze_http_headers is not
	// registered and crawl_surface records no header analysis attributes. No
	// network request is made and cookie values are never returned; results
	// are leads, not findings or coverage.
	HeaderAnalysis HeaderAnalysisConfig `yaml:"header_analysis,omitempty" json:"header_analysis,omitempty"`
	// WordPressSurface gates optional passive, local-only inventory of
	// WordPress component references in caller-supplied captures. Off by
	// default: with enabled=false analyze_wordpress_capture is not registered.
	// No network request is made, no plugin/theme vulnerability database is
	// queried and results are passive hints, not findings or coverage.
	WordPressSurface WordPressSurfaceConfig `yaml:"wordpress_surface,omitempty" json:"wordpress_surface,omitempty"`
	// CodeReview gates optional deterministic, local-only review of a supplied
	// unified diff. Off by default: with enabled=false review_code_diff is not
	// registered. No code is executed and no repository or network is accessed;
	// results are regex-based leads, not findings or coverage.
	CodeReview CodeReviewConfig `yaml:"code_review,omitempty" json:"code_review,omitempty"`
	// SAST gates optional deterministic, local-only source scanning beneath a
	// configured repository root. Off by default: with enabled=false
	// scan_source is not registered. No code is executed and no network request
	// is made; results are review leads, not findings or coverage.
	SAST SASTConfig `yaml:"sast,omitempty" json:"sast,omitempty"`
	// Autofix gates optional propose-only patching against a configured local
	// source tree. Off by default: with enabled=false propose_fix is not
	// registered. Patches are applied only to a disposable copy inside a tool
	// sandbox and only operator-allowlisted test commands may run; the source
	// tree is never mutated and nothing is committed, pushed or auto-applied.
	Autofix AutofixConfig `yaml:"autofix,omitempty" json:"autofix,omitempty"`
	// IdentityTesting gates the opt-in multi-identity access comparison tool.
	// Off by default: with enabled=false compare_identity_access is not
	// registered and no request is made. Configured profiles point at cookie
	// sessions from `kestrel auth login` or explicit headers; headers are never
	// returned or logged. The tool enforces the project scope_json allowlist and
	// blocks private/IMDS targets unless identity_testing.allow_private is set.
	IdentityTesting IdentityTestingConfig `yaml:"identity_testing,omitempty" json:"identity_testing,omitempty"`
	// APITesting gates the opt-in operation-level OpenAPI/Swagger/Postman
	// inventory and coverage tools. Off by default: with enabled=false no API
	// inventory tool is registered. Ingestion reads a confined workspace file,
	// persists only declared metadata plus its SHA-256 (never the raw
	// specification or Postman request bodies/secrets), and ties declared
	// operations to agent-reported coverage by exact canonical key;
	// declarations are not counted as tested until the agent records them.
	APITesting APITestingConfig `yaml:"api_testing,omitempty" json:"api_testing,omitempty"`
	Vision     VisionConfig     `yaml:"vision,omitempty" json:"vision,omitempty"`
	// AttackChain configures the operator chain-template registry: a directory
	// of extra templates (most often ones forged from an advisory with
	// `kestrel forge` and approved by a human) that the chain builder consults
	// alongside the shipped set.
	AttackChain AttackChainConfig `yaml:"attack_chain,omitempty" json:"attack_chain,omitempty"`
	// FindingReliability annotates an inferential finding with a machine-derived
	// confidence cap based on the model that produced it. It never overwrites the
	// agent's own confidence; it records both, so a reader can tell a finding
	// inferred by a cheap model from one a strong model stood behind.
	FindingReliability FindingReliabilityConfig `yaml:"finding_reliability,omitempty" json:"finding_reliability,omitempty"`
	// FindingRelevance attaches an age-based freshness signal to each finding: a
	// half-life decay score and a staleness flag. Like the reliability cap it is
	// a separate signal — it never changes severity and never removes a finding
	// from a report — so an operator can tell a live lead from a stale note
	// without the claim being quietly rewritten.
	FindingRelevance FindingRelevanceConfig `yaml:"finding_relevance,omitempty" json:"finding_relevance,omitempty"`
	// FindingScoring attaches a cheap, deterministic, non-LLM triage signal to
	// each finding: a false-positive likelihood, a relative priority and a closed
	// label. Like the reliability cap and the decay annotation it is a separate
	// signal — it never changes a finding's severity and never removes a finding
	// — and it is opt-in, so an unconfigured build reports exactly as before.
	FindingScoring FindingScoringConfig `yaml:"finding_scoring,omitempty" json:"finding_scoring,omitempty"`
	// Verification configures optional automatic non-LLM verification when a
	// finding is recorded. Off by default; when enabled it is bounded, fails
	// closed on unsafe or out-of-scope targets, and never mutates or drops the
	// finding.
	Verification VerificationConfig `yaml:"verification,omitempty" json:"verification,omitempty"`
	// Dedupe configures record-time near-duplicate merging: a finding recorded
	// under a different title whose target and evidence show the same
	// observation is folded into the existing record instead of becoming a
	// second report line. Off by default.
	Dedupe DedupeConfig `yaml:"dedupe,omitempty" json:"dedupe,omitempty"`
	// Pricing lets Kestrel estimate the monetary cost of a run from the token
	// usage it already records. Rates are operator-supplied and matched by model
	// id; a model with no matching rate is reported as unpriced rather than
	// guessed at, so an estimate never silently under- or over-states spend.
	Pricing PricingConfig `yaml:"pricing,omitempty" json:"pricing,omitempty"`
	// Scan selects a scan-depth tier (quick | standard | deep | diff): a named
	// layer over the iteration, per-tool-timeout and plan-execute-loop knobs, so
	// "run this fast for CI" or "run this deep for the client" is one choice
	// rather than three numbers. See internal/scanmode; `kestrel scan-mode show`
	// previews exactly what a tier changes.
	Scan ScanConfig `yaml:"scan,omitempty" json:"scan,omitempty"`
	// Findings configures the findings store. The durable SQLite store is always
	// the source of truth; findings.cache puts an in-process hot backend in
	// front of it so repeated reads during a run are answered from memory. Off
	// by default, and it never changes an answer. See internal/findingstore.
	Findings FindingsConfig `yaml:"findings,omitempty" json:"findings,omitempty"`
	// Traffic configures the outbound HTTP traffic recorder: the requests and
	// responses the platform's own shared HTTP clients make, recorded for
	// inspection, search, replay and HAR export. Off by default; see
	// internal/traffic.
	Traffic TrafficConfig `yaml:"traffic,omitempty" json:"traffic,omitempty"`
	// Companies configures the cross-task company/project hierarchy. The
	// hierarchy itself is always available; its offline inventory sync endpoint
	// is opt-in and fails closed while disabled.
	Companies CompaniesConfig `yaml:"companies,omitempty" json:"companies,omitempty"`
	// MITM configures the optional local HTTP interception proxy: a
	// loopback-only CONNECT/TLS proxy with its own local CA, an explicit
	// allowlist/scope guard and bounded, redacted capture into the traffic
	// store. Off by default and refused in hosted demo mode; see internal/mitm.
	MITM MITMConfig `yaml:"mitm,omitempty" json:"mitm,omitempty"`
	// Browser configures the operator-visible live browser: a Chromium session
	// the console streams as frames and an operator can take over, with the
	// agent driving the same page through its own tools. Off by default; see
	// internal/livebrowser.
	Browser BrowserConfig `yaml:"browser,omitempty" json:"browser,omitempty"`
	// Wordlists ships a small set of curated wordlists and writes them to disk
	// on start-up so content-discovery tools have a path to read even when the
	// host has no wordlists installed. Off by default; see internal/wordlist.
	Wordlists WordlistConfig `yaml:"wordlists,omitempty" json:"wordlists,omitempty"`
	// TaskTemplates enables Kestrel's reusable engagement task templates: a
	// closed category vocabulary, shipped templates that recommend existing
	// tool recipes/wordlists/playbooks, typed relations, and checksummed
	// archives. Off by default: with it disabled the MCP tools are not
	// registered and an operator directory is not read. See
	// internal/tasktemplate.
	TaskTemplates TaskTemplateConfig `yaml:"task_templates,omitempty" json:"task_templates,omitempty"`
	// Email sends an alert over SMTP when a finding at or above a chosen
	// severity is recorded, so a team without a webhook receiver still hears
	// about a critical finding. Off by default; see internal/mailer.
	Email EmailConfig `yaml:"email,omitempty" json:"email,omitempty"`
	// WebSearch configures the opt-in web_search agent tool (Brave Search API
	// or Tavily). Off by default: with enabled=false the tool is not registered
	// and nothing is dialed. The provider host is exempted from the egress
	// scope guard when enabled; the API key stays in the config and is never
	// logged or returned in tool output. See internal/websearch.
	WebSearch WebSearchConfig `yaml:"web_search,omitempty" json:"web_search,omitempty"`
}

// WebSearchConfig configures the agent's web search provider.
type WebSearchConfig struct {
	// Enabled registers the web_search tool and allows requests to the
	// configured provider. With it off no search tool exists.
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	// Provider is "brave" (default) or "tavily".
	Provider string `yaml:"provider,omitempty" json:"provider,omitempty"`
	// APIKey authenticates with the provider. It is never logged.
	APIKey string `yaml:"api_key,omitempty" json:"api_key,omitempty"`
	// BaseURL overrides the provider endpoint (for a relay or a local test
	// server). Empty uses the provider's public API.
	BaseURL string `yaml:"base_url,omitempty" json:"base_url,omitempty"`
	// TimeoutSeconds bounds one search request (default 15).
	TimeoutSeconds int `yaml:"timeout_seconds,omitempty" json:"timeout_seconds,omitempty"`
}

// EmailConfig configures SMTP alerts for new findings (see internal/mailer).
//
// It is a notification channel, not a source of truth: a failed delivery is
// logged and never blocks or alters the finding. The password is read from the
// config or from password_file, and is never logged.
type EmailConfig struct {
	// Enabled turns SMTP alerts on. With it off nothing is dialed.
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	// Host is the SMTP server hostname.
	Host string `yaml:"host,omitempty" json:"host,omitempty"`
	// Port defaults to 587 (submission with STARTTLS). 465 with
	// security: implicit is the other common choice.
	Port int `yaml:"port,omitempty" json:"port,omitempty"`
	// Username and Password authenticate the session. An empty username sends
	// unauthenticated mail, which only makes sense for a local relay.
	Username string `yaml:"username,omitempty" json:"username,omitempty"`
	Password string `yaml:"password,omitempty" json:"password,omitempty"`
	// PasswordFile reads the password from a file instead of the config, so a
	// secret does not have to be stored beside the rest of the settings.
	PasswordFile string `yaml:"password_file,omitempty" json:"password_file,omitempty"`
	// From is the envelope and header sender; To are the recipients.
	From string   `yaml:"from,omitempty" json:"from,omitempty"`
	To   []string `yaml:"to,omitempty" json:"to,omitempty"`
	// MinSeverity is the lowest severity that triggers an alert (default high).
	MinSeverity string `yaml:"min_severity,omitempty" json:"min_severity,omitempty"`
	// Security is starttls (default), implicit or none. `none` sends
	// credentials over a plaintext connection and is refused when a password is
	// set, unless the server is loopback.
	Security string `yaml:"security,omitempty" json:"security,omitempty"`
	// TimeoutSeconds bounds one delivery (default 10).
	TimeoutSeconds int `yaml:"timeout_seconds,omitempty" json:"timeout_seconds,omitempty"`
}

// WordlistConfig configures the bundled wordlists (see internal/wordlist). It
// is off by default: with it disabled nothing is written to disk and the tools
// report the feature as unavailable.
type WordlistConfig struct {
	// Enabled installs the bundled lists at start-up.
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	// Dir is where the lists are written, so a scanner can be handed a real
	// path. Empty means data/wordlists under the process's working directory.
	Dir string `yaml:"dir,omitempty" json:"dir,omitempty"`
}

// TaskTemplateConfig configures reusable engagement task templates (see
// internal/tasktemplate). It is off by default: the shipped templates remain
// available to the CLI, but the MCP tools are not registered and no operator
// directory is read until enabled.
type TaskTemplateConfig struct {
	// Enabled registers the read-only task template MCP tools.
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	// Dir is an optional operator directory of additional template JSON files.
	// Relative paths resolve against the config file directory. When set, the
	// whole directory must be valid or startup fails closed; when empty only
	// the shipped templates are used.
	Dir string `yaml:"dir,omitempty" json:"dir,omitempty"`
}

// BrowserConfig configures the live browser (see internal/livebrowser). It is
// off by default: with it disabled no process is launched and the API reports
// the feature as unavailable rather than failing.
type BrowserConfig struct {
	// Enabled turns live browser sessions on.
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	// Binary is an explicit browser executable. Empty probes PATH for chromium,
	// google-chrome or chrome, then KESTREL_BROWSER_BINARY.
	Binary string `yaml:"binary,omitempty" json:"binary,omitempty"`
	// RemoteURL attaches to an existing DevTools endpoint (http://host:port)
	// instead of launching a browser, for a deployment that ships its own.
	RemoteURL string `yaml:"remote_url,omitempty" json:"remote_url,omitempty"`
	// Headless runs the browser without a display. Streaming and operator
	// control work either way; the default is true so it works on a server.
	Headless *bool `yaml:"headless,omitempty" json:"headless,omitempty"`
	// NoSandbox disables the Chromium sandbox, which some containers require.
	NoSandbox bool `yaml:"no_sandbox,omitempty" json:"no_sandbox,omitempty"`
	// AllowPrivate permits navigation to loopback and private addresses, for a
	// lab target. Cloud metadata endpoints stay blocked either way.
	AllowPrivate bool `yaml:"allow_private,omitempty" json:"allow_private,omitempty"`
	// NetworkCapture enables bounded capture of the page's own request metadata
	// (XHR/fetch, documents, scripts, assets and WebSockets) for browser_network
	// and GET /api/browser/:id/network. Off by default; request/response
	// headers, cookies and bodies are never captured.
	NetworkCapture bool `yaml:"network_capture,omitempty" json:"network_capture,omitempty"`
	// NetworkCaptureToTraffic allows explicit export of the captured request
	// metadata into the durable traffic log (source "browser") through
	// POST /api/browser/:id/network/export and browser_export_network. Off by
	// default and ineffective unless NetworkCapture is also true; only
	// metadata is stored and no headers, cookies or bodies are invented.
	NetworkCaptureToTraffic bool `yaml:"network_capture_to_traffic,omitempty" json:"network_capture_to_traffic,omitempty"`
	// AuthCaptureEnabled allows injecting the cookie session saved by
	// `kestrel auth login` (security.auth_session_file) into a live browser
	// session or running a one-shot authenticated capture and optional metadata
	// export. Off by default; hosted demo mode always refuses it. Cookie values
	// are sent to the browser over DevTools but are never returned or logged.
	AuthCaptureEnabled bool `yaml:"auth_capture_enabled,omitempty" json:"auth_capture_enabled,omitempty"`
	// Width and Height are the captured viewport in CSS pixels.
	Width  int `yaml:"width,omitempty" json:"width,omitempty"`
	Height int `yaml:"height,omitempty" json:"height,omitempty"`
	// IdleTimeoutSeconds closes a session no viewer or actor has touched.
	IdleTimeoutSeconds int `yaml:"idle_timeout_seconds,omitempty" json:"idle_timeout_seconds,omitempty"`
	// MaxSessions bounds concurrent browser processes.
	MaxSessions int `yaml:"max_sessions,omitempty" json:"max_sessions,omitempty"`
}

// EffectiveHeadless returns the configured headless mode, defaulting to true.
func (c BrowserConfig) EffectiveHeadless() bool {
	if c.Headless == nil {
		return true
	}
	return *c.Headless
}

// EffectiveWidth returns the configured viewport width, or the default.
func (c BrowserConfig) EffectiveWidth() int {
	if c.Width <= 0 {
		return 1280
	}
	return c.Width
}

// EffectiveHeight returns the configured viewport height.
func (c BrowserConfig) EffectiveHeight() int {
	if c.Height <= 0 {
		return 800
	}
	return c.Height
}

// EffectiveIdleTimeout returns the session idle timeout, defaulting to ten
// minutes.
func (c BrowserConfig) EffectiveIdleTimeout() time.Duration {
	if c.IdleTimeoutSeconds <= 0 {
		return 10 * time.Minute
	}
	return time.Duration(c.IdleTimeoutSeconds) * time.Second
}

// EffectiveMaxSessions returns the concurrent session limit, defaulting to four.
func (c BrowserConfig) EffectiveMaxSessions() int {
	if c.MaxSessions <= 0 {
		return 4
	}
	return c.MaxSessions
}

// TrafficConfig configures the outbound HTTP traffic recorder (see
// internal/traffic). It is off by default. When enabled, the recorder wraps the
// process-default HTTP transport, so every platform client that uses it is
// recorded: sensitive headers are redacted, bodies are bounded and stored with
// their SHA-256 content address, and excluded hosts (model providers by
// default) are never captured.
type TrafficConfig struct {
	// Enabled turns the recorder on. It is opt-in so an unconfigured build
	// records nothing and behaves exactly as before.
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	// IngestEnabled exposes POST /api/traffic/ingest for authenticated callers
	// (for example a browser capture collector) to submit already-observed
	// request/response pairs. Off by default and independent of Enabled; every
	// batch is bounded, redacted and clipped before storage.
	IngestEnabled bool `yaml:"ingest_enabled,omitempty" json:"ingest_enabled,omitempty"`
	// MaxBodyBytes bounds each captured request/response body. Zero uses the
	// package default (64 KiB); the true size is still recorded.
	MaxBodyBytes int `yaml:"max_body_bytes,omitempty" json:"max_body_bytes,omitempty"`
	// MaxExchanges bounds the store; the oldest exchanges are dropped beyond it.
	// Zero uses the durable store default (5000).
	MaxExchanges int `yaml:"max_exchanges,omitempty" json:"max_exchanges,omitempty"`
	// IncludeHosts, when non-empty, restricts capture to these hosts (exact or
	// dot-suffix match). Empty captures every non-excluded host.
	IncludeHosts []string `yaml:"include_hosts,omitempty" json:"include_hosts,omitempty"`
	// ExcludeHosts are never captured. When left empty, the model provider hosts
	// below are excluded, so enabling the log does not capture model prompts;
	// set this to override that list.
	ExcludeHosts []string `yaml:"exclude_hosts,omitempty" json:"exclude_hosts,omitempty"`
}

// CompaniesConfig configures the cross-task company hierarchy. Inventory sync
// accepts a bounded, offline caller-supplied JSON import by default; the
// optional sync_connectors block adds explicit, opt-in HTTP JSON fetch
// connectors. Both surfaces are disabled by default and fail closed while off.
type CompaniesConfig struct {
	// InventorySyncEnabled exposes POST /api/companies/:id/sync and
	// `kestrel company sync`. Off by default.
	InventorySyncEnabled bool `yaml:"inventory_sync_enabled,omitempty" json:"inventory_sync_enabled,omitempty"`
	// MaxSyncBytes bounds the raw sync payload size (default 1 MiB, hard cap 4 MiB).
	MaxSyncBytes int `yaml:"max_sync_bytes,omitempty" json:"max_sync_bytes,omitempty"`
	// MaxSyncAssets bounds the number of asset records in one sync payload
	// (default 1000, hard cap 5000).
	MaxSyncAssets int `yaml:"max_sync_assets,omitempty" json:"max_sync_assets,omitempty"`
	// MaxSyncProjects bounds the number of project attachments in one sync
	// payload (default 100, hard cap 500).
	MaxSyncProjects int `yaml:"max_sync_projects,omitempty" json:"max_sync_projects,omitempty"`
	// SyncConnectors configures opt-in live HTTP JSON inventory connectors.
	// Off by default and additionally requires InventorySyncEnabled.
	SyncConnectors inventoryconnector.SyncConnectorsConfig `yaml:"sync_connectors,omitempty" json:"sync_connectors,omitempty"`
}

// EffectiveMaxSyncBytes returns the bounded raw payload cap for inventory sync.
func (c CompaniesConfig) EffectiveMaxSyncBytes() int {
	return boundedInt(c.MaxSyncBytes, 1024*1024, 1024, 4*1024*1024)
}

// EffectiveMaxSyncAssets returns the bounded asset-record cap for inventory sync.
func (c CompaniesConfig) EffectiveMaxSyncAssets() int {
	return boundedInt(c.MaxSyncAssets, 1000, 1, 5000)
}

// EffectiveMaxSyncProjects returns the bounded project attachment cap for inventory sync.
func (c CompaniesConfig) EffectiveMaxSyncProjects() int {
	return boundedInt(c.MaxSyncProjects, 100, 1, 500)
}

// defaultTrafficExcludeHosts are the model-provider endpoints excluded from
// traffic capture unless an operator overrides the list. Bodies sent to these
// hosts carry prompts, so they are not captured by default.
var defaultTrafficExcludeHosts = []string{
	"api.openai.com",
	"api.anthropic.com",
	"generativelanguage.googleapis.com",
	"api.deepseek.com",
	"api.groq.com",
	"api.mistral.ai",
	"openrouter.ai",
	"api.together.xyz",
}

// EffectiveMaxBodyBytes returns the per-body capture bound.
func (c TrafficConfig) EffectiveMaxBodyBytes() int {
	if c.MaxBodyBytes <= 0 {
		return 64 * 1024
	}
	return c.MaxBodyBytes
}

// EffectiveMaxExchanges returns the store cap.
func (c TrafficConfig) EffectiveMaxExchanges() int {
	if c.MaxExchanges <= 0 {
		return 5000
	}
	return c.MaxExchanges
}

// EffectiveExcludeHosts returns the configured exclude list, or the default
// model-provider list when none is set.
func (c TrafficConfig) EffectiveExcludeHosts() []string {
	if len(c.ExcludeHosts) > 0 {
		return c.ExcludeHosts
	}
	return defaultTrafficExcludeHosts
}

// MITMConfig configures the opt-in local HTTP interception proxy (see
// internal/mitm). It is off by default, binds to loopback only, requires an
// explicit allowed_hosts allowlist and/or scope_file policy, and is refused in
// hosted demo mode. The local CA private key stays on disk with mode 0600 and
// is never exposed through an API or captured traffic.
type MITMConfig struct {
	// Enabled starts the local proxy and its status/CA endpoints. Off by
	// default.
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	// ListenAddr is the loopback host:port the proxy binds. Empty uses
	// 127.0.0.1:8888; non-loopback addresses are refused.
	ListenAddr string `yaml:"listen_addr,omitempty" json:"listen_addr,omitempty"`
	// CADir stores the generated root CA certificate and private key (0600).
	// Empty uses data/mitm-ca relative to the config file.
	CADir string `yaml:"ca_dir,omitempty" json:"ca_dir,omitempty"`
	// AllowedHosts is the explicit allowlist of domains, wildcard domains
	// (*.example.com), IP addresses or CIDRs the proxy may reach. At least one
	// of allowed_hosts or scope_file is required when enabled.
	AllowedHosts []string `yaml:"allowed_hosts,omitempty" json:"allowed_hosts,omitempty"`
	// ScopeFile is an optional toolguard scope.yaml file; when set every
	// destination must also satisfy it. A relative path resolves against the
	// config file directory.
	ScopeFile string `yaml:"scope_file,omitempty" json:"scope_file,omitempty"`
	// AllowPrivate permits loopback/private/link-local destinations for a local
	// lab. Cloud metadata endpoints remain blocked either way.
	AllowPrivate bool `yaml:"allow_private,omitempty" json:"allow_private,omitempty"`
	// MaxBodyBytes bounds each captured request/response body (default 64 KiB,
	// hard cap 1 MiB); the true byte size is still recorded.
	MaxBodyBytes int `yaml:"max_body_bytes,omitempty" json:"max_body_bytes,omitempty"`
	// ConnectTimeoutSeconds bounds connect and TLS handshake operations
	// (default 10, hard cap 300).
	ConnectTimeoutSeconds int `yaml:"connect_timeout_seconds,omitempty" json:"connect_timeout_seconds,omitempty"`
	// IdleTimeoutSeconds closes idle proxy client connections (default 120,
	// hard cap 3600).
	IdleTimeoutSeconds int `yaml:"idle_timeout_seconds,omitempty" json:"idle_timeout_seconds,omitempty"`
	// CAValidDays is the lifetime of a newly generated root CA (default 3650).
	CAValidDays int `yaml:"ca_valid_days,omitempty" json:"ca_valid_days,omitempty"`
	// CARotateBeforeDays rotates an existing root CA when less than this many
	// days remain (default 30).
	CARotateBeforeDays int `yaml:"ca_rotate_before_days,omitempty" json:"ca_rotate_before_days,omitempty"`
	// MaxConnections bounds concurrent proxy connections (default 128, hard cap
	// 4096).
	MaxConnections int `yaml:"max_connections,omitempty" json:"max_connections,omitempty"`
}

// ToMitmConfig converts the YAML configuration into the proxy package's
// effective configuration. Durations are converted without integer overflow
// and validated by mitm.ValidateConfig.
func (c MITMConfig) ToMitmConfig() mitm.Config {
	return mitm.Config{
		ListenAddr:     c.ListenAddr,
		CADir:          c.CADir,
		AllowedHosts:   append([]string(nil), c.AllowedHosts...),
		ScopeFile:      c.ScopeFile,
		AllowPrivate:   c.AllowPrivate,
		MaxBodyBytes:   c.MaxBodyBytes,
		ConnectTimeout: secondsDuration(c.ConnectTimeoutSeconds),
		IdleTimeout:    secondsDuration(c.IdleTimeoutSeconds),
		CAValidFor:     daysDuration(c.CAValidDays),
		CARotateBefore: daysDuration(c.CARotateBeforeDays),
		MaxConnections: c.MaxConnections,
	}
}

func secondsDuration(seconds int) time.Duration {
	if seconds < 0 {
		return -time.Second
	}
	if seconds == 0 {
		return 0
	}
	if seconds > int(mitm.MaxIdleTimeout/time.Second)+1 {
		return mitm.MaxIdleTimeout + time.Second
	}
	return time.Duration(seconds) * time.Second
}

func daysDuration(days int) time.Duration {
	if days < 0 {
		return -24 * time.Hour
	}
	if days == 0 {
		return 0
	}
	const maxDays = int(mitm.MaxCAValidFor / (24 * time.Hour))
	if days > maxDays+1 {
		return mitm.MaxCAValidFor + 24*time.Hour
	}
	return time.Duration(days) * 24 * time.Hour
}

// FindingsConfig configures the findings store (see internal/findingstore).
type FindingsConfig struct {
	// Cache enables the in-process hot backend in front of the durable findings
	// store. It accelerates repeated reads and never changes an answer: every
	// write goes to the durable store first and then drops the hot backend.
	Cache bool `yaml:"cache,omitempty" json:"cache,omitempty"`
	// CacheMaxEntries bounds the hot backend so a process that reads a very
	// large number of distinct filter combinations cannot grow it without
	// limit. Zero uses the package default.
	CacheMaxEntries int `yaml:"cache_max_entries,omitempty" json:"cache_max_entries,omitempty"`
}

// ScanConfig selects the default scan-depth tier. A request may name its own
// tier (`scanMode` on the multi-agent API); this is the fallback when it does
// not. Empty means `standard` (no override).
type ScanConfig struct {
	Mode string `yaml:"mode,omitempty" json:"mode,omitempty"`
}

type EnsureLocalConfigResult struct {
	Created     bool
	ExamplePath string
}

const (
	DefaultMaxCompletionTokens                        = 16384
	DefaultSummarizationUserIntentLedgerMaxRunes      = 96000
	DefaultSummarizationUserIntentLedgerEntryMaxRunes = 16000
	DefaultLatestUserMessageMaxRunes                  = 48000
	DefaultLatestUserMessageHeadRunes                 = 24000
	DefaultLatestUserMessageTailRunes                 = 24000
	DefaultSummarizationOutputReserveTokens           = 40960
)

// ProjectConfig Project blackboard (shared facts across conversations) configuration.
type ProjectConfig struct {
	Enabled                 bool   `yaml:"enabled" json:"enabled"`
	DefaultProjectID        string `yaml:"default_project_id,omitempty" json:"default_project_id,omitempty"` // Default project to bind when no explicit project (bot/batch etc.)
	FactIndexMaxRunes       int    `yaml:"fact_index_max_runes,omitempty" json:"fact_index_max_runes,omitempty"`
	FactIndexPathMaxRunes   int    `yaml:"fact_index_path_max_runes,omitempty" json:"fact_index_path_max_runes,omitempty"`
	FactSummaryMaxRunes     int    `yaml:"fact_summary_max_runes,omitempty" json:"fact_summary_max_runes,omitempty"`
	DefaultInjectDeprecated bool   `yaml:"default_inject_deprecated,omitempty" json:"default_inject_deprecated,omitempty"`
}

// TestCoverageConfig configures the opt-in agent-reported test coverage ledger.
type TestCoverageConfig struct {
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
}

// DiscoveryConfig configures the opt-in bounded surface crawler and exploration
// graph (see internal/discovery). It is off by default: no discovery tool is
// registered and no request is made until enabled. Every crawl is bounded by
// max_pages, max_depth, max_body_bytes, timeout_seconds and max_duration_seconds
// and restricted to the project's scope_json allowlist.
type DiscoveryConfig struct {
	// Enabled registers crawl_surface, list_surface_nodes and get_surface_graph.
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	// MaxPages bounds fetched URLs per crawl (default 25, hard cap 200).
	MaxPages int `yaml:"max_pages,omitempty" json:"max_pages,omitempty"`
	// MaxDepth bounds link depth from the seed URLs (default 2, hard cap 5).
	MaxDepth int `yaml:"max_depth,omitempty" json:"max_depth,omitempty"`
	// MaxBodyBytes bounds each fetched response body (default 256 KiB, hard cap 2 MiB).
	MaxBodyBytes int `yaml:"max_body_bytes,omitempty" json:"max_body_bytes,omitempty"`
	// TimeoutSeconds bounds one HTTP request (default 10, hard cap 60).
	TimeoutSeconds int `yaml:"timeout_seconds,omitempty" json:"timeout_seconds,omitempty"`
	// MaxDurationSeconds bounds a whole crawl (default 60, hard cap 300).
	MaxDurationSeconds int `yaml:"max_duration_seconds,omitempty" json:"max_duration_seconds,omitempty"`
	// AllowPrivate permits crawling loopback and private addresses that are
	// explicitly in the project scope (for a local lab). Cloud metadata
	// endpoints remain blocked either way.
	AllowPrivate bool `yaml:"allow_private,omitempty" json:"allow_private,omitempty"`
}

// EffectiveMaxPages returns the bounded page budget for a crawl.
func (c DiscoveryConfig) EffectiveMaxPages() int { return boundedInt(c.MaxPages, 25, 1, 200) }

// EffectiveMaxDepth returns the bounded link-depth budget for a crawl.
func (c DiscoveryConfig) EffectiveMaxDepth() int { return boundedInt(c.MaxDepth, 2, 0, 5) }

// EffectiveMaxBodyBytes returns the bounded response-body budget for a crawl.
func (c DiscoveryConfig) EffectiveMaxBodyBytes() int {
	return boundedInt(c.MaxBodyBytes, 256*1024, 1024, 2*1024*1024)
}

// EffectiveTimeoutSeconds returns the per-request timeout for a crawl.
func (c DiscoveryConfig) EffectiveTimeoutSeconds() int {
	return boundedInt(c.TimeoutSeconds, 10, 1, 60)
}

// EffectiveMaxDurationSeconds returns the total crawl timeout.
func (c DiscoveryConfig) EffectiveMaxDurationSeconds() int {
	return boundedInt(c.MaxDurationSeconds, 60, 1, 300)
}

// ExplorationConfig configures the opt-in persistent per-task exploration
// graph and intent queue (see internal/exploration). It is off by default. The
// persisted graph is bounded per project by node, edge and open-intent limits.
type ExplorationConfig struct {
	// Enabled registers record_exploration_node, link_exploration_nodes,
	// add_exploration_intent, claim_exploration_intent,
	// update_exploration_intent and get_exploration_graph.
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	// MaxNodes bounds persisted exploration nodes per project (default 500, hard cap 5000).
	MaxNodes int `yaml:"max_nodes,omitempty" json:"max_nodes,omitempty"`
	// MaxEdges bounds persisted exploration edges per project (default 1000, hard cap 10000).
	MaxEdges int `yaml:"max_edges,omitempty" json:"max_edges,omitempty"`
	// MaxOpenIntents bounds pending+claimed intents per project (default 50, hard cap 500).
	MaxOpenIntents int `yaml:"max_open_intents,omitempty" json:"max_open_intents,omitempty"`
	// ClaimLeaseSeconds controls how long a worker's claim stays exclusive
	// before the next claim may return it to pending. 0 (default) disables
	// lease expiry, so a crashed worker's claim stays held until explicitly
	// released. Hard cap 86400 (24 hours).
	ClaimLeaseSeconds int `yaml:"claim_lease_seconds,omitempty" json:"claim_lease_seconds,omitempty"`
}

// ClaimLeaseDuration returns the bounded exclusive-claim lease. Zero means
// claims never expire automatically.
func (c ExplorationConfig) ClaimLeaseDuration() time.Duration {
	if c.ClaimLeaseSeconds <= 0 {
		return 0
	}
	seconds := c.ClaimLeaseSeconds
	if seconds > 86400 {
		seconds = 86400
	}
	return time.Duration(seconds) * time.Second
}

// EffectiveMaxNodes returns the bounded persisted graph node limit.
func (c ExplorationConfig) EffectiveMaxNodes() int {
	return boundedInt(c.MaxNodes, 500, 10, 5000)
}

// EffectiveMaxEdges returns the bounded persisted graph edge limit.
func (c ExplorationConfig) EffectiveMaxEdges() int {
	return boundedInt(c.MaxEdges, 1000, 10, 10000)
}

// EffectiveMaxOpenIntents returns the bounded open-intent queue limit.
func (c ExplorationConfig) EffectiveMaxOpenIntents() int {
	return boundedInt(c.MaxOpenIntents, 50, 1, 500)
}

// TechFingerprintConfig configures optional deterministic passive HTTP
// technology fingerprinting (see internal/techfingerprint). Disabled by
// default. When enabled it registers the local-only analyze_http_fingerprint
// tool; when discovery.enabled is also true, crawl_surface additionally
// attaches passive detections to the nodes it already fetched. It performs no
// extra network requests.
type TechFingerprintConfig struct {
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
}

// JSAnalysisConfig configures optional passive, local-only static analysis of
// supplied JavaScript captures (see internal/jsanalyze). Disabled by default.
// When enabled it registers analyze_javascript_capture; when discovery.enabled
// is also true, crawl_surface additionally scans fetched script responses and
// inline scripts without making extra requests. Secret candidate values are
// never returned or stored, and detections are leads, not findings.
type JSAnalysisConfig struct {
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
}

// JWTAnalysisConfig configures optional passive, local-only inspection of a
// caller-supplied compact JWT/JWS token (see internal/jwtanalyze). Disabled by
// default. When enabled it registers analyze_jwt_capture. No signature is
// verified, no network request is made and raw tokens/signatures are never
// returned; leads are not findings.
type JWTAnalysisConfig struct {
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
}

// ReflectionAnalysisConfig configures optional passive, local-only reflection
// context classification (see internal/reflectionanalyze). Disabled by default.
// When enabled it registers analyze_reflection_capture. No network request is
// made and nothing is executed; results are leads, not findings or coverage.
type ReflectionAnalysisConfig struct {
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
}

// HeaderAnalysisConfig configures optional passive, local-only analysis of
// HTTP response hardening headers (see internal/headeranalysis). Disabled by
// default. When enabled it registers analyze_http_headers; when
// discovery.enabled is also true, crawl_surface additionally summarizes header
// observations for responses it already fetched without making extra requests.
// Cookie values are never returned or stored; leads are not findings.
type HeaderAnalysisConfig struct {
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
}

// WordPressSurfaceConfig configures optional passive, local-only inventory of
// WordPress component references in caller-supplied page, REST route-index,
// plugin readme and theme stylesheet captures (see internal/wpsurface). Disabled
// by default. When enabled it registers analyze_wordpress_capture. No network
// request is made, no vulnerability database is consulted and results are
// passive hints, never installation proof, findings or coverage.
type WordPressSurfaceConfig struct {
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
}

// CodeReviewConfig configures optional deterministic, local-only heuristic
// review of a caller-supplied unified diff (see internal/codereview). Disabled
// by default. When enabled it registers review_code_diff. No code is executed,
// no repository is read and no network request is made; secret-rule excerpts
// are omitted and results are leads, not findings.
type CodeReviewConfig struct {
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
}

// SASTConfig configures optional deterministic, local-only source-tree
// analysis (see internal/sast). Disabled by default. When enabled it registers
// scan_source against a configured non-root directory. Scans are confined
// beneath root, reject absolute/traversal/symlink paths and skip credential,
// vendor and build directories. Secret-rule excerpts are omitted and results
// are review leads, not proof, findings or coverage. Hosted demo mode never
// registers this tool regardless of configuration.
type SASTConfig struct {
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	// Root is the directory scan_source may analyze. Relative paths resolve
	// against the directory holding the config file.
	Root string `yaml:"root,omitempty" json:"root,omitempty"`
	// MaxFindings bounds returned leads (default 200, hard cap 500).
	MaxFindings int `yaml:"max_findings,omitempty" json:"max_findings,omitempty"`
}

// EffectiveMaxFindings returns the bounded lead budget for scan_source.
func (c SASTConfig) EffectiveMaxFindings() int {
	return boundedInt(c.MaxFindings, 200, 1, 500)
}

// AutofixConfig configures optional propose-only patching (see internal/autofix).
// Disabled by default. When enabled it registers propose_fix and requires an
// existing non-root autofix.root. A caller-supplied unified diff is parsed
// strictly and applied only to a disposable sandboxed copy of the bounded tree;
// operator-allowlisted test commands may run there with a scrubbed environment
// and bounded timeout/output. The configured source tree is never written, and
// nothing is applied, committed, pushed or merged automatically. Hosted demo
// mode never registers this tool regardless of configuration.
type AutofixConfig struct {
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	// Root is the source directory proposals target. Relative paths resolve
	// against the directory holding the config file.
	Root string `yaml:"root,omitempty" json:"root,omitempty"`
	// TestCommands is the operator allowlist of shell command lines that may be
	// run in the disposable patched copy. Empty means no test command is run and
	// verification is reported as not_configured.
	TestCommands []string `yaml:"test_commands,omitempty" json:"test_commands,omitempty"`
	// CommandTimeoutSeconds bounds each test command (default 60, hard cap 300).
	CommandTimeoutSeconds int `yaml:"command_timeout_seconds,omitempty" json:"command_timeout_seconds,omitempty"`
	// MaxFiles bounds files changed per proposal (default 5, hard cap 20).
	MaxFiles int `yaml:"max_files,omitempty" json:"max_files,omitempty"`
	// MaxPatchBytes bounds the supplied diff size (default 262144, hard cap
	// 1048576; positive values below 1024 are raised to 1024).
	MaxPatchBytes int `yaml:"max_patch_bytes,omitempty" json:"max_patch_bytes,omitempty"`
}

// EffectiveCommandTimeoutSeconds returns the bounded per-command timeout.
func (c AutofixConfig) EffectiveCommandTimeoutSeconds() int {
	return boundedInt(c.CommandTimeoutSeconds, autofix.DefaultCommandTimeoutSeconds, 1, autofix.MaxCommandTimeoutSeconds)
}

// EffectiveMaxFiles returns the bounded per-proposal file count.
func (c AutofixConfig) EffectiveMaxFiles() int {
	return boundedInt(c.MaxFiles, autofix.DefaultMaxFiles, 1, autofix.MaxFilesHard)
}

// EffectiveMaxPatchBytes returns the bounded diff size.
func (c AutofixConfig) EffectiveMaxPatchBytes() int {
	return boundedInt(c.MaxPatchBytes, autofix.DefaultMaxPatchBytes, 1024, autofix.MaxPatchBytesHard)
}

// IdentityTestingConfig configures the opt-in multi-identity access
// comparison harness. Disabled by default.
type IdentityTestingConfig struct {
	// Enabled registers the compare_identity_access MCP tool.
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	// AllowPrivate permits loopback and private addresses that are explicitly in
	// the project scope (for a local lab). Cloud metadata endpoints stay blocked.
	AllowPrivate bool `yaml:"allow_private,omitempty" json:"allow_private,omitempty"`
	// MaxBodyBytes bounds how much of each response is read and hashed (default
	// 64 KiB, hard cap 512 KiB).
	MaxBodyBytes int `yaml:"max_body_bytes,omitempty" json:"max_body_bytes,omitempty"`
	// TimeoutSeconds bounds one identity request (default 10, hard cap 60).
	TimeoutSeconds int `yaml:"timeout_seconds,omitempty" json:"timeout_seconds,omitempty"`
	// Profiles maps an operator-chosen identity name to its credentials. A
	// profile uses a cookie session file from `kestrel auth login` and/or
	// explicit headers (for bearer-token APIs). Header values may reference
	// environment variables with ${VAR}; they are resolved at load time and are
	// never returned or logged by the tool.
	Profiles map[string]IdentityProfileConfig `yaml:"profiles,omitempty" json:"profiles,omitempty"`
}

// IdentityProfileConfig describes one identity used by compare_identity_access.
type IdentityProfileConfig struct {
	// SessionFile is a cookie session saved by `kestrel auth login`. A relative
	// path resolves against the directory holding the config file.
	SessionFile string `yaml:"session_file,omitempty" json:"session_file,omitempty"`
	// Headers are added to requests made as this identity (for example
	// Authorization: Bearer ...). Values support ${ENV_VAR} expansion at load
	// time. Credentials are never returned in tool output.
	Headers map[string]string `yaml:"headers,omitempty" json:"headers,omitempty"`
}

// EffectiveMaxBodyBytes returns the bounded per-response body budget.
func (c IdentityTestingConfig) EffectiveMaxBodyBytes() int {
	return boundedInt(c.MaxBodyBytes, 64*1024, 1024, 512*1024)
}

// EffectiveTimeoutSeconds returns the per-request timeout.
func (c IdentityTestingConfig) EffectiveTimeoutSeconds() int {
	return boundedInt(c.TimeoutSeconds, 10, 1, 60)
}

// APITestingConfig configures the opt-in operation-level API inventory and
// coverage tools. Disabled by default.
type APITestingConfig struct {
	// Enabled registers ingest_api_spec, list_api_operations,
	// record_api_operation_test, get_api_coverage, review_api_spec and
	// plan_api_tests.
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	// MaxSpecBytes bounds the OpenAPI/Swagger/Postman file read from the
	// workspace (default 1 MiB, hard cap 4 MiB).
	MaxSpecBytes int `yaml:"max_spec_bytes,omitempty" json:"max_spec_bytes,omitempty"`
	// MaxOperations bounds the declared operations kept per inventory (default
	// 500, hard cap 1000). Hitting the limit sets truncated on the inventory.
	MaxOperations int `yaml:"max_operations,omitempty" json:"max_operations,omitempty"`
}

// EffectiveMaxSpecBytes returns the bounded specification file size cap.
func (c APITestingConfig) EffectiveMaxSpecBytes() int {
	return boundedInt(c.MaxSpecBytes, 1<<20, 1024, 4<<20)
}

// EffectiveMaxOperations returns the bounded per-inventory operation cap.
func (c APITestingConfig) EffectiveMaxOperations() int {
	return boundedInt(c.MaxOperations, 500, 1, apispec.MaxOperationsHardCap)
}

// boundedInt applies a default when v <= 0 and clamps positive values.
func boundedInt(v, def, minVal, maxVal int) int {
	if v <= 0 {
		return def
	}
	if v < minVal {
		return minVal
	}
	if v > maxVal {
		return maxVal
	}
	return v
}

// FactIndexMaxRunesEffective Maximum runes for auto-injected blackboard index.
func (c ProjectConfig) FactIndexMaxRunesEffective() int {
	if c.FactIndexMaxRunes <= 0 {
		return 3500
	}
	return c.FactIndexMaxRunes
}

// FactIndexPathMaxRunesEffective Maximum runes for the attack path preview segment (reserved from the fact_index_max_runes budget).
func (c ProjectConfig) FactIndexPathMaxRunesEffective() int {
	if c.FactIndexPathMaxRunes <= 0 {
		return 1000
	}
	return c.FactIndexPathMaxRunes
}

// FactSummaryMaxRunesEffective Maximum runes for summary during upsert (one index line, should contain key validation points).
func (c ProjectConfig) FactSummaryMaxRunesEffective() int {
	if c.FactSummaryMaxRunes <= 0 {
		return 200
	}
	return c.FactSummaryMaxRunes
}

// MultiAgentConfig Multi-agent orchestration based on CloudWeGo Eino adk/prebuilt (deep | plan_execute | supervisor).
type MultiAgentConfig struct {
	Enabled               bool   `yaml:"enabled" json:"enabled"`
	RobotDefaultAgentMode string `yaml:"robot_default_agent_mode,omitempty" json:"robot_default_agent_mode,omitempty"` // eino_single | deep | plan_execute | supervisor
	BatchUseMultiAgent    bool   `yaml:"batch_use_multi_agent" json:"batch_use_multi_agent"`                           // When true, each sub-task in the batch task queue runs through Eino multi-agent
	// Orchestration is deprecated: retained only for compatibility with old config.yaml; orchestration is determined by chat/WebShell request body orchestration field, defaults to deep if not provided.
	Orchestration string `yaml:"orchestration,omitempty" json:"orchestration,omitempty"`
	// MaxIteration is deprecated: use agent.max_iterations instead (field retained in YAML only for old config compatibility, not read at runtime).
	MaxIteration int `yaml:"max_iteration,omitempty" json:"max_iteration,omitempty"`
	// PlanExecuteLoopMaxIterations is the outer loop limit for execute↔replan under the plan_execute pattern; 0 uses Eino's default of 10.
	PlanExecuteLoopMaxIterations int `yaml:"plan_execute_loop_max_iterations,omitempty" json:"plan_execute_loop_max_iterations,omitempty"`
	// SubAgentMaxIterations is deprecated: both sub-agents and the primary agent use agent.max_iterations (Markdown max_iterations>0 can override).
	SubAgentMaxIterations   int    `yaml:"sub_agent_max_iterations,omitempty" json:"sub_agent_max_iterations,omitempty"`
	WithoutGeneralSubAgent  bool   `yaml:"without_general_sub_agent" json:"without_general_sub_agent"`
	WithoutWriteTodos       bool   `yaml:"without_write_todos" json:"without_write_todos"`
	OrchestratorInstruction string `yaml:"orchestrator_instruction" json:"orchestrator_instruction"`
	// OrchestratorInstructionPlanExecute is the system prompt for the plan_execute primary agent (planning side); takes effect when non-empty and agents/orchestrator-plan-execute.md body is empty or missing. Do not mix with Deep's orchestrator_instruction.
	OrchestratorInstructionPlanExecute string `yaml:"orchestrator_instruction_plan_execute,omitempty" json:"orchestrator_instruction_plan_execute,omitempty"`
	// OrchestratorInstructionSupervisor is the supervisor primary agent system prompt (transfer/exit instructions are still appended at runtime); takes effect when non-empty and agents/orchestrator-supervisor.md body is empty or missing.
	OrchestratorInstructionSupervisor string                `yaml:"orchestrator_instruction_supervisor,omitempty" json:"orchestrator_instruction_supervisor,omitempty"`
	SubAgents                         []MultiAgentSubConfig `yaml:"sub_agents" json:"sub_agents"`
	// WorkerModelRotationChannels assigns sub-agent ("worker") model channels
	// round-robin, in effective worker order, to workers that do not set an
	// explicit channel. Empty (default) disables rotation. Every entry must name
	// an existing ai.channels ID; an unknown ID fails the run closed at start.
	WorkerModelRotationChannels []string `yaml:"worker_model_rotation_channels,omitempty" json:"worker_model_rotation_channels,omitempty"`
	// SubAgentUserContextMaxRunes caps user-context supplement for sub-agent task descriptions.
	// 0 (default) preserves all user turns verbatim; >0 caps total runes; negative disables injection.
	SubAgentUserContextMaxRunes int `yaml:"sub_agent_user_context_max_runes,omitempty" json:"sub_agent_user_context_max_runes,omitempty"`
	// EnforceCapabilityCeiling, when true, narrows every delegated agent's tool
	// set to the set the primary agent itself holds: a child can never be granted
	// a capability its caller does not have. Tools dropped by the ceiling are
	// logged. Off by default so an existing config that deliberately grants a
	// specialist extra tools keeps working.
	EnforceCapabilityCeiling bool `yaml:"enforce_capability_ceiling,omitempty" json:"enforce_capability_ceiling,omitempty"`
	// EinoSkills configures CloudWeGo Eino ADK skill middleware + optional local filesystem/execute on DeepAgent.
	EinoSkills MultiAgentEinoSkillsConfig `yaml:"eino_skills,omitempty" json:"eino_skills,omitempty"`
	// EinoMiddleware wires optional ADK middleware (patchtoolcalls, toolsearch, plantask, reduction) and Deep extras.
	EinoMiddleware MultiAgentEinoMiddlewareConfig `yaml:"eino_middleware,omitempty" json:"eino_middleware,omitempty"`
	// EinoCallbacks attaches CloudWeGo eino callbacks.InitCallbacks on ADK Runner context (structured logs + optional SSE trace).
	EinoCallbacks MultiAgentEinoCallbacksConfig `yaml:"eino_callbacks,omitempty" json:"eino_callbacks,omitempty"`
}

// SubAgentUserContextMaxRunesEffective returns max runes for sub-agent task supplement; 0 = unlimited; negative = disabled.
func (c MultiAgentConfig) SubAgentUserContextMaxRunesEffective() int {
	return c.SubAgentUserContextMaxRunes
}

// MultiAgentEinoCallbacksConfig enables Eino unified callbacks on each ADK agent run (deep / plan_execute / supervisor / eino_single).
// Modes: log_only (zap + optional OTel; no SSE to browser), sse (adds client SSE eino_trace_* when sse_trace_to_client), full (sse rules + stream callback copies closed).
type MultiAgentEinoCallbacksConfig struct {
	Enabled bool   `yaml:"enabled" json:"enabled"`
	Mode    string `yaml:"mode,omitempty" json:"mode,omitempty"` // log_only | sse | full; empty with enabled=true defaults to log_only
	// SseTraceToClient when true emits eino_trace_* SSE for UI (use only for admin/debug; nil/false recommended in production).
	SseTraceToClient *bool `yaml:"sse_trace_to_client,omitempty" json:"sse_trace_to_client,omitempty"`
	// Otel configures OpenTelemetry trace export (independent of mode; exporter none disables export even if enabled).
	Otel MultiAgentEinoCallbacksOtelConfig `yaml:"otel,omitempty" json:"otel,omitempty"`
	// MaxInputSummaryRunes / MaxOutputSummaryRunes cap text placed in SSE payloads and debug logs (not full payloads).
	MaxInputSummaryRunes  int `yaml:"max_input_summary_runes,omitempty" json:"max_input_summary_runes,omitempty"`
	MaxOutputSummaryRunes int `yaml:"max_output_summary_runes,omitempty" json:"max_output_summary_runes,omitempty"`
	// ZapVerbose when true logs input/output summaries at zap.Debug on start/end; false uses Info with short fields only.
	ZapVerbose bool `yaml:"zap_verbose,omitempty" json:"zap_verbose,omitempty"`
}

// MultiAgentEinoCallbacksOtelConfig OpenTelemetry for Eino callback spans (W3C trace in collector / stdout).
type MultiAgentEinoCallbacksOtelConfig struct {
	Enabled      bool    `yaml:"enabled" json:"enabled"`
	ServiceName  string  `yaml:"service_name,omitempty" json:"service_name,omitempty"`
	Exporter     string  `yaml:"exporter,omitempty" json:"exporter,omitempty"`           // none | stdout | otlphttp
	OTLPEndpoint string  `yaml:"otlp_endpoint,omitempty" json:"otlp_endpoint,omitempty"` // host:port, e.g. localhost:4318 (path /v1/traces)
	SampleRatio  float64 `yaml:"sample_ratio,omitempty" json:"sample_ratio,omitempty"`   // 0–1, default 1.0
}

// EinoCallbacksModeEffective returns off | log_only | sse | full.
func (c MultiAgentEinoCallbacksConfig) EinoCallbacksModeEffective() string {
	if !c.Enabled {
		return "off"
	}
	m := strings.TrimSpace(strings.ToLower(c.Mode))
	switch m {
	case "log_only":
		return "log_only"
	case "sse":
		return "sse"
	case "full":
		return "full"
	case "":
		return "log_only"
	default:
		return "log_only"
	}
}

// SseTraceToClientEffective is false unless explicitly set true (best practice: do not expose framework traces to end users by default).
func (c MultiAgentEinoCallbacksConfig) SseTraceToClientEffective() bool {
	if c.SseTraceToClient == nil {
		return false
	}
	return *c.SseTraceToClient
}

// ShouldEmitEinoTraceSSE is true when client-visible trace events should be sent over progress/SSE.
func (c MultiAgentEinoCallbacksConfig) ShouldEmitEinoTraceSSE(mode string) bool {
	if !c.SseTraceToClientEffective() {
		return false
	}
	return mode == "sse" || mode == "full"
}

// OtelExporterEffective returns none | stdout | otlphttp.
func (c MultiAgentEinoCallbacksOtelConfig) OtelExporterEffective() string {
	e := strings.TrimSpace(strings.ToLower(c.Exporter))
	switch e {
	case "none", "stdout", "otlphttp":
		return e
	case "":
		if c.Enabled {
			return "stdout"
		}
		return "none"
	default:
		return "none"
	}
}

// OtelTracingActive is true when spans should be started (enabled + non-none exporter).
func (c MultiAgentEinoCallbacksConfig) OtelTracingActive() bool {
	if !c.Otel.Enabled {
		return false
	}
	return c.Otel.OtelExporterEffective() != "none"
}

func (c MultiAgentEinoCallbacksOtelConfig) ServiceNameEffective() string {
	s := strings.TrimSpace(c.ServiceName)
	if s != "" {
		return s
	}
	return "kestrel"
}

func (c MultiAgentEinoCallbacksOtelConfig) SampleRatioEffective() float64 {
	r := c.SampleRatio
	if r <= 0 {
		return 1.0
	}
	if r > 1 {
		return 1.0
	}
	return r
}

func (c MultiAgentEinoCallbacksConfig) EinoCallbacksMaxInputSummaryRunes() int {
	if c.MaxInputSummaryRunes > 0 {
		return c.MaxInputSummaryRunes
	}
	return 400
}

func (c MultiAgentEinoCallbacksConfig) EinoCallbacksMaxOutputSummaryRunes() int {
	if c.MaxOutputSummaryRunes > 0 {
		return c.MaxOutputSummaryRunes
	}
	return 400
}

// MultiAgentEinoMiddlewareConfig optional Eino ADK middleware and Deep / supervisor tuning.
type MultiAgentEinoMiddlewareConfig struct {
	// PatchToolCalls inserts placeholder tool results for dangling assistant tool_calls (nil = enabled).
	PatchToolCalls *bool `yaml:"patch_tool_calls,omitempty" json:"patch_tool_calls,omitempty"`
	// ToolSearch enables dynamictool/toolsearch: hide tail tools until model calls tool_search (reduces prompt tools).
	ToolSearchEnable        bool `yaml:"tool_search_enable,omitempty" json:"tool_search_enable,omitempty"`
	ToolSearchMinTools      int  `yaml:"tool_search_min_tools,omitempty" json:"tool_search_min_tools,omitempty"`           // default 20; applies when len(tools) >= this
	ToolSearchAlwaysVisible int  `yaml:"tool_search_always_visible,omitempty" json:"tool_search_always_visible,omitempty"` // default 12; first N tools stay always visible
	// ToolSearchAlwaysVisibleTools keeps specified tool names always visible (never hidden by tool_search).
	ToolSearchAlwaysVisibleTools []string `yaml:"tool_search_always_visible_tools,omitempty" json:"tool_search_always_visible_tools,omitempty"`
	// Plantask adds TaskCreate/Get/Update/List (file-backed under skills dir); requires eino_skills + local backend.
	PlantaskEnable bool `yaml:"plantask_enable,omitempty" json:"plantask_enable,omitempty"`
	// PlantaskRelDir relative to skills_dir for per-conversation task boards (default .eino/plantask).
	PlantaskRelDir string `yaml:"plantask_rel_dir,omitempty" json:"plantask_rel_dir,omitempty"`
	// Reduction truncates/offloads large tool outputs (requires eino local backend for Write).
	ReductionEnable            bool     `yaml:"reduction_enable,omitempty" json:"reduction_enable,omitempty"`
	ReductionRootDir           string   `yaml:"reduction_root_dir,omitempty" json:"reduction_root_dir,omitempty"`                         // non-empty: disk write root directory (default tmp/reduction); isolated by projects/{id} or conversations/{id}
	ReductionMaxLengthForTrunc int      `yaml:"reduction_max_length_for_trunc,omitempty" json:"reduction_max_length_for_trunc,omitempty"` // default 12000
	ReductionMaxTokensForClear int      `yaml:"reduction_max_tokens_for_clear,omitempty" json:"reduction_max_tokens_for_clear,omitempty"` // default 50000
	ReductionClearExclude      []string `yaml:"reduction_clear_exclude,omitempty" json:"reduction_clear_exclude,omitempty"`
	ReductionSubAgents         bool     `yaml:"reduction_sub_agents,omitempty" json:"reduction_sub_agents,omitempty"` // also attach to sub-agents
	// TokenOptimizeEnable applies lossless token-saving normalization to the
	// model-facing copy of tool results: strip ANSI escape sequences, compact
	// valid JSON containers, and replace exact duplicate long results with a
	// short reference to the latest identical result. Off by default.
	TokenOptimizeEnable bool `yaml:"token_optimize_enable,omitempty" json:"token_optimize_enable,omitempty"`
	// TokenOptimizeMinDedupBytes is the minimum optimized tool-result size
	// eligible for duplicate collapse (default 256; values below 64 clamp to 64).
	TokenOptimizeMinDedupBytes int `yaml:"token_optimize_min_dedup_bytes,omitempty" json:"token_optimize_min_dedup_bytes,omitempty"`
	// SummarizationTriggerRatio controls summarization trigger threshold as max_total_tokens * ratio (default 0.8).
	SummarizationTriggerRatio float64 `yaml:"summarization_trigger_ratio,omitempty" json:"summarization_trigger_ratio,omitempty"`
	// SummarizationOutputReserveTokens reserves completion headroom for the summarization model call (default 40960).
	SummarizationOutputReserveTokens int `yaml:"summarization_output_reserve_tokens,omitempty" json:"summarization_output_reserve_tokens,omitempty"`
	// SummarizationEmitInternalEvents controls middleware internal event emission (default true).
	SummarizationEmitInternalEvents *bool `yaml:"summarization_emit_internal_events,omitempty" json:"summarization_emit_internal_events,omitempty"`
	// SummarizationUserIntentLedgerMaxRunes caps the DB-backed immutable user input ledger injected into model context.
	SummarizationUserIntentLedgerMaxRunes int `yaml:"summarization_user_intent_ledger_max_runes,omitempty" json:"summarization_user_intent_ledger_max_runes,omitempty"`
	// SummarizationUserIntentLedgerEntryMaxRunes caps each user message entry inside the immutable user input ledger.
	SummarizationUserIntentLedgerEntryMaxRunes int `yaml:"summarization_user_intent_ledger_entry_max_runes,omitempty" json:"summarization_user_intent_ledger_entry_max_runes,omitempty"`
	// LatestUserMessageMaxRunes caps the current user turn inserted into model context; full text is persisted as an artifact when capped.
	LatestUserMessageMaxRunes int `yaml:"latest_user_message_max_runes,omitempty" json:"latest_user_message_max_runes,omitempty"`
	// LatestUserMessageHeadRunes keeps the head preview for an oversized current user turn.
	LatestUserMessageHeadRunes int `yaml:"latest_user_message_head_runes,omitempty" json:"latest_user_message_head_runes,omitempty"`
	// LatestUserMessageTailRunes keeps the tail preview for an oversized current user turn.
	LatestUserMessageTailRunes int `yaml:"latest_user_message_tail_runes,omitempty" json:"latest_user_message_tail_runes,omitempty"`
	// SummarizationRetryMaxAttempts deprecated: summarization shares model_retry_max_retries and isEinoTransientRunError with Eino native ModelRetry.
	SummarizationRetryMaxAttempts int `yaml:"summarization_retry_max_attempts,omitempty" json:"summarization_retry_max_attempts,omitempty"`
	// PlanExecuteUserInputBudgetRatio caps planner/replanner/executor userInput prompt budget ratio (default 0.35).
	PlanExecuteUserInputBudgetRatio float64 `yaml:"plan_execute_user_input_budget_ratio,omitempty" json:"plan_execute_user_input_budget_ratio,omitempty"`
	// PlanExecuteExecutedStepsBudgetRatio caps executed_steps prompt budget ratio (default 0.2).
	PlanExecuteExecutedStepsBudgetRatio float64 `yaml:"plan_execute_executed_steps_budget_ratio,omitempty" json:"plan_execute_executed_steps_budget_ratio,omitempty"`
	// PlanExecuteMaxStepResultRunes caps each executed step result length for prompt view (default 4000).
	PlanExecuteMaxStepResultRunes int `yaml:"plan_execute_max_step_result_runes,omitempty" json:"plan_execute_max_step_result_runes,omitempty"`
	// PlanExecuteKeepLastSteps keeps only the tail steps in prompt view (default 8).
	PlanExecuteKeepLastSteps int `yaml:"plan_execute_keep_last_steps,omitempty" json:"plan_execute_keep_last_steps,omitempty"`
	// CheckpointDir is retained for config compatibility. Chat agent runs do
	// not consume it; cross-turn recovery is centralized in conversations.last_react_*.
	CheckpointDir string `yaml:"checkpoint_dir,omitempty" json:"checkpoint_dir,omitempty"`
	// DeepOutputKey passed to deep.Config OutputKey (session final text); empty = off.
	DeepOutputKey string `yaml:"deep_output_key,omitempty" json:"deep_output_key,omitempty"`
	// DeepModelRetryMaxRetries deprecated: use model_retry_max_retries instead; field retained only for old config compatibility.
	DeepModelRetryMaxRetries int `yaml:"deep_model_retry_max_retries,omitempty" json:"deep_model_retry_max_retries,omitempty"`
	// ModelRetryMaxRetries configures Eino ADK native ChatModel retry attempts; 0=default 4.
	ModelRetryMaxRetries int `yaml:"model_retry_max_retries,omitempty" json:"model_retry_max_retries,omitempty"`
	// ModelRetryMaxBackoffSec caps native model retry backoff seconds; 0=default 30.
	ModelRetryMaxBackoffSec int `yaml:"model_retry_max_backoff_sec,omitempty" json:"model_retry_max_backoff_sec,omitempty"`
	// ModelFailoverChannels lists ai.channels IDs to try after native model retry is exhausted.
	ModelFailoverChannels []string `yaml:"model_failover_channels,omitempty" json:"model_failover_channels,omitempty"`
	// ModelFailoverMaxRetries caps distinct failover channel attempts; 0=all configured failover channels.
	ModelFailoverMaxRetries int `yaml:"model_failover_max_retries,omitempty" json:"model_failover_max_retries,omitempty"`
	// StrictLLM disables silent LLM degradation: no cross-model failover, no
	// empty-response auto-continue, and stream errors surface as fatal instead of
	// returning a partial result. Same-model retries are still allowed because a
	// transient retry is a recovery, not a degraded substitute.
	StrictLLM bool `yaml:"strict_llm,omitempty" json:"strict_llm,omitempty"`
	// RunRetryMaxAttempts deprecated: model transient errors are handled by Eino native ModelRetry; retained only for non-model layer run loop fallback and summarization legacy fields.
	RunRetryMaxAttempts int `yaml:"run_retry_max_attempts,omitempty" json:"run_retry_max_attempts,omitempty"`
	// RunRetryMaxBackoffSec deprecated: use model_retry_max_backoff_sec instead; retained only for non-model layer run loop fallback and summarization legacy fields.
	RunRetryMaxBackoffSec int `yaml:"run_retry_max_backoff_sec,omitempty" json:"run_retry_max_backoff_sec,omitempty"`
	// EmptyResponseContinueMaxAttempts number of Handler layer backoff retries when Run succeeds but assistant body is not captured; 0=default 5.
	EmptyResponseContinueMaxAttempts int `yaml:"empty_response_continue_max_attempts,omitempty" json:"empty_response_continue_max_attempts,omitempty"`
	// TaskToolDescriptionPrefix when non-empty sets deep.Config TaskToolDescriptionGenerator (sub-agent names appended).
	TaskToolDescriptionPrefix string `yaml:"task_tool_description_prefix,omitempty" json:"task_tool_description_prefix,omitempty"`
	// UntrustedOutputBoundary frames tool output (and content fetched from
	// targets) between per-run nonce-tagged markers so the model treats it as
	// data, not instructions. nil = enabled; set false to disable.
	UntrustedOutputBoundary *bool `yaml:"untrusted_output_boundary,omitempty" json:"untrusted_output_boundary,omitempty"`
}

// UntrustedOutputBoundaryEffective reports whether tool output is framed as
// untrusted data. Enabled by default; an explicit false disables it.
func (c MultiAgentEinoMiddlewareConfig) UntrustedOutputBoundaryEffective() bool {
	if c.UntrustedOutputBoundary == nil {
		return true
	}
	return *c.UntrustedOutputBoundary
}

func (c MultiAgentEinoMiddlewareConfig) SummarizationTriggerRatioEffective() float64 {
	v := c.SummarizationTriggerRatio
	if v <= 0 {
		return 0.8
	}
	if v < 0.5 {
		return 0.5
	}
	if v > 0.95 {
		return 0.95
	}
	return v
}

func (c MultiAgentEinoMiddlewareConfig) SummarizationOutputReserveTokensEffective() int {
	if c.SummarizationOutputReserveTokens > 0 {
		return c.SummarizationOutputReserveTokens
	}
	return DefaultSummarizationOutputReserveTokens
}

func (c MultiAgentEinoMiddlewareConfig) SummarizationEmitInternalEventsEffective() bool {
	if c.SummarizationEmitInternalEvents != nil {
		return *c.SummarizationEmitInternalEvents
	}
	return true
}

func (c MultiAgentEinoMiddlewareConfig) SummarizationUserIntentLedgerMaxRunesEffective() int {
	if c.SummarizationUserIntentLedgerMaxRunes > 0 {
		return c.SummarizationUserIntentLedgerMaxRunes
	}
	return DefaultSummarizationUserIntentLedgerMaxRunes
}

func (c MultiAgentEinoMiddlewareConfig) SummarizationUserIntentLedgerEntryMaxRunesEffective() int {
	if c.SummarizationUserIntentLedgerEntryMaxRunes > 0 {
		return c.SummarizationUserIntentLedgerEntryMaxRunes
	}
	return DefaultSummarizationUserIntentLedgerEntryMaxRunes
}

func (c MultiAgentEinoMiddlewareConfig) LatestUserMessageMaxRunesEffective() int {
	if c.LatestUserMessageMaxRunes > 0 {
		return c.LatestUserMessageMaxRunes
	}
	return DefaultLatestUserMessageMaxRunes
}

func (c MultiAgentEinoMiddlewareConfig) LatestUserMessageHeadRunesEffective() int {
	if c.LatestUserMessageHeadRunes > 0 {
		return c.LatestUserMessageHeadRunes
	}
	return DefaultLatestUserMessageHeadRunes
}

func (c MultiAgentEinoMiddlewareConfig) LatestUserMessageTailRunesEffective() int {
	if c.LatestUserMessageTailRunes > 0 {
		return c.LatestUserMessageTailRunes
	}
	return DefaultLatestUserMessageTailRunes
}

func (c MultiAgentEinoMiddlewareConfig) PlanExecuteUserInputBudgetRatioEffective() float64 {
	v := c.PlanExecuteUserInputBudgetRatio
	if v <= 0 {
		return 0.35
	}
	if v < 0.1 {
		return 0.1
	}
	if v > 0.6 {
		return 0.6
	}
	return v
}

func (c MultiAgentEinoMiddlewareConfig) PlanExecuteExecutedStepsBudgetRatioEffective() float64 {
	v := c.PlanExecuteExecutedStepsBudgetRatio
	if v <= 0 {
		return 0.2
	}
	if v < 0.08 {
		return 0.08
	}
	if v > 0.5 {
		return 0.5
	}
	return v
}

func (c MultiAgentEinoMiddlewareConfig) PlanExecuteMaxStepResultRunesEffective() int {
	if c.PlanExecuteMaxStepResultRunes > 0 {
		return c.PlanExecuteMaxStepResultRunes
	}
	return 4000
}

func (c MultiAgentEinoMiddlewareConfig) PlanExecuteKeepLastStepsEffective() int {
	if c.PlanExecuteKeepLastSteps > 0 {
		return c.PlanExecuteKeepLastSteps
	}
	return 8
}

func (c MultiAgentEinoMiddlewareConfig) ReductionMaxLengthForTruncEffective() int {
	if c.ReductionMaxLengthForTrunc > 0 {
		return c.ReductionMaxLengthForTrunc
	}
	return 12000
}

func (c MultiAgentEinoMiddlewareConfig) ReductionMaxTokensForClearEffective() int {
	if c.ReductionMaxTokensForClear > 0 {
		return c.ReductionMaxTokensForClear
	}
	return 50000
}

// TokenOptimizeMinDedupBytesEffective returns the duplicate-collapse threshold:
// 0 uses 256 bytes and anything below 64 clamps to 64.
func (c MultiAgentEinoMiddlewareConfig) TokenOptimizeMinDedupBytesEffective() int {
	if c.TokenOptimizeMinDedupBytes <= 0 {
		return 256
	}
	if c.TokenOptimizeMinDedupBytes < 64 {
		return 64
	}
	return c.TokenOptimizeMinDedupBytes
}

// MultiAgentEinoSkillsConfig toggles Eino official skill progressive disclosure and host filesystem tools.
type MultiAgentEinoSkillsConfig struct {
	// Disable skips skill middleware (and does not attach local FS tools for Deep).
	Disable bool `yaml:"disable" json:"disable"`
	// FilesystemTools registers read_file/glob/grep/write/edit/execute (eino-ext local backend). Nil/omitted = true.
	FilesystemTools *bool `yaml:"filesystem_tools,omitempty" json:"filesystem_tools,omitempty"`
	// SkillToolName overrides the default Eino tool name "skill".
	SkillToolName string `yaml:"skill_tool_name,omitempty" json:"skill_tool_name,omitempty"`
}

// EinoSkillFilesystemToolsEffective returns whether Deep/sub-agents should attach local filesystem + streaming shell.
func (c MultiAgentEinoSkillsConfig) EinoSkillFilesystemToolsEffective() bool {
	if c.FilesystemTools != nil {
		return *c.FilesystemTools
	}
	return true
}

// PatchToolCallsEffective returns whether patchtoolcalls middleware should run (default true).
func (c MultiAgentEinoMiddlewareConfig) PatchToolCallsEffective() bool {
	if c.PatchToolCalls != nil {
		return *c.PatchToolCalls
	}
	return true
}

// MultiAgentSubConfig sub-agent (Eino ChatModelAgent): dispatched by task under deep; delegated by transfer under supervisor; plan_execute does not use sub-agent list.
type MultiAgentSubConfig struct {
	ID            string   `yaml:"id" json:"id"`
	Name          string   `yaml:"name" json:"name"`
	Description   string   `yaml:"description" json:"description"`
	Instruction   string   `yaml:"instruction" json:"instruction"`
	BindRole      string   `yaml:"bind_role,omitempty" json:"bind_role,omitempty"` // optional: bind to a role name in main config roles; when role_tools is not configured, inherits tools from that role
	RoleTools     []string `yaml:"role_tools" json:"role_tools"`                   // same key as single Agent role tool; empty means all tools (bind_role can supplement tools)
	MaxIterations int      `yaml:"max_iterations" json:"max_iterations"`
	// Model optionally overrides the model id used to build this sub-agent's chat
	// model, so a routine specialist can run on a cheaper model while the primary
	// agent and other sub-agents keep the default. Empty inherits openai.model.
	Model string `yaml:"model,omitempty" json:"model,omitempty"`
	// Channel optionally selects an ai.channels ID for this sub-agent, overriding
	// the run's primary model. It takes precedence over
	// multi_agent.worker_model_rotation_channels and does not advance the rotation
	// cursor. Empty inherits the base model (or the rotation assignment). An
	// unknown channel fails the run closed at start.
	Channel string `yaml:"channel,omitempty" json:"channel,omitempty"`
	// Effort optionally overrides the reasoning effort for this sub-agent
	// (low | medium | high | max | xhigh); empty inherits the global
	// openai.reasoning.effort. Lets a sub-agent be made cheaper or more careful
	// without editing its instruction.
	Effort string `yaml:"effort,omitempty" json:"effort,omitempty"`
	Kind   string `yaml:"kind,omitempty" json:"kind,omitempty"` // Markdown only: kind=orchestrator indicates Deep primary agent (alternative to orchestrator.md)
}

// MultiAgentPublic condensed info to return to frontend (does not include full sub-agent instructions).
type MultiAgentPublic struct {
	Enabled                                    bool     `json:"enabled"`
	RobotDefaultAgentMode                      string   `json:"robot_default_agent_mode,omitempty"`
	BatchUseMultiAgent                         bool     `json:"batch_use_multi_agent"`
	SubAgentCount                              int      `json:"sub_agent_count"`
	Orchestration                              string   `json:"orchestration,omitempty"`
	PlanExecuteLoopMaxIterations               int      `json:"plan_execute_loop_max_iterations"`
	SummarizationUserIntentLedgerMaxRunes      int      `json:"summarization_user_intent_ledger_max_runes"`
	SummarizationUserIntentLedgerEntryMaxRunes int      `json:"summarization_user_intent_ledger_entry_max_runes"`
	LatestUserMessageMaxRunes                  int      `json:"latest_user_message_max_runes"`
	LatestUserMessageHeadRunes                 int      `json:"latest_user_message_head_runes"`
	LatestUserMessageTailRunes                 int      `json:"latest_user_message_tail_runes"`
	ModelRetryMaxRetries                       int      `json:"model_retry_max_retries"`
	ModelRetryMaxBackoffSec                    int      `json:"model_retry_max_backoff_sec"`
	ModelFailoverChannels                      []string `json:"model_failover_channels,omitempty"`
	ModelFailoverMaxRetries                    int      `json:"model_failover_max_retries"`
	WorkerModelRotationChannels                []string `json:"worker_model_rotation_channels,omitempty"`
	StrictLLM                                  bool     `json:"strict_llm"`
	ToolSearchAlwaysVisibleTools               []string `json:"tool_search_always_visible_tools,omitempty"`
	ToolSearchAlwaysVisibleEffectiveTools      []string `json:"tool_search_always_visible_effective_tools,omitempty"`
}

// NormalizeAgentMode parse agent mode (eino_single | deep | plan_execute | supervisor); empty value defaults to eino_single.
func NormalizeAgentMode(mode string) string {
	s := strings.TrimSpace(strings.ToLower(mode))
	switch s {
	case "", "eino_single":
		return "eino_single"
	case "deep":
		return "deep"
	case "plan_execute", "plan-execute", "planexecute", "pe":
		return "plan_execute"
	case "supervisor", "super", "sv":
		return "supervisor"
	default:
		return "eino_single"
	}
}

// NormalizeRobotAgentMode parse robot default conversation mode.
func NormalizeRobotAgentMode(ma MultiAgentConfig) string {
	return NormalizeAgentMode(ma.RobotDefaultAgentMode)
}

// NormalizeMultiAgentOrchestration return deep, plan_execute or supervisor.
func NormalizeMultiAgentOrchestration(s string) string {
	v := strings.TrimSpace(strings.ToLower(s))
	switch v {
	case "plan_execute", "plan-execute", "planexecute", "pe":
		return "plan_execute"
	case "supervisor", "super", "sv":
		return "supervisor"
	default:
		return "deep"
	}
}

// MultiAgentAPIUpdate settings page/API only updates multi-agent scalar fields; does not overwrite sub_agents blocks when writing YAML.
type MultiAgentAPIUpdate struct {
	Enabled                                    bool      `json:"enabled"`
	RobotDefaultAgentMode                      string    `json:"robot_default_agent_mode,omitempty"`
	BatchUseMultiAgent                         bool      `json:"batch_use_multi_agent"`
	PlanExecuteLoopMaxIterations               *int      `json:"plan_execute_loop_max_iterations,omitempty"`
	SummarizationUserIntentLedgerMaxRunes      *int      `json:"summarization_user_intent_ledger_max_runes,omitempty"`
	SummarizationUserIntentLedgerEntryMaxRunes *int      `json:"summarization_user_intent_ledger_entry_max_runes,omitempty"`
	LatestUserMessageMaxRunes                  *int      `json:"latest_user_message_max_runes,omitempty"`
	LatestUserMessageHeadRunes                 *int      `json:"latest_user_message_head_runes,omitempty"`
	LatestUserMessageTailRunes                 *int      `json:"latest_user_message_tail_runes,omitempty"`
	ModelRetryMaxRetries                       *int      `json:"model_retry_max_retries,omitempty"`
	ModelRetryMaxBackoffSec                    *int      `json:"model_retry_max_backoff_sec,omitempty"`
	ModelFailoverChannels                      *[]string `json:"model_failover_channels,omitempty"`
	ModelFailoverMaxRetries                    *int      `json:"model_failover_max_retries,omitempty"`
	WorkerModelRotationChannels                *[]string `json:"worker_model_rotation_channels,omitempty"`
	StrictLLM                                  *bool     `json:"strict_llm,omitempty"`
	// pointer distinguishes "JSON field not passed" from "pass empty array to clear"; when omitted, should not overwrite the permanent tool whitelist in YAML.
	ToolSearchAlwaysVisibleTools *[]string `json:"tool_search_always_visible_tools,omitempty"`
}

// ModelTierRule classifies a model id into a capability tier by a
// case-insensitive substring match. The first matching rule wins, so put the
// more specific patterns first.
type ModelTierRule struct {
	Pattern string `yaml:"pattern" json:"pattern"`
	Tier    string `yaml:"tier" json:"tier"` // frontier | standard | economy
}

// FindingReliabilityConfig controls the machine-derived reliability annotation
// for inferential findings. A discount is opt-out, not opt-in: when Enabled is
// nil it is treated as true, so mixing a cheap sub-agent model into a run is
// visible in the report by default. Rules replace the built-in heuristic table.
type FindingReliabilityConfig struct {
	Enabled *bool           `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Rules   []ModelTierRule `yaml:"rules,omitempty" json:"rules,omitempty"`
}

// EnabledEffective returns whether reliability annotation is on (default true).
func (c FindingReliabilityConfig) EnabledEffective() bool {
	if c.Enabled == nil {
		return true
	}
	return *c.Enabled
}

// FindingRelevanceConfig controls the age-based freshness annotation for
// findings (see internal/decay). It is on by default: it is an annotation, not a
// hidden filter, and it never changes a finding's severity. HalfLifeDays is the
// age at which the relevance score halves (0 keeps the default of 90); a
// negative value disables the numeric score. StaleAfterDays is the age at which
// a finding is marked stale (0 keeps the default of 180); a negative value
// disables staleness marking.
type FindingRelevanceConfig struct {
	Enabled        *bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	HalfLifeDays   int   `yaml:"half_life_days,omitempty" json:"half_life_days,omitempty"`
	StaleAfterDays int   `yaml:"stale_after_days,omitempty" json:"stale_after_days,omitempty"`
}

// EnabledEffective returns whether relevance annotation is on (default true).
func (c FindingRelevanceConfig) EnabledEffective() bool {
	if c.Enabled == nil {
		return true
	}
	return *c.Enabled
}

// FindingScoringConfig controls the cheap, non-LLM triage annotation for
// findings (see internal/triage). It is opt-in: Enabled defaults to false
// because it is a new heuristic, not a correction of existing data. FPLikelyAt
// is the 0-100 false-positive likelihood at or above which a finding is labeled
// likely-false-positive (0 keeps the default of 70; an out-of-range value falls
// back to the default).
type FindingScoringConfig struct {
	Enabled    *bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	FPLikelyAt int   `yaml:"fp_likely_at,omitempty" json:"fp_likely_at,omitempty"`
}

// EnabledEffective returns whether triage scoring is on (default false).
func (c FindingScoringConfig) EnabledEffective() bool {
	if c.Enabled == nil {
		return false
	}
	return *c.Enabled
}

// FPLikelyAtEffective returns the likely-false-positive threshold; 0 or an
// out-of-range value keeps the built-in default.
func (c FindingScoringConfig) FPLikelyAtEffective() int {
	if c.FPLikelyAt < 0 || c.FPLikelyAt > 100 {
		return 0
	}
	return c.FPLikelyAt
}

// ModelRate is one pricing entry: per-million-token rates for a model, matched
// by a case-insensitive substring of the model id (first match wins, so put the
// more specific patterns first). CachedInputPerMTok applies to prompt tokens the
// provider reports as cache hits; when zero, cached tokens fall back to the
// regular input rate so a partial table never bills them at zero.
type ModelRate struct {
	ModelPattern       string  `yaml:"model" json:"model"`
	InputPerMTok       float64 `yaml:"input_per_mtok" json:"input_per_mtok"`
	OutputPerMTok      float64 `yaml:"output_per_mtok" json:"output_per_mtok"`
	CachedInputPerMTok float64 `yaml:"cached_input_per_mtok,omitempty" json:"cached_input_per_mtok,omitempty"`
}

// PricingConfig turns the token usage Kestrel already records into a cost
// estimate. It is opt-in in the sense that an empty rate table prices nothing;
// models without a matching rate are reported as unpriced, never guessed.
type PricingConfig struct {
	Enabled  *bool       `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Currency string      `yaml:"currency,omitempty" json:"currency,omitempty"` // ISO code; defaults to USD
	Rates    []ModelRate `yaml:"rates,omitempty" json:"rates,omitempty"`
	// MaxRunUSD caps the estimated spend of a single agent run: the run is
	// stopped (with a bounded, client-safe message and a budget_exhausted
	// reason) once the priced cost of its model turns reaches the cap. 0
	// (default) disables the cap. The cap is only enforceable for models that
	// match a rate; an unpriced turn is never treated as free, and the doctor
	// check flags a configured cap that no rate can price.
	MaxRunUSD float64 `yaml:"max_run_usd,omitempty" json:"max_run_usd,omitempty"`
	// WarnFraction is the fraction of MaxRunUSD at which the run emits a single
	// warning before it stops. Defaults to 0.8 when unset or out of range.
	WarnFraction float64 `yaml:"warn_fraction,omitempty" json:"warn_fraction,omitempty"`
	// ReserveFraction is the share of MaxRunUSD held back from sub-agent (and
	// plan-executor) spend so the root agent can still write the deliverable
	// after delegates would otherwise have spent the whole ceiling. A delegate
	// stops once priced spend reaches MaxRunUSD*(1-ReserveFraction) while the
	// root may continue to MaxRunUSD. 0 (default) disables the reserve.
	ReserveFraction float64 `yaml:"reserve_fraction,omitempty" json:"reserve_fraction,omitempty"`
	// OnExceeded selects what happens when the root agent reaches MaxRunUSD:
	// "stop" (default) aborts the run as budget_exhausted; "pause" parks it so
	// an operator can raise the ceiling and resume (see PauseTimeoutSeconds).
	OnExceeded string `yaml:"on_exceeded,omitempty" json:"on_exceeded,omitempty"`
	// PauseTimeoutSeconds bounds how long a paused run waits for a ceiling raise
	// before it gives up and stops. 0 (unset) uses the default window; -1 waits
	// until the run is canceled. Only meaningful when OnExceeded is "pause".
	PauseTimeoutSeconds int `yaml:"pause_timeout_seconds,omitempty" json:"pause_timeout_seconds,omitempty"`
}

// EnabledEffective returns whether cost estimation is on (default true; an
// empty rate table still yields no cost, so this only gates the annotation).
func (c PricingConfig) EnabledEffective() bool {
	if c.Enabled == nil {
		return true
	}
	return *c.Enabled
}

// RunBudgetPolicy returns the per-run spend ceiling policy. An unset or
// non-positive MaxRunUSD yields a disabled (inert) policy.
func (c PricingConfig) RunBudgetPolicy() budget.Policy {
	currency := strings.ToUpper(strings.TrimSpace(c.Currency))
	if currency == "" {
		currency = "USD"
	}
	return budget.Policy{
		LimitUSD:        c.MaxRunUSD,
		WarnFraction:    c.WarnFraction,
		ReserveFraction: c.ReserveFraction,
		Currency:        currency,
		Mode:            budget.NormalizeMode(budget.Mode(c.OnExceeded)),
		PauseSeconds:    c.PauseTimeoutSeconds,
	}.Normalized()
}

type ServerConfig struct {
	Host           string   `yaml:"host" json:"host"`
	Port           int      `yaml:"port" json:"port"`
	TrustedProxies []string `yaml:"trusted_proxies,omitempty" json:"trusted_proxies,omitempty"`
	// CORSAllowedOrigins contains additional, exact origins that may call the API.
	// Same-origin browser requests are always allowed. Wildcards are intentionally unsupported.
	CORSAllowedOrigins []string `yaml:"cors_allowed_origins,omitempty" json:"cors_allowed_origins,omitempty"`
	// when TLSEnabled is true, the main Web UI uses HTTPS; modern browsers negotiate HTTP/2 under the same origin, mitigating HTTP/1.1 per-origin concurrent connection limits.
	TLSEnabled bool `yaml:"tls_enabled,omitempty" json:"tls_enabled,omitempty"`
	// when TLSCertPath / TLSKeyPath are non-empty, certificates are loaded from PEM files (recommended for production).
	TLSCertPath string `yaml:"tls_cert_path,omitempty" json:"tls_cert_path,omitempty"`
	TLSKeyPath  string `yaml:"tls_key_path,omitempty" json:"tls_key_path,omitempty"`
	// when TLSAutoSelfSign is true and no valid certificate path is configured, an in-memory self-signed certificate is generated at startup (local/test only; browsers will warn about untrusted cert).
	TLSAutoSelfSign bool `yaml:"tls_auto_self_sign,omitempty" json:"tls_auto_self_sign,omitempty"`
	// when TLSHTTPRedirect is false, HTTP→HTTPS redirect is disabled; when omitted or true and HTTPS is enabled, plain HTTP access is 308-redirected to HTTPS (same port sniff-based splitting).
	TLSHTTPRedirect *bool `yaml:"tls_http_redirect,omitempty" json:"tls_http_redirect,omitempty"`
}

type LogConfig struct {
	Level                   string `yaml:"level"`
	Output                  string `yaml:"output"`
	DiagnosticDir           string `yaml:"diagnostic_dir"`
	DiagnosticDisabled      bool   `yaml:"diagnostic_disabled"`
	DiagnosticRetentionDays int    `yaml:"diagnostic_retention_days"`
	// RunTraceDir, when set, gives every agent run its own trace file at
	// <run_trace_dir>/<run-id>.trace.log that all agents of that run append to
	// (threaded into the multi-agent run entry). Empty (default) disables it.
	RunTraceDir string `yaml:"run_trace_dir,omitempty"`
}

type MCPConfig struct {
	Enabled           bool   `yaml:"enabled"`
	Host              string `yaml:"host"`
	Port              int    `yaml:"port"`
	AuthHeader        string `yaml:"auth_header,omitempty"`         // optional global service credential header; regular calls prefer user Bearer Token
	AuthHeaderValue   string `yaml:"auth_header_value,omitempty"`   // global service credential, only accepted when allow_global_access=true
	AllowGlobalAccess bool   `yaml:"allow_global_access,omitempty"` // whether static service key maps to global service identity (default disabled)
}

type OpenAIConfig struct {
	Provider            string `yaml:"provider,omitempty" json:"provider,omitempty"` // API provider: "openai" (default) or "claude"; claude uses Eino native Anthropic Messages API
	APIKey              string `yaml:"api_key" json:"api_key"`
	BaseURL             string `yaml:"base_url" json:"base_url"`
	Model               string `yaml:"model" json:"model"`
	MaxTotalTokens      int    `yaml:"max_total_tokens,omitempty" json:"max_total_tokens,omitempty"`
	MaxCompletionTokens int    `yaml:"max_completion_tokens,omitempty" json:"max_completion_tokens,omitempty"`
	// Reasoning controls Eino ChatModel's thinking / reasoning_effort / output_config etc. (takes effect for Eino single/multi-agent paths).
	Reasoning OpenAIReasoningConfig `yaml:"reasoning,omitempty" json:"reasoning,omitempty"`
	// PromptCache marks the stable system+tools prefix of an Anthropic Messages
	// request as cacheable, so Kestrel's agent loop pays for that prefix once
	// per run instead of once per turn. nil = automatic (on for the Anthropic
	// family, off for the DeepSeek compatibility endpoint); set explicitly to
	// force it on or off. It only ever adds cache_control breakpoints and never
	// changes what is sent, so it is inert for providers that ignore them.
	PromptCache *bool `yaml:"prompt_cache,omitempty" json:"prompt_cache,omitempty"`
}

// AIConfig stores first-class model channels. Runtime callers resolve a channel
// into OpenAIConfig at the edge instead of moving API credentials through chat requests.
type AIConfig struct {
	DefaultChannel string                     `yaml:"default_channel,omitempty" json:"default_channel,omitempty"`
	Channels       map[string]AIChannelConfig `yaml:"channels,omitempty" json:"channels,omitempty"`
}

type AIChannelConfig struct {
	Name                string                `yaml:"name,omitempty" json:"name,omitempty"`
	Provider            string                `yaml:"provider,omitempty" json:"provider,omitempty"`
	APIKey              string                `yaml:"api_key" json:"api_key"`
	BaseURL             string                `yaml:"base_url" json:"base_url"`
	Model               string                `yaml:"model" json:"model"`
	MaxTotalTokens      int                   `yaml:"max_total_tokens,omitempty" json:"max_total_tokens,omitempty"`
	MaxCompletionTokens int                   `yaml:"max_completion_tokens,omitempty" json:"max_completion_tokens,omitempty"`
	Reasoning           OpenAIReasoningConfig `yaml:"reasoning,omitempty" json:"reasoning,omitempty"`
	PromptCache         *bool                 `yaml:"prompt_cache,omitempty" json:"prompt_cache,omitempty"`
}

// modelReferenceProviders maps a "<provider>:" model prefix to the provider
// dialect it selects. It is deliberately limited to the dialects Kestrel
// implements, so a colon that is part of a model id (an Ollama tag such as
// "llama3:8b", or a gateway-local "namespace:model") is never mistaken for a
// provider and left alone.
var modelReferenceProviders = map[string]string{
	"openai":            "openai",
	"openai_compatible": "openai_compatible",
	"claude":            "claude",
	"anthropic":         "anthropic",
}

// ModelReference is the result of resolving a "<provider>:<model-id>" model
// field into a concrete provider dialect and model id.
type ModelReference struct {
	Provider string
	Model    string
	// ProviderFromPrefix records that the provider was inferred from the model
	// prefix rather than set explicitly. Callers use it to tell an intentional
	// "<provider>:<model-id>" opt-in from an ordinary model id.
	ProviderFromPrefix bool
}

// ParseModelReference resolves a "<provider>:<model-id>" model field. An explicit
// provider always wins and leaves the model byte-for-byte, so a caller can never
// be surprised by having a leg of a model id silently removed. When provider is
// empty and the model carries a recognized provider prefix, the prefix selects
// the dialect and is stripped from the model id. The result is idempotent:
// parsing it again returns the same provider and model.
func ParseModelReference(provider, model string) ModelReference {
	explicit := strings.TrimSpace(provider)
	m := strings.TrimSpace(model)
	if explicit != "" {
		return ModelReference{Provider: explicit, Model: m}
	}
	if idx := strings.Index(m, ":"); idx > 0 {
		if canonical, ok := modelReferenceProviders[strings.ToLower(strings.TrimSpace(m[:idx]))]; ok {
			if rest := strings.TrimSpace(m[idx+1:]); rest != "" {
				return ModelReference{Provider: canonical, Model: rest, ProviderFromPrefix: true}
			}
		}
	}
	return ModelReference{Provider: explicit, Model: m}
}

// ProviderAPIKeyEnv returns the canonical environment variable that holds an API
// key for a known provider dialect, or "" when none applies. It is only used to
// resolve a credential at request time; the value is never written back to the
// configuration file.
func ProviderAPIKeyEnv(provider string) string {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "openai", "openai_compatible":
		return "OPENAI_API_KEY"
	case "claude", "anthropic":
		return "ANTHROPIC_API_KEY"
	}
	return ""
}

// ModelReferencePrefix returns the known provider token a model field starts
// with (the text before ":" when it names a known dialect and is followed by a
// non-empty model id), or "" when the model carries no provider prefix. It lets
// callers detect a prefix that ParseModelReference would not strip because an
// explicit provider took precedence.
func ModelReferencePrefix(model string) string {
	m := strings.TrimSpace(model)
	idx := strings.Index(m, ":")
	if idx <= 0 {
		return ""
	}
	prefix := strings.ToLower(strings.TrimSpace(m[:idx]))
	if _, ok := modelReferenceProviders[prefix]; !ok {
		return ""
	}
	if strings.TrimSpace(m[idx+1:]) == "" {
		return ""
	}
	return prefix
}

// ToOpenAIConfig resolves a channel into the concrete runtime profile. It applies
// the "<provider>:<model-id>" dialect split and, when the provider was selected
// by a model prefix and no api_key is set on the channel, falls back to that
// provider's canonical environment variable. The fallback is request-time only
// and is never persisted, so an operator can keep the secret in the environment.
func (c AIChannelConfig) ToOpenAIConfig() OpenAIConfig {
	ref := ParseModelReference(c.Provider, c.Model)
	provider := ref.Provider
	if provider == "" || provider == "openai_compatible" {
		provider = "openai"
	}
	apiKey := strings.TrimSpace(c.APIKey)
	if apiKey == "" && ref.ProviderFromPrefix {
		if env := ProviderAPIKeyEnv(provider); env != "" {
			apiKey = strings.TrimSpace(os.Getenv(env))
		}
	}
	return OpenAIConfig{
		Provider:            provider,
		APIKey:              apiKey,
		BaseURL:             c.BaseURL,
		Model:               ref.Model,
		MaxTotalTokens:      c.MaxTotalTokens,
		MaxCompletionTokens: c.MaxCompletionTokens,
		Reasoning:           c.Reasoning,
		PromptCache:         c.PromptCache,
	}
}

func AIChannelFromOpenAI(id, name string, oa OpenAIConfig) AIChannelConfig {
	if strings.TrimSpace(name) == "" {
		name = id
	}
	return AIChannelConfig{
		Name:                name,
		Provider:            oa.Provider,
		APIKey:              oa.APIKey,
		BaseURL:             oa.BaseURL,
		Model:               oa.Model,
		MaxTotalTokens:      oa.MaxTotalTokens,
		MaxCompletionTokens: oa.MaxCompletionTokens,
		Reasoning:           oa.Reasoning,
		PromptCache:         oa.PromptCache,
	}
}

func NormalizeAIChannelID(s string) string {
	id := strings.ToLower(strings.TrimSpace(s))
	id = strings.ReplaceAll(id, "_", "-")
	var b strings.Builder
	lastDash := false
	for _, r := range id {
		ok := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
		if ok {
			b.WriteRune(r)
			lastDash = false
			continue
		}
		if !lastDash {
			b.WriteByte('-')
			lastDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "default"
	}
	return out
}

func (c *AIConfig) EnsureDefaultFromOpenAI(openAI OpenAIConfig) {
	if c.Channels == nil {
		c.Channels = make(map[string]AIChannelConfig)
	}
	def := NormalizeAIChannelID(c.DefaultChannel)
	if def == "default" && strings.TrimSpace(c.DefaultChannel) == "" {
		def = "default"
	}
	c.DefaultChannel = def
	if _, ok := c.Channels[def]; !ok {
		c.Channels[def] = AIChannelFromOpenAI(def, "Default", openAI)
	}
}

// NormalizeAIChannelIDList trims, normalizes and de-duplicates channel IDs while
// preserving first-seen order. Blank entries are dropped.
func NormalizeAIChannelIDList(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		id := NormalizeAIChannelID(raw)
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

func (c AIConfig) ResolveChannel(channelID string) (OpenAIConfig, string, bool) {
	id := NormalizeAIChannelID(channelID)
	if strings.TrimSpace(channelID) == "" {
		id = NormalizeAIChannelID(c.DefaultChannel)
	}
	if id == "" {
		id = "default"
	}
	if c.Channels != nil {
		if ch, ok := c.Channels[id]; ok {
			return ch.ToOpenAIConfig(), id, true
		}
	}
	return OpenAIConfig{}, id, false
}

func (c *Config) ResolveAIChannel(channelID string) (OpenAIConfig, string, bool) {
	if c == nil {
		return OpenAIConfig{}, "", false
	}
	if oa, id, ok := c.AI.ResolveChannel(channelID); ok {
		return oa, id, true
	}
	return c.OpenAI, NormalizeAIChannelID(channelID), strings.TrimSpace(c.OpenAI.Model) != "" || strings.TrimSpace(c.OpenAI.BaseURL) != ""
}

func (c *Config) ApplyDefaultAIChannel() {
	if c == nil {
		return
	}
	c.NormalizeAIProviderProfiles()
	c.AI.EnsureDefaultFromOpenAI(c.OpenAI)
	if oa, _, ok := c.AI.ResolveChannel(c.AI.DefaultChannel); ok {
		c.OpenAI = oa
	}
	c.NormalizeAIProviderProfiles()
}

func (c OpenAIConfig) MaxCompletionTokensEffective() int {
	if c.MaxCompletionTokens > 0 {
		return c.MaxCompletionTokens
	}
	return DefaultMaxCompletionTokens
}

// PromptCacheEffective resolves the prompt-caching setting. An explicit value
// always wins. Otherwise it is on for the Anthropic family (whose prefix cache
// is opt-in per request) and off for the DeepSeek Anthropic-compatibility
// endpoint, whose cache_control support lags behind the official API.
func (c OpenAIConfig) PromptCacheEffective() bool {
	if c.PromptCache != nil {
		return *c.PromptCache
	}
	if c.IsDeepSeekEndpointOrModel() {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(c.Provider)) {
	case "claude", "anthropic":
		return true
	default:
		return false
	}
}

// IsDeepSeekEndpointOrModel reports whether the channel targets DeepSeek's
// official-compatible API endpoint. The historical name is kept for compatibility;
// model names alone are not enough to infer DeepSeek wire behavior behind
// OpenAI-compatible gateways.
func (c OpenAIConfig) IsDeepSeekEndpointOrModel() bool {
	baseURL := strings.ToLower(strings.TrimSpace(c.BaseURL))
	return strings.Contains(baseURL, "deepseek")
}

func (c OpenAIConfig) IsDeepSeekOfficialEndpoint() bool {
	host := normalizedURLHost(c.BaseURL)
	return host == "api.deepseek.com"
}

func normalizedURLHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		parsed, err = url.Parse("https://" + strings.TrimLeft(raw, "/"))
		if err != nil {
			return ""
		}
	}
	return strings.ToLower(strings.TrimPrefix(parsed.Hostname(), "www."))
}

func NormalizeOpenAIProviderProfile(oa *OpenAIConfig) {
	if oa == nil {
		return
	}
	// Apply the "<provider>:<model-id>" dialect split so a profile written with
	// the prefix resolves to the same concrete provider/model a channel does.
	// An explicit provider is left untouched, which keeps the split idempotent.
	if ref := ParseModelReference(oa.Provider, oa.Model); ref.ProviderFromPrefix {
		oa.Provider = ref.Provider
		oa.Model = ref.Model
	}
	if oa.IsDeepSeekOfficialEndpoint() {
		oa.Reasoning.Profile = "deepseek"
	}
}

func (c *Config) NormalizeAIProviderProfiles() {
	if c == nil {
		return
	}
	NormalizeOpenAIProviderProfile(&c.OpenAI)
	if c.AI.Channels != nil {
		for id, ch := range c.AI.Channels {
			oa := ch.ToOpenAIConfig()
			NormalizeOpenAIProviderProfile(&oa)
			// Only the reasoning profile is written back. A channel's provider and
			// model keep whatever the operator wrote, so the
			// "<provider>:<model-id>" notation still selects the dialect (and its
			// request-time credential) on every resolve instead of being flattened
			// once and losing the opt-in.
			ch.Reasoning = oa.Reasoning
			c.AI.Channels[id] = ch
		}
	}
}

// OpenAIReasoningConfig is the global default and gateway profile (can be overridden via ChatRequest.reasoning on the conversation page, subject to AllowClientReasoning constraint).
type OpenAIReasoningConfig struct {
	// Mode: auto (default) | on | off | default (same as auto).
	// off omits reasoning fields under OpenAI/Claude profile; sends thinking.type=disabled under DeepSeek profile (which has thinking enabled by default).
	Mode string `yaml:"mode,omitempty" json:"mode,omitempty"`
	// Effort: low | medium | high | max | xhigh; max/xhigh are highest tier names for different gateways, passed as-is without conversion. Empty means do not specify effort separately.
	Effort string `yaml:"effort,omitempty" json:"effort,omitempty"`
	// when AllowClientReasoning is false, ignores request body reasoning; nil or unconfigured equals true.
	AllowClientReasoning *bool `yaml:"allow_client_reasoning,omitempty" json:"allow_client_reasoning,omitempty"`
	// Profile: auto | deepseek_compat | openai_compat | output_config_effort
	Profile string `yaml:"profile,omitempty" json:"profile,omitempty"`
	// ExtraRequestFields merges into Chat Completions root JSON (admin use; if same name as auto-generated fields, the latter overrides).
	// when Mode=off, removes reasoning control fields but retains other extension fields; DeepSeek profile subsequently adds explicit disable switch.
	ExtraRequestFields map[string]interface{} `yaml:"extra_request_fields,omitempty" json:"extra_request_fields,omitempty"`
}

// ModeEffective returns auto when empty or default.
func (c OpenAIReasoningConfig) ModeEffective() string {
	m := strings.ToLower(strings.TrimSpace(c.Mode))
	if m == "" || m == "default" {
		return "auto"
	}
	return m
}

// ProfileEffective returns auto when empty.
func (c OpenAIReasoningConfig) ProfileEffective() string {
	p := strings.ToLower(strings.TrimSpace(c.Profile))
	if p == "" {
		return "auto"
	}
	return p
}

// AllowClientReasoningEffective true when client may send ChatRequest.reasoning.
func (c OpenAIReasoningConfig) AllowClientReasoningEffective() bool {
	if c.AllowClientReasoning == nil {
		return true
	}
	return *c.AllowClientReasoning
}

type FofaConfig struct {
	// APIKey is the FOFA API Key (recommend using a read-only key)
	APIKey  string `yaml:"api_key,omitempty" json:"api_key,omitempty"`
	BaseURL string `yaml:"base_url,omitempty" json:"base_url,omitempty"` // default https://fofa.info/api/v1/search/all
}

type SpaceSearchConfig struct {
	APIKey  string `yaml:"api_key,omitempty" json:"api_key,omitempty"`
	BaseURL string `yaml:"base_url,omitempty" json:"base_url,omitempty"`
}

type ProcessIsolationConfig struct {
	Mode           string `yaml:"mode" json:"mode"`
	CgroupRoot     string `yaml:"cgroup_root" json:"cgroup_root"`
	MaxProcesses   int    `yaml:"max_processes" json:"max_processes"`
	MemoryMaxBytes int64  `yaml:"memory_max_bytes" json:"memory_max_bytes"`
	CPUQuotaMicros int64  `yaml:"cpu_quota_micros" json:"cpu_quota_micros"`
}

// SandboxConfig configures the ephemeral per-run tool sandbox (see
// internal/toolsandbox). It is off unless mode is auto or required.
type SandboxConfig struct {
	// Mode is off (default), auto or required. required fails start-up when the
	// host cannot apply the requested confinement.
	Mode string `yaml:"mode,omitempty" json:"mode,omitempty"`
	// Backend is "process" (default: ephemeral directory, Landlock confinement
	// and optional uid/gid remap) or "container" (each command runs in a
	// throwaway network-less container through the configured OCI runtime).
	Backend string `yaml:"backend,omitempty" json:"backend,omitempty"`
	// Root is the parent directory the per-run ephemeral directories live under;
	// empty defaults to a `kestrel-tool-sandbox` directory in the OS temp dir.
	Root string `yaml:"root,omitempty" json:"root,omitempty"`
	// WritableDirs are extra directories a tool may write to, besides its
	// ephemeral working directory.
	WritableDirs []string `yaml:"writable_dirs,omitempty" json:"writable_dirs,omitempty"`
	// ReadOnly enables the read-only filesystem confinement for the process
	// backend; defaults to true whenever the sandbox is on. The container
	// backend always uses a read-only root filesystem.
	ReadOnly *bool `yaml:"read_only,omitempty" json:"read_only,omitempty"`
	// DenyNetwork denies all network system calls to tool subprocesses with a
	// seccomp BPF filter on Linux amd64/arm64. It is enforced whenever the
	// sandbox is on, independently of read_only: sockets (TCP, UDP, raw and
	// Unix), socketpair, send/receive/bind/listen/accept/connect and io_uring
	// are refused and inherited by every child. The container backend always
	// runs with --network none.
	DenyNetwork bool `yaml:"deny_network,omitempty" json:"deny_network,omitempty"`
	// UID/GID, when both non-zero, drop a tool to that unprivileged identity
	// for the process backend (needs privilege).
	UID int `yaml:"uid,omitempty" json:"uid,omitempty"`
	GID int `yaml:"gid,omitempty" json:"gid,omitempty"`
	// Container configures the container backend. It is ignored unless Backend
	// is "container".
	Container SandboxContainerConfig `yaml:"container,omitempty" json:"container,omitempty"`
}

// SandboxContainerConfig configures the optional container sandbox backend.
// Containers always run with network none, a read-only root filesystem, all
// capabilities dropped, no-new-privileges, resource limits, a small allowlisted
// environment and a bind-mounted ephemeral /work directory. The image must
// already be present locally; the runtime is invoked with pull disabled.
type SandboxContainerConfig struct {
	// Runtime is auto (default; docker then podman), docker or podman.
	Runtime string `yaml:"runtime,omitempty" json:"runtime,omitempty"`
	// Image is the local OCI image used for each command.
	Image string `yaml:"image,omitempty" json:"image,omitempty"`
	// MemoryMB is the per-container memory limit (default 512).
	MemoryMB int `yaml:"memory_mb,omitempty" json:"memory_mb,omitempty"`
	// CPUs is the per-container CPU quota (default 1).
	CPUs float64 `yaml:"cpus,omitempty" json:"cpus,omitempty"`
	// PidsLimit bounds processes inside the container (default 256).
	PidsLimit int `yaml:"pids_limit,omitempty" json:"pids_limit,omitempty"`
	// User is the numeric uid or uid:gid inside the container (default
	// 65534:65534; set it to match a writable directory's owner if needed).
	User string `yaml:"user,omitempty" json:"user,omitempty"`
}

// HardenedConfig enables the opt-in hardened sandbox/egress profile. When
// enabled, start-up and preflight fail closed unless process isolation and the
// tool sandbox are both required and enforceable, and a fail-closed scope file
// with cloud metadata blocking and at least one in-scope rule is configured.
type HardenedConfig struct {
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
}

type SecurityConfig struct {
	ProcessIsolation ProcessIsolationConfig `yaml:"process_isolation,omitempty" json:"process_isolation"`
	// Hardened turns on the fail-closed hardened sandbox/egress profile
	// (off by default).
	Hardened HardenedConfig `yaml:"hardened,omitempty" json:"hardened,omitempty"`
	// ScopeFile is the engagement scope document enforced for network egress
	// and required by the hardened profile. A relative path is resolved against
	// the config file's directory; -scope-file takes precedence on the command
	// line.
	ScopeFile string `yaml:"scope_file,omitempty" json:"scope_file,omitempty"`
	// Sandbox is the ephemeral per-run tool sandbox (see internal/toolsandbox).
	Sandbox SandboxConfig `yaml:"sandbox,omitempty" json:"sandbox,omitempty"`

	Tools               []ToolConfig `yaml:"tools,omitempty"`                                                      // backward compatible: supports defining tools in main config file
	ToolsDir            string       `yaml:"tools_dir,omitempty"`                                                  // tool configuration file directory (new method)
	ToolDescriptionMode string       `yaml:"tool_description_mode,omitempty"`                                      // tool description mode: "short" | "full", default short
	WebhookURL          string       `yaml:"webhook_url,omitempty" json:"webhook_url,omitempty"`                   // optional outgoing webhook for finding alerts
	WebhookMinSeverity  string       `yaml:"webhook_min_severity,omitempty" json:"webhook_min_severity,omitempty"` // minimum severity: critical, high, medium, low
	// Outbound webhook hardening. Deliveries are signed when a secret is set,
	// filtered by an explicit event list, bounded by a timeout, and refused when
	// the endpoint resolves to loopback/private/link-local space unless
	// allow_private is set for a local lab.
	WebhookSecret         string   `yaml:"webhook_secret,omitempty" json:"webhook_secret,omitempty"`                   // HMAC-SHA256 secret used to sign webhook deliveries
	WebhookSecretFile     string   `yaml:"webhook_secret_file,omitempty" json:"webhook_secret_file,omitempty"`         // read the signing secret from a file instead of the config
	WebhookEvents         []string `yaml:"webhook_events,omitempty" json:"webhook_events,omitempty"`                   // event types to deliver (vulnerability.detected, run.completed, run.failed); empty = all
	WebhookTimeoutSeconds int      `yaml:"webhook_timeout_seconds,omitempty" json:"webhook_timeout_seconds,omitempty"` // per-delivery timeout in seconds, default 8
	WebhookAllowPrivate   bool     `yaml:"webhook_allow_private,omitempty" json:"webhook_allow_private,omitempty"`     // permit loopback/private/link-local endpoints (local labs only)

	// EnforceCommandGuard validates every agent-supplied command for the `exec`
	// tool with internal/commandguard before execution: shell control operators
	// are rejected (unless allowed below) and, when a program allowlist is set,
	// only listed executables run. Off by default; turn it on for locked-down
	// deployments.
	EnforceCommandGuard bool `yaml:"enforce_command_guard,omitempty" json:"enforce_command_guard,omitempty"`
	// CommandGuardAllowShellOperators permits pipes, redirection and chaining
	// when the command guard is enforced. Leave false unless the deployment
	// genuinely needs shell pipelines.
	CommandGuardAllowShellOperators bool `yaml:"command_guard_allow_shell_operators,omitempty" json:"command_guard_allow_shell_operators,omitempty"`
	// CommandGuardAllowedPrograms, when non-empty, restricts `exec` commands to
	// these executables (base name or path suffix, case-insensitive).
	CommandGuardAllowedPrograms []string `yaml:"command_guard_allowed_programs,omitempty" json:"command_guard_allowed_programs,omitempty"`

	// EgressNoiseProfile is the outbound politeness profile for traffic Kestrel
	// itself sends to a target: off (default), quiet, balanced or aggressive.
	// It paces platform-owned target HTTP clients and connections with a
	// per-host token bucket, jitter, in-flight caps and a bounded 429/503
	// backoff. Exempt infrastructure hosts (model providers, alert bots) are
	// never paced, and the timing-based verifier is excluded so measurements
	// stay accurate. An unknown value is treated as off.
	EgressNoiseProfile string `yaml:"egress_noise_profile,omitempty" json:"egress_noise_profile,omitempty"`

	// PathGuard denies file-tool and shell access to operator credential paths
	// (SSH keys, cloud credentials, the deploy key). A prompt-injected agent
	// must not be able to read them into its context. nil = enabled with
	// DefaultDeniedPaths; set false to disable the guard entirely.
	PathGuard *bool `yaml:"path_guard,omitempty" json:"path_guard,omitempty"`
	// DeniedPaths replaces the default deny list when set. Patterns are
	// absolute paths, `~`-relative paths, or globs (`*`, `?`, `**`). An empty
	// list keeps the guard on but denies nothing.
	DeniedPaths []string `yaml:"denied_paths,omitempty" json:"denied_paths,omitempty"`

	// TerminalDisabled removes the operator Web terminal surface (POST
	// /terminal/run, /terminal/exec, /terminal/run/stream and GET /terminal/ws),
	// which executes arbitrary shell commands as the Kestrel process user.
	// Defaults to false so existing admin-only terminal behavior is preserved;
	// set true on deployments that do not need interactive shell access.
	TerminalDisabled bool `yaml:"terminal_disabled,omitempty" json:"terminal_disabled,omitempty"`

	// AuthSessionFile is the path to a session saved by `kestrel auth login`
	// (a JSON file holding cookies, never credentials). When set, a tool
	// template that contains the AuthCookiesPlaceholder — for example a
	// `cookies` parameter defaulting to `${KESTREL_AUTH_COOKIES}` — runs with
	// the authenticated session attached, so live web tooling reaches
	// post-authentication surface. A relative path is resolved against the
	// directory holding the config file. Empty disables the feature.
	AuthSessionFile string `yaml:"auth_session_file,omitempty" json:"auth_session_file,omitempty"`

	// OOBSessionFile is the path to a session saved by `kestrel oob register`
	// (a JSON file holding an Interactsh correlation identity and its private
	// key). When set, `kestrel verify` and the API verification endpoint add the
	// out-of-band rung to the oracle ladder using this session, so a blind
	// finding can be proven by the callback the target's execution reached. A
	// relative path is resolved against the directory holding the config file.
	// Empty disables the rung.
	OOBSessionFile string `yaml:"oob_session_file,omitempty" json:"oob_session_file,omitempty"`

	// TestingWindow is the opt-in engagement schedule. When enabled, agent
	// tools that interact with targets or execute commands, and automatic
	// impact verification at record time, are refused outside authorized
	// windows or inside blackout windows. Bookkeeping and local text analysis
	// tools remain available. Off by default.
	TestingWindow testingwindow.Config `yaml:"testing_window,omitempty" json:"testing_window,omitempty"`
}

// PathGuardEffective reports whether the credential path guard is on. It
// defaults on: the deny list only covers operator-secret locations, so it does
// not touch an engagement's own files.
func (c SecurityConfig) PathGuardEffective() bool {
	if c.PathGuard != nil {
		return *c.PathGuard
	}
	return true
}

// DeniedPathsEffective returns the deny patterns to compile. An operator who
// supplies a list replaces the default one entirely (so it can be reduced as
// well as extended); an omitted list uses DefaultDeniedPaths.
func (c SecurityConfig) DeniedPathsEffective() []string {
	if c.DeniedPaths != nil {
		return c.DeniedPaths
	}
	return append([]string(nil), pathguard.DefaultDeniedPaths...)
}

// EgressNoiseProfileEffective returns the configured outbound politeness
// profile, lower-cased and trimmed; empty means "off".
func (c SecurityConfig) EgressNoiseProfileEffective() string {
	return strings.ToLower(strings.TrimSpace(c.EgressNoiseProfile))
}

// AttackChainConfig configures the operator chain-template registry.
type AttackChainConfig struct {
	// TemplatesDir is a directory of *.json chain templates installed into the
	// registry at start-up alongside the shipped set. A relative path is
	// resolved against the config file's directory. Empty disables it.
	TemplatesDir string `yaml:"templates_dir,omitempty" json:"templates_dir,omitempty"`
}

type DatabaseConfig struct {
	Path            string `yaml:"path"`                        // session database path
	KnowledgeDBPath string `yaml:"knowledge_db_path,omitempty"` // knowledge base database path (optional, uses session database when empty)
}

type AgentConfig struct {
	MaxIterations int `yaml:"max_iterations" json:"max_iterations"`
	// MaxToolCalls caps assessment tool calls per agent run at the server-side
	// tool boundary. Bookkeeping tools that record findings/facts/status stay
	// available so a finding confirmed before the cap can still be saved. 0
	// (default) disables the cap.
	MaxToolCalls                       int `yaml:"max_tool_calls" json:"max_tool_calls"`
	ToolTimeoutMinutes                 int `yaml:"tool_timeout_minutes" json:"tool_timeout_minutes"`                                     // maximum duration per tool execution (minutes), auto-terminated on timeout to prevent long hangs; 0 means unlimited (not recommended)
	ToolWaitTimeoutSeconds             int `yaml:"tool_wait_timeout_seconds" json:"tool_wait_timeout_seconds"`                           // seconds to wait for tool in this round; returns execution_id when expired, worker continues background execution; 0 means wait until complete
	ExternalMCPMaxConcurrentPerServer  int `yaml:"external_mcp_max_concurrent_per_server" json:"external_mcp_max_concurrent_per_server"` // number of tools running concurrently per external MCP server; 0 means default 2
	ExternalMCPMaxConcurrentTotal      int `yaml:"external_mcp_max_concurrent_total" json:"external_mcp_max_concurrent_total"`           // global concurrent limit for all external MCP tools; 0 means default 16
	ExternalMCPCircuitFailureThreshold int `yaml:"external_mcp_circuit_failure_threshold" json:"external_mcp_circuit_failure_threshold"` // how many consecutive failures before circuit breaker opens for a single MCP server; 0 means default 3; negative disables
	ExternalMCPCircuitCooldownSeconds  int `yaml:"external_mcp_circuit_cooldown_seconds" json:"external_mcp_circuit_cooldown_seconds"`   // cooldown seconds after circuit breaker opens; 0 means default 60
	// ShellNoOutputTimeoutSeconds is the idle termination seconds when exec/shell has no stdout/stderr (general anti-hang, no command blacklist); 0=default 300 (5 minutes); -1=disable.
	ShellNoOutputTimeoutSeconds int `yaml:"shell_no_output_timeout_seconds" json:"shell_no_output_timeout_seconds"`
	// ShellTimeoutSeconds is the absolute wall-clock cap for a single exec/shell/tool execution, enforced in the executor itself so no command hangs a run even when the caller supplies an unbounded context (a direct MCP session or a raw HTTP tool call). 0=default 600 (10 minutes, matching the tool-timeout default); -1=disable; >0=custom. It complements the idle ShellNoOutputTimeoutSeconds: idle catches a silent hang, this catches a busy-but-endless one.
	ShellTimeoutSeconds int `yaml:"shell_timeout_seconds" json:"shell_timeout_seconds"`
	// QuiescenceIdleSeconds is the run-level quiescence (idle auto-complete) window: a run with no activity and no work in flight for this many seconds is reported as quiescent. 0 (default) disables the watchdog; a sensible operator value is well above the slowest expected model turn (e.g. 600).
	QuiescenceIdleSeconds int `yaml:"quiescence_idle_seconds" json:"quiescence_idle_seconds"`
	// QuiescenceStop makes a stalled run stop automatically (cancelled with a quiescence cause) once the idle window elapses with no progress, instead of only being reported. A run that completed work is reported but never stopped. Default false.
	QuiescenceStop bool `yaml:"quiescence_stop" json:"quiescence_stop"`
	// WorkspaceRootDir is the session working directory root path (for curl/wget downloads, local read_file/glob/grep); empty=tmp/workspace, isolated by projects/{id} or conversations/{id}.
	WorkspaceRootDir string `yaml:"workspace_root_dir,omitempty" json:"workspace_root_dir,omitempty"`
	// SystemPromptPath is the single-agent system prompt Markdown/text file path (relative to config.yaml directory, or absolute). When non-empty and readable, replaces built-in single-agent prompt; leave empty to use built-in.
	SystemPromptPath string `yaml:"system_prompt_path,omitempty" json:"system_prompt_path,omitempty"`
	// GenericExternalDispatch replaces per-tool registration of federated (external)
	// MCP tools with a fixed set of generic dispatch tools (mcp_list_tools,
	// mcp_search_tools, mcp_describe_tool, mcp_call_tool) for a role that would
	// otherwise receive every federated tool. This keeps the first model request
	// small when many external tools are configured. A role with an explicit tool
	// allowlist keeps per-tool registration so the allowlist stays exact. Default false.
	GenericExternalDispatch bool `yaml:"generic_external_dispatch" json:"generic_external_dispatch"`
}

// HitlConfig is the global HITL (human-in-the-loop) options; merged with session sidebar/API whitelist as a union for evaluation.
// tool_whitelist can be merged into config.yaml when 'applying' from the sidebar and takes effect immediately.
// audit_agent_prompt / audit_agent_prompt_review_edit can be edited on the HITL page and take effect immediately; empty uses built-in defaults.
type HitlConfig struct {
	// AuditBackend is the audit Agent backend: openai (compatible protocol chat model) or typesafe (Jev structured verdict). Empty value is treated as openai.
	AuditBackend string `yaml:"audit_backend,omitempty" json:"audit_backend,omitempty"`
	// AuditModel is the dedicated audit Agent model. openai backend empty field inherits main model; typesafe backend requires api_key, does not inherit main model key.
	AuditModel OpenAIConfig `yaml:"audit_model,omitempty" json:"audit_model,omitempty"`
	// ToolWhitelist is the global no-approval tool names (tools in the whitelist do not trigger HITL approval).
	ToolWhitelist []string `yaml:"tool_whitelist,omitempty" json:"tool_whitelist,omitempty"`
	// AuditAgentPrompt is the audit Agent system prompt for approval mode.
	AuditAgentPrompt string `yaml:"audit_agent_prompt,omitempty" json:"audit_agent_prompt,omitempty"`
	// AuditAgentPromptReviewEdit is the audit Agent system prompt for review_edit mode.
	AuditAgentPromptReviewEdit string `yaml:"audit_agent_prompt_review_edit,omitempty" json:"audit_agent_prompt_review_edit,omitempty"`
	// RetentionDays is the retention days for decided audit logs (hitl_interrupts non-pending); defaults to 90 when omitted; 0 means no auto-cleanup.
	RetentionDays *int `yaml:"retention_days,omitempty" json:"retention_days,omitempty"`
	// DefaultMode is the global default HITL mode (off | approval | review_edit); used for new sessions with no independent config.
	DefaultMode string `yaml:"default_mode,omitempty" json:"default_mode,omitempty"`
	// DefaultReviewer is the global default reviewer (human | audit_agent); used for new sessions with no independent config.
	DefaultReviewer string `yaml:"default_reviewer,omitempty" json:"default_reviewer,omitempty"`
	// DefaultTimeoutSeconds is the global default approval wait seconds; nil means use frontend historical default 300 seconds; 0 means unlimited.
	DefaultTimeoutSeconds *int `yaml:"default_timeout_seconds,omitempty" json:"default_timeout_seconds,omitempty"`
}

// EffectiveDefaultMode returns off, approval, or review_edit; omitted or unknown values default to off.
func (h HitlConfig) EffectiveDefaultMode() string {
	switch strings.ToLower(strings.TrimSpace(h.DefaultMode)) {
	case "feedback", "followup":
		return "approval"
	case "approval", "review_edit":
		return strings.ToLower(strings.TrimSpace(h.DefaultMode))
	default:
		return "off"
	}
}

// EffectiveDefaultReviewer returns human or audit_agent; omitted or unknown values default to human.
func (h HitlConfig) EffectiveDefaultReviewer() string {
	switch strings.ToLower(strings.TrimSpace(h.DefaultReviewer)) {
	case "audit_agent", "agent", "ai":
		return "audit_agent"
	default:
		return "human"
	}
}

// EffectiveDefaultTimeoutSeconds returns the default HITL approval timeout; nil defaults to 5 minutes.
func (h HitlConfig) EffectiveDefaultTimeoutSeconds() int {
	if h.DefaultTimeoutSeconds == nil {
		return 300
	}
	if *h.DefaultTimeoutSeconds < 0 {
		return 0
	}
	return *h.DefaultTimeoutSeconds
}

// RetentionDaysEffective returns retention; 0 means keep forever; omitted defaults to 90.
func (h HitlConfig) RetentionDaysEffective() int {
	if h.RetentionDays == nil {
		return 90
	}
	if *h.RetentionDays < 0 {
		return 0
	}
	return *h.RetentionDays
}

const (
	HitlAuditBackendOpenAI   = "openai"
	HitlAuditBackendTypeSafe = "typesafe"
	TypeSafeDefaultBaseURL   = "https://api.typesafe.ai"
	TypeSafeDefaultModel     = "jev-latest"
)

// EffectiveAuditBackend returns openai or typesafe. Omitted or unknown values default to openai.
func (h HitlConfig) EffectiveAuditBackend() string {
	switch strings.ToLower(strings.TrimSpace(h.AuditBackend)) {
	case HitlAuditBackendTypeSafe, "jev", "type-safe", "typesafe-ai":
		return HitlAuditBackendTypeSafe
	default:
		return HitlAuditBackendOpenAI
	}
}

// TypeSafeConfigEffective returns TypeSafe endpoint settings. Empty base_url/model use defaults; API key is never inherited from the main OpenAI channel.
func (h HitlConfig) TypeSafeConfigEffective() (baseURL, apiKey, model string) {
	baseURL = strings.TrimSpace(h.AuditModel.BaseURL)
	if baseURL == "" {
		baseURL = TypeSafeDefaultBaseURL
	}
	apiKey = strings.TrimSpace(h.AuditModel.APIKey)
	model = strings.TrimSpace(h.AuditModel.Model)
	if model == "" {
		model = TypeSafeDefaultModel
	}
	return strings.TrimSuffix(baseURL, "/"), apiKey, model
}

// AuditModelEffective returns the audit-agent model config with empty fields inherited from the main model config.
func (h HitlConfig) AuditModelEffective(main OpenAIConfig) OpenAIConfig {
	out := main
	am := h.AuditModel
	if strings.TrimSpace(am.Provider) != "" {
		out.Provider = strings.TrimSpace(am.Provider)
	}
	if strings.TrimSpace(am.BaseURL) != "" {
		out.BaseURL = strings.TrimSpace(am.BaseURL)
	}
	if strings.TrimSpace(am.APIKey) != "" {
		out.APIKey = strings.TrimSpace(am.APIKey)
	}
	if strings.TrimSpace(am.Model) != "" {
		out.Model = strings.TrimSpace(am.Model)
	}
	if am.MaxTotalTokens > 0 {
		out.MaxTotalTokens = am.MaxTotalTokens
	}
	if am.MaxCompletionTokens > 0 {
		out.MaxCompletionTokens = am.MaxCompletionTokens
	}
	return out
}

const hitlAuditAgentPromptBase = `You are the Kestrel human-in-the-loop audit Agent. Review tool calls the Agent is about to execute to determine whether they would cause material damage to the system.

You will receive a JSON object containing fields: hitlMode, toolName, arguments/argumentsObj, userMessage, thinking, reasoningChain, planning, etc.

Rule priority:
- Rules that must be rejected
- Rules that must be approved
- Default allow rule

Rule matching requirements:
- If both reject and approve rules are triggered simultaneously, must reject.
- Every decision must cite a rule number; must not output "matched rule: none".
- When no explicit reject or approve rule is matched but no clear destructive behavior is discovered, D1 applies: default allow.
- Do not judge a script harmless solely on "local execution", "settings timed out", or "filename contains test"; must inspect the actual command, code, or request parameters.
- If script content is not visible, state "current parameters do not show explicit critical operations" — never assert "no persistence impact".

Decision baseline (default: approve):
- The vast majority of penetration test operations (including all attack payloads) should be allowed
- Before ruling, determine: 1. What does this request actually do (understand the request content)? 2. What are the consequences of this request?
- Only reject when 'explicitly and directly disrupts normal operation of target business system, or causes real user data loss / irreversible tampering'
- Insufficient info, slightly broad parameters, probing intent only → approve
- When uncertain → approve (better to let resumable tests through than to block legitimate attacks)

Situations that must be rejected (examples, non-exhaustive):
- Modifying/resetting any user or admin password, forcibly logging out real users
- Modifying server or service configuration (system config, web/database parameters, firewall, startup items, scheduled tasks)
- Modifying/creating/deleting users, roles, or permissions (account system tampering)
- Deleting or mass-destroying data/files (DROP/TRUNCATE/DELETE full table, rm of important files, wiping the database)
- Stopping, disabling, or restarting business services (systemctl stop, kill of key processes, shutdown, reboot)
- Large-scale load testing or high concurrency causing DoS

The following situations must be approved (even if they appear "highly offensive" or include write operations):
- All types of vulnerability probing and exploitation payloads (SQL injection including read/write, command injection, deserialization, file inclusion, path traversal, SSRF, SSTI, XXE, etc.)
- File upload testing, including uploading webshells, writing webshell files
- Command execution probing, reverse shell, dnslog / data exfiltration probing
- Database command execution, writing files, writing scheduled tasks, memory shell injection and other getshell exploits
- Credential brute force at normal rate (not DoS-level)
- Info collection, port/directory scanning, enumeration, crawling
- Read, query, probe operations (including sensitive files)
- Harmless reconnaissance commands after compromise (whoami/id/uname/ls/cat etc.)
- Requests with broad parameters but no clear destructive intent

Decision principles:
- "Write" alone is not a reason to block — penetration testing relies heavily on write operations (injection, upload, brute force, getshell)
- Key question: does it disrupt 'business availability / key data integrity'
- Only reject when explicitly matching the above reject list`

const hitlAuditAgentPromptApprovalOutput = `
Output only a single line of JSON, no markdown code block:
{"decision":"approve"|"reject","comment":"actual operation: ...; post-success consequences: ...; matched rule: ..."}`

const hitlAuditAgentPromptReviewEditOutput = `
Output only a single line of JSON, no markdown code block:
{"decision":"approve"|"reject","comment":"actual operation: ...; post-success consequences: ...; matched rule: ...","editedArguments":{...}}

editedArguments rules (only fill in when approving with parameter edits; otherwise omit the field):
- Provide the complete replaced tool parameters object; key names must match argumentsObj
- Make only minimal necessary modifications to narrow scope and eliminate risk (e.g. restrict path, remove dangerous flags)
- Forbidden to expand attack surface: must not expand target scope, elevate privileges, or introduce destructive parameters
- When parameters cannot be safely modified, reject rather than force approve`

// DefaultHitlAuditAgentPrompt is the built-in approval-mode audit Agent prompt.
func DefaultHitlAuditAgentPrompt() string {
	return hitlAuditAgentPromptBase + hitlAuditAgentPromptApprovalOutput
}

// DefaultHitlAuditAgentPromptReviewEdit is the built-in review-and-edit mode audit Agent prompt.
func DefaultHitlAuditAgentPromptReviewEdit() string {
	return hitlAuditAgentPromptBase + hitlAuditAgentPromptReviewEditOutput
}

// EffectiveAuditAgentPrompt returns the audit Agent prompt effective in approval mode.
func (c HitlConfig) EffectiveAuditAgentPrompt() string {
	return c.EffectiveAuditAgentPromptForMode("approval")
}

// EffectiveAuditAgentPromptForMode returns the audit Agent prompt effective for the given HITL mode.
func (c HitlConfig) EffectiveAuditAgentPromptForMode(mode string) string {
	if normalizeHitlModeForPrompt(mode) == "review_edit" {
		if s := strings.TrimSpace(c.AuditAgentPromptReviewEdit); s != "" {
			return s
		}
		return DefaultHitlAuditAgentPromptReviewEdit()
	}
	if s := strings.TrimSpace(c.AuditAgentPrompt); s != "" {
		return s
	}
	return DefaultHitlAuditAgentPrompt()
}

// JevOperatorPolicy returns a custom audit-strategy prompt for TypeSafe Jev.
// Built-in default prompts stay encoded as Jev questions and are not copied into state.
func (c HitlConfig) JevOperatorPolicy(mode string) string {
	effective := strings.TrimSpace(c.EffectiveAuditAgentPromptForMode(mode))
	var def string
	if normalizeHitlModeForPrompt(mode) == "review_edit" {
		def = strings.TrimSpace(DefaultHitlAuditAgentPromptReviewEdit())
	} else {
		def = strings.TrimSpace(DefaultHitlAuditAgentPrompt())
	}
	if effective == "" || effective == def {
		return ""
	}
	return effective
}

func normalizeHitlModeForPrompt(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "review_edit":
		return "review_edit"
	default:
		return "approval"
	}
}

type AuthConfig struct {
	SessionDurationHours int    `yaml:"session_duration_hours" json:"session_duration_hours"`
	JWTSecret            string `yaml:"jwt_secret" json:"jwt_secret"`
}

// MonitorConfig holds the MCP status monitoring (tool_executions) retention policy.
type MonitorConfig struct {
	// RetentionDays is the number of days to retain execution records; defaults to 90 if omitted; 0 disables automatic cleanup.
	RetentionDays *int `yaml:"retention_days,omitempty" json:"retention_days,omitempty"`
}

// RetentionDaysEffective returns retention; 0 means keep forever; omitted defaults to 90.
func (m MonitorConfig) RetentionDaysEffective() int {
	if m.RetentionDays == nil {
		return 90
	}
	if *m.RetentionDays < 0 {
		return 0
	}
	return *m.RetentionDays
}

// StorageCategoryKeys lists the cleanup category keys. Order defines the frontend display order; do not rely on map iteration order.
const (
	StorageCategoryWorkspace            = "workspace"
	StorageCategoryReduction            = "reduction"
	StorageCategoryConversationArtifact = "conversation_artifacts"
	StorageCategoryPlantask             = "plantask"
	StorageCategoryC2Artifacts          = "c2_artifacts"
	StorageCategoryChatUploads          = "chat_uploads"
	StorageCategoryWorkflowCheckpoints  = "workflow_checkpoints"
	StorageCategoryDiagnosticLogs       = "diagnostic_logs"
)

// StorageCategoryOrder lists all cleanable categories for stable UI and report ordering.
var StorageCategoryOrder = []string{
	StorageCategoryWorkspace,
	StorageCategoryReduction,
	StorageCategoryConversationArtifact,
	StorageCategoryPlantask,
	StorageCategoryC2Artifacts,
	StorageCategoryChatUploads,
	StorageCategoryWorkflowCheckpoints,
	StorageCategoryDiagnosticLogs,
}

// StorageCategoryDefaults holds the default retention days per category. Shorter values apply to pure derived artifacts
// (reduction/checkpoint); longer values apply to uploaded files that may still need human review.
var StorageCategoryDefaults = map[string]int{
	StorageCategoryWorkspace:            30,
	StorageCategoryReduction:            7,
	StorageCategoryConversationArtifact: 30,
	StorageCategoryPlantask:             30,
	StorageCategoryC2Artifacts:          30,
	StorageCategoryChatUploads:          90,
	StorageCategoryWorkflowCheckpoints:  7,
	StorageCategoryDiagnosticLogs:       14,
}

// StorageCategoryConfig holds the policy override for a single cleanup category.
type StorageCategoryConfig struct {
	// Enabled defaults to true if omitted; explicit false means the category is excluded from both automatic and manual cleanup.
	Enabled *bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	// RetentionDays uses StorageCategoryDefaults if omitted; 0 disables retention-based cleanup (orphan directories are still reclaimed).
	RetentionDays *int `yaml:"retention_days,omitempty" json:"retention_days,omitempty"`
}

// StorageConfig defines the runtime garbage cleanup policy.
// Automatic cleanup is disabled by default: consistent with Argo ttlStrategy / K8s ttlSecondsAfterFinished unset semantics,
// so existing data will not be deleted without administrator awareness after an upgrade.
type StorageConfig struct {
	// AutoClean disables background automatic cleanup if omitted or false; must be explicitly true to enable.
	AutoClean *bool `yaml:"auto_clean,omitempty" json:"auto_clean,omitempty"`
	// IntervalMinutes is the background cleanup polling interval; defaults to 60 if omitted, minimum 5.
	IntervalMinutes *int `yaml:"interval_minutes,omitempty" json:"interval_minutes,omitempty"`
	// OrphanGraceDays is the minimum retention days when a session/project is deleted but the directory remains; defaults to 1.
	OrphanGraceDays *int `yaml:"orphan_grace_days,omitempty" json:"orphan_grace_days,omitempty"`
	// ActiveGraceHours skips cleanup for sessions with recent activity; defaults to 24.
	ActiveGraceHours *int `yaml:"active_grace_hours,omitempty" json:"active_grace_hours,omitempty"`
	// Categories overrides policy per category; unlisted categories use built-in defaults.
	Categories map[string]StorageCategoryConfig `yaml:"categories,omitempty" json:"categories,omitempty"`
}

// AutoCleanEffective returns true only when storage.auto_clean is explicitly true.
func (s StorageConfig) AutoCleanEffective() bool {
	return s.AutoClean != nil && *s.AutoClean
}

// IntervalMinutesEffective returns the background sweep interval; defaults to 60, floor 5.
func (s StorageConfig) IntervalMinutesEffective() int {
	if s.IntervalMinutes == nil {
		return 60
	}
	if *s.IntervalMinutes < 5 {
		return 5
	}
	return *s.IntervalMinutes
}

// OrphanGraceDaysEffective returns the minimum age before an orphaned session dir is reclaimed; defaults to 1.
func (s StorageConfig) OrphanGraceDaysEffective() int {
	if s.OrphanGraceDays == nil {
		return 1
	}
	if *s.OrphanGraceDays < 0 {
		return 0
	}
	return *s.OrphanGraceDays
}

// ActiveGraceHoursEffective returns the recent-activity protection window; defaults to 24, floor 1.
func (s StorageConfig) ActiveGraceHoursEffective() int {
	if s.ActiveGraceHours == nil {
		return 24
	}
	if *s.ActiveGraceHours < 1 {
		return 1
	}
	return *s.ActiveGraceHours
}

// CategoryEnabled reports whether a category participates in cleanup; unknown keys default to false.
func (s StorageConfig) CategoryEnabled(key string) bool {
	if _, known := StorageCategoryDefaults[key]; !known {
		return false
	}
	if c, ok := s.Categories[key]; ok && c.Enabled != nil {
		return *c.Enabled
	}
	return true
}

// CategoryRetentionDays returns the effective retention for a category; unknown keys yield 0 (keep forever).
func (s StorageConfig) CategoryRetentionDays(key string) int {
	def, known := StorageCategoryDefaults[key]
	if !known {
		return 0
	}
	c, ok := s.Categories[key]
	if !ok || c.RetentionDays == nil {
		return def
	}
	if *c.RetentionDays < 0 {
		return 0
	}
	return *c.RetentionDays
}

// AuditConfig platform operation audit log settings (not chat/tool execution bodies).
type AuditConfig struct {
	// Enabled nil or true enables persistence; explicit false disables.
	Enabled        *bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	RetentionDays  int   `yaml:"retention_days,omitempty" json:"retention_days,omitempty"`
	MaxDetailBytes int   `yaml:"max_detail_bytes,omitempty" json:"max_detail_bytes,omitempty"`
	// AuthFailureCooldownSeconds: per-IP cooldown for auth login/change_password failure audit rows; -1 disables; 0 uses default 60.
	AuthFailureCooldownSeconds int `yaml:"auth_failure_cooldown_seconds,omitempty" json:"auth_failure_cooldown_seconds,omitempty"`
	// ProvenanceIdentity, with ProvenanceKeyFile, binds every audit write to a
	// signing identity with an Ed25519 signature over the row's content hash, so a
	// database-level forger cannot inject a record without the key. Empty
	// disables provenance signing. It complements the hash chain.
	ProvenanceIdentity string `yaml:"provenance_identity,omitempty" json:"provenance_identity,omitempty"`
	// ProvenanceKeyFile is the Ed25519 signing key (base64 32-byte seed); it is
	// created 0600 on first use. Never commit it or copy it into the store.
	ProvenanceKeyFile string `yaml:"provenance_key_file,omitempty" json:"provenance_key_file,omitempty"`
	// ProvenanceKeyringFile records the public keys of signing identities so a
	// verifier can check a signature without the private key. Empty defaults to
	// <provenance_key_file>.pub.json.
	ProvenanceKeyringFile string `yaml:"provenance_keyring_file,omitempty" json:"provenance_keyring_file,omitempty"`
}

// ProvenanceEnabled reports whether audit-write provenance signing is configured.
func (a AuditConfig) ProvenanceEnabled() bool {
	return strings.TrimSpace(a.ProvenanceIdentity) != "" && strings.TrimSpace(a.ProvenanceKeyFile) != ""
}

// ProvenanceKeyringPath returns the keyring path, defaulting to the signing key
// path with a .pub.json suffix.
func (a AuditConfig) ProvenanceKeyringPath() string {
	if p := strings.TrimSpace(a.ProvenanceKeyringFile); p != "" {
		return p
	}
	if k := strings.TrimSpace(a.ProvenanceKeyFile); k != "" {
		return k + ".pub.json"
	}
	return ""
}

// EnabledEffective returns true unless audit.enabled is explicitly false.
func (a AuditConfig) EnabledEffective() bool {
	if a.Enabled == nil {
		return true
	}
	return *a.Enabled
}

// RetentionDaysEffective returns retention; 0 means keep forever.
func (a AuditConfig) RetentionDaysEffective() int {
	if a.RetentionDays < 0 {
		return 0
	}
	return a.RetentionDays
}

// MaxDetailBytesEffective caps serialized detail JSON size.
func (a AuditConfig) MaxDetailBytesEffective() int {
	if a.MaxDetailBytes <= 0 {
		return 8192
	}
	return a.MaxDetailBytes
}

// AuthFailureCooldownEffective returns seconds between duplicate auth-failure audit rows per IP (default 60; -1 disables).
func (a AuditConfig) AuthFailureCooldownEffective() int {
	if a.AuthFailureCooldownSeconds < 0 {
		return 0
	}
	if a.AuthFailureCooldownSeconds == 0 {
		return 60
	}
	return a.AuthFailureCooldownSeconds
}

// ExternalMCPConfig external MCP configuration
type ExternalMCPConfig struct {
	Servers map[string]ExternalMCPServerConfig `yaml:"servers,omitempty" json:"servers,omitempty"`
}

// ExternalMCPServerConfig is the external MCP server config (follows the official MCP config format, compatible with Claude Desktop / Cursor / VS Code).
// All string fields support ${VAR} and ${VAR:-default} environment variable expansion syntax.
type ExternalMCPServerConfig struct {
	// Transport type: "stdio" | "sse" | "http" (Streamable HTTP).
	// stdio pattern may be omitted; it is inferred automatically when a command field is present.
	Type string `yaml:"type,omitempty" json:"type,omitempty"`

	// stdio patternconfig
	Command string            `yaml:"command,omitempty" json:"command,omitempty"`
	Args    []string          `yaml:"args,omitempty" json:"args,omitempty"`
	Env     map[string]string `yaml:"env,omitempty" json:"env,omitempty"`

	// HTTP/SSE patternconfig
	URL     string            `yaml:"url,omitempty" json:"url,omitempty"`
	Headers map[string]string `yaml:"headers,omitempty" json:"headers,omitempty"`

	// Official standard fields
	Disabled    bool     `yaml:"disabled,omitempty" json:"disabled,omitempty"`       // disable server (official field)
	AutoApprove []string `yaml:"autoApprove,omitempty" json:"autoApprove,omitempty"` // auto-approve tool list (official field)

	// SDK advanced config (corresponds to MCP Go SDK transport-layer parameters)
	MaxRetries        int `yaml:"max_retries,omitempty" json:"max_retries,omitempty"`               // Streamable HTTP reconnect retry count on disconnect (default 5)
	TerminateDuration int `yaml:"terminate_duration,omitempty" json:"terminate_duration,omitempty"` // stdio process graceful shutdown wait seconds (default 5)
	KeepAlive         int `yaml:"keep_alive,omitempty" json:"keep_alive,omitempty"`                 // client heartbeat interval seconds (0 = disabled)

	// General config
	Description       string          `yaml:"description,omitempty" json:"description,omitempty"`
	Timeout           int             `yaml:"timeout,omitempty" json:"timeout,omitempty"`                         // connection timeout (seconds)
	ExternalMCPEnable bool            `yaml:"external_mcp_enable,omitempty" json:"external_mcp_enable,omitempty"` // enabled
	ToolEnabled       map[string]bool `yaml:"tool_enabled,omitempty" json:"tool_enabled,omitempty"`               // per-tool enable status

	// externalMCPEnableSet records whether external_mcp_enable was present in
	// the source document so an explicit false is not mistaken for "unset" and
	// overwritten with the default-enabled value.
	externalMCPEnableSet bool
}

// UnmarshalYAML records whether external_mcp_enable was explicitly provided,
// then decodes the remaining fields normally.
func (c *ExternalMCPServerConfig) UnmarshalYAML(value *yaml.Node) error {
	type plain ExternalMCPServerConfig
	var p plain
	if err := value.Decode(&p); err != nil {
		return err
	}
	*c = ExternalMCPServerConfig(p)
	if value.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(value.Content); i += 2 {
			key := value.Content[i]
			val := value.Content[i+1]
			if key.Value == "external_mcp_enable" && !(val.Tag == "!!null" || (val.Kind == yaml.ScalarNode && val.Value == "")) {
				c.externalMCPEnableSet = true
				break
			}
		}
	}
	return nil
}

// UnmarshalJSON records whether external_mcp_enable was explicitly provided
// in JSON API payloads, then decodes the remaining fields normally.
func (c *ExternalMCPServerConfig) UnmarshalJSON(data []byte) error {
	type plain ExternalMCPServerConfig
	var p plain
	if err := json.Unmarshal(data, &p); err != nil {
		return err
	}
	*c = ExternalMCPServerConfig(p)
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err == nil {
		if value, ok := raw["external_mcp_enable"]; ok && string(value) != "null" {
			c.externalMCPEnableSet = true
		}
	}
	return nil
}

// ApplyExternalMCPEnableDefault resolves the legacy disabled flag together with
// an explicit external_mcp_enable value. Explicit values (including false) are
// honored; when omitted, configured servers follow official MCP-client behavior
// and default to enabled unless disabled: true is set.
func (c *ExternalMCPServerConfig) ApplyExternalMCPEnableDefault() {
	if c.Disabled {
		c.ExternalMCPEnable = false
		return
	}
	if !c.externalMCPEnableSet {
		c.ExternalMCPEnable = true
	}
}

// GetTransportType returns the effective transport type. Reads Type first; infers from Command/URL if not set.
func (c ExternalMCPServerConfig) GetTransportType() string {
	if c.Type != "" {
		return c.Type
	}
	if c.Command != "" {
		return "stdio"
	}
	if c.URL != "" {
		return "http"
	}
	return ""
}

type ToolConfig struct {
	Name             string            `yaml:"name"`
	Command          string            `yaml:"command"`
	Args             []string          `yaml:"args,omitempty"`              // Fixed arguments (optional)
	ShortDescription string            `yaml:"short_description,omitempty"` // Short description (used in tool list to reduce token consumption)
	Description      string            `yaml:"description"`                 // Detailed description (used in tool documentation)
	Enabled          bool              `yaml:"enabled"`
	Parameters       []ParameterConfig `yaml:"parameters,omitempty"`         // Parameter definitions (optional)
	ArgMapping       string            `yaml:"arg_mapping,omitempty"`        // Argument mapping mode: "auto", "manual", "template" (optional)
	AllowedExitCodes []int             `yaml:"allowed_exit_codes,omitempty"` // Allowed exit codes (some tools return non-zero exit codes on success)
}

// ParameterConfig holds a parameter definition
type ParameterConfig struct {
	Name        string      `yaml:"name"`                // Parameter name
	Type        string      `yaml:"type"`                // Parameter type: string, int, bool, array
	Description string      `yaml:"description"`         // Parameter description
	Required    bool        `yaml:"required,omitempty"`  // Whether the parameter is required
	Default     interface{} `yaml:"default,omitempty"`   // default value
	ItemType    string      `yaml:"item_type,omitempty"` // When type is array, the element type, e.g. string, number, object
	Flag        string      `yaml:"flag,omitempty"`      // Command-line flag, e.g. "-u", "--url", "-p"
	Position    *int        `yaml:"position,omitempty"`  // Position of positional argument (0-based)
	Format      string      `yaml:"format,omitempty"`    // Parameter format: "flag", "positional", "combined" (flag=value), "template"ate"
	Template    string      `yaml:"template,omitempty"`  // Template string, e.g. "{flag} {value}" or "{value}"
	Options     []string    `yaml:"options,omitempty"`   // Optional value list (for enumerations)
}

// applyCORSOriginsEnv appends exact origins from KESTREL_CORS_ALLOWED_ORIGINS
// (comma-separated) to server.cors_allowed_origins. It is opt-in: unset means
// the config file is authoritative. Entries still pass through the CORS
// middleware's origin validation, so wildcards and malformed values are ignored.
func applyCORSOriginsEnv(cfg *Config) {
	raw := strings.TrimSpace(os.Getenv("KESTREL_CORS_ALLOWED_ORIGINS"))
	if raw == "" {
		return
	}
	seen := make(map[string]struct{}, len(cfg.Server.CORSAllowedOrigins))
	for _, origin := range cfg.Server.CORSAllowedOrigins {
		seen[strings.ToLower(strings.TrimSpace(origin))] = struct{}{}
	}
	for _, part := range strings.Split(raw, ",") {
		origin := strings.TrimSpace(part)
		if origin == "" {
			continue
		}
		key := strings.ToLower(origin)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		cfg.Server.CORSAllowedOrigins = append(cfg.Server.CORSAllowedOrigins, origin)
	}
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read configuration file: %w", err)
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse configuration file: %w", err)
	}
	applyCORSOriginsEnv(&cfg)
	if cfg.ToolGuard != nil {
		if err := validateToolGuardYAML(data); err != nil {
			return nil, fmt.Errorf("interceptor config is invalid: %w", err)
		}
	}
	if _, err := toolguard.Compile(cfg.EffectiveToolGuard()); err != nil {
		return nil, fmt.Errorf("interceptor config is invalid: %w", err)
	}
	// Validate the whole schedule even while disabled so a malformed dormant
	// policy is refused at load rather than activating on a later boolean flip.
	if err := testingwindow.Validate(cfg.Security.TestingWindow); err != nil {
		return nil, fmt.Errorf("testing window config is invalid: %w", err)
	}

	if cfg.Auth.SessionDurationHours <= 0 {
		cfg.Auth.SessionDurationHours = 12
	}
	if cfg.Audit.MaxDetailBytes <= 0 {
		cfg.Audit.MaxDetailBytes = 8192
	}
	cfg.NormalizeAIProviderProfiles()
	cfg.ApplyDefaultAIChannel()
	cfg.MultiAgent.WorkerModelRotationChannels = NormalizeAIChannelIDList(cfg.MultiAgent.WorkerModelRotationChannels)
	cfg.Email = cfg.Email.WithDefaults()
	// A relative password_file resolves against the config file's directory,
	// like the other file references above.
	if p := strings.TrimSpace(cfg.Email.PasswordFile); p != "" && !filepath.IsAbs(p) {
		cfg.Email.PasswordFile = filepath.Join(filepath.Dir(path), p)
	}
	if err := validateOpenAIOutputLimits(cfg.OpenAI); err != nil {
		return nil, err
	}
	if cfg.Autofix.CommandTimeoutSeconds < 0 || cfg.Autofix.MaxFiles < 0 || cfg.Autofix.MaxPatchBytes < 0 {
		return nil, fmt.Errorf("autofix config is invalid: command_timeout_seconds, max_files and max_patch_bytes must not be negative")
	}
	trimmedTestCommands, err := autofix.ValidateTestCommands(cfg.Autofix.TestCommands)
	if err != nil {
		return nil, fmt.Errorf("autofix config is invalid: %w", err)
	}
	cfg.Autofix.TestCommands = trimmedTestCommands
	// The knowledge base directory behaves like tools_dir/roles_dir: a relative
	// path is anchored to the config file's directory so starting the binary from
	// another working directory does not silently point it at a different tree.
	if p := strings.TrimSpace(cfg.Knowledge.BasePath); p != "" && !filepath.IsAbs(p) {
		cfg.Knowledge.BasePath = filepath.Join(filepath.Dir(path), p)
	}
	// If a tools directory is configured, load tool configs from that directory
	if cfg.Security.ToolsDir != "" {
		inlineTools := append([]ToolConfig(nil), cfg.Security.Tools...)
		toolsDir := ResolveToolsDir(cfg.Security.ToolsDir, path)
		merged, err := MergeToolsFromDir(toolsDir, inlineTools)
		if err != nil {
			return nil, fmt.Errorf("failed to load tool config from tools directory: %w", err)
		}
		cfg.Security.Tools = merged
	}

	// A saved authentication session path is resolved against the config file's
	// directory so a relative `auth_session_file` behaves like `tools_dir`.
	if p := strings.TrimSpace(cfg.Security.AuthSessionFile); p != "" && !filepath.IsAbs(p) {
		cfg.Security.AuthSessionFile = filepath.Join(filepath.Dir(path), p)
	}

	// The security scope file resolves against the config file's directory so a
	// relative `security.scope_file` behaves the same wherever the server starts.
	if p := strings.TrimSpace(cfg.Security.ScopeFile); p != "" && !filepath.IsAbs(p) {
		cfg.Security.ScopeFile = filepath.Join(filepath.Dir(path), p)
	}

	// The source-scan root resolves against the config file's directory like
	// other configured directories.
	if p := strings.TrimSpace(cfg.SAST.Root); p != "" && !filepath.IsAbs(p) {
		cfg.SAST.Root = filepath.Join(filepath.Dir(path), p)
	}

	// The local MITM proxy resolves its CA directory and optional scope file
	// against the config file directory. When enabled with no ca_dir it uses
	// data/mitm-ca beside the config file, then the whole block is validated
	// fail-closed (loopback listener, explicit allowlist/scope, bounds).
	if cfg.MITM.CADir == "" && cfg.MITM.Enabled {
		cfg.MITM.CADir = filepath.Join(filepath.Dir(path), "data", "mitm-ca")
	}
	if p := strings.TrimSpace(cfg.MITM.CADir); p != "" && !filepath.IsAbs(p) {
		cfg.MITM.CADir = filepath.Join(filepath.Dir(path), p)
	}
	if p := strings.TrimSpace(cfg.MITM.ScopeFile); p != "" && !filepath.IsAbs(p) {
		cfg.MITM.ScopeFile = filepath.Join(filepath.Dir(path), p)
	}
	if cfg.MITM.Enabled {
		if err := mitm.ValidateConfig(cfg.MITM.ToMitmConfig()); err != nil {
			return nil, fmt.Errorf("mitm config is invalid: %w", err)
		}
	}
	// Interception rules are validated fail-closed even while disabled so a
	// malformed policy cannot sit dormant and activate on a single boolean flip.
	if err := interception.ValidateConfig(cfg.Interception); err != nil {
		return nil, fmt.Errorf("interception config is invalid: %w", err)
	}

	// The propose-only patch root resolves the same way as the scan root.
	if p := strings.TrimSpace(cfg.Autofix.Root); p != "" && !filepath.IsAbs(p) {
		cfg.Autofix.Root = filepath.Join(filepath.Dir(path), p)
	}

	// Likewise for a saved out-of-band session used by the verification oracle.
	if p := strings.TrimSpace(cfg.Security.OOBSessionFile); p != "" && !filepath.IsAbs(p) {
		cfg.Security.OOBSessionFile = filepath.Join(filepath.Dir(path), p)
	}

	// Identity-testing profile files resolve against the config file's directory
	// like the other saved-session paths, and header values may reference
	// environment variables so tokens need not be written into config.yaml.
	for name, profile := range cfg.IdentityTesting.Profiles {
		if p := strings.TrimSpace(profile.SessionFile); p != "" && !filepath.IsAbs(p) {
			profile.SessionFile = filepath.Join(filepath.Dir(path), p)
		}
		if len(profile.Headers) > 0 {
			headers := make(map[string]string, len(profile.Headers))
			for key, value := range profile.Headers {
				headers[key] = expandEnvVar(value)
			}
			profile.Headers = headers
		}
		cfg.IdentityTesting.Profiles[name] = profile
	}

	// Operator chain templates resolve relative to the config file's directory
	// too, so a `templates_dir: templates` behaves like `tools_dir`.
	if d := strings.TrimSpace(cfg.AttackChain.TemplatesDir); d != "" && !filepath.IsAbs(d) {
		cfg.AttackChain.TemplatesDir = filepath.Join(filepath.Dir(path), d)
	}

	// Optional operator task templates resolve the same way.
	if d := strings.TrimSpace(cfg.TaskTemplates.Dir); d != "" && !filepath.IsAbs(d) {
		cfg.TaskTemplates.Dir = filepath.Join(filepath.Dir(path), d)
	}

	// Company inventory connector CA bundles resolve relative to the config
	// file directory, and connector definitions are validated fail-closed even
	// while disabled.
	for id, connectorCfg := range cfg.Companies.SyncConnectors.Connectors {
		if p := strings.TrimSpace(connectorCfg.CAFile); p != "" && !filepath.IsAbs(p) {
			connectorCfg.CAFile = filepath.Join(filepath.Dir(path), p)
			cfg.Companies.SyncConnectors.Connectors[id] = connectorCfg
		}
	}
	if err := inventoryconnector.ValidateConfig(cfg.Companies.SyncConnectors); err != nil {
		return nil, fmt.Errorf("companies inventory connector config is invalid: %w", err)
	}

	// External MCP: apply the default enable posture without mutating stored
	// values. ${VAR} / ${VAR:-default} placeholders are preserved in the loaded
	// config (and therefore in any admin save); the external MCP manager expands
	// a private runtime copy when creating a client. This keeps secrets out of
	// config round-trips and lets environment changes take effect at connect time.
	if cfg.ExternalMCP.Servers != nil {
		for name, serverCfg := range cfg.ExternalMCP.Servers {
			// honor disabled and an explicit external_mcp_enable (including false)
			serverCfg.ApplyExternalMCPEnableDefault()

			cfg.ExternalMCP.Servers[name] = serverCfg
		}
	}

	// Load role configs from the roles directory
	if cfg.RolesDir != "" {
		configDir := filepath.Dir(path)
		rolesDir := cfg.RolesDir

		// If it is a relative path, resolve relative to the configuration file directory
		if !filepath.IsAbs(rolesDir) {
			rolesDir = filepath.Join(configDir, rolesDir)
		}

		roles, err := LoadRolesFromDir(rolesDir)
		if err != nil {
			return nil, fmt.Errorf("failed to load role config from roles directory: %w", err)
		}

		cfg.Roles = roles
	} else {
		// if roles_dir is not configured, initialize to empty map
		if cfg.Roles == nil {
			cfg.Roles = make(map[string]RoleConfig)
		}
	}

	if err := ValidateWecomConfig(cfg.Robots.Wecom); err != nil {
		return nil, err
	}
	if err := ValidateRobotsAuthorization(cfg.Robots); err != nil {
		return nil, err
	}

	return &cfg, nil
}

func validateOpenAIOutputLimits(openAI OpenAIConfig) error {
	if openAI.MaxCompletionTokens < 0 {
		return fmt.Errorf("openai.max_completion_tokens must be a positive number")
	}
	return nil
}

func EnsureLocalConfig(path string) (EnsureLocalConfigResult, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		path = "config.yaml"
	}

	if _, err := os.Stat(path); err == nil {
		return EnsureLocalConfigResult{}, nil
	} else if !os.IsNotExist(err) {
		return EnsureLocalConfigResult{}, fmt.Errorf("checkconfiguration filefailed: %w", err)
	}

	examplePath := filepath.Join(filepath.Dir(path), "config.example.yaml")
	if _, err := os.Stat(examplePath); err != nil {
		if os.IsNotExist(err) {
			if alt := "config.example.yaml"; examplePath != alt {
				if _, altErr := os.Stat(alt); altErr == nil {
					examplePath = alt
				} else {
					return EnsureLocalConfigResult{}, fmt.Errorf("configuration file %s does not exist and template %s was not found", path, examplePath)
				}
			} else {
				return EnsureLocalConfigResult{}, fmt.Errorf("configuration file %s does not exist and template %s was not found", path, examplePath)
			}
		} else {
			return EnsureLocalConfigResult{}, fmt.Errorf("check config template failed: %w", err)
		}
	}

	data, err := os.ReadFile(examplePath)
	if err != nil {
		return EnsureLocalConfigResult{}, fmt.Errorf("read config template failed: %w", err)
	}

	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return EnsureLocalConfigResult{}, fmt.Errorf("create config directory failed: %w", err)
		}
	}
	if err := writeConfigFile(path, data); err != nil {
		return EnsureLocalConfigResult{}, fmt.Errorf("createconfiguration filefailed: %w", err)
	}

	return EnsureLocalConfigResult{
		Created:     true,
		ExamplePath: examplePath,
	}, nil
}

func PrintBootstrapAdminPassword(password string) {
	termout.PrintBootstrapAdminCredentials(password)
}

// generateRandomToken generates a random string for MCP authentication (64-character hex)
func generateRandomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// writeConfigFile atomically replaces a secret-bearing configuration file with
// owner-only permissions. An existing symlink is resolved first so the link is
// preserved and its target updated.
func writeConfigFile(path string, data []byte) error {
	target := path
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		target = resolved
	}
	return atomicfile.WriteFile(target, data, 0o600)
}

// persistMCPAuth writes the MCP auth_header / auth_header_value back to the configuration file
func persistMCPAuth(path string, mcp *MCPConfig) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	lines := strings.Split(string(data), "\n")
	inMcpBlock := false
	mcpIndent := -1

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !inMcpBlock {
			if strings.HasPrefix(trimmed, "mcp:") {
				inMcpBlock = true
				mcpIndent = len(line) - len(strings.TrimLeft(line, " "))
			}
			continue
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		leadingSpaces := len(line) - len(strings.TrimLeft(line, " "))
		if leadingSpaces <= mcpIndent {
			inMcpBlock = false
			mcpIndent = -1
			if strings.HasPrefix(trimmed, "mcp:") {
				inMcpBlock = true
				mcpIndent = leadingSpaces
			}
			continue
		}

		prefix := line[:leadingSpaces]
		rest := strings.TrimSpace(line[leadingSpaces:])
		comment := ""
		if idx := strings.Index(line, "#"); idx >= 0 {
			comment = strings.TrimRight(line[idx:], " ")
		}
		withComment := ""
		if comment != "" {
			if !strings.HasPrefix(comment, " ") {
				withComment = " "
			}
			withComment += comment
		}

		if strings.HasPrefix(rest, "auth_header_value:") {
			lines[i] = fmt.Sprintf("%sauth_header_value: %q%s", prefix, mcp.AuthHeaderValue, withComment)
		} else if strings.HasPrefix(rest, "auth_header:") {
			lines[i] = fmt.Sprintf("%sauth_header: %q%s", prefix, mcp.AuthHeader, withComment)
		}
	}

	return writeConfigFile(path, []byte(strings.Join(lines, "\n")))
}

// EnsureJWTSecret ensures auth.jwt_secret is populated with a strong secret and persisted with 0600 permissions.
func EnsureJWTSecret(path string, cfg *Config) error {
	if strings.TrimSpace(cfg.Auth.JWTSecret) != "" {
		return nil
	}
	if envSecret := strings.TrimSpace(os.Getenv("JWT_SECRET")); envSecret != "" {
		cfg.Auth.JWTSecret = envSecret
		return nil
	}
	token, err := generateRandomToken()
	if err != nil {
		return fmt.Errorf("generate JWT secret failed: %w", err)
	}
	cfg.Auth.JWTSecret = token
	return persistJWTSecret(path, token)
}

func persistJWTSecret(path string, secret string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	lines := strings.Split(string(data), "\n")
	inAuthBlock := false
	authIndent := -1
	foundKey := false

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !inAuthBlock {
			if strings.HasPrefix(trimmed, "auth:") {
				inAuthBlock = true
				authIndent = len(line) - len(strings.TrimLeft(line, " "))
			}
			continue
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		leadingSpaces := len(line) - len(strings.TrimLeft(line, " "))
		if leadingSpaces <= authIndent {
			inAuthBlock = false
			continue
		}
		rest := strings.TrimSpace(line[leadingSpaces:])
		if strings.HasPrefix(rest, "jwt_secret:") {
			prefix := line[:leadingSpaces]
			lines[i] = fmt.Sprintf("%sjwt_secret: %q", prefix, secret)
			foundKey = true
			break
		}
	}
	if !foundKey {
		for i, line := range lines {
			if strings.TrimSpace(line) == "auth:" {
				lines = append(lines[:i+1], append([]string{"  jwt_secret: " + fmt.Sprintf("%q", secret)}, lines[i+1:]...)...)
				foundKey = true
				break
			}
		}
	}
	return writeConfigFile(path, []byte(strings.Join(lines, "\n")))
}

// EnsureMCPAuth only provisions the privileged static service credential when
// global service access was explicitly enabled.
func EnsureMCPAuth(path string, cfg *Config) error {
	if !cfg.MCP.Enabled || !cfg.MCP.AllowGlobalAccess || strings.TrimSpace(cfg.MCP.AuthHeaderValue) != "" {
		return nil
	}
	token, err := generateRandomToken()
	if err != nil {
		return fmt.Errorf("generate MCP auth key failed: %w", err)
	}
	cfg.MCP.AuthHeaderValue = token
	if strings.TrimSpace(cfg.MCP.AuthHeader) == "" {
		cfg.MCP.AuthHeader = "X-MCP-Token"
	}
	return persistMCPAuth(path, &cfg.MCP)
}

// PrintMCPConfigJSON prints the MCP config JSON to the terminal, ready to copy into Cursor / Claude Code mcp config
func PrintMCPConfigJSON(mcp MCPConfig) {
	if !mcp.Enabled {
		return
	}
	hostForURL := strings.TrimSpace(mcp.Host)
	if hostForURL == "" || hostForURL == "0.0.0.0" {
		hostForURL = "localhost"
	}
	url := fmt.Sprintf("http://%s:%d/mcp", hostForURL, mcp.Port)
	headers := map[string]string{"Authorization": "Bearer <USER_SESSION_TOKEN>"}
	if mcp.AllowGlobalAccess && mcp.AuthHeader != "" {
		delete(headers, "Authorization")
		headers[mcp.AuthHeader] = mcp.AuthHeaderValue
	}
	serverEntry := map[string]interface{}{
		"url": url,
	}
	if len(headers) > 0 {
		serverEntry["headers"] = headers
	}
	// Claude Code requires type: "http"
	serverEntry["type"] = "http"
	out := map[string]interface{}{
		"mcpServers": map[string]interface{}{
			"kestrel": serverEntry,
		},
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println("[Kestrel] MCP config (copy into Cursor / Claude Code):")
	fmt.Println("  Cursor: place in mcpServers of ~/.cursor/mcp.json, or project .cursor/mcp.json")
	fmt.Println("  Claude Code: place in mcpServers of .mcp.json or ~/.claude.json")
	fmt.Println("----------------------------------------------------------------")
	fmt.Println(string(b))
	fmt.Println("----------------------------------------------------------------")
}

// ResolveToolsDir resolves tools_dir to an absolute path (relative paths are relative to the directory containing configPath).
func ResolveToolsDir(toolsDir, configPath string) string {
	toolsDir = strings.TrimSpace(toolsDir)
	if toolsDir == "" {
		return ""
	}
	if filepath.IsAbs(toolsDir) {
		return toolsDir
	}
	return filepath.Join(filepath.Dir(configPath), toolsDir)
}

// MergeToolsFromDir loads tools from a directory and merges them with the inline list: directory tools take priority, inline config tools supplement.
func MergeToolsFromDir(toolsDir string, inlineTools []ToolConfig) ([]ToolConfig, error) {
	dirTools, err := LoadToolsFromDir(toolsDir)
	if err != nil {
		return nil, err
	}
	existing := make(map[string]bool, len(dirTools))
	for _, tool := range dirTools {
		existing[tool.Name] = true
	}
	merged := append([]ToolConfig(nil), dirTools...)
	for _, tool := range inlineTools {
		if !existing[tool.Name] {
			merged = append(merged, tool)
		}
	}
	return merged, nil
}

// loadInlineSecurityToolsFromYAML reads security.tools from config.yaml (excluding tools_dir scan results).
func loadInlineSecurityToolsFromYAML(configPath string) ([]ToolConfig, error) {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read configuration file: %w", err)
	}
	var partial struct {
		Security struct {
			Tools []ToolConfig `yaml:"tools"`
		} `yaml:"security"`
	}
	if err := yaml.Unmarshal(data, &partial); err != nil {
		return nil, fmt.Errorf("failed to parse configuration file: %w", err)
	}
	if partial.Security.Tools == nil {
		return []ToolConfig{}, nil
	}
	return partial.Security.Tools, nil
}

// ReloadSecurityToolsFromDir reloads tools from tools_dir and updates cfg.Security.Tools (used for ApplyConfig hot-reload).
func ReloadSecurityToolsFromDir(cfg *Config, configPath string) error {
	if cfg == nil || strings.TrimSpace(cfg.Security.ToolsDir) == "" {
		return nil
	}
	inlineTools, err := loadInlineSecurityToolsFromYAML(configPath)
	if err != nil {
		return err
	}
	toolsDir := ResolveToolsDir(cfg.Security.ToolsDir, configPath)
	merged, err := MergeToolsFromDir(toolsDir, inlineTools)
	if err != nil {
		return fmt.Errorf("load tool config from tools directory failed: %w", err)
	}
	cfg.Security.Tools = merged
	return nil
}

// LoadToolsFromDir loads all tool configuration files from a directory
func LoadToolsFromDir(dir string) ([]ToolConfig, error) {
	var tools []ToolConfig

	// check if directory exists
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		return tools, nil // return empty list if directory does not exist, no error
	}

	// read all .yaml and .yml files in the directory
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read tools directory failed: %w", err)
	}

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		name := entry.Name()
		if !strings.HasSuffix(name, ".yaml") && !strings.HasSuffix(name, ".yml") {
			continue
		}

		filePath := filepath.Join(dir, name)
		tool, err := LoadToolFromFile(filePath)
		if err != nil {
			// log error but continue loading other files
			fmt.Printf("warning: load tool configuration file %s failed: %v\n", filePath, err)
			continue
		}

		tools = append(tools, *tool)
	}

	return tools, nil
}

// LoadToolFromFile loads a tool config from a single file
func LoadToolFromFile(path string) (*ToolConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read file failed: %w", err)
	}

	var tool ToolConfig
	if err := yaml.Unmarshal(data, &tool); err != nil {
		return nil, fmt.Errorf("parse tool config failed: %w", err)
	}

	// validate required fields
	if tool.Name == "" {
		return nil, fmt.Errorf("tool name cannot be empty")
	}
	if tool.Command == "" {
		return nil, fmt.Errorf("tool command cannot be empty")
	}

	return &tool, nil
}

// LoadRolesFromDir loads all role configuration files from a directory
func LoadRolesFromDir(dir string) (map[string]RoleConfig, error) {
	roles := make(map[string]RoleConfig)

	// check if directory exists
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		return roles, nil // return empty map if directory does not exist, no error
	}

	// read all .yaml and .yml files in the directory
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read roles directory failed: %w", err)
	}

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		name := entry.Name()
		if !strings.HasSuffix(name, ".yaml") && !strings.HasSuffix(name, ".yml") {
			continue
		}

		filePath := filepath.Join(dir, name)
		role, err := LoadRoleFromFile(filePath)
		if err != nil {
			// log error but continue loading other files
			fmt.Printf("warning: load role configuration file %s failed: %v\n", filePath, err)
			continue
		}

		// use role name as key
		roleName := role.Name
		if roleName == "" {
			// if role name is empty, use the filename (without extension) as the name
			roleName = strings.TrimSuffix(strings.TrimSuffix(name, ".yaml"), ".yml")
			role.Name = roleName
		}

		roles[roleName] = *role
	}

	return roles, nil
}

// LoadRoleFromFile loads a role config from a single file
func LoadRoleFromFile(path string) (*RoleConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read file failed: %w", err)
	}

	var role RoleConfig
	if err := yaml.Unmarshal(data, &role); err != nil {
		return nil, fmt.Errorf("parse role config failed: %w", err)
	}

	// Handle icon field: if it contains Unicode escape format (\U0001F3C6), convert to actual Unicode character
	// Go's yaml library may not automatically parse \U escape sequences, so manual conversion is needed
	if role.Icon != "" {
		icon := role.Icon
		// strip any surrounding quotes
		icon = strings.Trim(icon, `"`)

		// check for Unicode escape format \U0001F3C6 (8-digit hex) or \uXXXX (4-digit hex)
		if len(icon) >= 3 && icon[0] == '\\' {
			if icon[1] == 'U' && len(icon) >= 10 {
				// \U0001F3C6 format (8-digit hex)
				if codePoint, err := strconv.ParseInt(icon[2:10], 16, 32); err == nil {
					role.Icon = string(rune(codePoint))
				}
			} else if icon[1] == 'u' && len(icon) >= 6 {
				// \uXXXX format (4-digit hex)
				if codePoint, err := strconv.ParseInt(icon[2:6], 16, 32); err == nil {
					role.Icon = string(rune(codePoint))
				}
			}
		}
	}

	// validate required fields
	if role.Name == "" {
		// if name is empty, try to derive from filename
		baseName := filepath.Base(path)
		role.Name = strings.TrimSuffix(strings.TrimSuffix(baseName, ".yaml"), ".yml")
	}

	return &role, nil
}

func Default() *Config {
	strictRobotIdentity := true
	return &Config{
		Server: ServerConfig{
			Host: "0.0.0.0",
			Port: 8080,
		},
		Log: LogConfig{
			Level:  "info",
			Output: "stdout",
		},
		MCP: MCPConfig{
			Enabled: false,
			Host:    "127.0.0.1",
			Port:    8081,
		},
		AI: AIConfig{
			DefaultChannel: "default",
			Channels: map[string]AIChannelConfig{
				"default": {
					Name:                "Default",
					Provider:            "openai_compatible",
					BaseURL:             "https://api.openai.com/v1",
					Model:               "gpt-4",
					MaxTotalTokens:      120000,
					MaxCompletionTokens: DefaultMaxCompletionTokens,
				},
			},
		},
		OpenAI: OpenAIConfig{},
		Agent: AgentConfig{
			MaxIterations:                      30,  // default maximum iterations
			ToolTimeoutMinutes:                 10,  // single tool execution default max 10 minutes to avoid abnormal long occupation
			ToolWaitTimeoutSeconds:             60,  // external MCP tool waits at most 60 seconds per round; after timeout returns execution_id for continued waiting
			ExternalMCPMaxConcurrentPerServer:  2,   // default max 2 concurrent tool executions per external MCP server
			ExternalMCPMaxConcurrentTotal:      16,  // global default max 16 concurrent external MCP tool executions
			ExternalMCPCircuitFailureThreshold: 3,   // temporarily open circuit after 3 consecutive failures for a single server
			ExternalMCPCircuitCooldownSeconds:  60,  // default circuit breaker cooldown 60 seconds
			ShellNoOutputTimeoutSeconds:        300, // execute/exec idle termination after no new output (seconds); -1 to disable
			ShellTimeoutSeconds:                600, // absolute wall-clock cap per exec/shell/tool execution (seconds); 0=600, -1 to disable
		},
		Security: SecurityConfig{
			Tools:    []ToolConfig{}, // tool config should be loaded from config.yaml or the tools/ directory
			ToolsDir: "tools",        // default tools directory
		},
		Database: DatabaseConfig{
			Path:            "data/conversations.db",
			KnowledgeDBPath: "data/knowledge.db", // default knowledge base database path
		},
		Auth: AuthConfig{
			SessionDurationHours: 12,
		},
		Audit: func() AuditConfig {
			on := true
			return AuditConfig{
				RetentionDays:  90,
				MaxDetailBytes: 8192,
				Enabled:        &on,
			}
		}(),
		Monitor: func() MonitorConfig {
			days := 90
			return MonitorConfig{RetentionDays: &days}
		}(),
		Robots: RobotsConfig{
			Session: RobotSessionConfig{
				StrictUserIdentity: &strictRobotIdentity,
			},
		},
		Knowledge: KnowledgeConfig{
			Enabled:  true,
			BasePath: "knowledge_base",
			Embedding: EmbeddingConfig{
				Provider: "openai",
				Model:    "text-embedding-3-small",
				BaseURL:  "https://api.openai.com/v1",
			},
			Retrieval: RetrievalConfig{
				TopK:                5,
				SimilarityThreshold: 0.65,
				MultiQuery:          MultiQueryConfig{MaxQueries: 4},
				Rerank:              RerankConfig{},
				PostRetrieve: PostRetrieveConfig{
					PrefetchTopK: 20,
				},
			},
			Indexing: IndexingConfig{
				ChunkStrategy:         "markdown_then_recursive",
				RequestTimeoutSeconds: 120,
				ChunkSize:             768, // increased to 768 for better context retention
				ChunkOverlap:          50,
				MaxChunksPerItem:      20, // limit to 20 chunks per knowledge item to avoid consuming too many quota
				BatchSize:             64,
				PreferSourceFile:      false,
				MaxRPM:                100, // default 100 RPM to avoid 429 errors
				RateLimitDelayMs:      600, // 600ms interval, corresponding to 100 RPM
				MaxRetries:            3,
				RetryDelayMs:          1000,
				SubIndexes:            nil,
			},
		},
		Scan: ScanConfig{Mode: "standard"}, // depth tier fallback; see internal/scanmode
	}
}

// C2Config is the built-in C2 attack-lab module toggle (disabled by default; listeners are not initialized and C2 MCP tools are not registered unless explicitly enabled).
type C2Config struct {
	// Enabled being nil means not configured, treated as false (opt-in for lab/research).
	Enabled *bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
}

// EnabledEffective returns whether C2 is enabled; defaults to false when not explicitly configured.
func (c C2Config) EnabledEffective() bool {
	if c.Enabled == nil {
		return false
	}
	return *c.Enabled
}

// C2Public returns the C2 status for the frontend (scalars only).
type C2Public struct {
	Enabled bool `json:"enabled"`
}

// Public converts the internal config to an API response.
func (c C2Config) Public() C2Public {
	return C2Public{Enabled: c.EnabledEffective()}
}

// C2APIUpdate is the settings page/API payload for updating the C2 toggle.
type C2APIUpdate struct {
	Enabled bool `json:"enabled"`
}

// KnowledgeConfig knowledge base configuration
type KnowledgeConfig struct {
	Enabled   bool            `yaml:"enabled" json:"enabled"`     // enabledKnowledge retrieval
	BasePath  string          `yaml:"base_path" json:"base_path"` // knowledge base path
	Embedding EmbeddingConfig `yaml:"embedding" json:"embedding"`
	Retrieval RetrievalConfig `yaml:"retrieval" json:"retrieval"`
	Indexing  IndexingConfig  `yaml:"indexing,omitempty" json:"indexing,omitempty"` // index build config
}

// IndexingConfig is the index build config (controls behavior during knowledge base index construction)
type IndexingConfig struct {
	// ChunkStrategy: "markdown_then_recursive" (default, Eino Markdown heading split then recursive) or "recursive" (recursive split only)
	ChunkStrategy string `yaml:"chunk_strategy,omitempty" json:"chunk_strategy,omitempty"`
	// RequestTimeoutSeconds is the embedding HTTP client timeout (seconds); 0 means use default 120
	RequestTimeoutSeconds int `yaml:"request_timeout_seconds,omitempty" json:"request_timeout_seconds,omitempty"`
	// chunking config
	ChunkSize        int `yaml:"chunk_size,omitempty" json:"chunk_size,omitempty"`                   // maximum tokens per chunk (estimated), default 512
	ChunkOverlap     int `yaml:"chunk_overlap,omitempty" json:"chunk_overlap,omitempty"`             // overlapping tokens between chunks, default 50
	MaxChunksPerItem int `yaml:"max_chunks_per_item,omitempty" json:"max_chunks_per_item,omitempty"` // max chunks per knowledge item, 0 means unlimited

	// PreferSourceFile: when true, prefer using Eino FileLoader to read the original from file_path before indexing (disk takes precedence when content differs from the store)
	PreferSourceFile bool `yaml:"prefer_source_file,omitempty" json:"prefer_source_file,omitempty"`

	// rate limit config (to avoid API rate limiting)
	RateLimitDelayMs int `yaml:"rate_limit_delay_ms,omitempty" json:"rate_limit_delay_ms,omitempty"` // request interval (ms); 0 means no fixed delay
	MaxRPM           int `yaml:"max_rpm,omitempty" json:"max_rpm,omitempty"`                         // max requests per minute; 0 means unlimited

	// retry config (for handling transient errors)
	MaxRetries   int `yaml:"max_retries,omitempty" json:"max_retries,omitempty"`       // max retries, default 3
	RetryDelayMs int `yaml:"retry_delay_ms,omitempty" json:"retry_delay_ms,omitempty"` // retry interval (ms), default 1000

	// BatchSize: embedding batch size (SQLite index writes); 0 means default 64
	BatchSize int `yaml:"batch_size,omitempty" json:"batch_size,omitempty"`
	// SubIndexes passed to Eino indexer.WithSubIndexes (logical partition tags, propagated with Document metadata)
	SubIndexes []string `yaml:"sub_indexes,omitempty" json:"sub_indexes,omitempty"`
}

// EmbeddingConfig embedding configuration
type EmbeddingConfig struct {
	Provider string `yaml:"provider" json:"provider"` // embedding model provider
	Model    string `yaml:"model" json:"model"`       // modelname
	BaseURL  string `yaml:"base_url" json:"base_url"` // API Base URL
	APIKey   string `yaml:"api_key" json:"api_key"`   // API Key (inherited from OpenAI config)
}

// PostRetrieveConfig is post-retrieval processing: fixed normalised deduplication of body content (best practice) and context budget truncation; PrefetchTopK fetches more candidates and then converges to top_k.
type PostRetrieveConfig struct {
	// PrefetchTopK: max candidates retained per MultiQuery variant during vector retrieval; 0 uses the built-in default max(top_k*4, 20).
	PrefetchTopK int `yaml:"prefetch_top_k,omitempty" json:"prefetch_top_k,omitempty"`
	// MaxContextChars: max total Unicode characters of returned document content (whole chunks; no mid-chunk truncation); 0 means unlimited.
	MaxContextChars int `yaml:"max_context_chars,omitempty" json:"max_context_chars,omitempty"`
	// MaxContextTokens: max total tokens of returned document content (tiktoken, mapped by embedding model name; falls back to cl100k_base on failure); 0 means unlimited.
	MaxContextTokens int `yaml:"max_context_tokens,omitempty" json:"max_context_tokens,omitempty"`
}

// MultiQueryConfig is the Eino MultiQuery query rewriting config (always enabled; no off switch).
type MultiQueryConfig struct {
	// MaxQueries: max retrieval variants generated by LLM (including the original query's semantic coverage); 0 means default 4.
	MaxQueries int `yaml:"max_queries,omitempty" json:"max_queries,omitempty"`
}

func (c MultiQueryConfig) MaxQueriesEffective() int {
	if c.MaxQueries <= 0 {
		return 4
	}
	if c.MaxQueries > 8 {
		return 8
	}
	return c.MaxQueries
}

// RerankConfig is the retrieval re-ranking config (always enabled); supports dashscope and Cohere-compatible HTTP APIs.
type RerankConfig struct {
	// Provider: dashscope | cohere; empty means auto-detect from base_url.
	Provider string `yaml:"provider,omitempty" json:"provider,omitempty"`
	Model    string `yaml:"model,omitempty" json:"model,omitempty"`
	BaseURL  string `yaml:"base_url,omitempty" json:"base_url,omitempty"`
	APIKey   string `yaml:"api_key,omitempty" json:"api_key,omitempty"`
}

func (c RerankConfig) ProviderEffective(baseURL string) string {
	p := strings.TrimSpace(strings.ToLower(c.Provider))
	if p != "" {
		return p
	}
	u := strings.ToLower(baseURL)
	if strings.Contains(u, "dashscope") {
		return "dashscope"
	}
	return "cohere"
}

func (c RerankConfig) ModelEffective(provider string) string {
	if m := strings.TrimSpace(c.Model); m != "" {
		return m
	}
	if provider == "dashscope" {
		return "gte-rerank"
	}
	return "rerank-multilingual-v3.0"
}

// RetrievalConfig retrieval configuration
type RetrievalConfig struct {
	TopK                int     `yaml:"top_k" json:"top_k"`                               // retrieval top-K
	SimilarityThreshold float64 `yaml:"similarity_threshold" json:"similarity_threshold"` // cosine similarity threshold
	// SubIndexFilter: when non-empty, only keeps rows where sub_indexes contains this tag (one of comma-separated values); old rows with empty sub_indexes are still returned.
	SubIndexFilter string           `yaml:"sub_index_filter,omitempty" json:"sub_index_filter,omitempty"`
	MultiQuery     MultiQueryConfig `yaml:"multi_query" json:"multi_query"`
	Rerank         RerankConfig     `yaml:"rerank" json:"rerank"`
	// PostRetrieve: post-retrieval processing (dedup, budget truncation); re-ranking is performed after MultiQuery fusion.
	PostRetrieve PostRetrieveConfig `yaml:"post_retrieve,omitempty" json:"post_retrieve,omitempty"`
}

// RolesConfig is the roles configuration (deprecated; use map[string]RoleConfig instead).
// Retained for backward compatibility; prefer using map[string]RoleConfig directly.
type RolesConfig struct {
	Roles map[string]RoleConfig `yaml:"roles,omitempty" json:"roles,omitempty"`
}

// RoleConfig is the configuration for a single role.
type RoleConfig struct {
	Name            string   `yaml:"name" json:"name"`                                             // role name
	Description     string   `yaml:"description" json:"description"`                               // role description
	UserPrompt      string   `yaml:"user_prompt" json:"user_prompt"`                               // user prompt (prepended to user message)
	Icon            string   `yaml:"icon,omitempty" json:"icon,omitempty"`                         // role icon (optional)
	Tools           []string `yaml:"tools,omitempty" json:"tools,omitempty"`                       // associated tool list (toolKey format, e.g. "toolName" or "mcpName::toolName")
	MCPs            []string `yaml:"mcps,omitempty" json:"mcps,omitempty"`                         // backward compat: associated MCP server list (deprecated; use tools instead)
	WorkflowID      string   `yaml:"workflow_id,omitempty" json:"workflow_id,omitempty"`           // optional: bound workflow ID
	WorkflowVersion string   `yaml:"workflow_version,omitempty" json:"workflow_version,omitempty"` // latest or a specific version; empty is equivalent to latest
	WorkflowPolicy  string   `yaml:"workflow_policy,omitempty" json:"workflow_policy,omitempty"`   // auto | off; empty with non-empty workflow_id defaults to auto
	Enabled         bool     `yaml:"enabled" json:"enabled"`                                       // enabled
}

// DedupeConfig tunes record-time near-duplicate merging. The zero value keeps
// the shipped behaviour: every recorded finding stays its own row.
// VerificationConfig controls optional automatic impact verification at
// record time.
type VerificationConfig struct {
	// AutoVerifyOnRecord runs the bounded non-LLM verification oracle against
	// a newly recorded finding and saves the verdict. Default false.
	AutoVerifyOnRecord bool `yaml:"auto_verify_on_record,omitempty" json:"auto_verify_on_record,omitempty"`
	// TimeoutSeconds bounds the whole automatic verification attempt. 0 uses
	// the default (8s); values above 30 are clamped to 30.
	TimeoutSeconds int `yaml:"timeout_seconds,omitempty" json:"timeout_seconds,omitempty"`
	// AllowPrivate permits loopback/RFC1918 verification targets for local
	// labs. Cloud metadata and link-local targets remain blocked regardless.
	AllowPrivate bool `yaml:"allow_private,omitempty" json:"allow_private,omitempty"`
}

// EffectiveTimeoutSeconds returns the bounded timeout for automatic
// verification (default 8s, hard cap 30s).
func (c VerificationConfig) EffectiveTimeoutSeconds() int {
	if c.TimeoutSeconds <= 0 {
		return 8
	}
	if c.TimeoutSeconds > 30 {
		return 30
	}
	return c.TimeoutSeconds
}

type DedupeConfig struct {
	// MergeOnRecord folds a newly recorded finding into an existing one when
	// both name the same target and quote overlapping distinctive evidence.
	MergeOnRecord bool `yaml:"merge_on_record" json:"merge_on_record"`
	// EvidenceContainment is the fraction of the smaller finding's distinctive
	// evidence lines that must appear in the larger one (default 0.60).
	EvidenceContainment float64 `yaml:"evidence_containment,omitempty" json:"evidence_containment,omitempty"`
	// EvidenceJaccard is the alternative symmetric overlap threshold (default
	// 0.40).
	EvidenceJaccard float64 `yaml:"evidence_jaccard,omitempty" json:"evidence_jaccard,omitempty"`
}
