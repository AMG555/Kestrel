// Package techfingerprint performs deterministic, local-only passive
// technology fingerprinting over a supplied HTTP response capture.
//
// It never sends a request. Rules inspect response headers, Set-Cookie names
// (never values), an optional URL path and a bounded response-body prefix.
// Detections are passive hints: a server or application can emit arbitrary or
// misleading headers, so a detection is not proof that a component or version
// is running and never implies a vulnerability.
package techfingerprint

import (
	"bytes"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// MaxBodyBytes is the maximum response-body prefix inspected by Analyze.
	// Larger inputs are scanned only up to this many bytes and reported as
	// truncated.
	MaxBodyBytes = 512 * 1024

	maxHeaderValueBytes     = 4096
	maxEvidenceValueBytes   = 160
	maxHeaderValues         = 512
	maxEvidencePerDetection = 4
	maxDetections           = 64
	maxVersionBytes         = 32
)

// Closed category vocabulary for detections.
const (
	CategoryServer    = "server"
	CategoryFramework = "framework"
	CategoryLanguage  = "language"
	CategoryCMS       = "cms"
	CategoryCDN       = "cdn"
	CategoryPlatform  = "platform"
	CategoryFrontend  = "frontend"
	CategoryLibrary   = "library"
	CategoryAnalytics = "analytics"
)

// Closed confidence vocabulary for detections.
const (
	ConfidenceHigh   = "high"
	ConfidenceMedium = "medium"
	ConfidenceLow    = "low"
)

// Evidence is one observed marker supporting a detection. Values are bounded
// and sanitized. Set-Cookie evidence records only the cookie name, never its
// value.
type Evidence struct {
	Source string `json:"source"`
	Key    string `json:"key,omitempty"`
	Value  string `json:"value,omitempty"`
}

// Detection is one passively observed technology hint.
type Detection struct {
	Name       string     `json:"name"`
	Category   string     `json:"category"`
	Version    string     `json:"version,omitempty"`
	Confidence string     `json:"confidence"`
	Evidence   []Evidence `json:"evidence"`
}

// Input is a caller-supplied or crawler-observed HTTP response capture.
type Input struct {
	URL     string
	Headers map[string][]string
	Body    []byte
}

// Result is the deterministic output of one Analyze call.
type Result struct {
	Detections       []Detection `json:"detections"`
	BodyScannedBytes int         `json:"body_scanned_bytes"`
	BodyTruncated    bool        `json:"body_truncated,omitempty"`
	Truncated        bool        `json:"truncated,omitempty"`
}

type headerRule struct {
	header     string
	contains   string
	name       string
	category   string
	confidence string
	versionRE  *regexp.Regexp
}

type cookieRule struct {
	cookie     string
	prefix     bool
	name       string
	category   string
	confidence string
}

type markerRule struct {
	marker     string
	name       string
	category   string
	confidence string
	versionRE  *regexp.Regexp
}

var (
	versionToken = `([0-9][0-9A-Za-z._-]{0,31})`
	numericToken = `([0-9]+(?:\.[0-9]+){1,3})`

	reNginx       = regexp.MustCompile(`(?i)\bnginx/` + versionToken)
	reOpenResty   = regexp.MustCompile(`(?i)\bopenresty/` + versionToken)
	reApache      = regexp.MustCompile(`(?i)\bapache/` + versionToken)
	reIIS         = regexp.MustCompile(`(?i)\bmicrosoft-iis/` + versionToken)
	reCaddy       = regexp.MustCompile(`(?i)\bcaddy(?:/` + versionToken + `)?`)
	reLiteSpeed   = regexp.MustCompile(`(?i)\blitespeed(?:/` + versionToken + `)?`)
	reGunicorn    = regexp.MustCompile(`(?i)\bgunicorn/` + versionToken)
	reUvicorn     = regexp.MustCompile(`(?i)\buvicorn(?:/` + versionToken + `)?`)
	reWerkzeug    = regexp.MustCompile(`(?i)\bwerkzeug/` + versionToken)
	reKestrel     = regexp.MustCompile(`(?i)\bkestrel(?:/` + versionToken + `)?`)
	reTomcat      = regexp.MustCompile(`(?i)\b(?:apache-)?tomcat/` + versionToken)
	reJetty       = regexp.MustCompile(`(?i)\bjetty[/ (]?` + versionToken)
	reWildFly     = regexp.MustCompile(`(?i)\b(?:wildfly|jboss)[/ -]?` + versionToken)
	reUndertow    = regexp.MustCompile(`(?i)\bundertow(?:/` + versionToken + `)?`)
	reCloudflare  = regexp.MustCompile(`(?i)\bcloudflare\b`)
	reEnvoy       = regexp.MustCompile(`(?i)\benvoy(?:/` + versionToken + `)?`)
	reHAProxy     = regexp.MustCompile(`(?i)\bhaproxy(?:/` + versionToken + `)?`)
	reVarnish     = regexp.MustCompile(`(?i)\bvarnish(?:/` + versionToken + `)?`)
	rePuma        = regexp.MustCompile(`(?i)\bpuma(?:/` + versionToken + `)?`)
	rePassenger   = regexp.MustCompile(`(?i)\bpassenger(?:/` + versionToken + `)?`)
	reAmazonS3    = regexp.MustCompile(`(?i)\bamazons3\b`)
	rePython      = regexp.MustCompile(`(?i)\bpython/` + versionToken)
	rePHPHeader   = regexp.MustCompile(`(?i)\bphp/` + versionToken)
	reExpress     = regexp.MustCompile(`(?i)\bexpress\s*/?\s*` + versionToken)
	rePHP         = regexp.MustCompile(`(?i)\bphp\s*/?\s*` + versionToken)
	reAspNet      = regexp.MustCompile(`(?i)\basp\.net\s*/?\s*` + versionToken)
	reNext        = regexp.MustCompile(`(?i)\bnext\.js\s*/?\s*` + versionToken)
	reNuxtHeader  = regexp.MustCompile(`(?i)\bnuxt\s*/?\s*` + versionToken)
	reServlet     = regexp.MustCompile(`(?i)\bservlet\s*/?\s*` + versionToken)
	reDjangoHdr   = regexp.MustCompile(`(?i)\bdjango\s*/?\s*` + versionToken)
	reFlask       = regexp.MustCompile(`(?i)\bflask\s*/?\s*` + versionToken)
	reWordPress   = regexp.MustCompile(`(?i)\bwordpress\s+` + versionToken)
	reDrupal      = regexp.MustCompile(`(?i)\bdrupal\s+` + versionToken)
	reJoomla      = regexp.MustCompile(`(?i)\bjoomla!?\s*` + versionToken)
	reHugo        = regexp.MustCompile(`(?i)\bhugo\s+` + versionToken)
	reGhost       = regexp.MustCompile(`(?i)\bghost\s+` + versionToken)
	reAngular     = regexp.MustCompile(`(?i)ng-version=["']` + versionToken + `["']`)
	reJQuery      = regexp.MustCompile(`(?i)jquery[-.]?` + numericToken + `(?:\.min)?\.js`)
	reBootstrap   = regexp.MustCompile(`(?i)bootstrap(?:@|/|-)?` + numericToken)
	reGeneratorV2 = regexp.MustCompile(`(?i)content=["']wordpress\s+` + versionToken + `["']`)
)

var headerRules = []headerRule{
	// Server header.
	{header: "server", contains: "nginx", name: "nginx", category: CategoryServer, confidence: ConfidenceHigh, versionRE: reNginx},
	{header: "server", contains: "openresty", name: "OpenResty", category: CategoryServer, confidence: ConfidenceHigh, versionRE: reOpenResty},
	{header: "server", contains: "apache", name: "Apache HTTP Server", category: CategoryServer, confidence: ConfidenceHigh, versionRE: reApache},
	{header: "server", contains: "microsoft-iis", name: "Microsoft IIS", category: CategoryServer, confidence: ConfidenceHigh, versionRE: reIIS},
	{header: "server", contains: "caddy", name: "Caddy", category: CategoryServer, confidence: ConfidenceHigh, versionRE: reCaddy},
	{header: "server", contains: "litespeed", name: "LiteSpeed", category: CategoryServer, confidence: ConfidenceHigh, versionRE: reLiteSpeed},
	{header: "server", contains: "gunicorn", name: "Gunicorn", category: CategoryServer, confidence: ConfidenceHigh, versionRE: reGunicorn},
	{header: "server", contains: "uvicorn", name: "Uvicorn", category: CategoryServer, confidence: ConfidenceHigh, versionRE: reUvicorn},
	{header: "server", contains: "werkzeug", name: "Werkzeug", category: CategoryServer, confidence: ConfidenceHigh, versionRE: reWerkzeug},
	{header: "server", contains: "kestrel", name: "Kestrel", category: CategoryServer, confidence: ConfidenceHigh, versionRE: reKestrel},
	{header: "server", contains: "tomcat", name: "Apache Tomcat", category: CategoryServer, confidence: ConfidenceHigh, versionRE: reTomcat},
	{header: "server", contains: "jetty", name: "Eclipse Jetty", category: CategoryServer, confidence: ConfidenceHigh, versionRE: reJetty},
	{header: "server", contains: "wildfly", name: "WildFly", category: CategoryServer, confidence: ConfidenceHigh, versionRE: reWildFly},
	{header: "server", contains: "jboss", name: "WildFly", category: CategoryServer, confidence: ConfidenceHigh, versionRE: reWildFly},
	{header: "server", contains: "undertow", name: "Undertow", category: CategoryServer, confidence: ConfidenceHigh, versionRE: reUndertow},
	{header: "server", contains: "cloudflare", name: "Cloudflare", category: CategoryCDN, confidence: ConfidenceHigh, versionRE: reCloudflare},
	{header: "server", contains: "envoy", name: "Envoy", category: CategoryServer, confidence: ConfidenceHigh, versionRE: reEnvoy},
	{header: "server", contains: "haproxy", name: "HAProxy", category: CategoryServer, confidence: ConfidenceHigh, versionRE: reHAProxy},
	{header: "server", contains: "varnish", name: "Varnish", category: CategoryServer, confidence: ConfidenceHigh, versionRE: reVarnish},
	{header: "server", contains: "amazons3", name: "Amazon S3", category: CategoryPlatform, confidence: ConfidenceHigh, versionRE: reAmazonS3},
	{header: "server", contains: "puma", name: "Puma", category: CategoryServer, confidence: ConfidenceHigh, versionRE: rePuma},
	{header: "server", contains: "passenger", name: "Phusion Passenger", category: CategoryServer, confidence: ConfidenceHigh, versionRE: rePassenger},
	{header: "server", contains: "python/", name: "Python", category: CategoryLanguage, confidence: ConfidenceHigh, versionRE: rePython},
	{header: "server", contains: "php/", name: "PHP", category: CategoryLanguage, confidence: ConfidenceHigh, versionRE: rePHPHeader},
	{header: "server", contains: "google frontend", name: "Google Cloud", category: CategoryPlatform, confidence: ConfidenceHigh},
	{header: "server", contains: "vercel", name: "Vercel", category: CategoryPlatform, confidence: ConfidenceHigh},

	// X-Powered-By and other application headers.
	{header: "x-powered-by", contains: "express", name: "Express", category: CategoryFramework, confidence: ConfidenceHigh, versionRE: reExpress},
	{header: "x-powered-by", contains: "php", name: "PHP", category: CategoryLanguage, confidence: ConfidenceHigh, versionRE: rePHP},
	{header: "x-powered-by", contains: "asp.net", name: "ASP.NET", category: CategoryFramework, confidence: ConfidenceHigh, versionRE: reAspNet},
	{header: "x-powered-by", contains: "next.js", name: "Next.js", category: CategoryFramework, confidence: ConfidenceHigh, versionRE: reNext},
	{header: "x-powered-by", contains: "nuxt", name: "Nuxt", category: CategoryFramework, confidence: ConfidenceHigh, versionRE: reNuxtHeader},
	{header: "x-powered-by", contains: "servlet", name: "Java Servlet", category: CategoryFramework, confidence: ConfidenceHigh, versionRE: reServlet},
	{header: "x-powered-by", contains: "django", name: "Django", category: CategoryFramework, confidence: ConfidenceHigh, versionRE: reDjangoHdr},
	{header: "x-powered-by", contains: "flask", name: "Flask", category: CategoryFramework, confidence: ConfidenceHigh, versionRE: reFlask},
	{header: "x-aspnet-version", name: "ASP.NET", category: CategoryFramework, confidence: ConfidenceHigh, versionRE: regexp.MustCompile(`^` + versionToken)},
	{header: "x-aspnetmvc-version", name: "ASP.NET MVC", category: CategoryFramework, confidence: ConfidenceHigh, versionRE: regexp.MustCompile(`^` + versionToken)},

	// Generator and framework-specific headers.
	{header: "x-generator", contains: "wordpress", name: "WordPress", category: CategoryCMS, confidence: ConfidenceHigh, versionRE: reWordPress},
	{header: "x-generator", contains: "drupal", name: "Drupal", category: CategoryCMS, confidence: ConfidenceHigh, versionRE: reDrupal},
	{header: "x-generator", contains: "joomla", name: "Joomla", category: CategoryCMS, confidence: ConfidenceHigh, versionRE: reJoomla},
	{header: "x-generator", contains: "hugo", name: "Hugo", category: CategoryCMS, confidence: ConfidenceHigh, versionRE: reHugo},
	{header: "x-generator", contains: "ghost", name: "Ghost", category: CategoryCMS, confidence: ConfidenceHigh, versionRE: reGhost},
	{header: "x-drupal-cache", name: "Drupal", category: CategoryCMS, confidence: ConfidenceHigh},
	{header: "x-drupal-dynamic-cache", name: "Drupal", category: CategoryCMS, confidence: ConfidenceHigh},
	{header: "x-nextjs-cache", name: "Next.js", category: CategoryFramework, confidence: ConfidenceHigh},
	{header: "x-nextjs-prerender", name: "Next.js", category: CategoryFramework, confidence: ConfidenceHigh},
	{header: "x-nextjs-matched-path", name: "Next.js", category: CategoryFramework, confidence: ConfidenceHigh},
	{header: "x-nextjs-render-mode", name: "Next.js", category: CategoryFramework, confidence: ConfidenceHigh},
	{header: "x-nextjs-stale-time", name: "Next.js", category: CategoryFramework, confidence: ConfidenceHigh},
	{header: "x-vercel-id", name: "Vercel", category: CategoryPlatform, confidence: ConfidenceHigh},
	{header: "x-amz-cf-id", name: "Amazon CloudFront", category: CategoryCDN, confidence: ConfidenceHigh},
	{header: "x-fastly-request-id", name: "Fastly", category: CategoryCDN, confidence: ConfidenceHigh},
	{header: "x-akamai-transformed", name: "Akamai", category: CategoryCDN, confidence: ConfidenceHigh},
	{header: "x-akamai-request-id", name: "Akamai", category: CategoryCDN, confidence: ConfidenceHigh},
	{header: "cf-ray", name: "Cloudflare", category: CategoryCDN, confidence: ConfidenceHigh},
	{header: "cf-cache-status", name: "Cloudflare", category: CategoryCDN, confidence: ConfidenceHigh},
	{header: "x-shopify-stage", name: "Shopify", category: CategoryPlatform, confidence: ConfidenceHigh},
	{header: "x-shopify-shopid", name: "Shopify", category: CategoryPlatform, confidence: ConfidenceHigh},
	{header: "x-magento-cache-debug", name: "Magento", category: CategoryCMS, confidence: ConfidenceHigh},
	{header: "x-magento-vary", name: "Magento", category: CategoryCMS, confidence: ConfidenceHigh},
	{header: "x-cache", contains: "cloudfront", name: "Amazon CloudFront", category: CategoryCDN, confidence: ConfidenceHigh},
	{header: "via", contains: "cloudfront", name: "Amazon CloudFront", category: CategoryCDN, confidence: ConfidenceHigh},
	{header: "via", contains: "varnish", name: "Varnish", category: CategoryServer, confidence: ConfidenceHigh},
	{header: "link", contains: "api.w.org", name: "WordPress", category: CategoryCMS, confidence: ConfidenceHigh},
	{header: "link", contains: "/wp-json/", name: "WordPress", category: CategoryCMS, confidence: ConfidenceMedium},
}

var cookieRules = []cookieRule{
	{cookie: "phpsessid", name: "PHP", category: CategoryLanguage, confidence: ConfidenceMedium},
	{cookie: "asp.net_sessionid", name: "ASP.NET", category: CategoryFramework, confidence: ConfidenceMedium},
	{cookie: ".aspnetcore.", prefix: true, name: "ASP.NET Core", category: CategoryFramework, confidence: ConfidenceMedium},
	{cookie: "jsessionid", name: "Java", category: CategoryLanguage, confidence: ConfidenceMedium},
	{cookie: "connect.sid", name: "Express", category: CategoryFramework, confidence: ConfidenceMedium},
	{cookie: "laravel_session", name: "Laravel", category: CategoryFramework, confidence: ConfidenceMedium},
	{cookie: "csrftoken", name: "Django", category: CategoryFramework, confidence: ConfidenceLow},
	{cookie: "ci_session", name: "CodeIgniter", category: CategoryFramework, confidence: ConfidenceMedium},
	{cookie: "wp-settings-", prefix: true, name: "WordPress", category: CategoryCMS, confidence: ConfidenceMedium},
	{cookie: "wordpress_", prefix: true, name: "WordPress", category: CategoryCMS, confidence: ConfidenceMedium},
	{cookie: "_shopify_s", name: "Shopify", category: CategoryPlatform, confidence: ConfidenceMedium},
	{cookie: "_shopify_y", name: "Shopify", category: CategoryPlatform, confidence: ConfidenceMedium},
}

var bodyRules = []markerRule{
	{marker: "content=\"wordpress ", name: "WordPress", category: CategoryCMS, confidence: ConfidenceHigh, versionRE: reGeneratorV2},
	{marker: "/wp-content/", name: "WordPress", category: CategoryCMS, confidence: ConfidenceMedium},
	{marker: "/wp-includes/", name: "WordPress", category: CategoryCMS, confidence: ConfidenceMedium},
	{marker: "wp-json/", name: "WordPress", category: CategoryCMS, confidence: ConfidenceMedium},
	{marker: "data-drupal-", name: "Drupal", category: CategoryCMS, confidence: ConfidenceMedium},
	{marker: "drupal.settings", name: "Drupal", category: CategoryCMS, confidence: ConfidenceMedium},
	{marker: "/media/jui/", name: "Joomla", category: CategoryCMS, confidence: ConfidenceMedium},
	{marker: "option=com_", name: "Joomla", category: CategoryCMS, confidence: ConfidenceMedium},
	{marker: "__next_data__", name: "Next.js", category: CategoryFramework, confidence: ConfidenceHigh},
	{marker: "/_next/static/", name: "Next.js", category: CategoryFramework, confidence: ConfidenceHigh},
	{marker: "__nuxt__", name: "Nuxt", category: CategoryFramework, confidence: ConfidenceHigh},
	{marker: "/_nuxt/", name: "Nuxt", category: CategoryFramework, confidence: ConfidenceHigh},
	{marker: "ng-version=\"", name: "Angular", category: CategoryFrontend, confidence: ConfidenceHigh, versionRE: reAngular},
	{marker: "ng-version='", name: "Angular", category: CategoryFrontend, confidence: ConfidenceHigh, versionRE: reAngular},
	{marker: "data-v-app", name: "Vue.js", category: CategoryFrontend, confidence: ConfidenceMedium},
	{marker: "data-server-rendered=\"true\"", name: "Vue.js", category: CategoryFrontend, confidence: ConfidenceMedium},
	{marker: "data-reactroot", name: "React", category: CategoryFrontend, confidence: ConfidenceMedium},
	{marker: "csrfmiddlewaretoken", name: "Django", category: CategoryFramework, confidence: ConfidenceMedium},
	{marker: "swagger-ui-bundle.js", name: "Swagger UI", category: CategoryLibrary, confidence: ConfidenceMedium},
	{marker: "id=\"swagger-ui\"", name: "Swagger UI", category: CategoryLibrary, confidence: ConfidenceMedium},
	{marker: "redoc.standalone.js", name: "ReDoc", category: CategoryLibrary, confidence: ConfidenceMedium},
	{marker: "jquery.min.js", name: "jQuery", category: CategoryLibrary, confidence: ConfidenceMedium, versionRE: reJQuery},
	{marker: "jquery.js", name: "jQuery", category: CategoryLibrary, confidence: ConfidenceMedium, versionRE: reJQuery},
	{marker: "jquery-", name: "jQuery", category: CategoryLibrary, confidence: ConfidenceLow, versionRE: reJQuery},
	{marker: "bootstrap.min.css", name: "Bootstrap", category: CategoryLibrary, confidence: ConfidenceMedium, versionRE: reBootstrap},
	{marker: "bootstrap.min.js", name: "Bootstrap", category: CategoryLibrary, confidence: ConfidenceMedium, versionRE: reBootstrap},
	{marker: "bootstrap.bundle.min.js", name: "Bootstrap", category: CategoryLibrary, confidence: ConfidenceMedium, versionRE: reBootstrap},
	{marker: "googletagmanager.com/gtm.js", name: "Google Tag Manager", category: CategoryAnalytics, confidence: ConfidenceMedium},
	{marker: "googletagmanager.com/gtag/js", name: "Google Analytics", category: CategoryAnalytics, confidence: ConfidenceMedium},
	{marker: "google-analytics.com/analytics.js", name: "Google Analytics", category: CategoryAnalytics, confidence: ConfidenceMedium},
	{marker: "cdn-cgi/challenge-platform", name: "Cloudflare", category: CategoryCDN, confidence: ConfidenceMedium},
	{marker: "cdn.shopify.com", name: "Shopify", category: CategoryPlatform, confidence: ConfidenceMedium},
	{marker: "static1.squarespace.com", name: "Squarespace", category: CategoryCMS, confidence: ConfidenceMedium},
	{marker: "wixstatic.com", name: "Wix", category: CategoryCMS, confidence: ConfidenceMedium},
}

var urlRules = []markerRule{
	{marker: "/_next/", name: "Next.js", category: CategoryFramework, confidence: ConfidenceHigh},
	{marker: "/_nuxt/", name: "Nuxt", category: CategoryFramework, confidence: ConfidenceHigh},
	{marker: "/wp-content/", name: "WordPress", category: CategoryCMS, confidence: ConfidenceMedium},
	{marker: "/wp-includes/", name: "WordPress", category: CategoryCMS, confidence: ConfidenceMedium},
	{marker: "/swagger-ui/", name: "Swagger UI", category: CategoryLibrary, confidence: ConfidenceMedium},
}

type collector struct {
	byKey     map[string]*Detection
	truncated bool
}

func newCollector() *collector {
	return &collector{byKey: make(map[string]*Detection)}
}

func confidenceRank(confidence string) int {
	switch confidence {
	case ConfidenceHigh:
		return 3
	case ConfidenceMedium:
		return 2
	case ConfidenceLow:
		return 1
	default:
		return 0
	}
}

func (c *collector) add(name, category, confidence, version string, ev Evidence) {
	if name == "" || category == "" {
		return
	}
	if confidence == "" {
		confidence = ConfidenceLow
	}
	key := category + "\x00" + name
	d, ok := c.byKey[key]
	if !ok {
		if len(c.byKey) >= maxDetections {
			c.truncated = true
			return
		}
		d = &Detection{Name: name, Category: category, Confidence: confidence}
		c.byKey[key] = d
	}
	if d.Version == "" && version != "" {
		d.Version = version
	}
	if confidenceRank(confidence) > confidenceRank(d.Confidence) {
		d.Confidence = confidence
	}
	if len(d.Evidence) >= maxEvidencePerDetection {
		return
	}
	for _, existing := range d.Evidence {
		if existing == ev {
			return
		}
	}
	d.Evidence = append(d.Evidence, ev)
}

func (c *collector) detections() []Detection {
	out := make([]Detection, 0, len(c.byKey))
	for _, d := range c.byKey {
		out = append(out, *d)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Category != out[j].Category {
			return out[i].Category < out[j].Category
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out
}

// Analyze inspects one supplied HTTP response capture and returns deterministic
// passive detections. It performs no network I/O.
func Analyze(in Input) Result {
	result := Result{Detections: []Detection{}}
	headers := normalizeHeaders(in.Headers)
	c := newCollector()

	for _, rule := range headerRules {
		values := headers[rule.header]
		for _, raw := range values {
			if len(raw) > maxHeaderValueBytes {
				raw = raw[:maxHeaderValueBytes]
			}
			lower := strings.ToLower(raw)
			if rule.contains != "" && !strings.Contains(lower, rule.contains) {
				continue
			}
			version := ""
			if rule.versionRE != nil {
				version = extractVersion(rule.versionRE, raw)
			}
			c.add(rule.name, rule.category, rule.confidence, version, Evidence{
				Source: "header",
				Key:    rule.header,
				Value:  boundedValue(raw),
			})
		}
	}

	cookies := cookieNames(headers["set-cookie"])
	for _, rule := range cookieRules {
		for _, cookie := range cookies {
			match := cookie == rule.cookie
			if rule.prefix {
				match = strings.HasPrefix(cookie, rule.cookie)
			}
			if match {
				c.add(rule.name, rule.category, rule.confidence, "", Evidence{
					Source: "cookie",
					Key:    cookie,
				})
			}
		}
	}

	path := urlPath(in.URL)
	for _, rule := range urlRules {
		if path != "" && strings.Contains(path, rule.marker) {
			c.add(rule.name, rule.category, rule.confidence, "", Evidence{
				Source: "url",
				Key:    "path",
				Value:  rule.marker,
			})
		}
	}

	body := in.Body
	result.BodyScannedBytes = len(body)
	if len(body) > MaxBodyBytes {
		body = body[:MaxBodyBytes]
		result.BodyScannedBytes = MaxBodyBytes
		result.BodyTruncated = true
	}
	if len(body) > 0 {
		lowerBody := bytes.ToLower(body)
		var bodyText string
		for _, rule := range bodyRules {
			if !bytes.Contains(lowerBody, []byte(rule.marker)) {
				continue
			}
			version := ""
			if rule.versionRE != nil {
				if bodyText == "" {
					bodyText = string(body)
				}
				version = extractVersion(rule.versionRE, bodyText)
			}
			c.add(rule.name, rule.category, rule.confidence, version, Evidence{
				Source: "body",
				Key:    "marker",
				Value:  rule.marker,
			})
		}
	}

	result.Detections = c.detections()
	result.Truncated = c.truncated
	return result
}

func normalizeHeaders(in map[string][]string) map[string][]string {
	out := make(map[string][]string, len(in))
	count := 0
	for name, values := range in {
		key := strings.ToLower(strings.TrimSpace(name))
		if key == "" {
			continue
		}
		for _, value := range values {
			if count >= maxHeaderValues {
				return out
			}
			out[key] = append(out[key], value)
			count++
		}
	}
	return out
}

func cookieNames(setCookieValues []string) []string {
	seen := make(map[string]bool)
	out := make([]string, 0)
	for _, raw := range setCookieValues {
		for _, segment := range strings.Split(raw, "\n") {
			segment = strings.TrimSpace(segment)
			if segment == "" {
				continue
			}
			if idx := strings.IndexByte(segment, ';'); idx >= 0 {
				segment = segment[:idx]
			}
			eq := strings.IndexByte(segment, '=')
			if eq <= 0 {
				continue
			}
			name := strings.ToLower(strings.TrimSpace(segment[:eq]))
			if name == "" || seen[name] {
				continue
			}
			seen[name] = true
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

func urlPath(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(parsed.Path)
}

func extractVersion(re *regexp.Regexp, raw string) string {
	if re == nil || raw == "" {
		return ""
	}
	match := re.FindStringSubmatch(raw)
	if len(match) < 2 {
		return ""
	}
	return sanitizeVersion(match[1])
}

func sanitizeVersion(raw string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '.' || r == '_' || r == '-' {
			if b.Len()+utf8.RuneLen(r) > maxVersionBytes {
				break
			}
			b.WriteRune(r)
			continue
		}
		break
	}
	return strings.TrimRight(b.String(), "._-")
}

func boundedValue(raw string) string {
	var b strings.Builder
	lastSpace := false
	for _, r := range raw {
		if r == '\r' || r == '\n' || r == '\t' || r < 0x20 || r == 0x7f {
			r = ' '
		}
		if unicode.IsSpace(r) {
			if lastSpace {
				continue
			}
			r = ' '
			lastSpace = true
		} else {
			lastSpace = false
		}
		if b.Len()+utf8.RuneLen(r) > maxEvidenceValueBytes {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}
