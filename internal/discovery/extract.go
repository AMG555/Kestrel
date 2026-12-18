package discovery

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	pathpkg "path"
	"regexp"
	"strings"

	"kestrel/internal/apispec"

	"golang.org/x/net/html"
	"gopkg.in/yaml.v3"
)

const (
	maxTitleRunes        = 300
	maxLabelRunes        = 120
	maxFormFields        = 50
	maxSitemapEntries    = 500
	maxSpecEndpoints     = 300
	maxScriptRefs        = 200
	maxInlineScriptRunes = 200 * 1024
)

type extractedRef struct {
	RawURL   string
	Kind     string
	EdgeKind string
	Label    string
	Fetch    bool
}

type FormInput struct {
	Name     string `json:"name"`
	Type     string `json:"type,omitempty"`
	Required bool   `json:"required,omitempty"`
}

type extractedForm struct {
	Action  string
	Method  string
	Enctype string
	Inputs  []FormInput
}

type htmlExtraction struct {
	Title         string
	BaseHref      string
	Refs          []extractedRef
	Forms         []extractedForm
	InlineScripts []string
}

func extractHTML(body []byte) (*htmlExtraction, error) {
	doc, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	out := &htmlExtraction{}
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n == nil {
			return
		}
		if n.Type == html.ElementNode {
			switch strings.ToLower(n.Data) {
			case "title":
				if out.Title == "" {
					out.Title = truncateRunes(collapseWhitespace(nodeText(n)), maxTitleRunes)
				}
			case "base":
				if out.BaseHref == "" {
					if href := attr(n, "href"); href != "" {
						out.BaseHref = href
					}
				}
			case "a", "area":
				if href := strings.TrimSpace(attr(n, "href")); href != "" && !strings.HasPrefix(href, "#") {
					label := collapseWhitespace(nodeText(n))
					if label == "" {
						label = attr(n, "aria-label")
					}
					if label == "" {
						label = attr(n, "title")
					}
					out.Refs = append(out.Refs, extractedRef{
						RawURL: href, Kind: KindPage, EdgeKind: EdgeLink,
						Label: truncateRunes(label, maxLabelRunes), Fetch: true,
					})
				}
			case "iframe":
				if src := strings.TrimSpace(attr(n, "src")); src != "" {
					out.Refs = append(out.Refs, extractedRef{
						RawURL: src, Kind: KindPage, EdgeKind: EdgeIframe, Label: attr(n, "title"), Fetch: true,
					})
				}
			case "script":
				if src := strings.TrimSpace(attr(n, "src")); src != "" {
					out.Refs = append(out.Refs, extractedRef{
						RawURL: src, Kind: KindScript, EdgeKind: EdgeScript, Fetch: true,
					})
				} else {
					text := nodeText(n)
					if len(text) > maxInlineScriptRunes {
						text = text[:maxInlineScriptRunes]
					}
					if strings.TrimSpace(text) != "" {
						out.InlineScripts = append(out.InlineScripts, text)
					}
				}
			case "link":
				href := strings.TrimSpace(attr(n, "href"))
				if href != "" {
					rel := strings.ToLower(attr(n, "rel"))
					relTokens := strings.Fields(rel)
					assetRel := false
					for _, token := range relTokens {
						switch token {
						case "stylesheet", "icon", "apple-touch-icon", "preload", "modulepreload", "manifest":
							assetRel = true
						}
					}
					lowerHref := strings.ToLower(href)
					specRel := strings.Contains(rel, "openapi") || strings.Contains(rel, "swagger") ||
						strings.Contains(lowerHref, "openapi") || strings.Contains(lowerHref, "swagger")
					if specRel {
						out.Refs = append(out.Refs, extractedRef{
							RawURL: href, Kind: KindPage, EdgeKind: EdgeLink, Fetch: true,
						})
					} else if assetRel {
						out.Refs = append(out.Refs, extractedRef{
							RawURL: href, Kind: KindAsset, EdgeKind: EdgeAsset, Fetch: false,
						})
					}
				}
			case "img", "source", "track", "embed":
				if src := strings.TrimSpace(attr(n, "src")); src != "" {
					out.Refs = append(out.Refs, extractedRef{RawURL: src, Kind: KindAsset, EdgeKind: EdgeAsset})
				}
			case "video", "audio":
				if src := strings.TrimSpace(attr(n, "src")); src != "" {
					out.Refs = append(out.Refs, extractedRef{RawURL: src, Kind: KindAsset, EdgeKind: EdgeAsset})
				}
				if poster := strings.TrimSpace(attr(n, "poster")); poster != "" {
					out.Refs = append(out.Refs, extractedRef{RawURL: poster, Kind: KindAsset, EdgeKind: EdgeAsset})
				}
			case "object":
				if data := strings.TrimSpace(attr(n, "data")); data != "" {
					out.Refs = append(out.Refs, extractedRef{RawURL: data, Kind: KindAsset, EdgeKind: EdgeAsset})
				}
			case "meta":
				if strings.EqualFold(attr(n, "http-equiv"), "refresh") {
					if target := parseMetaRefresh(attr(n, "content")); target != "" {
						out.Refs = append(out.Refs, extractedRef{
							RawURL: target, Kind: KindPage, EdgeKind: EdgeLink, Fetch: true,
						})
					}
				}
			case "form":
				out.Forms = append(out.Forms, extractForm(n))
			}
		}
		for child := n.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(doc)
	return out, nil
}

func extractForm(form *html.Node) extractedForm {
	f := extractedForm{
		Action:  strings.TrimSpace(attr(form, "action")),
		Method:  normalizedMethod(attr(form, "method")),
		Enctype: strings.TrimSpace(attr(form, "enctype")),
	}
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n == nil {
			return
		}
		if n.Type == html.ElementNode {
			switch strings.ToLower(n.Data) {
			case "input", "select", "textarea", "button":
				name := strings.TrimSpace(attr(n, "name"))
				if name != "" && len(f.Inputs) < maxFormFields {
					input := FormInput{Name: truncateRunes(name, 100), Required: hasAttr(n, "required")}
					switch strings.ToLower(n.Data) {
					case "input":
						input.Type = strings.ToLower(strings.TrimSpace(attr(n, "type")))
						if input.Type == "" {
							input.Type = "text"
						}
					case "select":
						input.Type = "select"
					case "textarea":
						input.Type = "textarea"
					case "button":
						input.Type = strings.ToLower(strings.TrimSpace(attr(n, "type")))
						if input.Type == "" {
							input.Type = "submit"
						}
					}
					f.Inputs = append(f.Inputs, input)
				}
			}
		}
		for child := n.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(form)
	return f
}

func parseMetaRefresh(content string) string {
	content = strings.TrimSpace(content)
	if content == "" {
		return ""
	}
	lower := strings.ToLower(content)
	idx := strings.Index(lower, "url=")
	if idx < 0 {
		return ""
	}
	target := strings.TrimSpace(content[idx+4:])
	target = strings.Trim(target, `"'`)
	return target
}

func attr(n *html.Node, key string) string {
	if n == nil {
		return ""
	}
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, key) {
			return a.Val
		}
	}
	return ""
}

func hasAttr(n *html.Node, key string) bool {
	if n == nil {
		return false
	}
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, key) {
			return true
		}
	}
	return false
}

func nodeText(n *html.Node) string {
	if n == nil {
		return ""
	}
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node == nil {
			return
		}
		if node.Type == html.TextNode {
			b.WriteString(node.Data)
			return
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(n)
	return b.String()
}

func collapseWhitespace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func truncateRunes(s string, limit int) string {
	if limit <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= limit {
		return s
	}
	return string(r[:limit])
}

// parseRobotsTxt extracts Sitemap directives and Allow/Disallow paths from a
// robots.txt body. Paths are recorded as discovery metadata; the crawler does
// not auto-fetch them, because robots directives are hints rather than a
// crawl queue.
func parseRobotsTxt(body []byte) (sitemaps, disallow, allow []string) {
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
		if line == "" {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		switch key {
		case "sitemap":
			sitemaps = appendBounded(sitemaps, value, 50)
		case "disallow":
			disallow = appendBounded(disallow, value, 100)
		case "allow":
			allow = appendBounded(allow, value, 100)
		}
	}
	return sitemaps, disallow, allow
}

func appendBounded(list []string, value string, limit int) []string {
	for _, existing := range list {
		if existing == value {
			return list
		}
	}
	if len(list) >= limit {
		return list
	}
	return append(list, value)
}

// extractSitemap reads a sitemap XML document and returns page URLs (urlset)
// or child sitemap URLs (sitemapindex). Nested extension <loc> elements such as
// image:loc are ignored unless their parent is <url> or <sitemap>.
func extractSitemap(body []byte) (urls, sitemaps []string, truncated bool, err error) {
	dec := xml.NewDecoder(bytes.NewReader(body))
	var stack []xml.Name
	var root string
	var currentLocParent string
	var locBuf strings.Builder
	inLoc := false
	for {
		tok, decodeErr := dec.Token()
		if decodeErr == io.EOF {
			break
		}
		if decodeErr != nil {
			return urls, sitemaps, truncated, decodeErr
		}
		switch t := tok.(type) {
		case xml.StartElement:
			local := strings.ToLower(t.Name.Local)
			if root == "" {
				root = local
			}
			if local == "loc" && len(stack) > 0 {
				parent := stack[len(stack)-1]
				parentLocal := strings.ToLower(parent.Local)
				// Sitemap extensions (for example image:loc) reuse the <loc>
				// element in another namespace; only a <loc> in the same
				// namespace as <url>/<sitemap> is a page or child sitemap URL.
				inLoc = (parentLocal == "url" || parentLocal == "sitemap") && t.Name.Space == parent.Space
				currentLocParent = parentLocal
				locBuf.Reset()
			}
			stack = append(stack, t.Name)
		case xml.CharData:
			if inLoc {
				locBuf.Write(t)
			}
		case xml.EndElement:
			local := strings.ToLower(t.Name.Local)
			if local == "loc" && inLoc {
				value := strings.TrimSpace(locBuf.String())
				inLoc = false
				if value != "" {
					if currentLocParent == "sitemap" || root == "sitemapindex" {
						if len(sitemaps) < maxSitemapEntries {
							sitemaps = append(sitemaps, value)
						} else {
							truncated = true
						}
					} else {
						if len(urls) < maxSitemapEntries {
							urls = append(urls, value)
						} else {
							truncated = true
						}
					}
				}
			}
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
	return urls, sitemaps, truncated, nil
}

type apiSpecEndpoint struct {
	Path   string
	Method string
}

type apiSpecInfo struct {
	Title      string
	Version    string
	BaseURLs   []string
	Endpoints  []apiSpecEndpoint
	Unresolved []string
	Truncated  bool
}

var apiMethods = map[string]bool{
	"get": true, "put": true, "post": true, "delete": true,
	"options": true, "head": true, "patch": true, "trace": true,
}

// extractAPISpec parses an OpenAPI 3.x or Swagger 2.0 document and returns its
// declared base URLs and operation paths. It builds on internal/apispec for the
// base URLs and adds path/method enumeration for the exploration graph.
func extractAPISpec(data []byte) (*apiSpecInfo, error) {
	spec, err := apispec.Parse(data)
	if err != nil {
		return nil, err
	}
	info := &apiSpecInfo{Title: spec.Title, Version: spec.Version, BaseURLs: spec.BaseURLs, Unresolved: spec.Unresolved}
	var doc struct {
		Paths yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse API paths: %w", err)
	}
	paths := &doc.Paths
	if paths.Kind == yaml.DocumentNode && len(paths.Content) > 0 {
		paths = paths.Content[0]
	}
	if paths.Kind != yaml.MappingNode {
		return info, nil
	}
	for i := 0; i+1 < len(paths.Content); i += 2 {
		pathKey := strings.TrimSpace(paths.Content[i].Value)
		pathNode := paths.Content[i+1]
		if pathKey == "" || !strings.HasPrefix(pathKey, "/") || pathNode.Kind != yaml.MappingNode {
			continue
		}
		for j := 0; j+1 < len(pathNode.Content); j += 2 {
			method := strings.ToLower(strings.TrimSpace(pathNode.Content[j].Value))
			if !apiMethods[method] {
				continue
			}
			if len(info.Endpoints) >= maxSpecEndpoints {
				info.Truncated = true
				return info, nil
			}
			info.Endpoints = append(info.Endpoints, apiSpecEndpoint{Path: pathKey, Method: strings.ToUpper(method)})
		}
	}
	return info, nil
}

func parseAPISpecIfPresent(data []byte) (*apiSpecInfo, bool) {
	if !bytes.Contains(data, []byte("openapi")) && !bytes.Contains(data, []byte("swagger")) &&
		!bytes.Contains(data, []byte("OpenAPI")) && !bytes.Contains(data, []byte("Swagger")) {
		return nil, false
	}
	info, err := extractAPISpec(data)
	if err != nil {
		return nil, false
	}
	return info, true
}

var (
	jsAbsoluteURLRE = regexp.MustCompile(`(?i)https?://[A-Za-z0-9\-._~:/?#\[\]@!$&()*+,;=%]+`)
	jsQuotedPathRE  = regexp.MustCompile(`["'` + "`" + `](/[A-Za-z0-9_\-./{}$:~@!&+,;=%]+(?:\?[A-Za-z0-9_\-./{}$:~@!&+,;=%]*)?)["'` + "`" + `]`)
)

type scriptRefs struct {
	URLs  []string
	Paths []string
}

// extractScriptRefs lifts absolute http(s) URLs and quoted root-relative paths
// out of JavaScript or inline script text. It is a text scan, not a JavaScript
// parser: paths are recorded as candidate endpoint nodes and are never fetched
// automatically by the crawler.
func extractScriptRefs(body []byte) scriptRefs {
	text := string(body)
	if len(text) > maxInlineScriptRunes {
		text = text[:maxInlineScriptRunes]
	}
	out := scriptRefs{}
	seenURL := make(map[string]bool)
	for _, match := range jsAbsoluteURLRE.FindAllString(text, maxScriptRefs) {
		match = strings.TrimRight(match, ".,;)]}")
		if match == "" || seenURL[match] {
			continue
		}
		seenURL[match] = true
		out.URLs = append(out.URLs, match)
		if len(out.URLs) >= maxScriptRefs {
			break
		}
	}
	seenPath := make(map[string]bool)
	for _, match := range jsQuotedPathRE.FindAllStringSubmatch(text, maxScriptRefs*2) {
		if len(match) < 2 {
			continue
		}
		p := match[1]
		if strings.HasPrefix(p, "//") || p == "/" || isStaticAssetPath(p) || isScriptPath(p) {
			continue
		}
		if seenPath[p] {
			continue
		}
		seenPath[p] = true
		out.Paths = append(out.Paths, p)
		if len(out.Paths) >= maxScriptRefs {
			break
		}
	}
	return out
}

var staticAssetExts = map[string]bool{
	".css": true, ".png": true, ".jpg": true, ".jpeg": true, ".gif": true,
	".svg": true, ".ico": true, ".webp": true, ".avif": true, ".bmp": true,
	".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
	".mp4": true, ".webm": true, ".mp3": true, ".wav": true, ".ogg": true,
	".pdf": true, ".zip": true, ".tar": true, ".gz": true, ".7z": true,
	".rar": true, ".map": true, ".wasm": true, ".doc": true, ".docx": true,
	".xls": true, ".xlsx": true, ".ppt": true, ".pptx": true,
}

var scriptExts = map[string]bool{".js": true, ".mjs": true, ".cjs": true}

func isStaticAssetPath(rawPath string) bool {
	ext := strings.ToLower(pathpkg.Ext(rawPath))
	return staticAssetExts[ext]
}

func isScriptPath(rawPath string) bool {
	ext := strings.ToLower(pathpkg.Ext(rawPath))
	return scriptExts[ext]
}

func looksLikeHTML(data []byte) bool {
	probe := data
	if len(probe) > 2048 {
		probe = probe[:2048]
	}
	lower := bytes.ToLower(probe)
	return bytes.Contains(lower, []byte("<html")) || bytes.Contains(lower, []byte("<!doctype html"))
}
