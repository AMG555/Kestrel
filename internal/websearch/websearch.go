// Package websearch is an opt-in web search client for the agent. It talks to
// one operator-configured provider (Brave Search API or Tavily) and returns a
// small, bounded list of titles, URLs and snippets. The key is read from the
// config and is never included in results, errors or logs.
//
// The feature is off by default: an unconfigured build has no search tool.
package websearch

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// MaxQueryRunes bounds a search query so a model cannot turn the tool into a
// bulk data channel.
const MaxQueryRunes = 400

// MaxResults caps one response; callers may ask for fewer.
const MaxResults = 10

// DefaultEndpoints are the public provider APIs.
const (
	BraveEndpoint  = "https://api.search.brave.com"
	TavilyEndpoint = "https://api.tavily.com"
)

// Result is one search hit.
type Result struct {
	Title   string `json:"title"`
	URL     string `json:"url"`
	Snippet string `json:"snippet,omitempty"`
}

// Config is the operator side of the client.
type Config struct {
	Provider string
	APIKey   string
	BaseURL  string
	Timeout  time.Duration
	Client   *http.Client
}

// Client performs searches against one provider.
type Client struct {
	provider string
	apiKey   string
	baseURL  string
	client   *http.Client
}

// New validates the configuration and builds a client.
func New(cfg Config) (*Client, error) {
	provider := strings.ToLower(strings.TrimSpace(cfg.Provider))
	if provider == "" {
		provider = "brave"
	}
	if provider != "brave" && provider != "tavily" {
		return nil, fmt.Errorf("web_search: unsupported provider %q (supported: brave, tavily)", cfg.Provider)
	}
	if strings.TrimSpace(cfg.APIKey) == "" {
		return nil, fmt.Errorf("web_search: api_key is required when web_search.enabled is true")
	}
	base := strings.TrimSpace(cfg.BaseURL)
	if base == "" {
		if provider == "tavily" {
			base = TavilyEndpoint
		} else {
			base = BraveEndpoint
		}
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	client := cfg.Client
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	return &Client{
		provider: provider,
		apiKey:   strings.TrimSpace(cfg.APIKey),
		baseURL:  strings.TrimRight(base, "/"),
		client:   client,
	}, nil
}

// Provider reports the provider name ("brave" or "tavily").
func (c *Client) Provider() string { return c.provider }

// EndpointHost returns the host the client talks to, so the egress guard can
// exempt the configured search provider (and only it).
func (c *Client) EndpointHost() string {
	u, err := url.Parse(c.baseURL)
	if err != nil {
		return ""
	}
	return u.Host
}

// Search runs one query and returns up to limit results.
func (c *Client) Search(ctx context.Context, query string, limit int) ([]Result, error) {
	query = strings.TrimSpace(query)
	if query == "" {
		return nil, fmt.Errorf("web_search: query is required")
	}
	if r := []rune(query); len(r) > MaxQueryRunes {
		query = string(r[:MaxQueryRunes])
	}
	if limit <= 0 {
		limit = 5
	}
	if limit > MaxResults {
		limit = MaxResults
	}
	if c.provider == "tavily" {
		return c.searchTavily(ctx, query, limit)
	}
	return c.searchBrave(ctx, query, limit)
}

func (c *Client) searchBrave(ctx context.Context, query string, limit int) ([]Result, error) {
	u := c.baseURL + "/res/v1/web/search?q=" + url.QueryEscape(query) + "&count=" + fmt.Sprint(limit)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("web_search: build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Subscription-Token", c.apiKey)
	body, err := c.do(req)
	if err != nil {
		return nil, err
	}
	var parsed struct {
		Web struct {
			Results []struct {
				Title       string `json:"title"`
				URL         string `json:"url"`
				Description string `json:"description"`
			} `json:"results"`
		} `json:"web"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("web_search: provider returned an unreadable response")
	}
	out := make([]Result, 0, len(parsed.Web.Results))
	for _, r := range parsed.Web.Results {
		if len(out) >= limit {
			break
		}
		if strings.TrimSpace(r.URL) == "" {
			continue
		}
		out = append(out, Result{Title: clean(r.Title), URL: clean(r.URL), Snippet: clean(r.Description)})
	}
	return out, nil
}

func (c *Client) searchTavily(ctx context.Context, query string, limit int) ([]Result, error) {
	payload := map[string]interface{}{
		"query":        query,
		"max_results":  limit,
		"search_depth": "basic",
	}
	raw, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/search", bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("web_search: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	body, err := c.do(req)
	if err != nil {
		return nil, err
	}
	var parsed struct {
		Results []struct {
			Title   string `json:"title"`
			URL     string `json:"url"`
			Content string `json:"content"`
		} `json:"results"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("web_search: provider returned an unreadable response")
	}
	out := make([]Result, 0, len(parsed.Results))
	for _, r := range parsed.Results {
		if len(out) >= limit {
			break
		}
		if strings.TrimSpace(r.URL) == "" {
			continue
		}
		out = append(out, Result{Title: clean(r.Title), URL: clean(r.URL), Snippet: clean(r.Content)})
	}
	return out, nil
}

// do sends the request, caps the response size and turns a non-2xx status into
// a bounded error that never echoes the request headers (which carry the key).
func (c *Client) do(req *http.Request) ([]byte, error) {
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("web_search: request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, fmt.Errorf("web_search: read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet := clean(string(body))
		if len(snippet) > 160 {
			snippet = snippet[:160]
		}
		return nil, fmt.Errorf("web_search: provider returned HTTP %d: %s", resp.StatusCode, snippet)
	}
	return body, nil
}

// clean collapses whitespace and strips control characters from provider text
// so a result cannot smuggle formatting into the tool output.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 600 {
		cut := 600
		for cut > 0 && (s[cut]&0xc0) == 0x80 {
			cut--
		}
		s = s[:cut] + "…"
	}
	return s
}
