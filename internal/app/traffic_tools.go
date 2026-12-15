package app

import (
	"context"
	"encoding/json"
	"strings"

	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"
	"kestrel/internal/traffic"

	"go.uber.org/zap"
)

// registerTrafficTools exposes the recorded outbound HTTP traffic to the agent:
// it can search what the platform actually sent and received, read one exchange
// in full, and re-issue a recorded request. The traffic is the platform's own
// receipt — the tools never fabricate an exchange, they read what the recorder
// captured.
func registerTrafficTools(mcpServer *mcp.Server, store *database.TrafficStore, logger *zap.Logger) {
	if mcpServer == nil || store == nil {
		return
	}

	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolListTraffic,
		ShortDescription: "Search recorded outbound HTTP exchanges",
		Description: "List the outbound HTTP requests the platform itself made (probes, feed fetches, webhook deliveries, knowledge lookups), " +
			"newest first. Filters: host, method, status, url_contains, body_contains, source. Bodies and credential headers are " +
			"bounded and redacted at capture. Only available when the traffic recorder is enabled.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"host":          map[string]interface{}{"type": "string", "description": "Exact host to match (e.g. example.com)."},
				"method":        map[string]interface{}{"type": "string", "description": "HTTP method to match (GET, POST, ...)."},
				"status":        map[string]interface{}{"type": "integer", "description": "Exact response status code to match."},
				"url_contains":  map[string]interface{}{"type": "string", "description": "Substring to match against the request URL."},
				"body_contains": map[string]interface{}{"type": "string", "description": "Substring to match against the request or response body."},
				"source":        map[string]interface{}{"type": "string", "description": "Component that made the request, when known."},
				"limit":         map[string]interface{}{"type": "integer", "description": "Maximum exchanges to return (default 50, max 200)."},
			},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		filter := traffic.Filter{
			Host:         trafficStringArg(args, "host"),
			Method:       trafficStringArg(args, "method"),
			Status:       trafficIntArg(args, "status"),
			URLContains:  trafficStringArg(args, "url_contains"),
			BodyContains: trafficStringArg(args, "body_contains"),
			Source:       trafficStringArg(args, "source"),
			Limit:        trafficIntArg(args, "limit"),
		}
		if filter.Limit <= 0 || filter.Limit > 200 {
			filter.Limit = 50
		}
		exchanges, err := store.List(ctx, filter)
		if err != nil {
			logger.Error("list traffic failed", zap.Error(err))
			return textResult("error: "+err.Error(), true), nil
		}
		return trafficJSONResult(map[string]interface{}{
			"count":     len(exchanges),
			"exchanges": trafficSummaries(exchanges),
		})
	})

	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolGetTraffic,
		ShortDescription: "Read one recorded HTTP exchange in full",
		Description: "Return one recorded outbound HTTP exchange by id: method, redacted URL, redacted headers, bounded request and response bodies " +
			"with their SHA-256 content addresses, status, duration and any transport error.",
		InputSchema: map[string]interface{}{
			"type":       "object",
			"properties": map[string]interface{}{"id": map[string]interface{}{"type": "string", "description": "The exchange id from list_traffic."}},
			"required":   []string{"id"},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		id := trafficStringArg(args, "id")
		if id == "" {
			return textResult("error: id is required", true), nil
		}
		ex, ok, err := store.Get(ctx, id)
		if err != nil {
			logger.Error("get traffic failed", zap.Error(err))
			return textResult("error: "+err.Error(), true), nil
		}
		if !ok {
			return textResult("error: no recorded exchange with id "+id, true), nil
		}
		return trafficJSONResult(ex)
	})

	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolReplayTraffic,
		ShortDescription: "Re-issue a recorded outbound HTTP request",
		Description: "Replay a recorded outbound HTTP exchange: re-send the recorded request (method, URL, redacted-safe headers, bounded body) to the " +
			"same target and record the result as a new exchange whose replayed_from names the original. A masked credential header is not " +
			"re-sent. The target must still be reachable; the outbound egress guard applies.",
		InputSchema: map[string]interface{}{
			"type":       "object",
			"properties": map[string]interface{}{"id": map[string]interface{}{"type": "string", "description": "The id of the exchange to replay."}},
			"required":   []string{"id"},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		id := trafficStringArg(args, "id")
		if id == "" {
			return textResult("error: id is required", true), nil
		}
		ex, ok, err := store.Get(ctx, id)
		if err != nil {
			logger.Error("get traffic for replay failed", zap.Error(err))
			return textResult("error: "+err.Error(), true), nil
		}
		if !ok {
			return textResult("error: no recorded exchange with id "+id, true), nil
		}
		replayed, replayErr := traffic.Replay(ctx, store, ex, nil, "replay")
		if replayErr != nil {
			logger.Warn("traffic replay failed", zap.Error(replayErr))
			return trafficJSONResult(map[string]interface{}{"replayed_from": id, "error": replayErr.Error(), "exchange": replayed})
		}
		return trafficJSONResult(replayed)
	})
}

type trafficSummary struct {
	ID          string `json:"id"`
	CreatedAt   string `json:"created_at"`
	Method      string `json:"method"`
	URL         string `json:"url"`
	Host        string `json:"host"`
	Status      int    `json:"status"`
	DurationMS  int64  `json:"duration_ms"`
	RequestSize int64  `json:"request_body_size"`
	RespSize    int64  `json:"response_body_size"`
	Error       string `json:"error,omitempty"`
}

// trafficSummaries flattens exchanges to the fields a listing needs, so a search
// does not paste every body into the model's context.
func trafficSummaries(exchanges []*traffic.Exchange) []trafficSummary {
	out := make([]trafficSummary, 0, len(exchanges))
	for _, e := range exchanges {
		if e == nil {
			continue
		}
		out = append(out, trafficSummary{
			ID:          e.ID,
			CreatedAt:   e.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"),
			Method:      e.Method,
			URL:         e.URL,
			Host:        e.Host,
			Status:      e.Status,
			DurationMS:  e.DurationMS,
			RequestSize: e.RequestBodySize,
			RespSize:    e.ResponseBodySize,
			Error:       e.Error,
		})
	}
	return out
}

func trafficJSONResult(v interface{}) (*mcp.ToolResult, error) {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return textResult("error: "+err.Error(), true), nil
	}
	return textResult(string(raw), false), nil
}

func trafficStringArg(args map[string]interface{}, key string) string {
	if args == nil {
		return ""
	}
	if v, ok := args[key].(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

func trafficIntArg(args map[string]interface{}, key string) int {
	if args == nil {
		return 0
	}
	switch v := args[key].(type) {
	case float64:
		return int(v)
	case int:
		return v
	case int64:
		return int(v)
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return int(n)
		}
	}
	return 0
}
