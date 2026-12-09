package agent

import (
	"context"
	"strings"
)

// agentSourceModelKey carries the id of the model producing the current
// assistant turn. It is set by the tool bridge (internal/einomcp) when a tool is
// invoked, so a tool that records a finding (record_vulnerability) can persist
// which model inferred it. This is provenance, not a control: an empty value
// simply means the finding has no recorded source model.
type agentSourceModelKey struct{}

// WithSourceModel returns a context carrying the model id that is producing the
// current assistant turn. Empty ids are ignored (the parent context is
// returned), so callers can pass through unconditionally.
func WithSourceModel(ctx context.Context, model string) context.Context {
	model = strings.TrimSpace(model)
	if model == "" || ctx == nil {
		return ctx
	}
	return context.WithValue(ctx, agentSourceModelKey{}, model)
}

// SourceModelFromContext returns the model id recorded for the current turn, or
// an empty string when none was set.
func SourceModelFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(agentSourceModelKey{}).(string)
	return strings.TrimSpace(v)
}
