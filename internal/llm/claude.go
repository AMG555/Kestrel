package llm

import (
	"context"
	"net/http"
	"strings"

	"kestrel/internal/config"

	agenticclaude "github.com/cloudwego/eino-ext/components/model/agenticclaude"
	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/schema"
)

func IsClaudeProvider(provider string) bool {
	provider = strings.ToLower(strings.TrimSpace(provider))
	return provider == "claude" || provider == "anthropic"
}

func NewClaudeAgenticModel(
	ctx context.Context,
	cfg config.OpenAIConfig,
	httpClient *http.Client,
	maxTokens int,
	extraFields map[string]any,
) (model.AgenticModel, error) {
	if maxTokens <= 0 {
		maxTokens = cfg.MaxCompletionTokensEffective()
	}
	if cfg.IsDeepSeekEndpointOrModel() {
		httpClient = newDeepSeekAnthropicCompatibleClient(httpClient)
	}
	// Prompt caching: mark the stable system+tools prefix so it is written once
	// and then billed at the cached rate for the rest of a run. Default on for
	// the Anthropic family, off for the DeepSeek compatibility endpoint (whose
	// cache_control support lags); overridable with `openai.prompt_cache`.
	if cfg.PromptCacheEffective() {
		httpClient = newAnthropicPromptCacheClient(httpClient)
	}
	return agenticclaude.New(ctx, &agenticclaude.Config{
		APIKey:      strings.TrimSpace(cfg.APIKey),
		BaseURL:     strings.TrimSuffix(strings.TrimSpace(cfg.BaseURL), "/"),
		Model:       strings.TrimSpace(cfg.Model),
		MaxTokens:   maxTokens,
		HTTPClient:  httpClient,
		ExtraFields: extraFields,
	})
}

func AgenticText(msg *schema.AgenticMessage) (content, reasoning string) {
	if msg == nil {
		return "", ""
	}
	var contentParts, reasoningParts []string
	for _, block := range msg.ContentBlocks {
		if block == nil {
			continue
		}
		switch {
		case block.AssistantGenText != nil:
			contentParts = append(contentParts, block.AssistantGenText.Text)
		case block.Reasoning != nil:
			reasoningParts = append(reasoningParts, block.Reasoning.Text)
		}
	}
	return strings.Join(contentParts, ""), strings.Join(reasoningParts, "")
}
