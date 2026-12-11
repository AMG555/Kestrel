package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"kestrel/internal/atomicfile"
	"kestrel/internal/attackchain"
	"kestrel/internal/clierr"
	"kestrel/internal/config"
	"kestrel/internal/forge"
	"kestrel/internal/openai"

	"go.uber.org/zap"
)

// defaultForgeDraftFile is where `kestrel forge draft` writes its draft.
const defaultForgeDraftFile = "forge-draft.json"

// forgeCommandOptions carries the parsed `kestrel forge` invocation.
type forgeCommandOptions struct {
	Action       string
	AdvisoryFile string
	Out          string
	Model        string
	Reviewer     string
	TemplatesDir string
	JSON         bool
}

// runForgeCommand dispatches the `forge` sub-actions. `draft` reads an advisory
// and asks a model for a chain template, validating it and writing an
// unreviewed draft; `validate` re-checks a draft; `approve` records a human
// sign-off and installs the template into the operator directory. Nothing is
// auto-installed: a template only reaches the registry after both schema
// validation and an explicit approval.
func runForgeCommand(out io.Writer, opts forgeCommandOptions, cfg *config.Config, logger *zap.Logger) error {
	action := strings.ToLower(strings.TrimSpace(opts.Action))
	if action == "" {
		action = "draft"
	}
	switch action {
	case "draft", "forge":
		return runForgeDraft(out, opts, cfg, logger)
	case "validate", "check":
		return runForgeValidate(out, opts)
	case "approve", "install":
		return runForgeApprove(out, opts, cfg)
	default:
		return clierr.New(clierr.CodeUsage, fmt.Sprintf("unknown forge action %q (want: draft, validate, approve)", opts.Action))
	}
}

func forgeOutPath(opts forgeCommandOptions) string {
	if p := strings.TrimSpace(opts.Out); p != "" {
		return p
	}
	return defaultForgeDraftFile
}

func runForgeDraft(out io.Writer, opts forgeCommandOptions, cfg *config.Config, logger *zap.Logger) error {
	data, err := readAdvisoryInput(opts.AdvisoryFile)
	if err != nil {
		return clierr.New(clierr.CodeUsage, err.Error())
	}
	advisory, err := forge.ParseAdvisory(data)
	if err != nil {
		return clierr.New(clierr.CodeUsage, fmt.Sprintf("parse advisory: %v", err))
	}

	model := strings.TrimSpace(opts.Model)
	if model == "" {
		model = strings.TrimSpace(cfg.OpenAI.Model)
	}
	if strings.TrimSpace(cfg.OpenAI.APIKey) == "" || model == "" {
		return clierr.New(clierr.CodeConfig, "no model configured: set openai.api_key and openai.model, or pass -forge-model")
	}

	completer := forgeCompleterFactory(cfg.OpenAI, logger)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	draft, err := forge.Forge(ctx, completer, model, advisory)
	if err != nil {
		return clierr.New(clierr.CodeRuntime, err.Error())
	}

	path := forgeOutPath(opts)
	if err := forge.SaveDraft(path, draft); err != nil {
		return clierr.New(clierr.CodeExportFailed, fmt.Sprintf("save draft: %v", err))
	}

	if opts.JSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		_ = enc.Encode(draft)
	} else {
		fmt.Fprintf(out, "Drafted chain template %q from %s\n", draft.Template.ID, dash(draft.AdvisoryTitle))
		fmt.Fprintf(out, "  model:   %s\n", model)
		fmt.Fprintf(out, "  draft:   %s (unreviewed)\n", path)
		fmt.Fprintf(out, "  steps:   %d\n", len(draft.Template.Steps))
		if draft.Valid() {
			fmt.Fprintf(out, "\nReview the template, then install it:\n  kestrel forge approve -forge-out %s -forge-reviewer <name>\n", path)
		} else {
			fmt.Fprintf(out, "\nThe drafted template did not pass validation:\n")
			for _, issue := range draft.Issues {
				fmt.Fprintf(out, "  - %s\n", issue)
			}
		}
	}

	if !draft.Valid() {
		return clierr.New(clierr.CodeQualityGate, "drafted template failed validation; the draft was saved for review")
	}
	return nil
}

func runForgeValidate(out io.Writer, opts forgeCommandOptions) error {
	draft, err := forge.LoadDraft(forgeOutPath(opts))
	if err != nil {
		return clierr.New(clierr.CodeUsage, fmt.Sprintf("load draft: %v", err))
	}
	issues := attackchain.ValidateTemplate(draft.Template)
	if opts.JSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"id":       draft.Template.ID,
			"valid":    len(issues) == 0,
			"issues":   issues,
			"reviewed": draft.Review.Reviewed,
		})
	}
	if len(issues) == 0 {
		fmt.Fprintf(out, "Draft %q is valid (%d steps, reviewed=%v).\n", draft.Template.ID, len(draft.Template.Steps), draft.Review.Reviewed)
		return nil
	}
	fmt.Fprintf(out, "Draft %q is invalid:\n", draft.Template.ID)
	for _, issue := range issues {
		fmt.Fprintf(out, "  - %s\n", issue)
	}
	return clierr.New(clierr.CodeQualityGate, "draft failed validation")
}

func runForgeApprove(out io.Writer, opts forgeCommandOptions, cfg *config.Config) error {
	draft, err := forge.LoadDraft(forgeOutPath(opts))
	if err != nil {
		return clierr.New(clierr.CodeUsage, fmt.Sprintf("load draft: %v", err))
	}
	if err := draft.Approve(opts.Reviewer, time.Now()); err != nil {
		return clierr.New(clierr.CodeQualityGate, err.Error())
	}

	dir := strings.TrimSpace(opts.TemplatesDir)
	if dir == "" {
		dir = strings.TrimSpace(cfg.AttackChain.TemplatesDir)
	}
	if dir == "" {
		return clierr.New(clierr.CodeConfig, "no template directory: pass -templates-dir or set attack_chain.templates_dir")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return clierr.New(clierr.CodeExportFailed, fmt.Sprintf("create templates directory: %v", err))
	}
	dest := filepath.Join(dir, draft.Template.ID+".json")
	payload, err := draft.TemplateJSON()
	if err != nil {
		return clierr.New(clierr.CodeExportFailed, err.Error())
	}
	if err := atomicfile.WriteFile(dest, payload, 0o644); err != nil {
		return clierr.New(clierr.CodeExportFailed, fmt.Sprintf("write template: %v", err))
	}

	if opts.JSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]string{"id": draft.Template.ID, "installed": dest, "reviewed_by": draft.Review.ReviewedBy})
	}
	fmt.Fprintf(out, "Approved and installed %q -> %s (reviewed by %s).\n", draft.Template.ID, dest, dash(draft.Review.ReviewedBy))
	fmt.Fprintf(out, "The server picks it up from attack_chain.templates_dir on next start.\n")
	return nil
}

// readAdvisoryInput reads an advisory from a file, or from stdin when the
// argument is "-" or empty.
func readAdvisoryInput(path string) ([]byte, error) {
	path = strings.TrimSpace(path)
	if path == "" || path == "-" {
		return io.ReadAll(io.LimitReader(os.Stdin, 4<<20))
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read advisory: %w", err)
	}
	return data, nil
}

// openAICompleter adapts the configured OpenAI-compatible channel to the
// forge.Completer seam.
type openAICompleter struct {
	cfg    config.OpenAIConfig
	logger *zap.Logger
}

// forgeCompleterFactory builds the model completer `forge draft` uses. It is a
// variable so a test can substitute a deterministic completer and exercise the
// whole CLI path without a provider.
var forgeCompleterFactory = func(cfg config.OpenAIConfig, logger *zap.Logger) forge.Completer {
	return &openAICompleter{cfg: cfg, logger: logger}
}

func (c *openAICompleter) Complete(ctx context.Context, system, user string) (string, error) {
	body := map[string]interface{}{
		"model": strings.TrimSpace(c.cfg.Model),
		"messages": []map[string]string{
			{"role": "system", "content": system},
			{"role": "user", "content": user},
		},
		"temperature":     0,
		"response_format": map[string]interface{}{"type": "json_object"},
	}
	var resp struct {
		Choices []struct {
			Message struct {
				Content          string `json:"content"`
				ReasoningContent string `json:"reasoning_content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := openai.NewClient(&c.cfg, nil, c.logger).ChatCompletion(ctx, body, &resp); err != nil {
		return "", err
	}
	if len(resp.Choices) == 0 {
		return "", fmt.Errorf("model returned no choices")
	}
	content := strings.TrimSpace(resp.Choices[0].Message.Content)
	if content == "" {
		content = strings.TrimSpace(resp.Choices[0].Message.ReasoningContent)
	}
	return content, nil
}

// dash renders an empty string as a placeholder for output text.
func dash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "(none)"
	}
	return s
}
