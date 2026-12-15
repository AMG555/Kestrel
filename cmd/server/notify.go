package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"kestrel/internal/app"
	"kestrel/internal/clierr"
	"kestrel/internal/config"
	"kestrel/internal/webhook"

	"go.uber.org/zap"
)

// notifyCommandOptions configures the `notify` subcommand.
type notifyCommandOptions struct {
	// Action is one of test (deliver a sample event) or show (print the
	// resolved channel). Empty defaults to test.
	Action string
	// JSON emits machine-readable output.
	JSON bool
}

// runNotifyCommand inspects or exercises the configured outbound webhook. It is
// the operator's way to confirm a channel works — and to see exactly which
// endpoint (masked) and event types it is configured with — without waiting for
// a real finding or run.
func runNotifyCommand(out io.Writer, opts notifyCommandOptions, cfg *config.Config) error {
	action := strings.ToLower(strings.TrimSpace(opts.Action))
	if action == "" {
		action = "test"
	}
	if cfg == nil {
		return clierr.Wrap(clierr.CodeConfig, fmt.Errorf("no configuration available"))
	}
	dispatcher := app.BuildWebhookDispatcher(cfg, zap.NewNop())

	switch action {
	case "test":
		return runNotifyTest(out, dispatcher, opts.JSON)
	case "show", "status":
		return runNotifyShow(out, dispatcher, opts.JSON)
	default:
		return clierr.Wrap(clierr.CodeUsage, fmt.Errorf("unknown notify action %q (want test or show)", opts.Action))
	}
}

func runNotifyShow(out io.Writer, d *webhook.Dispatcher, asJSON bool) error {
	if asJSON {
		payload := map[string]interface{}{
			"enabled":     d.Enabled(),
			"signed":      d.Signed(),
			"webhook":     d.MaskedURL(),
			"event_types": webhook.EventTypes(),
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(payload)
	}
	if !d.Enabled() {
		fmt.Fprintln(out, "outbound webhook is not configured (set security.webhook_url).")
		return nil
	}
	fmt.Fprintf(out, "outbound webhook: %s\n", d.MaskedURL())
	fmt.Fprintf(out, "signed: %v\n", d.Signed())
	fmt.Fprintf(out, "event types: %s\n", strings.Join(webhook.EventTypes(), ", "))
	return nil
}

func runNotifyTest(out io.Writer, d *webhook.Dispatcher, asJSON bool) error {
	if !d.Enabled() {
		return clierr.Wrap(clierr.CodeConfig, fmt.Errorf("no webhook configured (set security.webhook_url)"))
	}
	evt := webhook.NewRunEvent("completed", "notify-test", "", "", 0, time.Now().UTC())
	if !d.Wants(evt.Event) {
		return clierr.Wrap(clierr.CodeUsage, fmt.Errorf("the channel does not subscribe to %s (see security.webhook_events)", evt.Event))
	}
	if asJSON {
		if body, err := json.Marshal(evt); err == nil {
			fmt.Fprintln(out, string(body))
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := d.Deliver(ctx, evt); err != nil {
		return clierr.Wrap(clierr.CodeRuntime, err)
	}
	fmt.Fprintf(out, "delivered a test run.completed event to %s\n", d.MaskedURL())
	return nil
}
