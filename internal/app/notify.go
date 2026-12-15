package app

import (
	"os"
	"strings"
	"time"

	"kestrel/internal/config"
	"kestrel/internal/multiagent"
	"kestrel/internal/webhook"

	"go.uber.org/zap"
)

// BuildWebhookDispatcher assembles the outbound notification channel from
// config. It is best-effort and never fails: a bad event list falls back to
// delivering every event (logged), and a missing secret file leaves deliveries
// unsigned rather than silent — so a misconfigured notification channel is a
// warning, not a start-up failure.
func BuildWebhookDispatcher(cfg *config.Config, logger *zap.Logger) *webhook.Dispatcher {
	if cfg == nil {
		return webhook.NewDispatcher(webhook.Options{})
	}
	sec := cfg.Security

	events, err := webhook.ParseEventFilter(sec.WebhookEvents)
	if err != nil {
		if logger != nil {
			logger.Warn("invalid security.webhook_events; delivering every event", zap.Error(err))
		}
		events = nil
	}

	secret := strings.TrimSpace(sec.WebhookSecret)
	if secret == "" {
		if path := strings.TrimSpace(sec.WebhookSecretFile); path != "" {
			data, readErr := os.ReadFile(path)
			if readErr != nil {
				if logger != nil {
					logger.Warn("failed to read security.webhook_secret_file; deliveries will be unsigned", zap.Error(readErr))
				}
			} else {
				secret = strings.TrimSpace(string(data))
			}
		}
	}

	return webhook.NewDispatcher(webhook.Options{
		URL:          strings.TrimSpace(sec.WebhookURL),
		MinSeverity:  sec.WebhookMinSeverity,
		Secret:       secret,
		Events:       events,
		Timeout:      time.Duration(sec.WebhookTimeoutSeconds) * time.Second,
		AllowPrivate: sec.WebhookAllowPrivate,
	})
}

// webhookRunObserver forwards finished agent runs to the outbound channel as
// run.completed / run.failed events.
type webhookRunObserver struct {
	dispatcher *webhook.Dispatcher
}

// OnRunFinish delivers one run event. It is deliberately non-blocking: the
// delivery runs in a background goroutine so the run's teardown never waits on
// an endpoint.
func (o webhookRunObserver) OnRunFinish(ev multiagent.RunEvent) {
	if o.dispatcher == nil || !o.dispatcher.Enabled() {
		return
	}
	status := ev.Status
	if status == "" {
		status = "completed"
	}
	o.dispatcher.DeliverAsync(webhook.NewRunEvent(status, ev.ConversationID, ev.ProjectID, ev.Error, ev.Duration.Milliseconds(), ev.At))
}

// installRunNotifications wires the outbound channel to finished agent runs,
// but only when the channel actually subscribes to a run event — so enabling a
// vulnerability-only channel does not install a run observer that would drop
// every event anyway.
func installRunNotifications(d *webhook.Dispatcher, logger *zap.Logger) {
	if d == nil || !d.Enabled() {
		return
	}
	if !d.Wants(webhook.EventRunCompleted) && !d.Wants(webhook.EventRunFailed) {
		return
	}
	multiagent.SetRunObserver(webhookRunObserver{dispatcher: d})
	if logger != nil {
		logger.Info("run notifications enabled",
			zap.String("webhook", d.MaskedURL()),
			zap.Bool("signed", d.Signed()),
		)
	}
}
