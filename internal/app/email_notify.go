package app

import (
	"os"
	"strings"
	"time"

	"kestrel/internal/config"
	"kestrel/internal/mailer"

	"go.uber.org/zap"
)

// BuildEmailNotifier assembles the SMTP alert channel from config.
//
// Like the webhook channel it is best-effort: a misconfiguration disables
// alerts with one warning that names the field, rather than failing start-up.
// The password is read from the file reference when one is configured, and is
// never logged.
func BuildEmailNotifier(cfg *config.Config, logger *zap.Logger) *mailer.Mailer {
	disabled := mailer.New(mailer.Config{}, logger)
	if cfg == nil {
		return disabled
	}
	ec := cfg.Email.WithDefaults()
	if err := ec.Validate(); err != nil {
		if logger != nil {
			logger.Warn("email alerts are enabled but invalid; channel disabled", zap.Error(err))
		}
		return disabled
	}
	if !ec.Enabled {
		return disabled
	}

	password := ec.Password
	if password == "" && strings.TrimSpace(ec.PasswordFile) != "" {
		data, err := os.ReadFile(ec.PasswordFile)
		if err != nil {
			if logger != nil {
				logger.Warn("failed to read email.password_file; channel disabled", zap.Error(err))
			}
			return disabled
		}
		password = strings.TrimSpace(string(data))
	}

	notifier := mailer.New(mailer.Config{
		Enabled:     true,
		Host:        ec.Host,
		Port:        ec.Port,
		Username:    ec.Username,
		Password:    password,
		From:        ec.From,
		To:          ec.To,
		MinSeverity: ec.MinSeverity,
		Security:    ec.Security,
		Timeout:     time.Duration(ec.TimeoutSeconds) * time.Second,
	}, logger)
	if logger != nil && notifier.Enabled() {
		logger.Info("finding alerts by email enabled",
			zap.String("host", ec.Host),
			zap.Int("port", ec.Port),
			zap.Int("recipients", len(ec.To)),
			zap.String("min_severity", ec.MinSeverity),
			zap.String("security", ec.Security),
		)
	}
	return notifier
}
