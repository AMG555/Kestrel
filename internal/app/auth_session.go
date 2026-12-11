package app

import (
	"strings"

	"kestrel/internal/authsession"
	"kestrel/internal/config"

	"go.uber.org/zap"
)

// authCookieProvider returns a function that reports the saved authentication
// session's Cookie header value for the configured session file. The file is
// re-read on each call (it is small) so a session created or refreshed after
// the server started is picked up without a restart. A missing, unreadable or
// wrong-version file yields "" rather than failing the tool that asked, and an
// empty configured path disables the feature entirely.
func authCookieProvider(cfg *config.Config, logger *zap.Logger) func() string {
	return func() string {
		if cfg == nil {
			return ""
		}
		path := strings.TrimSpace(cfg.Security.AuthSessionFile)
		if path == "" {
			return ""
		}
		sess, err := authsession.Load(path)
		if err != nil {
			if logger != nil {
				logger.Debug("auth session not available for tool authentication",
					zap.String("path", path),
					zap.Error(err),
				)
			}
			return ""
		}
		return sess.CookieHeader()
	}
}
