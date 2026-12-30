package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"kestrel/internal/authsession"
	"kestrel/internal/clierr"
	"kestrel/internal/toolguard"
)

// authOptions parameterises the `kestrel auth` subcommand.
type authOptions struct {
	// Action is login (default) or validate.
	Action   string
	URL      string
	Method   string
	Fields   []string
	Secrets  []string
	Headers  []string
	BodyJSON bool
	// NoRedirect stops the login request at the first response.
	NoRedirect bool
	Insecure   bool
	Timeout    time.Duration
	// Success predicates, applied to the final response.
	SuccessStatus    int
	SuccessContains  string
	SuccessURLPrefix string
	State            string
	CheckURL         string
	// ScopeFile is an optional engagement scope.yaml enforced by the egress guard.
	ScopeFile string
	JSON      bool
}

// runAuthCommand performs one real login and saves the cookie session, or
// validates a saved session against an authenticated URL.
func runAuthCommand(stdout io.Writer, opts authOptions) error {
	action := strings.ToLower(strings.TrimSpace(opts.Action))
	switch action {
	case "", "login":
		return withAuthEgressGuard(opts.ScopeFile, func() error { return runAuthLogin(stdout, opts) })
	case "validate":
		return withAuthEgressGuard(opts.ScopeFile, func() error { return runAuthValidate(stdout, opts) })
	default:
		return clierr.New(clierr.CodeUsage,
			fmt.Sprintf("unknown auth action %q (supported: login, validate)", opts.Action))
	}
}

// withAuthEgressGuard installs a process-wide egress guard for the duration of
// a standalone auth command. Auth runs before config load, so it cannot inherit
// a server's startup guard; installing the standard guard here ensures login and
// validation (including redirects) always block cloud metadata and apply an
// explicit -scope-file. The previous guard is restored for callers in tests.
func withAuthEgressGuard(scopeFile string, fn func() error) error {
	var policy *toolguard.ScopeFilePolicy
	if path := strings.TrimSpace(scopeFile); path != "" {
		loaded, err := toolguard.LoadScopeFile(path)
		if err != nil {
			return clierr.Wrap(clierr.CodeConfig, err)
		}
		policy = loaded
	}
	previous := toolguard.GetGlobalEgressGuard()
	toolguard.SetGlobalEgressGuard(toolguard.NewEgressGuard(policy))
	defer toolguard.SetGlobalEgressGuard(previous)
	return fn()
}

func runAuthLogin(stdout io.Writer, opts authOptions) error {
	fields, err := parseAuthFields(opts.Fields)
	if err != nil {
		return clierr.Wrap(clierr.CodeUsage, err)
	}
	secrets, err := resolveAuthSecrets(opts.Secrets)
	if err != nil {
		return clierr.Wrap(clierr.CodeUsage, err)
	}
	headers, err := parseAuthHeaders(opts.Headers)
	if err != nil {
		return clierr.Wrap(clierr.CodeUsage, err)
	}
	fields = append(fields, secrets...)

	ctx, cancel := context.WithTimeout(context.Background(), opts.requestBudget())
	defer cancel()

	sess, err := authsession.Login(ctx, authsession.Flow{
		URL:              opts.URL,
		Method:           opts.Method,
		Fields:           fields,
		JSON:             opts.BodyJSON,
		Headers:          headers,
		SuccessStatus:    opts.SuccessStatus,
		SuccessContains:  opts.SuccessContains,
		SuccessURLPrefix: opts.SuccessURLPrefix,
		NoRedirect:       opts.NoRedirect,
		Insecure:         opts.Insecure,
		Timeout:          opts.Timeout,
	})
	if err != nil {
		return clierr.Wrap(clierr.CodeAuthFailed, err)
	}

	statePath := authStatePath(opts.State)
	if err := authsession.Save(statePath, sess); err != nil {
		return clierr.Wrap(clierr.CodeAuthFailed, err)
	}

	names := authCookieNames(sess.Cookies)
	if opts.JSON {
		return writeAuthorizeJSON(stdout, map[string]any{
			"ok":           true,
			"state":        statePath,
			"login_url":    sess.LoginURL,
			"final_url":    sess.FinalURL,
			"cookies":      len(sess.Cookies),
			"cookie_names": names,
		})
	}

	fmt.Fprintln(stdout, "Logged in")
	fmt.Fprintf(stdout, "  Login URL:  %s\n", sess.LoginURL)
	fmt.Fprintf(stdout, "  Final URL:  %s\n", sess.FinalURL)
	fmt.Fprintf(stdout, "  Cookies:    %d (%s)\n", len(sess.Cookies), strings.Join(names, ", "))
	fmt.Fprintf(stdout, "  State:      %s (0600; cookie values only — no credentials)\n", statePath)
	if len(sess.Cookies) == 0 {
		fmt.Fprintln(stdout, "  Warning:    the login set no cookies, so validation will send no session state")
	}
	return nil
}

func runAuthValidate(stdout io.Writer, opts authOptions) error {
	statePath := authStatePath(opts.State)
	sess, err := authsession.Load(statePath)
	if err != nil {
		return clierr.Wrap(clierr.CodeAuthFailed, err)
	}
	headers, err := parseAuthHeaders(opts.Headers)
	if err != nil {
		return clierr.Wrap(clierr.CodeUsage, err)
	}
	checkURL := strings.TrimSpace(opts.CheckURL)
	if checkURL == "" {
		checkURL = strings.TrimSpace(opts.URL)
	}
	if checkURL == "" {
		return clierr.New(clierr.CodeUsage, "validate requires -auth-check-url (or -auth-url)")
	}

	ctx, cancel := context.WithTimeout(context.Background(), opts.requestBudget())
	defer cancel()

	verdict, err := authsession.Validate(ctx, sess, authsession.Check{
		URL:              checkURL,
		Method:           opts.Method,
		Headers:          headers,
		SuccessStatus:    opts.SuccessStatus,
		SuccessContains:  opts.SuccessContains,
		SuccessURLPrefix: opts.SuccessURLPrefix,
		Insecure:         opts.Insecure,
		Timeout:          opts.Timeout,
	})
	if err != nil {
		return clierr.Wrap(clierr.CodeAuthFailed, err)
	}

	if opts.JSON {
		exitCode := 0
		if !verdict.OK {
			exitCode = 1
		}
		if err := writeAuthorizeJSON(stdout, map[string]any{
			"ok":        verdict.OK,
			"exit_code": exitCode,
			"state":     statePath,
			"verdict":   verdict,
		}); err != nil {
			return err
		}
		if !verdict.OK {
			return clierr.New(clierr.CodeAuthFailed, verdict.Reason).WithDetails(map[string]any{"verdict": verdict})
		}
		return nil
	}

	mark := "SESSION VALID"
	if !verdict.OK {
		mark = "SESSION INVALID"
	}
	fmt.Fprintf(stdout, "%s — %s\n", mark, verdict.Reason)
	fmt.Fprintf(stdout, "  State:        %s\n", statePath)
	fmt.Fprintf(stdout, "  Check URL:    %s\n", checkURL)
	fmt.Fprintf(stdout, "  Status:       %d\n", verdict.StatusCode)
	fmt.Fprintf(stdout, "  Cookies sent: %d\n", verdict.CookiesSent)
	if !verdict.OK {
		return clierr.New(clierr.CodeAuthFailed, verdict.Reason).WithDetails(map[string]any{"verdict": verdict})
	}
	return nil
}

// requestBudget bounds the whole command, a little past the per-request timeout.
func (o authOptions) requestBudget() time.Duration {
	if o.Timeout > 0 {
		return o.Timeout + 5*time.Second
	}
	return 25 * time.Second
}

// authStatePath defaults the session file location.
func authStatePath(state string) string {
	state = strings.TrimSpace(state)
	if state == "" {
		return "auth-session.json"
	}
	return state
}

// authCookieNames lists cookie names (never values) for output.
func authCookieNames(cookies []authsession.SavedCookie) []string {
	names := make([]string, 0, len(cookies))
	for _, c := range cookies {
		names = append(names, c.Name)
	}
	return names
}

// parseAuthFields parses repeatable key=value body fields.
func parseAuthFields(pairs []string) ([]authsession.Field, error) {
	out := make([]authsession.Field, 0, len(pairs))
	for _, p := range pairs {
		key, value, ok := strings.Cut(p, "=")
		key = strings.TrimSpace(key)
		if !ok || key == "" {
			return nil, fmt.Errorf("field %q must be in key=value form", p)
		}
		out = append(out, authsession.Field{Name: key, Value: value})
	}
	return out, nil
}

// resolveAuthSecrets parses repeatable key=ENV_VAR fields, reading the value
// from the environment so a secret never appears in the process arguments.
func resolveAuthSecrets(pairs []string) ([]authsession.Field, error) {
	out := make([]authsession.Field, 0, len(pairs))
	for _, p := range pairs {
		key, env, ok := strings.Cut(p, "=")
		key = strings.TrimSpace(key)
		env = strings.TrimSpace(env)
		if !ok || key == "" || env == "" {
			return nil, fmt.Errorf("secret %q must be in key=ENV_VAR form", p)
		}
		value := os.Getenv(env)
		if value == "" {
			return nil, fmt.Errorf("environment variable %s (for secret field %s) is unset or empty", env, key)
		}
		out = append(out, authsession.Field{Name: key, Value: value})
	}
	return out, nil
}

// parseAuthHeaders parses repeatable "Name: value" headers.
func parseAuthHeaders(pairs []string) ([]authsession.Header, error) {
	out := make([]authsession.Header, 0, len(pairs))
	for _, p := range pairs {
		name, value, ok := strings.Cut(p, ":")
		name = strings.TrimSpace(name)
		if !ok || name == "" {
			return nil, fmt.Errorf("header %q must be in \"Name: value\" form", p)
		}
		out = append(out, authsession.Header{Name: name, Value: strings.TrimSpace(value)})
	}
	return out, nil
}
