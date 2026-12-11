package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"kestrel/internal/apispec"
	"kestrel/internal/authorization"
	"kestrel/internal/clierr"
	"kestrel/internal/report"
)

// stringList is a repeatable string flag (-target a -target b).
type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

// authorizeOptions parameterises the `kestrel authorize` subcommand.
type authorizeOptions struct {
	// Action is record (default), verify, list, or revoke.
	Action       string
	Receipts     string
	AuthorizedBy string
	Organization string
	Engagement   string
	Targets      []string
	// SpecFiles are API specifications whose declared base URLs are added to
	// Targets, so a receipt can be recorded (or a verdict checked) for exactly
	// the surface the API says it exposes.
	SpecFiles    []string
	ScopeFile    string
	TermsFile    string
	ValidFrom    string
	Expires      string
	Note         string
	RecordedBy   string
	RevokeID     string
	RevokeReason string
	JSON         bool
}

// runAuthorizeCommand records, verifies, lists or revokes engagement
// authorizations. It is deliberately usable without a config file: recording
// permission to test must never depend on the rest of the deployment.
func runAuthorizeCommand(stdout io.Writer, opts authorizeOptions) error {
	path := strings.TrimSpace(opts.Receipts)
	if path == "" {
		path = "authorization-receipts.jsonl"
	}

	switch strings.ToLower(strings.TrimSpace(opts.Action)) {
	case "", "record":
		return runAuthorizeRecord(stdout, path, opts)
	case "verify":
		return runAuthorizeVerify(stdout, path, opts)
	case "list":
		return runAuthorizeList(stdout, path, opts)
	case "revoke":
		return runAuthorizeRevoke(stdout, path, opts)
	default:
		return clierr.New(clierr.CodeUsage,
			fmt.Sprintf("unknown authorize action %q (supported: record, verify, list, revoke)", opts.Action))
	}
}

func runAuthorizeRecord(stdout io.Writer, path string, opts authorizeOptions) error {
	now := time.Now().UTC()
	validFrom, err := parseAuthorizationTime(opts.ValidFrom, now)
	if err != nil {
		return clierr.Wrap(clierr.CodeUsage, err)
	}
	expires, err := parseAuthorizationTime(opts.Expires, now)
	if err != nil {
		return clierr.Wrap(clierr.CodeUsage, err)
	}

	recordedBy := strings.TrimSpace(opts.RecordedBy)
	if recordedBy == "" {
		recordedBy = defaultOperator()
	}

	targets, err := appendSpecTargets(opts.Targets, opts.SpecFiles)
	if err != nil {
		return clierr.Wrap(clierr.CodeUsage, err)
	}

	receipt, err := authorization.New(authorization.NewOptions{
		AuthorizedBy: opts.AuthorizedBy,
		Organization: opts.Organization,
		Engagement:   opts.Engagement,
		Targets:      targets,
		ScopeFile:    opts.ScopeFile,
		TermsFile:    opts.TermsFile,
		ValidFrom:    validFrom,
		ExpiresAt:    expires,
		Note:         opts.Note,
		RecordedBy:   recordedBy,
		Now:          now,
	})
	if err != nil {
		return clierr.Wrap(clierr.CodeUsage, err)
	}

	created, err := authorization.AppendReceipt(path, receipt)
	if err != nil {
		return clierr.Wrap(clierr.CodeAuthorizationInvalid, err)
	}

	if opts.JSON {
		return writeAuthorizeJSON(stdout, map[string]any{
			"ok":      true,
			"created": created,
			"path":    path,
			"receipt": receipt,
		})
	}

	verb := "Recorded"
	if !created {
		verb = "Already recorded"
	}
	fmt.Fprintf(stdout, "%s authorization %s\n", verb, receipt.ID)
	fmt.Fprintf(stdout, "  Log:           %s\n", path)
	fmt.Fprintf(stdout, "  Authorized by: %s\n", receipt.AuthorizedBy)
	if receipt.Organization != "" {
		fmt.Fprintf(stdout, "  Organization:  %s\n", receipt.Organization)
	}
	fmt.Fprintf(stdout, "  Targets:       %s\n", strings.Join(receipt.Targets, ", "))
	if receipt.ScopeFile != "" || receipt.ScopeDigest != "" {
		fmt.Fprintf(stdout, "  Scope:         %s\n", describeDigestRef(receipt.ScopeFile, receipt.ScopeDigest))
	}
	if receipt.TermsFile != "" || receipt.TermsDigest != "" {
		fmt.Fprintf(stdout, "  Terms:         %s\n", describeDigestRef(receipt.TermsFile, receipt.TermsDigest))
	}
	fmt.Fprintf(stdout, "  Valid:         %s\n", describeWindow(receipt.ValidFrom, receipt.ExpiresAt))
	return nil
}

func runAuthorizeVerify(stdout io.Writer, path string, opts authorizeOptions) error {
	log, err := authorization.Load(path)
	if err != nil {
		return clierr.Wrap(clierr.CodeAuthorizationInvalid, err)
	}
	scopeDigest, err := digestIfSet(opts.ScopeFile)
	if err != nil {
		return clierr.Wrap(clierr.CodeUsage, err)
	}
	targets, err := appendSpecTargets(opts.Targets, opts.SpecFiles)
	if err != nil {
		return clierr.Wrap(clierr.CodeUsage, err)
	}
	req := authorization.Request{
		Targets:     targets,
		ScopeDigest: scopeDigest,
		Now:         time.Now(),
	}
	verdict := authorization.Check(log, req)
	if opts.JSON {
		code := 0
		if !verdict.OK {
			code = 5
		}
		if err := writeAuthorizeJSON(stdout, map[string]any{
			"ok":        verdict.OK,
			"exit_code": code,
			"verdict":   verdict,
		}); err != nil {
			return err
		}
		if !verdict.OK {
			return clierr.New(clierr.CodeAuthorizationInvalid, verdict.Reason).
				WithDetails(map[string]any{"verdict": verdict})
		}
		return nil
	}

	printVerdict(stdout, verdict)
	if !verdict.OK {
		return clierr.New(clierr.CodeAuthorizationInvalid, verdict.Reason).
			WithDetails(map[string]any{"verdict": verdict})
	}
	return nil
}

func runAuthorizeList(stdout io.Writer, path string, opts authorizeOptions) error {
	log, err := authorization.Load(path)
	if err != nil {
		return clierr.Wrap(clierr.CodeAuthorizationInvalid, err)
	}
	now := time.Now().UTC()
	targets, err := appendSpecTargets(opts.Targets, opts.SpecFiles)
	if err != nil {
		return clierr.Wrap(clierr.CodeUsage, err)
	}
	req := authorization.Request{Targets: targets, Now: now}
	scopeDigest, err := digestIfSet(opts.ScopeFile)
	if err != nil {
		return clierr.Wrap(clierr.CodeUsage, err)
	}
	req.ScopeDigest = scopeDigest

	if opts.JSON {
		entries := make([]map[string]any, 0, len(log.Receipts))
		for _, r := range log.Receipts {
			v := authorization.Evaluate(log, r, req)
			entries = append(entries, map[string]any{
				"receipt_id":    r.ID,
				"authorized_by": r.AuthorizedBy,
				"targets":       r.Targets,
				"created_at":    r.CreatedAt,
				"expires_at":    r.ExpiresAt,
				"status":        v.Status,
				"ok":            v.OK,
			})
		}
		return writeAuthorizeJSON(stdout, map[string]any{
			"ok":          true,
			"path":        path,
			"receipts":    entries,
			"revocations": len(log.Revocations),
		})
	}

	if log.Empty() {
		fmt.Fprintf(stdout, "No authorization receipts recorded in %s\n", path)
		return nil
	}
	fmt.Fprintf(stdout, "Authorization log: %s\n\n", path)
	for _, r := range log.Receipts {
		v := authorization.Evaluate(log, r, req)
		icon := "ok"
		if !v.OK {
			icon = string(v.Status)
		}
		fmt.Fprintf(stdout, "  [%-16s] %s  by %s\n", icon, r.ID, r.AuthorizedBy)
		fmt.Fprintf(stdout, "  %-18s targets: %s\n", "", strings.Join(r.Targets, ", "))
		fmt.Fprintf(stdout, "  %-18s valid:   %s\n\n", "", describeWindow(r.ValidFrom, r.ExpiresAt))
	}
	return nil
}

func runAuthorizeRevoke(stdout io.Writer, path string, opts authorizeOptions) error {
	receiptID := strings.TrimSpace(opts.RevokeID)
	if receiptID == "" {
		return clierr.New(clierr.CodeUsage, "revoke requires -receipt <receipt-id>")
	}
	recordedBy := strings.TrimSpace(opts.RecordedBy)
	if recordedBy == "" {
		recordedBy = defaultOperator()
	}
	rv, err := authorization.NewRevocation(receiptID, recordedBy, opts.RevokeReason, time.Now())
	if err != nil {
		return clierr.Wrap(clierr.CodeUsage, err)
	}
	created, err := authorization.AppendRevocation(path, rv)
	if err != nil {
		return clierr.Wrap(clierr.CodeAuthorizationInvalid, err)
	}
	if opts.JSON {
		return writeAuthorizeJSON(stdout, map[string]any{
			"ok":         true,
			"created":    created,
			"revocation": rv,
		})
	}
	verb := "Revoked"
	if !created {
		verb = "Already revoked"
	}
	fmt.Fprintf(stdout, "%s %s (%s)\n", verb, rv.ReceiptID, rv.ID)
	if rv.Reason != "" {
		fmt.Fprintf(stdout, "  Reason: %s\n", rv.Reason)
	}
	fmt.Fprintf(stdout, "  Log:    %s\n", path)
	return nil
}

func printVerdict(w io.Writer, v authorization.Verdict) {
	mark := "NOT AUTHORIZED"
	if v.OK {
		mark = "AUTHORIZED"
	}
	fmt.Fprintf(w, "%s — %s\n", mark, v.Reason)
	if v.ReceiptID != "" {
		fmt.Fprintf(w, "  Receipt:       %s\n", v.ReceiptID)
	}
	if v.AuthorizedBy != "" {
		fmt.Fprintf(w, "  Authorized by: %s\n", v.AuthorizedBy)
	}
	if len(v.Targets) > 0 {
		fmt.Fprintf(w, "  Targets:       %s\n", strings.Join(v.Targets, ", "))
	}
	if v.ValidFrom != "" || v.ExpiresAt != "" {
		fmt.Fprintf(w, "  Valid:         %s → %s\n", orDash(v.ValidFrom), orDash(v.ExpiresAt))
	}
	if v.RevokedAt != "" {
		fmt.Fprintf(w, "  Revoked at:    %s\n", v.RevokedAt)
	}
	if v.ScopePinned {
		fmt.Fprintf(w, "  Scope pinned:  yes\n")
	}
}

// parseAuthorizationTime accepts RFC3339, a bare date, or a Go duration relative
// to now ("720h"). An empty value means "unset".
func parseAuthorizationTime(s string, now time.Time) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, nil
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02 15:04", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	if d, err := time.ParseDuration(s); err == nil {
		if d <= 0 {
			return time.Time{}, fmt.Errorf("duration %q must be positive", s)
		}
		return now.Add(d).UTC().Truncate(time.Second), nil
	}
	return time.Time{}, fmt.Errorf("cannot parse time %q (use RFC3339, YYYY-MM-DD, or a duration like 720h)", s)
}

func digestIfSet(path string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", nil
	}
	d, err := authorization.DigestFile(path)
	if err != nil {
		return "", fmt.Errorf("cannot digest %s: %w", path, err)
	}
	return d, nil
}

func describeDigestRef(path, digest string) string {
	ref := strings.TrimSpace(path)
	if ref == "" {
		ref = "(inline)"
	}
	if digest == "" {
		return ref
	}
	return fmt.Sprintf("%s (sha256:%s)", ref, digest)
}

func describeWindow(from, to time.Time) string {
	start := "(unset)"
	if !from.IsZero() {
		start = from.UTC().Format("2006-01-02 15:04 UTC")
	}
	if to.IsZero() {
		return start + " → (no expiry)"
	}
	return start + " → " + to.UTC().Format("2006-01-02 15:04 UTC")
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func defaultOperator() string {
	for _, key := range []string{"USER", "LOGNAME"} {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			return v
		}
	}
	return "cli-operator"
}

func writeAuthorizeJSON(w io.Writer, payload map[string]any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(payload)
}

// appendSpecTargets expands a target list with the base URLs declared by any
// supplied API specifications, so a receipt can be recorded for — or a verdict
// checked against — exactly the surface the API says it exposes. A
// specification that cannot be read, or that declares no absolute base URL, is
// a usage error: authorizing a surface we could not read would authorize the
// wrong thing.
func appendSpecTargets(targets, specFiles []string) ([]string, error) {
	out := append([]string{}, targets...)
	for _, file := range specFiles {
		file = strings.TrimSpace(file)
		if file == "" {
			continue
		}
		spec, err := apispec.Load(file)
		if err != nil {
			return nil, fmt.Errorf("cannot read API specification: %w", err)
		}
		if len(spec.BaseURLs) == 0 {
			return nil, fmt.Errorf("API specification %s declares no absolute base URL (%s)", file, strings.Join(spec.Unresolved, ", "))
		}
		out = append(out, spec.BaseURLs...)
	}
	return out, nil
}

// loadAuthorizationEvidence resolves the receipt that governs an exported
// artifact. An explicitly supplied log with no matching receipt is an error: a
// report must not silently drop the authorization it was asked to carry.
func loadAuthorizationEvidence(receiptsPath, scopeFile string, targets []string) (*report.AuthorizationEvidence, error) {
	path := strings.TrimSpace(receiptsPath)
	if path == "" {
		return nil, nil
	}
	log, err := authorization.Load(path)
	if err != nil {
		return nil, err
	}
	scopeDigest, err := digestIfSet(scopeFile)
	if err != nil {
		return nil, err
	}
	req := authorization.Request{Targets: targets, ScopeDigest: scopeDigest, Now: time.Now()}

	var receipt *authorization.Receipt
	var verdict authorization.Verdict
	if len(targets) > 0 {
		receipt, verdict = authorization.Select(log, req)
		if receipt == nil {
			return nil, fmt.Errorf("no authorization receipt in %s covers %s", path, strings.Join(targets, ", "))
		}
	} else {
		receipt = authorization.SelectAny(log)
		if receipt == nil {
			return nil, fmt.Errorf("no authorization receipt recorded in %s", path)
		}
		verdict = authorization.Evaluate(log, receipt, req)
	}
	return &report.AuthorizationEvidence{Receipt: receipt, Verdict: verdict}, nil
}
