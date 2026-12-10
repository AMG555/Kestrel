package authorization

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"time"
)

// Status is the closed vocabulary describing whether an engagement is currently
// authorized. Only StatusAuthorized is a pass; every other value is a distinct,
// actionable reason, so a gate never has to guess why it refused.
type Status string

const (
	// StatusAuthorized means a recorded receipt covers the requested targets,
	// the requested scope text, and is inside its validity window.
	StatusAuthorized Status = "authorized"
	// StatusMissing means no authorization was ever recorded.
	StatusMissing Status = "missing"
	// StatusExpired means the covering receipt's validity window has ended.
	StatusExpired Status = "expired"
	// StatusRevoked means the covering receipt was explicitly withdrawn.
	StatusRevoked Status = "revoked"
	// StatusNotYetValid means the covering receipt's window has not started.
	StatusNotYetValid Status = "not_yet_valid"
	// StatusScopeMismatch means the receipt was granted against a different
	// scope document than the one now in force — the work drifted from what was
	// authorized.
	StatusScopeMismatch Status = "scope_mismatch"
	// StatusTargetMismatch means receipts exist but none covers the requested
	// targets.
	StatusTargetMismatch Status = "target_mismatch"
)

// Request asks whether work is authorized.
type Request struct {
	// Targets are the hosts/CIDRs the run intends to touch. Every one of them
	// must be covered by a single receipt.
	Targets []string
	// ScopeDigest is the SHA-256 of the scope document now in force. When set
	// and the receipt pinned a different digest, the verdict is a mismatch.
	ScopeDigest string
	Now         time.Time
}

// Verdict is the answer to a Request, with the facts that produced it.
type Verdict struct {
	Status Status `json:"status"`
	OK     bool   `json:"ok"`
	// ReceiptID and AuthorizedBy identify the receipt the verdict is about.
	ReceiptID    string   `json:"receipt_id,omitempty"`
	AuthorizedBy string   `json:"authorized_by,omitempty"`
	Organization string   `json:"organization,omitempty"`
	Engagement   string   `json:"engagement,omitempty"`
	Targets      []string `json:"targets,omitempty"`
	ValidFrom    string   `json:"valid_from,omitempty"`
	ExpiresAt    string   `json:"expires_at,omitempty"`
	RevokedAt    string   `json:"revoked_at,omitempty"`
	// ScopePinned reports whether the receipt recorded a scope digest, and
	// ScopeChecked whether a scope digest was available to compare against it.
	// Without a scope check an authorization is still valid, but it cannot be
	// proven to cover the exact scope text in force.
	ScopePinned  bool   `json:"scope_pinned"`
	ScopeChecked bool   `json:"scope_checked"`
	LogPath      string `json:"log_path,omitempty"`
	Reason       string `json:"reason"`
}

// Check evaluates the authorization log against the request. It never treats
// an unreadable or empty log as authorization.
func Check(log *Log, req Request) Verdict {
	now := req.Now
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()

	targets, _ := NormalizeTargets(req.Targets)
	verdict := Verdict{LogPath: logPath(log), ScopeChecked: strings.TrimSpace(req.ScopeDigest) != ""}

	if log.Empty() {
		verdict.Status = StatusMissing
		verdict.Reason = "no authorization receipt has been recorded"
		if log != nil && log.Missing {
			verdict.Reason = "no authorization log exists at " + log.Path
		}
		return verdict
	}

	covering := coveringReceipts(log, targets)
	if len(covering) == 0 {
		verdict.Status = StatusTargetMismatch
		if len(targets) == 0 {
			verdict.Reason = "no targets were given, so no receipt can be shown to cover this run"
		} else {
			// Name what is missing: a receipt must cover every target of the run,
			// so report the ones no single receipt covers.
			uncovered := uncoveredTargets(log, targets)
			if len(uncovered) == 0 {
				verdict.Reason = fmt.Sprintf("the targets %s are covered only by separate receipts; a single receipt must cover every target of the run",
					strings.Join(targets, ", "))
			} else {
				verdict.Reason = fmt.Sprintf("no recorded authorization covers all of %s (uncovered: %s)",
					strings.Join(targets, ", "), strings.Join(uncovered, ", "))
			}
		}
		return verdict
	}

	var failures []Verdict
	for _, r := range covering {
		v := evaluate(r, log, req, now)
		if v.OK {
			return v
		}
		failures = append(failures, v)
	}
	return worst(failures)
}

// Select returns the newest receipt that covers targets, whether or not it is
// currently valid, together with its verdict. It is used to attach the
// governing authorization to a report: the artifact should show the receipt and
// its real state (e.g. expired) rather than silently omit it.
func Select(log *Log, req Request) (*Receipt, Verdict) {
	if log.Empty() {
		return nil, Check(log, req)
	}
	targets, _ := NormalizeTargets(req.Targets)
	covering := coveringReceipts(log, targets)
	if len(covering) == 0 {
		return nil, Check(log, req)
	}
	r := covering[0]
	return r, evaluate(r, log, req, req.Now)
}

// SelectAny returns the newest recorded receipt, whether or not it is still
// valid. It is for callers that must attach "the authorization that governs
// this engagement" to an artifact without naming a target (a report export, a
// startup check). Nil is returned when no receipt was ever recorded.
func SelectAny(log *Log) *Receipt {
	if log.Empty() {
		return nil
	}
	sorted := make([]*Receipt, 0, len(log.Receipts))
	sorted = append(sorted, log.Receipts...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if !sorted[i].CreatedAt.Equal(sorted[j].CreatedAt) {
			return sorted[i].CreatedAt.After(sorted[j].CreatedAt)
		}
		return sorted[i].ID > sorted[j].ID
	})
	return sorted[0]
}

// CheckAny verifies that at least one recorded receipt is currently valid and
// was not revoked, without requiring a specific target. It is used at startup,
// when the engagement is known but the hosts it will touch are not yet.
func CheckAny(log *Log, scopeDigest string, now time.Time) Verdict {
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()
	req := Request{ScopeDigest: scopeDigest, Now: now}
	if log.Empty() {
		return Check(log, req)
	}
	sorted := make([]*Receipt, 0, len(log.Receipts))
	sorted = append(sorted, log.Receipts...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if !sorted[i].CreatedAt.Equal(sorted[j].CreatedAt) {
			return sorted[i].CreatedAt.After(sorted[j].CreatedAt)
		}
		return sorted[i].ID > sorted[j].ID
	})
	var failures []Verdict
	for _, r := range sorted {
		v := evaluate(r, log, req, now)
		if v.OK {
			return v
		}
		failures = append(failures, v)
	}
	return worst(failures)
}

func evaluate(r *Receipt, log *Log, req Request, now time.Time) Verdict {
	v := Verdict{
		ReceiptID:    r.ID,
		AuthorizedBy: r.AuthorizedBy,
		Organization: r.Organization,
		Engagement:   r.Engagement,
		Targets:      append([]string(nil), r.Targets...),
		ValidFrom:    formatTime(r.ValidFrom),
		ExpiresAt:    formatTime(r.ExpiresAt),
		ScopePinned:  strings.TrimSpace(r.ScopeDigest) != "",
		ScopeChecked: strings.TrimSpace(req.ScopeDigest) != "",
		LogPath:      logPath(log),
	}

	if rv := log.RevocationOf(r.ID); rv != nil {
		v.Status = StatusRevoked
		v.RevokedAt = formatTime(rv.RevokedAt)
		v.Reason = "the authorization was revoked"
		if rv.RevokedBy != "" {
			v.Reason += " by " + rv.RevokedBy
		}
		if rv.Reason != "" {
			v.Reason += ": " + rv.Reason
		}
		return v
	}
	if !r.ValidFrom.IsZero() && now.Before(r.ValidFrom) {
		v.Status = StatusNotYetValid
		v.Reason = "the authorization is not valid until " + formatTime(r.ValidFrom)
		return v
	}
	if r.Expired(now) {
		v.Status = StatusExpired
		v.Reason = "the authorization expired at " + formatTime(r.ExpiresAt)
		return v
	}
	if want := normalizeDigestOrEmpty(req.ScopeDigest); want != "" && r.ScopeDigest != "" && want != r.ScopeDigest {
		v.Status = StatusScopeMismatch
		v.Reason = fmt.Sprintf("the authorization was granted against scope %s but the scope in force is %s", shortDigest(r.ScopeDigest), shortDigest(want))
		return v
	}
	v.Status = StatusAuthorized
	v.OK = true
	switch {
	case !v.ScopePinned:
		v.Reason = "authorized; the receipt does not pin a scope digest"
	case !v.ScopeChecked:
		v.Reason = "authorized; the scope digest could not be compared (no scope supplied)"
	default:
		v.Reason = "authorized for the supplied scope"
	}
	return v
}

// failureRank orders multiple covering receipts that all fail, so the most
// actionable reason is reported: a withdrawal outranks a scope drift, which
// outranks a lapsed window.
var failureRank = map[Status]int{
	StatusRevoked:        5,
	StatusScopeMismatch:  4,
	StatusExpired:        3,
	StatusNotYetValid:    2,
	StatusTargetMismatch: 1,
	StatusMissing:        0,
}

func worst(verdicts []Verdict) Verdict {
	best := verdicts[0]
	for _, v := range verdicts[1:] {
		if failureRank[v.Status] > failureRank[best.Status] {
			best = v
		}
	}
	return best
}

// coveringReceipts returns the receipts that cover every requested target, newest
// first, so the most recently recorded grant governs.
func coveringReceipts(log *Log, targets []string) []*Receipt {
	sorted := make([]*Receipt, 0, len(log.Receipts))
	sorted = append(sorted, log.Receipts...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if !sorted[i].CreatedAt.Equal(sorted[j].CreatedAt) {
			return sorted[i].CreatedAt.After(sorted[j].CreatedAt)
		}
		return sorted[i].ID > sorted[j].ID
	})
	out := make([]*Receipt, 0, len(sorted))
	for _, r := range sorted {
		if coversAll(r, targets) {
			out = append(out, r)
		}
	}
	return out
}

// uncoveredTargets returns the requested targets that no recorded receipt
// covers at all.
func uncoveredTargets(log *Log, targets []string) []string {
	var out []string
	for _, t := range targets {
		covered := false
		for _, r := range log.Receipts {
			if covers(r, t) {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, t)
		}
	}
	return out
}

func coversAll(r *Receipt, targets []string) bool {
	if r == nil || len(targets) == 0 {
		return false
	}
	for _, t := range targets {
		if !covers(r, t) {
			return false
		}
	}
	return true
}

func covers(r *Receipt, target string) bool {
	host, cidr := normalizeTarget(target)
	if host == "" && cidr == nil {
		return false
	}
	for _, raw := range r.Targets {
		rh, rc := normalizeTarget(raw)
		if rc != nil {
			if cidr != nil && cidrContainsCIDR(rc, cidr) {
				return true
			}
			if ip := net.ParseIP(host); ip != nil && rc.Contains(ip) {
				return true
			}
			continue
		}
		if rh == "" {
			continue
		}
		if strings.HasPrefix(rh, "*.") {
			base := strings.TrimPrefix(rh, "*.")
			if host == base || strings.HasSuffix(host, "."+base) {
				return true
			}
			continue
		}
		if rh == host {
			return true
		}
	}
	return false
}

// normalizeTarget lowercases a target and splits it into a host and, when the
// target is a CIDR, the parsed network.
func normalizeTarget(raw string) (host string, cidr *net.IPNet) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "", nil
	}
	if _, network, err := net.ParseCIDR(s); err == nil {
		return "", network
	}
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	if ip := net.ParseIP(s); ip != nil {
		return ip.String(), nil
	}
	return s, nil
}

// cidrContainsCIDR reports whether outer contains every address in inner.
func cidrContainsCIDR(outer, inner *net.IPNet) bool {
	if outer == nil || inner == nil {
		return false
	}
	first := inner.IP.Mask(inner.Mask)
	last := make(net.IP, len(first))
	for i := range first {
		last[i] = first[i] | ^inner.Mask[i]
	}
	return outer.Contains(first) && outer.Contains(last)
}

func normalizeDigestOrEmpty(s string) string {
	d, err := normalizeDigest(s)
	if err != nil {
		return ""
	}
	return d
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func shortDigest(d string) string {
	d = strings.TrimPrefix(d, "sha256:")
	if len(d) > 12 {
		return d[:12] + "…"
	}
	return d
}

func logPath(log *Log) string {
	if log == nil {
		return ""
	}
	return log.Path
}

// Evaluate returns the verdict for one specific receipt, without searching for a
// newer one. It is used when a caller already knows which grant governs the
// artifact it is producing.
func Evaluate(log *Log, r *Receipt, req Request) Verdict {
	if r == nil {
		return Check(log, req)
	}
	if req.Now.IsZero() {
		req.Now = time.Now()
	}
	return evaluate(r, log, req, req.Now.UTC())
}
