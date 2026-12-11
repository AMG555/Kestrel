// Package fpshare builds an anonymized, shareable corpus of suppressed false
// positives. It exists so an operator can contribute "this kind of finding is a
// false positive" to a shared corpus without shipping the evidence that made it
// a finding: hostnames, target URLs, titles, reasons, actors and the raw
// evidence are never emitted. What survives is a closed-vocabulary severity, an
// optional non-identifying rule token, and keyed hashes that let a recipient
// dedupe and correlate patterns.
package fpshare

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"kestrel/internal/database"
	"kestrel/internal/report"
)

// Version is the schema version of the emitted corpus.
const Version = "kestrel-fpshare/1"

// MinKeyLength is the shortest accepted sharing key. The corpus hashes titles
// and rule identifiers, and a title is short and often guessable, so an
// unkeyed (or trivially keyed) hash is reversible by brute force and would be
// an anonymization no-op. A keyed hash (HMAC-SHA256) is required, and a key
// shorter than this is refused rather than silently accepted.
const MinKeyLength = 16

// Record is one anonymized false-positive pattern. It deliberately carries no
// hostname, target, title, free text, evidence or identity — only a
// closed-vocabulary severity, an optional non-identifying rule token, and a
// keyed pattern hash.
type Record struct {
	RuleID      string `json:"rule_id,omitempty"`
	Severity    string `json:"severity"`
	PatternHash string `json:"pattern_hash"`
}

// Corpus is a versioned set of anonymized false-positive patterns.
type Corpus struct {
	Version string   `json:"version"`
	Records []Record `json:"records"`
}

// safeRuleToken matches a rule identifier that cannot be a hostname or free
// text: it allows only letters, digits, hyphens and underscores, starts with an
// alphanumeric, and is bounded in length. A value with a dot (a hostname), a
// space or any other punctuation is dropped rather than shared.
var safeRuleToken = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// Build assembles an anonymized corpus from the findings that are present in
// the suppression set. suppressed maps a finding fingerprint (see
// report.FindingFingerprint) to its reason; only the membership is used — the
// reason is never read, let alone emitted. It returns an error when the key is
// missing or too short, so an unkeyed export cannot silently masquerade as
// anonymization.
func Build(findings []*database.Vulnerability, suppressed map[string]string, key []byte) (*Corpus, error) {
	if len(key) < MinKeyLength {
		return nil, fmt.Errorf("anonymized sharing requires a key of at least %d bytes: an unkeyed hash of a short title is reversible, so it would not anonymize anything", MinKeyLength)
	}

	seen := make(map[string]struct{})
	records := make([]Record, 0, len(findings))
	for _, v := range findings {
		if v == nil {
			continue
		}
		if _, ok := suppressed[report.FindingFingerprint(v)]; !ok {
			continue
		}
		rec := Record{
			RuleID:      ruleToken(v.Type),
			Severity:    severityLabel(v.Severity),
			PatternHash: keyedHash(key, patternBasis(v)),
		}
		dedupe := rec.RuleID + "\x00" + rec.Severity + "\x00" + rec.PatternHash
		if _, ok := seen[dedupe]; ok {
			continue
		}
		seen[dedupe] = struct{}{}
		records = append(records, rec)
	}

	sort.Slice(records, func(i, j int) bool {
		if records[i].PatternHash != records[j].PatternHash {
			return records[i].PatternHash < records[j].PatternHash
		}
		if records[i].RuleID != records[j].RuleID {
			return records[i].RuleID < records[j].RuleID
		}
		return records[i].Severity < records[j].Severity
	})
	return &Corpus{Version: Version, Records: records}, nil
}

// Marshal serializes a corpus as JSON.
func Marshal(c *Corpus, pretty bool) ([]byte, error) {
	if c == nil {
		return nil, fmt.Errorf("corpus is nil")
	}
	if pretty {
		return json.MarshalIndent(c, "", "  ")
	}
	return json.Marshal(c)
}

// ruleToken returns the finding type when it is a non-identifying token, and an
// empty string otherwise. It never falls back to the title: a title is the
// free text this package exists to withhold.
func ruleToken(vulnType string) string {
	t := strings.TrimSpace(vulnType)
	if safeRuleToken.MatchString(t) {
		return t
	}
	return ""
}

// severityLabel maps a severity to the closed vocabulary, naming anything
// outside it "unrated" rather than guessing a band.
func severityLabel(severity string) string {
	if database.IsKnownFindingSeverity(severity) {
		return database.NormalizeFindingSeverity(severity)
	}
	return "unrated"
}

// patternBasis is the host-independent, target-independent identity of an
// FP pattern: its rule identifier and its normalized title. The same pattern
// seen on two different hosts hashes identically, so a corpus dedupes patterns
// without ever recording where they were found.
func patternBasis(v *database.Vulnerability) string {
	rule := strings.ToLower(strings.TrimSpace(report.NormalizeRuleID(v.Type, v.Title)))
	title := strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(v.Title)), " "))
	return rule + "\x00" + title
}

// keyedHash is HMAC-SHA256(key, value) as lowercase hex.
func keyedHash(key []byte, value string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(value))
	return hex.EncodeToString(mac.Sum(nil))
}
