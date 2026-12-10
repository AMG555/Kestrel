package authorization

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Record types in the append-only authorization log.
const (
	RecordTypeReceipt    = "receipt"
	RecordTypeRevocation = "revocation"
)

// Revocation withdraws a previously recorded receipt. It is appended, never
// edited in place, so the log keeps both the grant and its withdrawal.
type Revocation struct {
	Version   int       `json:"version"`
	ID        string    `json:"id"`
	ReceiptID string    `json:"receipt_id"`
	RevokedAt time.Time `json:"revoked_at"`
	RevokedBy string    `json:"revoked_by,omitempty"`
	Reason    string    `json:"reason,omitempty"`
}

// NewRevocation builds a content-addressed revocation record.
func NewRevocation(receiptID, revokedBy, reason string, now time.Time) (*Revocation, error) {
	id := strings.TrimSpace(receiptID)
	if id == "" {
		return nil, fmt.Errorf("revocation requires the id of the receipt to revoke")
	}
	if now.IsZero() {
		now = time.Now()
	}
	rv := &Revocation{
		Version:   SchemaVersion,
		ReceiptID: id,
		RevokedAt: now.UTC().Truncate(time.Second),
		RevokedBy: strings.TrimSpace(revokedBy),
		Reason:    strings.TrimSpace(reason),
	}
	rv.ID = rv.computeID()
	return rv, nil
}

func (rv *Revocation) computeID() string {
	clone := *rv
	clone.ID = ""
	b, err := json.Marshal(clone)
	if err != nil {
		return ""
	}
	return "rev-" + DigestBytes(b)[:32]
}

// Validate checks that a decoded revocation is self-consistent.
func (rv *Revocation) Validate() error {
	if rv == nil {
		return fmt.Errorf("revocation record is nil")
	}
	if strings.TrimSpace(rv.ReceiptID) == "" {
		return fmt.Errorf("revocation %q does not name a receipt", rv.ID)
	}
	if rv.Version == 0 {
		rv.Version = SchemaVersion
	}
	if rv.Version > SchemaVersion {
		return fmt.Errorf("revocation %q uses unsupported schema version %d", rv.ID, rv.Version)
	}
	if rv.ID == "" {
		rv.ID = rv.computeID()
		return nil
	}
	if want := rv.computeID(); want != rv.ID {
		return fmt.Errorf("revocation %q content does not match its id (computed %s): the record was modified", rv.ID, want)
	}
	return nil
}

// Log is the parsed, append-only authorization log.
type Log struct {
	// Path is where the log was read from (empty for an in-memory log).
	Path string
	// Missing is true when Path did not exist. An absent log is not an error —
	// it is an honest "no authorization was ever recorded" — so a gate can
	// report it as a missing authorization rather than a broken file.
	Missing     bool
	Receipts    []*Receipt
	Revocations []*Revocation
}

// Empty reports whether the log holds no receipts at all.
func (l *Log) Empty() bool { return l == nil || len(l.Receipts) == 0 }

// record is the on-disk envelope, so one file can hold grants and withdrawals.
type record struct {
	Type       string      `json:"type"`
	Receipt    *Receipt    `json:"receipt,omitempty"`
	Revocation *Revocation `json:"revocation,omitempty"`
}

// Load reads an authorization log. A missing file yields an empty log with
// Missing set, not an error; a malformed line is an error, because a corrupt
// log must never be read as "authorized".
func Load(path string) (*Log, error) {
	log := &Log{Path: path}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			log.Missing = true
			return log, nil
		}
		return nil, fmt.Errorf("cannot open authorization log %s: %w", path, err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var env record
		if err := json.Unmarshal([]byte(line), &env); err != nil {
			return nil, fmt.Errorf("%s line %d: malformed authorization record: %w", path, lineNo, err)
		}
		switch strings.ToLower(strings.TrimSpace(env.Type)) {
		case RecordTypeReceipt, "":
			if env.Receipt == nil {
				return nil, fmt.Errorf("%s line %d: receipt record has no receipt body", path, lineNo)
			}
			if err := env.Receipt.Validate(); err != nil {
				return nil, fmt.Errorf("%s line %d: %w", path, lineNo, err)
			}
			log.Receipts = append(log.Receipts, env.Receipt)
		case RecordTypeRevocation:
			if env.Revocation == nil {
				return nil, fmt.Errorf("%s line %d: revocation record has no revocation body", path, lineNo)
			}
			if err := env.Revocation.Validate(); err != nil {
				return nil, fmt.Errorf("%s line %d: %w", path, lineNo, err)
			}
			log.Revocations = append(log.Revocations, env.Revocation)
		default:
			return nil, fmt.Errorf("%s line %d: unknown authorization record type %q", path, lineNo, env.Type)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("cannot read authorization log %s: %w", path, err)
	}
	return log, nil
}

// AppendReceipt appends r to the log at path. It is idempotent: appending a
// receipt whose content address is already present is a no-op, so a retried
// command cannot duplicate a grant. The write is a single O_APPEND write, so
// concurrent appends cannot interleave within a record.
func AppendReceipt(path string, r *Receipt) (bool, error) {
	if err := r.Validate(); err != nil {
		return false, err
	}
	existing, err := Load(path)
	if err != nil {
		return false, err
	}
	for _, have := range existing.Receipts {
		if have.ID == r.ID {
			return false, nil
		}
	}
	return true, appendRecord(path, record{Type: RecordTypeReceipt, Receipt: r})
}

// AppendRevocation appends a revocation to the log at path, idempotently.
func AppendRevocation(path string, rv *Revocation) (bool, error) {
	if err := rv.Validate(); err != nil {
		return false, err
	}
	existing, err := Load(path)
	if err != nil {
		return false, err
	}
	for _, have := range existing.Revocations {
		if have.ID == rv.ID {
			return false, nil
		}
	}
	return true, appendRecord(path, record{Type: RecordTypeRevocation, Revocation: rv})
}

func appendRecord(path string, rec record) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("authorization log path is required")
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("cannot create authorization log directory: %w", err)
		}
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(rec); err != nil {
		return fmt.Errorf("cannot encode authorization record: %w", err)
	}
	payload := buf.Bytes()
	// If a previous write was interrupted mid-record, start on a fresh line so
	// one bad tail cannot corrupt the new record.
	needsNewline, err := fileLacksTrailingNewline(path)
	if err != nil {
		return err
	}
	if needsNewline {
		payload = append([]byte("\n"), payload...)
	}

	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("cannot open authorization log %s: %w", path, err)
	}
	defer f.Close()
	if _, err := f.Write(payload); err != nil {
		return fmt.Errorf("cannot append authorization record: %w", err)
	}
	return f.Sync()
}

func fileLacksTrailingNewline(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return false, err
	}
	if st.Size() == 0 {
		return false, nil
	}
	if _, err := f.Seek(-1, io.SeekEnd); err != nil {
		return false, err
	}
	last := make([]byte, 1)
	if _, err := f.Read(last); err != nil {
		return false, err
	}
	return last[0] != '\n', nil
}

// RevocationOf returns the revocation that withdrew receiptID, if any.
func (l *Log) RevocationOf(receiptID string) *Revocation {
	if l == nil {
		return nil
	}
	for _, rv := range l.Revocations {
		if rv.ReceiptID == receiptID {
			return rv
		}
	}
	return nil
}
