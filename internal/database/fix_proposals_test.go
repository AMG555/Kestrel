package database

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"kestrel/internal/autofix"

	"go.uber.org/zap"
)

func newFixProposalTestDB(t *testing.T) *DB {
	t.Helper()
	db, err := NewDB(t.TempDir()+"/fix-proposals.db", zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestFixProposalCRUDAndPendingOnlyDecision(t *testing.T) {
	db := newFixProposalTestDB(t)
	ctx := context.Background()
	if _, err := db.Exec(`SELECT 1 FROM fix_proposals LIMIT 1`); err != nil {
		t.Fatalf("fix_proposals table not created: %v", err)
	}

	created, err := db.CreateFixProposal(&FixProposal{
		Title:           "Fix header",
		Summary:         "password=supersecret999 in summary",
		Diff:            "--- a/a.go\n+++ b/a.go\n@@ -1 +1 @@\n-old\n+token=abcdefghijklmnop\n",
		Files:           []autofix.FileChange{{Path: "a.go", Action: "modify", NewSHA256: "abc", AddedLines: 1, RemovedLines: 1}},
		Verification:    autofix.Verification{Status: "passed", Ran: true, CommandsRun: 1, Tests: []autofix.TestResult{{Command: "go test ./...", Passed: true}}},
		CreatedBy:       "agent",
		CreatedByUserID: "u1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if created.ID == "" || created.Status != FixProposalStatusPending {
		t.Fatalf("created = %+v", created)
	}
	if strings.Contains(created.Diff, "abcdefghijklmnop") || strings.Contains(created.Summary, "supersecret999") {
		t.Fatalf("stored text not redacted: %+v", created)
	}
	if created.VerificationStatus != "passed" {
		t.Fatalf("verification status = %q", created.VerificationStatus)
	}
	if created.ReviewedAt != nil {
		t.Fatalf("new proposal should not be reviewed: %+v", created.ReviewedAt)
	}

	got, err := db.GetFixProposal(ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Title != "Fix header" || len(got.Files) != 1 || got.Files[0].Path != "a.go" {
		t.Fatalf("get = %+v", got)
	}
	if len(got.Verification.Tests) != 1 || !got.Verification.Tests[0].Passed {
		t.Fatalf("verification round trip = %+v", got.Verification)
	}
	if got.CreatedAt.IsZero() || !strings.HasPrefix(created.CreatedByUserID, "u1") {
		t.Fatalf("metadata missing: %+v", got)
	}

	decided, err := db.DecideFixProposal(ctx, created.ID, "approved", "reviewer1", "looks good token=secretvalue123")
	if err != nil {
		t.Fatal(err)
	}
	if decided.Status != FixProposalStatusApproved || decided.Reviewer != "reviewer1" {
		t.Fatalf("decided = %+v", decided)
	}
	if strings.Contains(decided.ReviewComment, "secretvalue123") {
		t.Fatalf("review comment not redacted: %q", decided.ReviewComment)
	}
	if decided.ReviewedAt == nil || decided.ReviewedAt.IsZero() {
		t.Fatalf("reviewed_at missing: %+v", decided)
	}
	if _, err := db.DecideFixProposal(ctx, created.ID, "rejected", "reviewer2", ""); !errors.Is(err, ErrFixProposalConflict) {
		t.Fatalf("second decision err = %v, want conflict", err)
	}
	if _, err := db.DecideFixProposal(ctx, "missing", "approved", "r", ""); !errors.Is(err, ErrFixProposalNotFound) {
		t.Fatalf("missing decision err = %v, want not found", err)
	}
	if _, err := db.DecideFixProposal(ctx, created.ID, "maybe", "r", ""); err == nil {
		t.Fatal("invalid decision accepted")
	}
	if _, err := db.GetFixProposal(ctx, "missing"); !errors.Is(err, ErrFixProposalNotFound) {
		t.Fatalf("missing get err = %v", err)
	}
}

func TestFixProposalListFilterPaginationAndBounds(t *testing.T) {
	db := newFixProposalTestDB(t)
	ctx := context.Background()
	for i, title := range []string{"one", "two", "three"} {
		if _, err := db.CreateFixProposal(&FixProposal{
			ID:        "p" + title,
			Title:     title,
			CreatedAt: time.Now().UTC().Add(time.Duration(i) * time.Second),
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.DecideFixProposal(ctx, "pthree", FixProposalStatusRejected, "rev", "no"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DecideFixProposal(ctx, "ptwo", FixProposalStatusApproved, "rev", "yes"); err != nil {
		t.Fatal(err)
	}

	all, err := db.ListFixProposals(ctx, FixProposalFilter{Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 || all[0].ID != "pthree" || all[1].ID != "ptwo" {
		t.Fatalf("unordered/unpaged list: %+v", all)
	}
	pending, err := db.ListFixProposals(ctx, FixProposalFilter{Status: FixProposalStatusPending})
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 || pending[0].ID != "pone" {
		t.Fatalf("pending list = %+v", pending)
	}
	rejected, err := db.ListFixProposals(ctx, FixProposalFilter{Status: FixProposalStatusRejected})
	if err != nil {
		t.Fatal(err)
	}
	if len(rejected) != 1 || rejected[0].ID != "pthree" {
		t.Fatalf("rejected list = %+v", rejected)
	}
	if n, err := db.CountFixProposals(ctx, ""); err != nil || n != 3 {
		t.Fatalf("count all = %d %v", n, err)
	}
	if n, err := db.CountFixProposals(ctx, FixProposalStatusApproved); err != nil || n != 1 {
		t.Fatalf("count approved = %d %v", n, err)
	}
	if _, err := db.ListFixProposals(ctx, FixProposalFilter{Status: "bogus"}); err == nil {
		t.Fatal("bogus status accepted")
	}
	if _, err := db.CountFixProposals(ctx, "bogus"); err == nil {
		t.Fatal("bogus status counted")
	}
	if _, err := db.CreateFixProposal(nil); err == nil {
		t.Fatal("nil proposal accepted")
	}
}
