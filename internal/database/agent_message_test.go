package database

import (
	"path/filepath"
	"testing"

	"kestrel/internal/mailbox"

	"go.uber.org/zap"
)

func newMailboxTestDB(t *testing.T) *DB {
	t.Helper()
	db, err := NewDB(filepath.Join(t.TempDir(), "mailbox.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestSendAgentMessageNormalizesAndStamps(t *testing.T) {
	db := newMailboxTestDB(t)
	sent, err := db.SendAgentMessage(&mailbox.Message{
		ConversationID: "conv-1",
		FromAgent:      " Coordinator ",
		ToAgent:        " recon ",
		Body:           "  look at /admin  ",
		Kind:           "REQUEST",
	})
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	if sent.ID == "" {
		t.Fatal("id was not stamped")
	}
	if sent.Status != mailbox.StatusPending {
		t.Fatalf("status = %q, want pending", sent.Status)
	}
	if sent.CreatedAt.IsZero() {
		t.Fatal("creation time was not stamped")
	}
	if sent.FromAgent != "Coordinator" || sent.ToAgent != "recon" || sent.Body != "look at /admin" {
		t.Fatalf("message not normalized: %+v", sent)
	}
	if sent.Kind != mailbox.KindRequest {
		t.Fatalf("kind = %q", sent.Kind)
	}

	got, err := db.GetAgentMessage(sent.ID)
	if err != nil || got == nil {
		t.Fatalf("get: %+v err=%v", got, err)
	}
	if got.Body != "look at /admin" {
		t.Fatalf("round-trip body = %q", got.Body)
	}
}

func TestSendAgentMessageRejectsInvalid(t *testing.T) {
	db := newMailboxTestDB(t)
	if _, err := db.SendAgentMessage(&mailbox.Message{FromAgent: "a", ToAgent: "a", Body: "x"}); err == nil {
		t.Fatal("a self-send should be rejected")
	}
	if _, err := db.SendAgentMessage(nil); err == nil {
		t.Fatal("a nil message should be rejected")
	}
}

func TestListAgentMessagesFiltersAndDoesNotMutate(t *testing.T) {
	db := newMailboxTestDB(t)
	for _, body := range []string{"one", "two"} {
		if _, err := db.SendAgentMessage(&mailbox.Message{
			ConversationID: "c1", FromAgent: "orch", ToAgent: "worker", Body: body, Kind: mailbox.KindRequest,
		}); err != nil {
			t.Fatal(err)
		}
	}
	// A message for a different recipient and a different conversation must not appear.
	if _, err := db.SendAgentMessage(&mailbox.Message{ConversationID: "c1", FromAgent: "orch", ToAgent: "other", Body: "x", Kind: mailbox.KindNote}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SendAgentMessage(&mailbox.Message{ConversationID: "c2", FromAgent: "orch", ToAgent: "worker", Body: "y", Kind: mailbox.KindNote}); err != nil {
		t.Fatal(err)
	}

	msgs, err := db.ListAgentMessages("c1", "worker", false, 0)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(msgs) != 2 {
		t.Fatalf("list = %d messages, want 2", len(msgs))
	}
	// Listing is read-only: nothing was delivered.
	if count, _ := db.CountPendingAgentMessages("c1", "worker"); count != 2 {
		t.Fatalf("list mutated the mailbox: pending=%d", count)
	}
}

func TestClaimAgentMessagesDeliversOnce(t *testing.T) {
	db := newMailboxTestDB(t)
	if _, err := db.SendAgentMessage(&mailbox.Message{ConversationID: "c", FromAgent: "a", ToAgent: "w", Body: "hi", Kind: mailbox.KindNote}); err != nil {
		t.Fatal(err)
	}

	first, err := db.ClaimAgentMessages("c", "w", 0)
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	if len(first) != 1 {
		t.Fatalf("first claim = %d, want 1", len(first))
	}
	if first[0].Status != mailbox.StatusDelivered || first[0].DeliveredAt.IsZero() {
		t.Fatalf("message not marked delivered: %+v", first[0])
	}

	// A second claim sees nothing: the message is no longer pending.
	second, err := db.ClaimAgentMessages("c", "w", 0)
	if err != nil {
		t.Fatalf("second claim: %v", err)
	}
	if len(second) != 0 {
		t.Fatalf("second claim = %d messages, want 0", len(second))
	}

	// include_delivered shows it without changing status.
	all, err := db.ListAgentMessages("c", "w", true, 0)
	if err != nil || len(all) != 1 {
		t.Fatalf("include-delivered list = %+v err=%v", all, err)
	}
	if all[0].Status != mailbox.StatusDelivered {
		t.Fatalf("status = %q, want delivered", all[0].Status)
	}
}

func TestAckAgentMessage(t *testing.T) {
	db := newMailboxTestDB(t)
	sent, err := db.SendAgentMessage(&mailbox.Message{ConversationID: "c", FromAgent: "a", ToAgent: "w", Body: "hi", Kind: mailbox.KindNote})
	if err != nil {
		t.Fatal(err)
	}
	if acked, err := db.AckAgentMessage(sent.ID); err != nil || !acked {
		t.Fatalf("first ack = %v err=%v", acked, err)
	}
	if acked, err := db.AckAgentMessage(sent.ID); err != nil || acked {
		t.Fatalf("second ack should report false: %v err=%v", acked, err)
	}
	got, _ := db.GetAgentMessage(sent.ID)
	if got == nil || got.Status != mailbox.StatusAcked {
		t.Fatalf("status = %+v", got)
	}
	if _, err := db.AckAgentMessage(""); err == nil {
		t.Fatal("acking with no id should fail")
	}
}

func TestGetAgentMessageMissingIsNil(t *testing.T) {
	db := newMailboxTestDB(t)
	got, err := db.GetAgentMessage("does-not-exist")
	if err != nil || got != nil {
		t.Fatalf("missing = %+v err=%v", got, err)
	}
	if _, err := db.GetAgentMessage(""); err == nil {
		t.Fatal("get with no id should fail")
	}
}
