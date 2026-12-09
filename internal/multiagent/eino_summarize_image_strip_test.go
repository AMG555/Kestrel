package multiagent

import (
	"testing"

	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/schema"
)

func TestStripImagePartsFromMessage_DropsOnlyBinaryParts(t *testing.T) {
	msg := &schema.Message{
		Role: schema.User,
		UserInputMultiContent: []schema.MessageInputPart{
			{Type: schema.ChatMessagePartTypeText, Text: "look at this screenshot"},
			{Type: schema.ChatMessagePartTypeImageURL, Image: &schema.MessageInputImage{}},
			{Type: schema.ChatMessagePartTypeFileURL, File: &schema.MessageInputFile{}},
		},
	}
	out := stripImagePartsFromMessage(msg)
	if out == msg {
		t.Fatal("expected a copy when there is a binary part to drop")
	}
	if len(out.UserInputMultiContent) != 1 {
		t.Fatalf("expected only the text part to survive, got %d parts", len(out.UserInputMultiContent))
	}
	if out.UserInputMultiContent[0].Text != "look at this screenshot" {
		t.Fatalf("text part changed: %+v", out.UserInputMultiContent[0])
	}
	// Input message is not mutated.
	if len(msg.UserInputMultiContent) != 3 {
		t.Fatal("original message must not be mutated")
	}
}

func TestStripImagePartsFromMessage_KeepsTextAndReasoning(t *testing.T) {
	msg := &schema.Message{
		Role: schema.Assistant,
		AssistantGenMultiContent: []schema.MessageOutputPart{
			{Type: schema.ChatMessagePartTypeText, Text: "answer"},
			{Type: schema.ChatMessagePartTypeReasoning, Text: "chain of thought"},
		},
	}
	if out := stripImagePartsFromMessage(msg); out != msg {
		t.Fatal("text/reasoning-only message must be returned unchanged")
	}
}

func TestStripImagePartsFromMessage_ImageOnlyBecomesPlaceholder(t *testing.T) {
	msg := &schema.Message{
		Role: schema.Tool,
		MultiContent: []schema.ChatMessagePart{
			{Type: schema.ChatMessagePartTypeImageURL, ImageURL: &schema.ChatMessageImageURL{}},
		},
	}
	out := stripImagePartsFromMessage(msg)
	if len(out.MultiContent) != 1 || out.MultiContent[0].Type != schema.ChatMessagePartTypeText {
		t.Fatalf("an image-only message should become a text placeholder, got %+v", out.MultiContent)
	}
	if out.MultiContent[0].Text != summarizationImageOmittedPlaceholder {
		t.Fatalf("unexpected placeholder: %q", out.MultiContent[0].Text)
	}
}

func TestStripImagePartsFromMessages_PreservesPairingAndNoOp(t *testing.T) {
	assistant := &schema.Message{
		Role:      schema.Assistant,
		ToolCalls: []schema.ToolCall{{ID: "call-1", Function: schema.FunctionCall{Name: "screenshot", Arguments: "{}"}}},
	}
	toolWithImage := &schema.Message{
		Role:       schema.Tool,
		ToolCallID: "call-1",
		MultiContent: []schema.ChatMessagePart{
			{Type: schema.ChatMessagePartTypeImageURL, ImageURL: &schema.ChatMessageImageURL{}},
		},
	}
	out := stripImagePartsFromMessages([]adk.Message{assistant, toolWithImage})
	if len(out) != 2 {
		t.Fatalf("expected the pairing to be preserved, got %d messages", len(out))
	}
	if out[1].ToolCallID != "call-1" {
		t.Fatalf("tool_call_id lost: %q", out[1].ToolCallID)
	}
	if out[0] != assistant {
		t.Fatal("the image-free assistant message should be returned unchanged")
	}

	// No-op case returns the same slice pointer.
	plain := []adk.Message{schema.UserMessage("hello")}
	if got := stripImagePartsFromMessages(plain); &got[0] != &plain[0] {
		t.Fatal("a message list without binary parts should be returned unchanged")
	}
}
