package multiagent

import (
	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/schema"
)

// summarizationImageOmittedPlaceholder replaces a heavy binary multimodal part
// that is dropped from the retained trail after a compaction.
const summarizationImageOmittedPlaceholder = "[image omitted after context compaction]"

// isHeavyMultimodalPart reports whether a message part carries a bulky binary
// payload (an inline image/audio/video/file). Text and reasoning parts are
// cheap and are never dropped.
func isHeavyMultimodalPart(t schema.ChatMessagePartType) bool {
	switch t {
	case schema.ChatMessagePartTypeImageURL,
		schema.ChatMessagePartTypeAudioURL,
		schema.ChatMessagePartTypeVideoURL,
		schema.ChatMessagePartTypeFileURL:
		return true
	default:
		return false
	}
}

// stripImagePartsFromMessages returns an equivalent message list with heavy
// binary multimodal parts (images, audio, video, files) removed. After a
// compaction the retained recent trail is replayed on every subsequent turn, so
// a base64 image left in it is re-billed for the rest of the run; dropping it
// keeps the text and reasoning intact. The message itself (and thus any
// tool_call ↔ tool_result pairing keyed by id) is preserved.
//
// The original slice and messages are returned unchanged when there is nothing
// to strip, so callers can compare pointers to detect a no-op.
func stripImagePartsFromMessages(msgs []adk.Message) []adk.Message {
	if len(msgs) == 0 {
		return msgs
	}
	out := make([]adk.Message, len(msgs))
	changed := false
	for i, msg := range msgs {
		stripped := stripImagePartsFromMessage(msg)
		out[i] = stripped
		if stripped != msg {
			changed = true
		}
	}
	if !changed {
		return msgs
	}
	return out
}

// stripImagePartsFromMessage drops heavy binary parts from a single message's
// multimodal content, returning the original pointer when there is nothing to
// drop. Text and reasoning parts are kept verbatim; if stripping would leave a
// content list empty, a single text placeholder takes its place so the message
// stays renderable.
func stripImagePartsFromMessage(msg adk.Message) adk.Message {
	if msg == nil {
		return msg
	}
	stripInput := hasHeavyInputPart(msg.UserInputMultiContent)
	stripMulti := hasHeavyChatPart(msg.MultiContent)
	stripOutput := hasHeavyOutputPart(msg.AssistantGenMultiContent)
	if !stripInput && !stripMulti && !stripOutput {
		return msg
	}

	cp := *msg
	if stripInput {
		parts := make([]schema.MessageInputPart, 0, len(msg.UserInputMultiContent))
		for _, p := range msg.UserInputMultiContent {
			if !isHeavyMultimodalPart(p.Type) {
				parts = append(parts, p)
			}
		}
		if len(parts) == 0 {
			parts = append(parts, schema.MessageInputPart{Type: schema.ChatMessagePartTypeText, Text: summarizationImageOmittedPlaceholder})
		}
		cp.UserInputMultiContent = parts
	}
	if stripMulti {
		parts := make([]schema.ChatMessagePart, 0, len(msg.MultiContent))
		for _, p := range msg.MultiContent {
			if !isHeavyMultimodalPart(p.Type) {
				parts = append(parts, p)
			}
		}
		if len(parts) == 0 {
			parts = append(parts, schema.ChatMessagePart{Type: schema.ChatMessagePartTypeText, Text: summarizationImageOmittedPlaceholder})
		}
		cp.MultiContent = parts
	}
	if stripOutput {
		parts := make([]schema.MessageOutputPart, 0, len(msg.AssistantGenMultiContent))
		for _, p := range msg.AssistantGenMultiContent {
			if !isHeavyMultimodalPart(p.Type) {
				parts = append(parts, p)
			}
		}
		cp.AssistantGenMultiContent = parts
	}
	return &cp
}

func hasHeavyInputPart(parts []schema.MessageInputPart) bool {
	for _, p := range parts {
		if isHeavyMultimodalPart(p.Type) {
			return true
		}
	}
	return false
}

func hasHeavyChatPart(parts []schema.ChatMessagePart) bool {
	for _, p := range parts {
		if isHeavyMultimodalPart(p.Type) {
			return true
		}
	}
	return false
}

func hasHeavyOutputPart(parts []schema.MessageOutputPart) bool {
	for _, p := range parts {
		if isHeavyMultimodalPart(p.Type) {
			return true
		}
	}
	return false
}
