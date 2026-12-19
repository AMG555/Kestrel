# Lossless tool-output token optimization

Long agent runs repeatedly send earlier tool results back to the model. The
optional tool-output optimizer shrinks that **model-facing** copy without
changing what tools returned, what was stored, or which tool calls ran. It is
opt-in and off by default.

```yaml
multi_agent:
  eino_middleware:
    token_optimize_enable: true
    token_optimize_min_dedup_bytes: 256
```

With `token_optimize_enable: false` (the default) no optimizer middleware is
installed on either the classic or agentic Eino tail pipeline, and model input is
byte-for-byte unchanged. Enabling it does **not** grant new tools, send network
requests, execute commands, or call a tokenizer; it only rewrites tool-result
text already present in the model input state.

## What it rewrites

The optimizer runs on every non-`tool_search` text tool result in the
model-facing message state and applies three deterministic, idempotent rules in
order:

1. **Strip well-formed ANSI escape sequences** — CSI sequences (`ESC [` followed
   by parameter/intermediate bytes and a final byte) and OSC sequences
   terminated by BEL or `ESC \`. Unrecognized or unterminated escape sequences
   are left intact, so binary or malformed output is never truncated. Because
   stripping is textual, a literal terminal escape sequence inside a JSON string
   is also removed.
2. **Compact valid JSON object/array results** — if the whole result is valid
   JSON starting with `{` or `[`, insignificant whitespace is removed with Go's
   `json.Compact`. String contents, key order and number literals are preserved;
   scalar JSON, invalid JSON and non-JSON output are untouched.
3. **Collapse exact duplicate long results** — after the first two steps, any
   result whose normalized text is at least `token_optimize_min_dedup_bytes`
   (default 256, minimum 64) and occurs more than once in the same model input
   has its earlier occurrences replaced by a short marker:

   ```text
   [duplicate tool output omitted: identical to a later tool result in this context (bytes=..., sha256=...)]
   ```

   The **latest** occurrence is always kept in full, so dropping older rounds
   later can never leave a marker pointing at content that is gone. Duplicate
   matching uses the full SHA-256 of the normalized text; the shortened hash in
   the marker is only a stable reference hint. A result is never replaced when
   the marker would not be shorter than the result itself.

Framework-parsed `tool_search` results are skipped so dynamic tool loading keeps
working. Existing duplicate markers are left untouched, and an existing
untrusted-output boundary frame is preserved byte-for-byte around the rewritten
payload.

## Ordering and prompt-cache stability

The optimizer is appended to both Eino chat-model tail pipelines **after**
summarization, soft model-input budgeting, tool-call/result reconciliation,
orphan pruning and `tool_search` repair, and **before** untrusted-output
framing, the run-spend guard, input-composition telemetry and the model-facing
trace snapshot. Telemetry therefore reports the optimized composition, and the
untrusted-output boundary still frames the final text sent to the model.

The transform is deterministic and idempotent: running it again on already
optimized messages changes nothing, so resumed runs and repeated model calls
keep a byte-stable history. Markers reference content by hash and retained size,
never by message or call ordinal, so dropping old rounds does not churn earlier
markers in the prompt prefix. This keeps the history friendly to Anthropic
prompt caching, which marks the stable system-plus-tools prefix (`prompt_cache`).

## What is logged

When the pass changes anything, one info-level entry is emitted with counters
only — never tool content:

- `phase`
- `tool_results`, `bytes_before`, `bytes_after`, `saved_bytes`
- `ansi_sequences_stripped`
- `json_results_minified`
- `duplicate_results_collapsed`

These are byte counts, not provider token counts. They indicate direction and
magnitude, not an exact tokenizer or billing delta; provider usage remains the
authoritative measure in the token-usage API and cost estimate.

## Relationship to other token controls

The optimizer is one layer among several complementary controls:

- **Prompt caching** (`openai.prompt_cache`) marks the stable Anthropic
  system-plus-tools prefix with cache breakpoints so repeated turns pay the
  cached rate.
- **Tool search** (`tool_search_enable`) and `tool_description_mode` keep the
  tool list small until a tool is needed.
- **Reduction** (`reduction_enable`) truncates or spills oversized tool output
  to files under `tmp/reduction` (the original stays retrievable).
- **Summarization** and **model-input soft budgets** compact older context when
  the window is under pressure.

Unlike reduction and summarization, the optimizer neither drops nor summarizes
content semantically; it removes formatting noise and exact repetition. It does
not replace those mechanisms and does not change findings, evidence, coverage,
audit records or tool-execution storage. It creates no findings and counts in no
coverage ledger.

## Limits and caveats

- Only tool-result text in the model input state is rewritten. System prompts,
  user/assistant messages, tool arguments and `tool_search` results are left
  unchanged.
- Byte savings do not map exactly to token savings across tokenizers, and
  provider prompt-cache accounting is independent of this pass.
- The ciphertext-free marker keeps triage usable, but an agent that needs the
  exact earlier bytes can re-run the tool or read the recorded tool execution;
  stored output is not modified.
- If several long tool results are identical, only the latest occurrence is
  guaranteed to remain verbatim in the prompt.
- Malformed ANSI escapes, invalid JSON and whitespace inside string values are
  preserved rather than guessed at.

## Verification

Tests cover disabled-by-default wiring in both tail pipelines, ANSI
CSI/OSC stripping and malformed-escape preservation, JSON compaction without
value/key-order changes, duplicate collapse to the latest occurrence with
marker-size guard, the configured threshold and clamping, untrusted-frame
preservation and cross-pass idempotence, `tool_search` exclusion, original
message non-mutation, and config default-off/opt-in loading:

```bash
go test ./internal/multiagent ./internal/config
```
