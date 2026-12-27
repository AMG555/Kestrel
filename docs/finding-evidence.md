# Finding evidence and provenance

A finding is only worth the bytes behind it. An autonomous agent can write a
response header that looks exactly like the real one — in a live assessment the
model recorded a `Set-Cookie` header from an endpoint that had returned `404`
and set no such cookie. The record had every required field, a plausible impact
and a high confidence. Nothing in the schema could tell it apart from a real
finding.

Kestrel now checks evidence provenance at record time.

## What is checked

`record_vulnerability` reads the tool executions of the conversation the finding
belongs to and looks for the claimed evidence in what the tools actually
returned:

- the tool arguments (a request URL, a payload that was sent),
- the tool result (response headers, status lines, body fragments, command
  output),
- the error text and any partial output.

A finding is accepted when at least one distinctive evidence line — 24
characters or more, after case, whitespace and ANSI color are normalized —
appears in the **output** the tool returned. A request line or payload in the
tool arguments proves the call happened, not that the response contained what
the finding claims, so arguments alone are not enough. The target host must also
appear in a tool call, so a finding cannot be recorded against a host the
session never touched.

Quoted response-header claims are checked individually, so one real line cannot
carry an invented one beside it. A line such as `x-frame-options: ALLOWALL` is
compared against the headers present in the conversation's tool output (case
and whitespace normalized); request-block headers and explicit absence
statements are handled separately, and URL/path-only prose is not accepted as
proof of response bytes. Even inside a response block, only plausible header
names are treated as header claims, so a body or error line such as
`Error: SQLITE_ERROR: near ...` is not misread as an invented response header.
If the claimed header value was not observed, the record is refused even when
another quoted body or header line is genuine. The
same bounded placeholder rule applies to optional identifiers: a bare `None`,
`N/A`, `null`, `nil` or `-` in an optional CWE/CVE field is treated as omitted,
while a mixed list containing a placeholder still fails closed.

Compressed response bodies are handled without weakening the gate. If a tool
prints a gzip, zlib-wrapped deflate or raw deflate body directly, as base64 or
as a `\xHH` byte-escape string, the gate makes bounded decoding attempts (at
most 512 KiB scanned input, 1 MiB decoded output, 8 text-like variants) and
matches quoted evidence against both the raw output and the decoded body. A
quote that appears only in the decoded response is accepted; a quote that appears
only in the agent's text is still refused, and corrupt, binary or oversized
streams simply yield no decoded variant.

Prose, numbering, bullet markers and summary lines are allowed around the
evidence; the check is strict about content, not formatting. A request line and
a response excerpt together are the strongest form, because they let a reader
reproduce the issue without guessing.

## The finding keeps the receipt

Passing the gate is not the end of the check. The gate already knows which
recorded tool execution produced the matching bytes; `record_vulnerability` now
binds that execution's output to the new finding as a content-addressed
artifact (`role=proof`, `origin=machine_observed`, `source_execution_id=…`).
The finding's proof strength becomes `captured` rather than `reported`, the
report prints the receipt (hash, size and the execution it came from) and
re-hashes it at export, and a re-observation from the same execution merges
instead of appending a second copy. Output larger than the 64 KiB artifact cap
is represented by the matching line with a note, so the stored bytes are always
the bytes the hash covers.

That distinction matters to a reader: `reported` means "the record exists";
`captured` means "Kestrel holds the bytes it read and can prove they have not
changed". The quote in the finding is still the agent's, but the receipt beside
it is the platform's.

The console reads the same artifacts: expanding a finding in **Findings** calls
`GET /api/vulnerabilities/:id/evidence`, re-computes each hash from the stored
bytes, and shows the role, origin, size, source execution and the captured
request/response. A finding with no capture says so, so an empty panel is never
mistaken for a clean one.

## Limits of the gate

Provenance and receipts are deterministic, non-LLM checks, but they prove **traceability of bytes**, not the truth of the interpretation. They cannot decide whether observed response bytes actually demonstrate a vulnerability, whether the impact and severity are correctly argued, whether a different payload would have succeeded, or whether a clean result means the target is safe. The model still chooses what to test, reads the output and writes the claim, so false positives, overstated severity, missed checks and variable planning quality remain possible depending on the model, target and configured tools. Only a separate non-LLM positive signal is recorded as `verified`, and even that covers the specific observed check rather than the whole finding narrative. Human review is still required.

## What happens when it fails

A request-only claim is refused even when the request line itself is real:
seeing that a URL was fetched says nothing about what came back. The record is
refused, nothing is written, and the tool returns an actionable error:

```
error: evidence provenance check failed: none of the quoted evidence was
returned by a tool in this conversation. Do not write headers, cookies, status
lines or response bodies you did not observe. Re-run the exact request now and
paste a line from the actual tool output ...
```

The agent can then re-run the request and record what it sees. A refused call is
logged with the conversation, title and target, so an operator can see that the
guard fired.

## When there is no tool output

A finding recorded by hand through the API has no tool history to check. The
gate cannot verify it and does not block it, but a `high` confidence is lowered
to `low`: without observed output, "high confidence" is a guess. Manual records
should say in the evidence how the conclusion was reached.

## Severity follows demonstrated impact

Provenance proves what was observed, not what it means. An unhandled SQL error
on a quote is a real signal that the query is not parameterised; it is not proof
of authentication bypass, data theft or code execution. The record tool and the
agent system prompt both say so: `critical` requires impact that was actually
demonstrated, and an error or anomalous status alone is at most `high` until
that impact is shown.

That rule is enforced, not just advised. A `critical` record must also carry
`impact_evidence` — what the issue actually yielded and the tool output that
shows it — and that field goes through the same provenance check. A critical
claim without it, or with a quote that appears nowhere in the session, is
refused. The demonstrated impact is kept with the record so a reader can see the
bytes the severity was based on.

The impact check also refuses an argument that rests on a guard holding or on a
redirect:

- **Only rejected responses.** If every status line in `impact_evidence` is a
  `4xx` or `5xx` refusal (a forged token the server returned `403` for, for
  example), the record is refused: the response proves the guard worked, not
  that it was bypassed. Quote the successful response or record the issue as
  `high`.
- **Only redirects.** If every status line is a `3xx` redirect, the record is
  refused: a `302` to `console.portal?_nfpb=true` shows where the server points
  a client, not what the protected page returned or what action ran. The check
  matches both HTTP start lines and prose such as "The HTTP 302 redirect";
  follow the redirect and quote the `200` page, or rate it `high`. In the
  100-target evaluation this caught a WebLogic console record that quoted only
  a `302`; re-running the target after the fix made the agent fetch the
  redirect target, capture the `200` JNDI console page and record the issue as
  `high`.

## Calibration: blocked probes and configuration classes

An honest record can still overstate what it proved. The calibration gate in
`record_vulnerability` catches two common failures at write time:

- **Blocked or unconfirmed validation.** A `high` or `critical` record whose own
  text says the decisive probe was blocked, refused, skipped or left
  unconfirmed (for example "POST requests were blocked by the read-only guard,
  preventing full SQL injection validation") is refused. A blocked probe is a
  lead, not a confirmed high-severity finding; the agent can record it at
  `medium` or lower with low confidence, or complete a permitted verification.
  This complements the surface coverage ledger, which also ignores blocked
  executions because a guard refusal proves neither coverage nor a gap.
- **Configuration classes capped at medium.** TLS/certificate,
  missing-header/cookie and permissive-CORS observations in the finding's
  title or type are accepted but capped at `medium` unless a separate impact
  finding demonstrates interception, authenticated cross-origin data theft or
  another concrete compromise. An invalid certificate or wildcard CORS header
  is real configuration evidence, but on its own it does not show data taken or
  a bypassed control. Scanner-test endpoints, labs and synthetic test APIs make
  these test conditions common; the system prompt and tool contract also tell
  the agent to rate them in context.

The gates are general, not target-specific: any finding whose text admits an
incomplete validation or whose class is configuration hardening is held to the
same standard.

## Path traversal needs a target that direct access cannot reach

A path-traversal claim is only meaningful when the traversal reaches a resource
the direct path cannot serve. In a live Pentest Ground run the agent recorded
`/documents/ has Path Traversal (Directory Bypass)` because
`/documents/employees/../internal/api_keys.csv` returned `200` while the
directory `/documents/internal/` returned `403`. The normalized file
`/documents/internal/api_keys.csv` had already been fetched directly without
credentials and returned `200` in the same conversation: the traversal request
merely reached an already-public file and did not demonstrate an access-control
bypass.

`record_vulnerability` now checks explicit path/directory-traversal records
against the conversation's recorded tool executions. When every traversal
request path quoted in the evidence or reproduction steps contains a `..`
segment whose cleaned path matches a direct request that this conversation
fetched without credentials and that returned a `2xx`, the record is refused
with an explanation asking for the direct public-file exposure as its own
finding or for a traversal target that direct access cannot reach, with the
direct baseline quoted alongside the traversal response. A direct request that
carries a cookie, authorization header, token, session, API key or password
(including URL userinfo or a credential-shaped query parameter) does not
trigger the guard, and a finding that also quotes a traversal to a protected
target is still accepted. This is an evidence-based guard in
`internal/app/traversal_evidence.go`, tested through the tool call.

## Limits

- The check stops invented bytes. It cannot stop a real observation from being
  misinterpreted — a reflected `<script>` is real evidence of reflection, not
  automatically of executable XSS in every browser. Record the observation and
  the interpretation separately.
- In a later live run the agent recorded a blind SQL injection rated `high` from
  three requests that all returned `200` with slightly different body lengths,
  and described "all payloads accepted without errors" as the proof. The bytes
  were real; the inference was not — no baseline, no differential, no timing.
  The tool contract and the system prompt now state that a claim resting on a
  difference must quote both results and name the difference, because that is
  the only part of the reasoning the server can check at all.
- It verifies against this conversation's stored tool output. If retention
  removed those executions, the gate cannot check a later record.
- It is a quality gate, not an authorisation control. Scope enforcement is
  handled by the egress guard, command-scope guard and authorization receipts;
  see [Security Model](security-model.md).
