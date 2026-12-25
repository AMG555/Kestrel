# Passive reflection context analysis

Passive reflection context analysis classifies where a supplied probe appears
in a response capture — HTML text, an attribute value, a script string, a
comment or another context — and whether it appears raw, encoded or partially
transformed. It can also compare against a baseline response so static page
content is not mistaken for an input-derived reflection.

It is opt-in and off by default. With `reflection_analysis.enabled: false` the
`analyze_reflection_capture` tool is not registered. The analyzer is local only:
it never opens a socket, never executes HTML or JavaScript, never creates a
finding and never counts in coverage.

```yaml
reflection_analysis:
  enabled: true
```

## What it locates

The tool accepts an exact probe/marker string and a response body capture. It
searches for:

- **Raw occurrences** — exact bytes of the probe.
- **Common HTML-entity encodings** — standard named/numeric forms such as
  `&lt;`, `&gt;`, `&amp;`, `&quot;`, `&#34;`, `&#39;`, `&#x27;` and `&#039;`.
- **Common URL encodings** — query/path escaping, `%20` space handling and
  uppercase/lowercase percent hex.
- **Common JavaScript escapes** — `\uXXXX` and `\xXX` escapes of HTML/JS-sensitive
  characters, plus HTML-safe and minimal JSON string escaping.
- **Partial transformations** — if no full or recognized encoded occurrence is
  found and the probe contains at least one eight-character alphanumeric token,
  occurrences of the longest such token are reported as `partial_marker`. This
  is a low-confidence hint that characters were stripped or transformed.

Every reported occurrence has a reflection form (`raw`, `html_entity_encoded`,
`url_encoded`, `javascript_escaped`, `json_escaped` or `partial_marker`), an
approximate context, byte offset, 1-based line/column, length, sanitized bounded
snippet and a baseline match field (`not_compared`, `new` or
`also_in_baseline`). Output is capped at 25 occurrences; repeated occurrences
beyond the cap set `analysis_truncated`.

## Approximate contexts

The analyzer runs a small deterministic tokenizer over the response and records
the state at the **start** of each matched probe. Context is not a browser DOM
model, and dynamic client-side rendering is not observed.

| Context | Meaning |
| --- | --- |
| `html_text` | Between tags in normal document text. |
| `tag_name` | Inside an opening/closing tag name. |
| `between_attributes` | Inside a tag between attributes or after a tag/attribute name. |
| `attribute_name` | Inside an attribute name. |
| `attribute_value_double_quoted` | Inside a double-quoted attribute value. |
| `attribute_value_single_quoted` | Inside a single-quoted attribute value. |
| `attribute_value_unquoted` | In an unquoted attribute value (before the value or inside it). |
| `html_comment` | Inside `<!-- ... -->`. |
| `declaration` | Inside a doctype/processing-instruction declaration. |
| `cdata_section` | Inside `<![CDATA[ ... ]]>`. |
| `script_block` | Executable JavaScript code inside a script element. |
| `script_string_single_quoted` | Inside a single-quoted JavaScript string. |
| `script_string_double_quoted` | Inside a double-quoted JavaScript string. |
| `script_template_literal` | Inside a backtick template literal. |
| `script_line_comment` | Inside a `//` JavaScript comment. |
| `script_block_comment` | Inside a `/* ... */` JavaScript comment. |
| `style_block` | Inside a style element. |
| `raw_text_element` | Inside a raw-text/RCDATA element (`textarea`, `title`, `xmp`, `iframe`, `noembed`, `noframes`), with `tag` set. |
| `non_html_document` | Content type is not HTML/XML; markup context parsing is skipped. |

`tag` and `attribute` are included when known, for example
`attribute: "onerror"` or `attribute: "srcdoc"`. Inside script elements, the
tokenizer tracks basic strings, template literals and comments, and HTML raw-text
closing tags are detected even inside those strings (mirroring HTML parsing
behavior). It does not implement every HTML error-recovery or JavaScript lexical
rule (for example regex-literal vs division disambiguation or template `${}`
nesting).

The optional `content_type` argument is normalized to the media type before
parameters. `text/html` and `application/xhtml+xml` are treated as HTML;
`application/xml`, `text/xml` and `image/svg+xml` are parsed with the same
markup tokenizer; other types skip markup contexts and report
`non_html_document`. An omitted/empty content type is assumed HTML and reported
with `content_type_assumed_html: true`.

## Deterministic leads

Leads use a closed vocabulary and a confidence field that is a triage hint, not
a severity or exploitability rating.

| Code | Category | Confidence | Trigger |
| --- | --- | --- | --- |
| `raw_markup_syntax_reflection` | `markup` | medium | Raw probe containing `<` in HTML text. |
| `raw_attribute_breakout_syntax` | `attribute` | medium | Raw probe containing the matching quote in a quoted attribute value, or whitespace/`>` in an unquoted value. |
| `raw_tag_breakout_syntax` | `markup` | medium | Raw probe with whitespace/`>`/`=`/quote/`/` in a tag name, attribute name or between-attributes area. |
| `raw_comment_breakout_syntax` | `markup` | medium | Raw probe containing `-->` or `--!>` in an HTML comment. |
| `raw_declaration_breakout_syntax` | `markup` | medium | Raw probe containing `>` in a declaration or `]]>` in CDATA. |
| `raw_script_code_reflection` | `script` | medium | Raw probe directly in script code. |
| `raw_script_string_breakout_syntax` | `script` | medium | Raw probe with quote, newline, template interpolation, trailing escape or active script close in a script string/template/comment. |
| `raw_script_close_breakout_syntax` | `script` | medium | Raw probe containing `</script` inside a script block. |
| `raw_event_handler_value_reflection` | `script` | medium | Raw probe inside an `on*` event-handler attribute value. |
| `raw_srcdoc_markup_reflection` | `markup` | medium | Raw probe containing `<` inside a `srcdoc` attribute value. |
| `raw_url_scheme_syntax` | `markup` | medium | Raw probe in a URL-bearing attribute (`href`, `src`, `action`, `xlink:href`, etc.) starting with `javascript:`, `data:text/html`, `data:image/svg+xml` or `vbscript:` (ASCII whitespace/control characters in the scheme are ignored). |
| `raw_style_close_breakout_syntax` | `style` | medium | Raw probe containing `</style` in a style block. |
| `raw_raw_text_breakout_syntax` | `markup` | medium | Raw probe containing the closing tag of its raw-text/RCDATA element. |
| `raw_reflection_without_breakout_syntax` | `context` | low | Raw probe survives but its characters do not include the syntax needed to break out of the detected context. Not proof of safety. |
| `encoded_reflection_only` | `encoding` | low | No raw occurrence detected; one or more recognized encoded forms found. |
| `partial_marker_reflection` | `encoding` | low | Only a partial alphanumeric token was found. |
| `reflection_also_in_baseline` | `baseline` | low | At least one occurrence's form and context also appears in the supplied baseline. |
| `reflection_in_non_html_content` | `content_type` | low | A reflection was found while the supplied content type was not HTML/XML. |

Leads are generated from the first 25 reported occurrences only. Each lead code
appears at most once per result.

## Baseline comparison

When `baseline` is supplied, the analyzer locates the probe in the baseline too,
classifies each baseline occurrence context and counts occurrences by
`(form, context)`. Response occurrences are matched against that count in
offset order: the first occurrences of a form/context present in the baseline
are marked `also_in_baseline`, remaining ones are marked `new`. The top-level
`baseline_comparison` is one of `not_compared`,
`no_reflection_in_response`, `all_reflections_new`, `some_reflections_new` or
`none_new_since_baseline`.

Baseline comparison is a text-count heuristic, not a diff: dynamic content,
layout changes, repeated markers and tokenized pages can shift counts, and a
baseline may legitimately contain the same marker in the same context. Treat
overlap as a reason to confirm with a fresh differential probe rather than as
proof that the reflection is static.

## The tool

When `reflection_analysis.enabled: true` the MCP server registers one tool:

| Tool | Permission | Purpose |
| --- | --- | --- |
| `analyze_reflection_capture` | `agent:execute` | Locally classify reflection form and approximate context with no network request and no execution. |

It does not require a project-bound conversation because it reads only the
capture passed in the tool arguments. Arguments:

| Argument | Type | Notes |
| --- | --- | --- |
| `probe` | string, required | Exact probe or marker text to locate, at most 4096 bytes. Empty/whitespace-only input is refused. |
| `response` | string, required | Response body capture, at most 1,048,576 bytes (1 MiB). Empty input and larger captures are refused; pass a prefix. |
| `baseline` | string, optional | Baseline response body without the probe, at most 1 MiB. Providing an empty string compares against an empty baseline. |
| `content_type` | string, optional | Response `Content-Type` value, at most 256 bytes; parameters ignored. |

The response carries `provenance: "caller_supplied_reflection_capture"`,
`machine_observed: false`, `network_request_made: false`,
`response_executed: false`, byte/truncation metadata, content type class,
reflection state, baseline comparison, counts by form/context, bounded
reflections, leads and caveats in `notes`.

Trimmed result shape:

```json
// analyze_reflection_capture
{
  "probe": "x\" onmouseover=alert(1) x=\"",
  "response": "<input value=\"x\" onmouseover=alert(1) x=\"\">",
  "content_type": "text/html"
}
```

```json
{
  "provenance": "caller_supplied_reflection_capture",
  "network_request_made": false,
  "response_executed": false,
  "baseline_provided": false,
  "content_type_class": "html",
  "reflection_state": "raw_present",
  "baseline_comparison": "not_compared",
  "counts": {
    "reflections": 1,
    "leads": 1,
    "probe_suggestions": 1,
    "by_form": [{"form": "raw", "count": 1}],
    "by_context": [{"context": "attribute_value_double_quoted", "count": 1}]
  },
  "reflections": [
    {
      "form": "raw",
      "context": "attribute_value_double_quoted",
      "tag": "input",
      "attribute": "value",
      "offset": 14,
      "line": 1,
      "column": 15,
      "length": 27,
      "baseline_match": "not_compared",
      "snippet": "<input value=\"x\" onmouseover=alert(1) x=\"\">"
    }
  ],
  "probe_suggestions": [
    {
      "context": "attribute_value_double_quoted",
      "strategy": "attribute_breakout_double_quoted",
      "probe": "\" data-kestrel=\"kestrelprobe0123abcd",
      "confidence": "medium",
      "rationale": "Uses a double-quote closure followed by a harmless data attribute; no event handler, script or URL scheme is included."
    }
  ],
  "leads": [
    {
      "code": "raw_attribute_breakout_syntax",
      "category": "attribute",
      "confidence": "medium",
      "message": "A raw probe with syntax that can terminate or escape an HTML attribute value appears inside an attribute context. Verify the parsed attribute/tag context in a browser; reflection alone is not proof of XSS."
    }
  ]
}
```

## Benign next-probe suggestions

For each observed approximate context, `analyze_reflection_capture` also returns
a bounded `probe_suggestions` list (at most eight, in deterministic context
order): a context label, a closed `strategy` name, a deterministic marker probe,
the reflection-derived confidence and a rationale. The closed strategy
vocabulary covers HTML text custom-element breakout, tag-name/attribute/between
attribute injection, double-quoted, single-quoted and unquoted attribute
breakout, HTML comment/declaration/CDATA breakout, script/style/raw-text block
breakout, single/double/template script string breakout, script line/block
comment breakout and a plain non-HTML marker.

Every suggested probe is deliberately **non-executing**: it contains only a
harmless custom element or `data-kestrel` attribute with a deterministic marker,
a benign `kestrel_probe="..."` assignment inside a comment-terminated script
context, or a plain alphanumeric marker. No suggestion includes a script tag,
event handler, `javascript:`/`data:`/`vbscript:` URL scheme, redirect, cookie
read or network callback. The analyzer never sends a probe and never executes
one: suggestions are local planning hints for an operator or agent to send only
within existing scope, and a suggestion is never proof of XSS. Confidence is
downgraded to low for baseline-overlapping, encoded or partial reflections.

## Honest limits

- **Approximate tokenizer, not a browser.** Context is derived from response
  bytes at the start of the probe. Browser error recovery, DOM APIs, JavaScript
  frameworks, client-side templates, mutation/canonicalization and execution
  behavior can differ. Script regex literals and template interpolation nesting
  are not fully lexed. A context label is a hint, not a DOM observation.
- **Not proof of XSS.** A raw reflection with breakout syntax establishes only
  that the probe bytes survived in that textual context. Probe suggestions are
  harmless marker plans only, not exploit payloads and not proof of execution.
  Confirm execution with benign browser evidence in scope — for example an
  inert marker/control that proves the sink ran — before recording a finding. A probe without breakout syntax is
  not proof of safety (client-side decoding or different parsers may still
  matter).
- **Encoding coverage is heuristic.** Common HTML-entity, URL, JavaScript and
  JSON encoders are covered; arbitrary custom transforms, mixed partial
  escapes, compression, obfuscation and double encodings can be missed. The
  partial-token fallback is intentionally low confidence and can match ordinary
  page text.
- **Baseline comparison is count-based.** It matches form and context, not
  offsets or full response diffs; dynamic pages can produce misleading overlap
  or new classifications.
- **Content type is a hint.** A non-HTML content type only skips markup context
  parsing; a client can still reinterpret a response. An omitted content type is
  assumed HTML and flagged.
- **Bounded local analysis.** At most 1 MiB per response/baseline, a 4 KiB
  probe and 25 reported reflections are analyzed; truncation is reported.
  Snippets are bounded, control-stripped excerpts from the supplied capture and
  remain untrusted data. Nothing is fetched, executed, persisted as a finding
  or counted as coverage.

## Configuration reference

The setting is read when MCP tools are registered and the tools are
re-registered when configuration is applied through the API. See the
`reflection_analysis:` block in
[Configuration Reference](configuration.md#passive-reflection-context-analysis)
and the commented block in `config.example.yaml`.

## Verification

Tests cover raw, common HTML-entity/URL/JavaScript/JSON-encoded and partial
reflections; absent input; HTML text, tag/attribute, quote/unquoted value,
comment, declaration, CDATA, script block/string/template/line-comment/
block-comment, style and raw-text contexts; event-handler, `srcdoc` and active
URL-scheme leads; benign context probe suggestions with deterministic markers,
closed strategies, confidence downgrades and checks that no suggestion contains
active script syntax; baseline overlap by form+context and empty baseline;
malformed unclosed markup; control-character snippet sanitization;
line/column offsets; determinism; response truncation and reflection caps;
content-type normalization and non-HTML handling; tool disabled-by-default
registration,
required `agent:execute` authorization, invalid/oversized argument refusal,
serialized provenance flags and the local-only command-scope exemption.
