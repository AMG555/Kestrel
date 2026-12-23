# Record-time near-duplicate merge

Two titles for one exposed file are two report lines. In a ten-target live run
the same credentials CSV and the same SSH-key CSV were each recorded twice under
different titles, producing four findings for two files. The exact-fingerprint
dedupe in the store could not catch them: a different title produces a different
fingerprint.

`dedupe.merge_on_record` closes that gap deterministically at record time.

## The rule

A newly recorded finding is folded into an existing finding in the same project
(or conversation) only when **all** of the following hold:

1. **Same target.** Host and path match after normalization (scheme, query,
   fragment, trailing slash, case, port dropped; a prose suffix such as
   `(all pages)` is ignored). A method-prefixed relative endpoint such as
   `GET /api/Feedbacks` normalizes to its path, not to `get`; automatic merge
   still requires the same normalized target, while the related-finding
   advisory also matches a relative endpoint path to an absolute URL with the
   same normalized path.
2. **Compatible vulnerability type.** When both records carry a type, the
   normalized types must be equal; an empty type on either side is treated as
   compatible. Normalization strips a trailing parenthetical qualifier and folds
   a small set of unambiguous aliases (for example `Cross-Site Scripting (XSS)`
   and `Cross-Site Scripting (Reflected XSS)` both become `xss`, and
   `SQL Injection (Boolean-Based Blind)` becomes `sqli`). Two explicitly
   different classes — for example clickjacking and information disclosure that
   happen to quote the same baseline headers — never merge.
3. **Overlapping evidence.** Distinctive evidence lines — 24 characters or more
   after ANSI, whitespace and case normalization — are shared:
   - containment ≥ **0.60** of the smaller finding's lines, **or**
   - Jaccard ≥ **0.40**, and
4. **At least 3 shared lines**, so two findings that only quote the same status
   line and content type can never merge. Volatile `date:` response header lines
   are ignored because every new capture has a different date.

The comparison never reads titles or types to decide identity beyond the
explicit type-compatibility guard, never calls a model and is deterministic.
The code is `internal/findingmerge`; the decision is a fact about bytes both
records quote.

## Related-finding note when a record is not merged

Whether `dedupe.merge_on_record` is on or off, a successful
`record_vulnerability` response also checks existing findings in the same
project (or conversation) for the same endpoint. Target matching handles both
normalized URLs and method-prefixed relative endpoints (`GET /api/Feedbacks`
matches `http://host/api/Feedbacks`), and same-class candidates are shown before
same-endpoint findings with a different explicit class. When unrelated evidence
or an off policy kept the record separate, the response lists up to three
related findings with their IDs, severities, titles and classes and tells the
agent to cite the existing ID instead of duplicating a report line, or to state
why the issue is distinct. It never
merges, mutates or suppresses the new record on its own and is not an error:
two distinct issues can share an endpoint and class, so the agent decides and
`dedupe_findings` remains available for a near-duplicate review before the
final summary.

## What a merge does

The existing record keeps its ID and status. It gains:

- the new evidence appended under `[Re-observed on … under a different
  description: <title>]`;
- the new description appended under `[Also described on … as: <title>]`;
- the higher severity of the two;
- impact filled in if it was empty;
- a `retest_notes` line that records the shared-line count and containment that
  justified the merge.

The newer capture is still bound to the finding as a proof artifact by the
provenance gate (`source_execution_id` is per execution), so the evidence trail
is not thinned by the merge — only the duplicate report line disappears.

## Configuration

```yaml
dedupe:
  merge_on_record: false        # default: off; every recorded finding stays its own row
  evidence_containment: 0.60    # optional, default 0.60
  evidence_jaccard: 0.40        # optional, default 0.40
```

| Context | Setting | Default |
| --- | --- | --- |
| self-hosted server | `dedupe.merge_on_record` | `false` |
| hosted demo posture | `KESTREL_DEMO_AUTO_DEDUPE` | `1` (demo turns it on; `0` disables) |

The default is off: merging rewrites a record, so an operator opts in. The demo
turns it on because two report lines for one file is noise a visitor should not
meet.

## Tests

- `internal/findingmerge/findingmerge_test.go` — merges two titles for one file;
  rejects different target paths, different explicit vulnerability types,
  generic shared headers, volatile `date:` lines; normalizes case, whitespace
  and ANSI; strips HTTP-method prefixes from relative endpoint targets and
  matches those paths to absolute URLs for the related-finding advisory; treats
  qualified/aliased type labels such as
  `Cross-Site Scripting (XSS)` and `Cross-Site Scripting (Reflected XSS)` as the
  same class while keeping distinct classes apart.
- `internal/database/vulnerability_merge_test.go` — through `CreateVulnerability`:
  off by default, merges when enabled, raises severity, keeps evidence and note,
  and never merges across target paths.
