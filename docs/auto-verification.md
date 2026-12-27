# Automatic Impact Verification at Record Time

Kestrel already exposes an explicit, deterministic non-LLM verification oracle
(`kestrel verify`, the finding verification API and the console row action).
Setting `verification.auto_verify_on_record: true` runs the same bounded oracle
immediately after a finding is successfully recorded and returns the verdict in
the `record_vulnerability` tool result.

It is **off by default**. With it disabled (or with a nil/empty config), no
probe is sent and no verification row is written.

```yaml
verification:
  auto_verify_on_record: false   # opt-in; default off
  timeout_seconds: 8             # whole attempt; default 8, hard cap 30
  allow_private: false           # loopback/RFC1918 lab targets only when true
  # allow_private: true
```

`security.scope_file` (when configured) is also enforced: an unreadable scope
file fails closed, and an out-of-scope target is refused before any probe.

## Safety and honesty boundaries

- **Never mutates or drops a finding.** The recorded row is kept exactly as
  written; verification is an advisory verdict plus a persisted
  `finding_verifications` row when a probe actually ran. `skipped` and
  `refused` outcomes do not create a verification row because no oracle verdict
  was produced.
- **Fail-closed target checks.** Targets must be absolute `http`/`https` URLs
  without userinfo. Cloud metadata/link-local/multicast/unspecified addresses
  are always refused; loopback and RFC1918 targets are refused unless
  `allow_private` is enabled. Optional scope-file evaluation must allow the
  destination.
- **Bounded and non-redirecting.** The whole attempt has a hard cap of 30
  seconds; the guarded prober ignores proxies, never follows redirects and
  re-checks resolved addresses at dial time to resist DNS rebinding.
- **Class-aware recipes only.** SQL injection, XSS, path traversal and SSTI
  can derive a safe differential probe; timing and OOB rungs run only when the
  recipe actually carries a bounded delay/threshold or an OOB callback sink
  (record-time auto-verification has no OOB session by default, so SSRF is
  skipped with an explicit reason). Generic reflection, XXE without an
  explicit XML body, and classes without a safe derived probe are skipped with
  a reason instead of being promoted.
- **XSS requires HTML.** A reflected XSS signature counts as verified only when
  the exploit response carries a `text/html` Content-Type and the benign
  control is clean. The evidence explicitly says this proves HTML markup
  reflection, not script execution.
- **Asymmetric verdicts.** No positive signal is `inconclusive`, never
  `refuted`. A signature that also appears in the benign control is `refuted`.
  Verdicts are persisted through the same closed vocabulary as manual
  verification (`verified`, `refuted`, `inconclusive`).

The record tool result renders the outcome explicitly, for example:

```text
Automatic impact verification: VERIFIED (differential)
Evidence: signature "You have an error..." present only in the exploit response (benign control clean)
The deterministic oracle verified this class-specific probe. The finding record was not modified or dropped.
```

Refused or skipped attempts report the reason in the same result so the agent
knows no live proof was added. Record-time dedupe (`dedupe.merge_on_record`)
remains a separate opt-in, evidence-based merge; automatic verification never
merges, suppresses or edits findings.
