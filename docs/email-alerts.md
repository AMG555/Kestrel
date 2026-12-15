# Email alerts for new findings

A team that has a mail server but no webhook receiver still needs to hear about a
critical finding. With the `email` block enabled, Kestrel sends one plain-text
message per finding at or above a chosen severity — whether the finding was
recorded by the agent or entered in the console.

```yaml
email:
  enabled: true
  host: smtp.example.com
  port: 587
  username: kestrel
  password_file: /etc/kestrel/smtp.pass
  from: kestrel@example.com
  to: [soc@example.com, oncall@example.com]
  min_severity: high
  security: starttls
```

Disabled is the default, and a disabled channel dials nothing.

## What the message contains

Subject: `[Kestrel] HIGH finding: <title>`. Body: title, severity, target,
type, project, the description, impact and recommendation, and a closing line
that says it is a notification rather than a proof of exploitability and that
the finding should be confirmed before acting on it. That wording is deliberate:
an alert is a prompt to look, not a verdict.

## Delivery settings

| Setting | Default | Meaning |
| --- | --- | --- |
| `port` | `587` | Submission port. `465` with `security: implicit`. |
| `security` | `starttls` | `starttls` upgrades the session before auth; `implicit` is TLS on connect; `none` is plaintext. |
| `min_severity` | `high` | `critical`, `high`, `medium`, `low` or `info`. |
| `timeout_seconds` | `10` | Bound on one SMTP conversation. |
| `password` / `password_file` | — | The secret, preferably from a file the config does not contain. |

`security: none` with a username and password is refused unless the server is a
loopback relay: sending credentials over an unencrypted connection exposes them
to every hop. A server that does not offer STARTTLS, when STARTTLS is
configured, is also a refusal rather than a silent downgrade — the delivery
fails and the reason is logged.

## Behaviour an operator should know

- **One message per finding.** A bulk action that creates many findings sends
  many messages. Findings imported by a tool that does not go through the
  create path (demo seeding, the importer) do not send email.
- **No retries.** A failed delivery is logged with the finding id, severity and
  recipient count, and dropped. The finding itself is unaffected: the findings
  store is the system of record, and the console still shows the finding.
- **No credentials in logs.** The password is never logged, and a failure logs
  the SMTP error, not the message or the secret.
- **Header injection is refused.** A sender, recipient or subject containing a
  line break is rejected before the connection is opened, so a finding title
  cannot add `Bcc:` headers.
- **Non-ASCII titles are encoded** (RFC 2047), so an alert about a finding with
  a non-English title arrives readable rather than as mojibake.

## Trying it locally

Run a throwaway SMTP sink and point the channel at it. `aiosmtpd` prints every
message it receives:

```bash
pip install aiosmtpd
python3 -m aiosmtpd -n -l 127.0.0.1:1025 -d
```

```yaml
email:
  enabled: true
  host: 127.0.0.1
  port: 1025
  from: kestrel@localhost
  to: [you@localhost]
  security: none
  min_severity: low
```

Then record a finding (agent or console). The message is printed by the sink,
which is the same text a real recipient receives.

## Related

- [Webhook alerts](security-hardening.md) — the outbound HTTP channel.
- [Robot notifications](robot.md) — WeCom, DingTalk, Feishu, Telegram, Slack.
- [Finding evidence](finding-evidence.md) — why an alert is not a verdict.
