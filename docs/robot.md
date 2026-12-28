# Kestrel Robot / Chatbot Guide


This guide covers **Personal WeChat, WeCom, DingTalk, Lark, Telegram, Slack, Discord, and QQ Bot**, including platform connectivity, RBAC identity binding, service-account allowlists, commands, verification, and troubleshooting.

---

## 1. Where to configure in Kestrel

**The current React console does not include a Robot Settings page.** The
**Alert Bots** page (`/robots`) shows read-only chat-bot adapter status (no
credential fields and no save form), not the channel adapter configuration.
Outbound notification webhooks are configured under `security.webhook_*`
(see [security-hardening.md](security-hardening.md)). Configure chat bots in the `robots` section of
`config.yaml`:

1. Edit `config.yaml` and set the platform's `enabled` and credential fields
   (see [Section 7](#7-config-file-example)) plus its `auth` block.
2. Restart the Kestrel process to start/restart connections, or update the
   section through the config API:

```bash
# Read the current robots config (bot tokens, app tokens and secrets are masked as ********)
curl -k https://127.0.0.1:8080/api/robots/config \
  -H "Authorization: Bearer $TOKEN"

# Replace the robots config (validates WeCom token + auth allowlists + service accounts, saves, restarts connections)
curl -k -X PUT https://127.0.0.1:8080/api/robots/config \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  --data-binary @robots.json
```

The `GET` response replaces saved credentials with `********`. When a `PUT`
body still contains `********` for a credential path, Kestrel restores the
currently saved value; sending a new plaintext value replaces it and sending an
empty value clears it. The `PUT` response is also masked. WeCom callback
configuration requires a non-empty token when enabled, `service_account` robot
auth requires a concrete `service_user_id` and non-empty non-wildcard
`allowed_external_users`, and those service-account user IDs must exist and be
enabled.

Personal WeChat iLink QR binding is backend-only (no console button). The
authenticated endpoints are `POST /api/robot/wechat/qrcode` (generate QR),
`GET /api/robot/wechat/qrcode/status` (poll scan state),
`POST /api/robot/wechat/qrcode/verify` (submit a pairing code when prompted) and
`GET /api/robot/wechat/status`. On a successful bind they save
`robots.wechat` and restart the iLink long poll automatically. Alternatively,
write the `robots.wechat` fields directly in `config.yaml`.

Per-platform options include:

- **Personal WeChat**: `robots.wechat` (`auth`, `bot_token`, `ilink_bot_id`, `ilink_user_id`, `base_url`, `bot_type`, `bot_agent`), or the QR endpoints above (see [Section 3.4](#34-personal-wechat-wechat--ilink))
- **DingTalk**: `robots.dingtalk.enabled`, `client_id`, `client_secret`
- **Lark**: `robots.lark.enabled`, `app_id`, `app_secret`, `verify_token`
- **WeCom / Telegram / Slack / Discord / QQ**: see Section 3 and the full `robots` block in `config.example.yaml`

Settings are persisted in the `robots` section of `config.yaml`. Direct YAML
edits require a process restart; `PUT /api/robots/config` restarts the
corresponding connection automatically. Personal WeChat binding writes
`robots.wechat` and restarts the iLink long poll.

### Shortest path to first use

After the platform connection works, configure the business identity before sending normal prompts:

- **Multiple users**: choose `user_binding` → each user generates a code via `POST /api/auth/robot-binding-code` (authenticated as that Web user; `GET /api/auth/robot-bindings` lists/removes bindings) → sends the bind command to the bot → runs `whoami` to verify.
- **Only you**: run `whoami` first and copy the sender ID → choose `service_account` → set `service_user_id` to `admin` or another RBAC user ID → paste the exact sender into `allowed_external_users` → save and restart Kestrel (or use `PUT /api/robots/config`) → run `whoami` again.

Start normal AI chat only after the response shows an authorized status and the expected effective identity.

---

## 2. Supported platforms (long-lived / callback)

| Platform       | Description |
|----------------|-------------|
| Personal WeChat| WeChat iLink protocol; generate a QR via the authenticated `/api/robot/wechat/qrcode*` endpoints (no console UI) and scan with WeChat to bind, then long-poll for messages—**no public callback URL needed** |
| DingTalk       | Stream long-lived connection; the app connects to DingTalk to receive messages |
| Lark (Feishu)  | Long-lived connection; the app connects to Lark to receive messages |
| WeCom (Qiye WX)| HTTP callback to receive messages; Kestrel replies via WeCom’s message sending API |
| Telegram       | Bot API long polling (`getUpdates`); **no public callback URL needed** |
| Slack          | Socket Mode (outbound WebSocket); **no public callback URL needed** |
| Discord        | Gateway WebSocket; **no public callback URL needed** |
| QQ Bot         | QQ Open Platform WebSocket (C2C / group @); **no public callback URL needed** |

Section 3 below describes, per platform, what to do in the developer console and which fields to copy into Kestrel.

---

## 3. Configuration and step-by-step setup

### 3.1 DingTalk

**Important: two types of DingTalk bots**

| Type | Where it’s created | Can do “user sends message → bot replies”? | Supported here? |
|------|-------------------|-------------------------------------------|------------------|
| **Custom bot (Webhook)** | In a DingTalk group: Group settings → Add robot → Custom (Webhook) | No; you can only post to the group | No |
| **Enterprise internal app bot** | [DingTalk Open Platform](https://open.dingtalk.com): create an app and enable the bot | Yes | Yes |

If you only have a **custom bot** Webhook URL (`oapi.dingtalk.com/robot/send?access_token=...`) and sign secret (`SEC...`), **do not** put them into Kestrel. You must create an **enterprise internal app** in the open platform and obtain **Client ID** and **Client Secret** as below.

---

**DingTalk setup (in order)**

1. **Open DingTalk Open Platform**  
   Go to [https://open.dingtalk.com](https://open.dingtalk.com) and log in with an **enterprise admin** account.

2. **Create or select an app**  
   In the left menu: **Application development** → **Enterprise internal development** → **Create application** (or choose an existing app). Fill in the app name and create.

3. **Get Client ID and Client Secret**  
   - In the left menu open **Credentials and basic info** (under “Basic information”).  
   - Copy **Client ID (formerly AppKey)** and **Client Secret (formerly AppSecret)**.  
   - Use copy/paste; avoid typing by hand. Watch for **0** vs **o** and **1** vs **l** (e.g. `ding9gf9tiozuc504aer` has the digits **504**, not 5o4).

4. **Enable the bot and choose Stream mode**  
   - Left menu: **Application capabilities** → **Robot**.  
   - Turn on “Robot configuration”.  
   - Fill in robot name, description, etc. as required.  
   - **Critical**: set message reception to **"Stream mode"**. If you only enable "HTTP callback" or do not select Stream, Kestrel will not receive messages.
   - Save.

5. **Permissions and release**  
   - Left menu: **Permission management** — search for “robot”, “message”, etc., and enable **receive message**, **send message**, and other bot-related permissions; confirm.  
   - Left menu: **Version management and release** — if there are unpublished changes, click **Release new version** / **Publish**; otherwise changes do not take effect.

6. **Fill in Kestrel**  
   - In `config.yaml` under `robots.dingtalk` (or via `PUT /api/robots/config`): set `enabled: true` and paste the Client ID and Client Secret from step 3.
   - Restart Kestrel (or apply via the config API); Kestrel starts the DingTalk connection.

---

**Field mapping (DingTalk)**

| Field in Kestrel | Source in DingTalk Open Platform |
|------------------------|----------------------------------|
| Enable DingTalk robot | Check to enable |
| Client ID (AppKey) | Credentials and basic info → **Client ID (formerly AppKey)** |
| Client Secret | Credentials and basic info → **Client Secret (formerly AppSecret)** |

---

### 3.2 Lark (Feishu)

| Field | Description |
|-------|-------------|
| Enable Lark robot | Check to start the Lark long-lived connection |
| App ID | From Lark open platform app credentials |
| App Secret | From Lark open platform app credentials |
| Verify Token | Optional; for event subscription |

**Lark setup in short**: Log in to [Lark Open Platform](https://open.feishu.cn) → Create an enterprise app → In “Credentials and basic info” get **App ID** and **App Secret** → In “Application capabilities” enable **Robot** and the right permissions → Add **event subscription** and **permissions** below → Publish the app → Enter App ID and App Secret under `robots.lark` in Kestrel's `config.yaml` (or via config API) → restart Kestrel (or use `PUT /api/robots/config`).

**Event subscription**  
The long-lived connection only receives message events if you subscribe to them. In the app's **Events and callbacks** → **Event subscription**, add the event **Receive message** (**im.message.receive_v1**). Without it, the connection succeeds but no message events are delivered (no logs when users send messages).

**Lark permissions (required)**
In **Permission management**, enable the following (names and identifiers match the Lark console). After changes, **publish a new version** in Version management and release so they take effect.

| Permission name (as shown in console) | Identifier | Notes |
|--------------------------------------|------------|-------|
| Get and send direct & group messages | `im:message` | Base permission for sending and receiving; **required**. |
| Receive @bot messages in group chat | `im:message.group_at_msg:readonly` | Required for group chat when users @ the bot. |
| Read direct messages from users to bot | `im:message.p2p_msg:readonly` | **Required** for 1:1 chat; otherwise no response in private chat. |
| Get direct & group messages | `im:message:readonly` | **Required** to read message content. |

**Event subscription** (configured separately): In **Event subscription**, add **Receive message** (**im.message.receive_v1**). Without it, the long-lived connection will not receive message events.

- **1:1 chat**: Open the bot's private chat in Lark and send e.g. "help"; no @ needed.
- **Group chat**: Only messages that **@ the bot** are received and replied to.

---

### 3.3 WeCom (Enterprise WeChat)

> WeCom uses a **“HTTP callback + active message send API”** model:  
> - User sends a message → WeCom sends an **encrypted XML callback** to your server (Kestrel’s `/api/robot/wecom`).  
> - Kestrel decrypts it, calls the AI, then uses WeCom’s `message/send` API to **actively push the reply** to the user.

**Configuration overview:**

- In the WeCom admin console, create or select a **custom app**.
- In that app’s settings, configure the message **callback URL**, **Token**, and **EncodingAESKey**.
- In Kestrel’s `config.yaml`, fill in:
  - `robots.wecom.corp_id`: your CorpID (Enterprise ID)
  - `robots.wecom.agent_id`: the app’s AgentId
  - `robots.wecom.token`: the Token used for message callbacks
  - `robots.wecom.encoding_aes_key`: the EncodingAESKey used for callbacks
  - `robots.wecom.secret`: the app’s Secret (used when calling WeCom APIs to send messages)

> **Important: IP allowlist (errcode 60020)**  
> Kestrel calls `https://qyapi.weixin.qq.com/cgi-bin/message/send` to actively send AI replies.  
> If logs show `errcode 60020 not allow to access from your ip`:
>
> - Your server’s outbound IP is **not in WeCom’s IP allowlist**.  
> - In the WeCom admin console, open the custom app’s **Security / IP allowlist** settings (name may vary slightly), and add the public IP of the machine running Kestrel (e.g. `110.xxx.xxx.xxx`).  
> - Save and wait for it to take effect, then test again.
>
> If the IP is not whitelisted, WeCom will reject active message sending. You will see that `/api/robot/wecom` receives and processes callbacks, but users **never see AI replies**, and logs contain `not allow to access from your ip`.

---

### 3.4 Personal WeChat (WeChat / iLink)

> Personal WeChat uses **“backend QR binding + iLink long polling”**:
> - Generate a QR code via the authenticated backend API (`POST /api/robot/wechat/qrcode`) and scan/confirm it with **WeChat on your phone**; there is no binding button in the current console;
> - On success, `robots.wechat` in `config.yaml` is updated automatically and iLink long polling starts (the app connects outbound to `ilinkai.weixin.qq.com`);  
> - **No** public callback URL on your server and **no** WeChat Open Platform app registration required.

**Personal WeChat vs WeCom**

| Item | Personal WeChat (iLink) | WeCom (Enterprise WeChat) |
|------|-------------------------|---------------------------|
| Use case | Private chat in personal WeChat | Custom app in WeCom |
| Setup | QR scan via backend API | Admin console callback URL + Token |
| Public IP needed? | No (outbound long poll only) | Yes (HTTPS callback reachable by WeCom) |
| Config key | `robots.wechat` | `robots.wecom` |

**Binding steps (in order)**

There is no WeChat binding UI in the current console. Use the backend QR
endpoints while authenticated, or set the fields manually in `config.yaml`.

1. **Call the QR endpoint**
   `POST /api/robot/wechat/qrcode` with an admin Bearer token. The response contains the QR payload/image for scanning.

2. **(Optional) Enable WeChat robot**
   Set `robots.wechat.enabled: true` in `config.yaml`; it is enabled automatically after a successful bind.

3. **Scan and confirm in WeChat**
   - Scan the QR code with WeChat on your phone;  
   - Complete confirmation on the phone;  
   - If WeChat shows a **pairing code**, submit it with `POST /api/robot/wechat/qrcode/verify` (only some accounts need this).

4. **Wait for binding to complete**
   Poll `GET /api/robot/wechat/qrcode/status` until it reports success. `bot_token`, `ilink_bot_id`, etc. are saved to `config.yaml` and the iLink poll restarts automatically—**usually no manual service restart**.

5. **Test in WeChat**
   Open the **private chat** with the Kestrel bot in WeChat and send "help" or any text.

**Field reference (WeChat)**

| Field | Description |
|-------|-------------|
| `robots.wechat.enabled` | Starts iLink long polling when enabled; auto-enabled after a successful bind |
| `/api/robot/wechat/qrcode` endpoints | Start the scan-to-bind flow, poll status, and submit an optional pairing code |
| `robots.wechat.base_url` | API base URL, default `https://ilinkai.weixin.qq.com` |
| `robots.wechat.bot_type` | Bot type, default `3` |
| `robots.wechat.bot_agent` | Bot agent string, default `Kestrel/1.0` |
| `robots.wechat.ilink_bot_id` | iLink bot ID, filled automatically after bind |
| `robots.wechat.bot_token` / `ilink_user_id` | Session credentials/identity saved by the bind flow; can also be set manually in `config.yaml` |

**How to use**

- **Private chat only**—send text directly; **no @ needed**.  
- Group @-bot is **not** supported (unlike DingTalk/Lark groups).  
- **Text messages only**; images, voice, etc. are ignored or not supported.

**Re-bind**

- To bind a different WeChat account, request a new QR code, update the binding and scan again.
- If you see “This WeChat account is already bound”, that account was bound before.

**Common issues**

| Symptom | What to do |
|---------|------------|
| QR code expired | Call `POST /api/robot/wechat/qrcode` again (~5 min TTL) |
| Phone asks for a pairing code | Submit the digits shown in WeChat with `POST /api/robot/wechat/qrcode/verify` |
| Bound but no replies | Check logs for `WeChat iLink long poll started` and `WeChat message received`; ensure `robots.wechat.enabled: true` |
| No reply after sleep / network drop | Auto-reconnect in ~5–60 s; restart Kestrel if still stuck |
| Cannot generate QR code | Ensure outbound HTTPS to `https://ilinkai.weixin.qq.com` |

---

### 3.5 Telegram

> Telegram uses **Bot API long polling** (`getUpdates`): the app connects outbound to `api.telegram.org`—**no public callback URL needed**.

1. Create a bot via **@BotFather** (`/newbot`) and copy the **Bot Token**.  
2. Set `robots.telegram` in `config.yaml` (or via `PUT /api/robots/config`).
3. Set `enabled: true`, paste `bot_token`, optionally allow group @ mentions (`allow_group_messages`), then restart Kestrel (or use `PUT /api/robots/config`).

---

### 3.6 Slack

> Slack uses **Socket Mode** (outbound WebSocket): requires **Bot Token (xoxb-)** and **App-Level Token (xapp-)** with `connections:write`.

1. Create an app at [api.slack.com](https://api.slack.com/apps) → enable **Socket Mode**.  
2. Create an App-Level Token; install the app to get a Bot Token.  
3. Subscribe to `message.im` and `app_mention` events.  
4. Put `bot_token` and `app_token` under `robots.slack` in `config.yaml` (or `PUT /api/robots/config`) → restart Kestrel (or use `PUT /api/robots/config`).

---

### 3.7 Discord

> Discord uses **Gateway WebSocket**—**no public callback URL needed**.

1. [Discord Developer Portal](https://discord.com/developers/applications) → create app → **Bot** → copy **Token**.  
2. Enable **Message Content Intent** under Privileged Gateway Intents.  
3. Invite the bot with `Send Messages` permission.  
4. Put the token under `robots.discord` in `config.yaml` (or `PUT /api/robots/config`); optionally set `allow_guild_messages` → restart Kestrel (or use `PUT /api/robots/config`).

---

### 3.8 QQ Bot

> QQ Bot uses **QQ Open Platform WebSocket** (official `botgo` SDK) for C2C and group @—**no public callback URL needed**.

1. Create a bot at [q.qq.com](https://q.qq.com) → get **App ID** and **Client Secret**.  
2. Add sandbox testers before going live.  
3. Subscribe to C2C and group @ events (WebSocket).  
4. Put `app_id` and `client_secret` under `robots.qq` in `config.yaml` (or `PUT /api/robots/config`); use `sandbox: true` for testing → restart Kestrel (or use `PUT /api/robots/config`).

---

## 4. RBAC authorization and bot commands

Platform credentials and callback signatures authenticate the messaging platform. Kestrel RBAC determines what the sender can actually do. Each bot instance uses one authorization mode.

### 4.1 Choose an authorization mode

| Scenario | Recommended mode | Identity and data behavior |
|----------|------------------|----------------------------|
| Shared WeCom, Lark, DingTalk, or Slack bot | `user_binding` | Each sender binds their own Web user; permissions and resources remain isolated |
| Personal WeChat, single-user bot, fixed automation entry | `service_account` | Allowlisted senders share the configured RBAC user's permissions and owned resources |

Both modes resolve user status, roles, per-permission scope, and resource assignments before every message. Basic AI chat requires:

```text
agent:execute
chat:read
chat:write
```

Grant project, role, local execution, WebShell, C2, or MCP permissions only when those features are required. Conversation deletion also requires `chat:delete`.

### 4.2 User-binding mode (default)

Administrator:

1. Select a platform's `robots.<platform>.auth` in `config.yaml` (or `PUT /api/robots/config`).
2. Set `mode: user_binding` (or omit `auth`, which defaults to `user_binding`) and restart Kestrel (or use `PUT /api/robots/config`).

Each user:

1. Sign in to the Web UI/API and call `POST /api/auth/robot-binding-code` with their Bearer token.
2. Copy the returned binding code (a five-minute countdown applies).
3. Send the full command to the target bot, for example `bind 7C6E-BD4C`.
4. Send `whoami` and confirm the effective RBAC identity is their own Web user.

Codes are stored only as hashes and are single-use. Expired codes are rejected by the server; generating a new code immediately invalidates the previous unused code. Users can send `unbind` or delete a binding via `GET /api/auth/robot-bindings` / `DELETE /api/auth/robot-bindings/:id`.

### 4.3 Service-account mode

1. Connect the bot to its messaging platform.
2. Have each intended sender run `whoami` and copy the exact sender ID. For Personal WeChat it usually resembles `xxxx@im.wechat`; never substitute `ilink_bot_id` or configured `ilink_user_id`.
3. Under `robots.<platform>.auth` set `mode: service_account`.
4. Set `service_user_id` to the RBAC **User ID**, not its display name. `admin` is allowed; every allowlisted sender then receives full platform permissions.
5. Add one exact sender ID per line under `allowed_external_users`. Matching is case-sensitive and `*` wildcards are rejected.
6. Save and restart Kestrel (or use `PUT /api/robots/config`), then run `whoami` again to verify the effective user, roles, and scope.

Example:

```yaml
robots:
  wechat:
    auth:
      mode: service_account
      service_user_id: admin
      allowed_external_users:
        - "o9cq806s32Sm2_kyOmkyaV7Rn1lU@im.wechat"
```

Service-account mode rejects `bind` and `unbind`. All allowlisted senders share conversations, projects, and other resources owned by the service account. Use `user_binding` when that sharing is undesirable.

### 4.4 Inspect the effective identity

Send `whoami`. The response includes platform, exact sender ID, authorization mode and status, effective RBAC user and ID, roles, scope, and permission count. A non-allowlisted sender sees only the denial status and no service-account details.

### 4.5 Command list

Send these **text commands** to the bot on any connected platform (text only):

| Command | Description |
|---------|-------------|
| **bind \<code\>** | Bind the verified platform sender to the RBAC user that generated the code |
| **unbind** | Remove the current platform identity binding |
| **whoami** | Show sender ID, authorization mode, binding status, and the effective RBAC user, roles, and scope |
| **help** | Show command help |
| **list** | List all conversation titles and IDs |
| **switch \<conversationID\>** or **continue \<conversationID\>** | Continue in the given conversation |
| **new** | Start a new conversation |
| **clear** | Clear current context (same effect as new conversation) |
| **current** | Show current conversation ID and title |
| **stop** | Abort the currently running task |
| **roles** | List all available roles (penetration testing, CTF, Web scan, etc.) |
| **role \<roleName\>** | Switch to the specified role |
| **delete \<conversationID\>** | Delete the specified conversation |
| **version** | Show current Kestrel version |

Any other text is sent to the AI as a user message, same as in the web UI (e.g. penetration testing, security analysis).

Group messages are authorized as the actual sender, never as a group ID. In service-account mode, explicitly allowlisted senders intentionally share the configured account.

---

## 5. How to use (do I need to @ the bot?)

- **Personal WeChat**: Send directly in the **private chat** with the bot; **no @ needed** (group chat not supported).  
- **DingTalk / Lark direct chat (recommended)**: **Search for the bot and open a direct chat**. Type "help" or any message; **no @ needed**.
- **DingTalk / Lark group chat**: If the bot is in a group, only messages that **@ the bot** are received and answered; other group messages are ignored.

Summary: **Personal WeChat and direct chat**—just send; **DingTalk/Lark in a group**—@ the bot first, then send.

---

## 6. Recommended flow (so you don’t skip steps)

**Personal WeChat (simplest—no open platform)**

1. In `config.yaml` (or the QR endpoints in [Section 3.4](#34-personal-wechat-wechat--ilink)), configure `robots.wechat`; request a QR code, scan it with WeChat and confirm (submit a pairing code via `/api/robot/wechat/qrcode/verify` if prompted).
2. Send `whoami` in the WeChat private chat and copy the sender ID.
3. Choose `user_binding`, or configure `service_account` with the RBAC user and exact sender allowlist.
4. Restart Kestrel (or use `PUT /api/robots/config`), run `whoami` again, then send a normal message.

**DingTalk / Lark**

1. **In the open platform**: Complete app creation, copy credentials, enable the bot (DingTalk: **Stream mode**), set permissions, and publish (Section 3).  
2. **In Kestrel**: set `robots.dingtalk` / `robots.lark` in `config.yaml` (or `PUT /api/robots/config`) with `enabled: true` and the Client ID/App ID + Client Secret/App Secret.
3. **Choose authorization**: use `user_binding` for multiple users, or configure a service account and exact allowlist for a dedicated bot.
4. Restart Kestrel (or use `PUT /api/robots/config`); the corresponding connection starts automatically.
5. **On your phone**: Open the bot, run `whoami` first, then send a normal message.

If the bot does not respond, see **Section 9 (troubleshooting)** and **Section 10 (common pitfalls)**.

---

## 7. Config file example

Example `robots` section in `config.yaml`:

```yaml
robots:
  wechat: # Personal WeChat iLink (auto-filled after QR bind; usually no manual edit)
    enabled: true
    auth:
      mode: service_account
      service_user_id: admin
      allowed_external_users:
        - "exact sender ID copied from whoami"
    bot_token: "your_bot_token@im.bot:..."
    ilink_bot_id: "your_bot_id@im.bot"
    ilink_user_id: "your_user_id@im.wechat"
    base_url: "https://ilinkai.weixin.qq.com"
    bot_type: "3"
    bot_agent: "Kestrel/1.0"
  dingtalk:
    enabled: true
    auth:
      mode: user_binding
    client_id: "your_dingtalk_app_key"
    client_secret: "your_dingtalk_app_secret"
  lark:
    enabled: true
    auth:
      mode: user_binding
    app_id: "your_lark_app_id"
    app_secret: "your_lark_app_secret"
    verify_token: ""
  wecom:
    enabled: false
    corp_id: ""
    agent_id: 0
    token: ""
    encoding_aes_key: ""
    secret: ""
  telegram:
    enabled: false
    bot_token: ""
    allow_group_messages: false
  slack:
    enabled: false
    bot_token: ""
    app_token: ""
  discord:
    enabled: false
    bot_token: ""
    allow_guild_messages: false
  qq:
    enabled: false
    app_id: ""
    client_secret: ""
    sandbox: true
```

Authorization is configured independently per platform; omitting `auth` defaults to `user_binding`. `PUT /api/robots/config` restarts the corresponding connections automatically; restart the process after editing YAML directly. Personal WeChat QR binding saves and restarts automatically.

---

## 8. Testing without DingTalk/Lark installed

You can verify bot logic with the **test API** (no DingTalk/Lark client needed):

1. Sign in with an account that has global `robot:write` permission and obtain a Bearer token.
2. Call the test endpoint with curl:

```bash
# Adjust the URL, username, and password for your deployment
TOKEN=$(curl -s -X POST "http://localhost:8080/api/auth/login" \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"YOUR_PASSWORD"}' | jq -r '.token')

curl -X POST "http://localhost:8080/api/robot/test" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"platform":"dingtalk","user_id":"test_user","text":"help"}'
```

If the JSON response contains `"reply":"[Kestrel Robot Command]..."`, command handling works. `help`, `version`, and `whoami` work before binding. `list`, `current`, and normal AI messages enforce RBAC: the test `platform + user_id` must already be bound or exactly match the service-account allowlist.

API: `POST /api/robot/test` (requires global `robot:write`). Body: `{"platform":"optional","user_id":"optional","text":"required"}`. Response: `{"reply":"..."}`. This endpoint simulates bot business logic only; it does not validate a third-party callback signature or long-lived connection.

---

## 9. Troubleshooting: no response when sending messages

### 9.1 Personal WeChat

Check in this order:

1. **Binding completed?**  
   `robots.wechat.bot_token` in `config.yaml` must not be empty (check via the config or `GET /api/robot/wechat/status`); there is no Robot settings status page.

2. **Enabled?**  
   Confirm `robots.wechat.enabled: true` in `config.yaml` and restart Kestrel (or use `PUT /api/robots/config`) if you just changed it.

3. **Application logs**  
   - On startup: `WeChat iLink long poll started`;
   - After sending a message: `WeChat message received`; if missing, binding may have failed or `bot_token` is invalid—re-bind via the QR endpoints.
   - `WeChat iLink long poll error, will auto-reconnect`: wait for auto-reconnect or restart.

4. **Network**  
   The server must reach `https://ilinkai.weixin.qq.com` (outbound HTTPS). If QR generation fails, check this first.

5. **After sleep or network drop**  
   Same as DingTalk/Lark: **auto-reconnect** in ~5–60 s; restart if still no response.

### 9.2 DingTalk

Check in this order:

0. **After laptop sleep or network drop**  
   DingTalk and Lark both use long-lived connections; they break when the machine sleeps or the network drops. The app **auto-reconnects** (retries within about 5–60 seconds). After wake or network recovery, wait a moment before sending; if there is still no response, restart the Kestrel process.

1. **Client ID / Client Secret match the open platform exactly**  
   Copy from “Credentials and basic info”; avoid typing. Watch **0** vs **o** and **1** vs **l** (e.g. `ding9gf9tiozuc504aer` has **504**, not 5o4).

2. **Did you apply the configuration?**  
   After editing `robots` through `PUT /api/robots/config`, the connection restarts; after editing `config.yaml` directly, restart the Kestrel process.

3. **Application logs**  
   - On startup you should see: `DingTalk Stream connecting…`, `DingTalk Stream started (no public IP required), waiting for messages`.
   - If you see `DingTalk Stream long connection exited` with an error, it's usually wrong **Client ID / Client Secret** or **Stream not enabled** in the open platform.
   - After sending a message in DingTalk, you should see `DingTalk message received` in the logs; if not, the platform is not pushing to this app (check that the bot is enabled and **Stream mode** is selected).

4. **Open platform**  
   The app must be **published**. Under “Robot” you must enable **Stream** for receiving messages (HTTP callback only is not enough). Permission management must include robot receive/send message permissions.

### 9.3 Reply says unbound, sender denied, or permission missing

1. Run `whoami` and inspect the authorization mode and status.
2. In `user_binding`, generate a code via `POST /api/auth/robot-binding-code` while authenticated as that Web user and send the complete bind command from the same platform identity. Regenerate expired or already-used codes.
3. In `service_account`, copy the exact sender ID from `whoami` into that platform's allowlist. Preserve case, tenant prefixes, and suffixes such as `@im.wechat`.
4. If an effective user is shown but permissions are missing, grant at least `agent:execute`, `chat:read`, and `chat:write` for normal AI chat.
5. A missing or disabled service user is rejected when applying configuration.
6. If `admin` is denied, the usual cause is an allowlist mismatch—not insufficient admin permissions.

---

## 10. Common pitfalls

- **Personal WeChat vs WeCom**: Personal WeChat uses `robots.wechat` + backend QR binding; WeCom uses `robots.wecom` + admin callback URL—they are completely different.
- **WeChat QR expired**: QR codes last ~5 minutes; regenerate instead of reusing an old one.  
- **Wrong bot type**: The “Custom” bot added in a DingTalk **group** (Webhook + sign secret) **cannot** be used for two-way chat. Only the **enterprise internal app** bot from the open platform is supported.  
- **Configuration not applied**: after editing `config.yaml` directly, restart the process; `PUT /api/robots/config` restarts connections automatically.
- **Bot ID used as sender ID**: Copy the sender ID from `whoami`; do not use `ilink_bot_id`, configured `ilink_user_id`, a group ID, or a display name.  
- **Reusing an expired code**: Codes last five minutes and are single-use; generating a new code immediately invalidates the old one.  
- **Assuming service-account users are isolated**: All allowlisted senders share that account's conversations and owned resources. Use `user_binding` for isolation.  
- **Assuming admin removes the allowlist**: It does not. The sender must still match exactly, but every matching sender gets full permissions.  
- **Client ID typo**: If the platform shows `504`, use `504` (not `5o4`); prefer copy/paste.  
- **DingTalk: only HTTP callback, no Stream**: This app receives messages via **Stream**. In the open platform, message reception must be **Stream mode**.  
- **App not published**: After changing the bot or permissions in the open platform, **publish a new version** under “Version management and release”, or changes won’t apply.

---

## 11. Notes

- All platforms: **text messages only**; other types (e.g. image, voice) are not supported and may be ignored.  
- Personal WeChat: **private chat only**—group @-bot is not supported.  
- Bot data is shared with the web UI: under `user_binding` it belongs to the bound user; under `service_account` it belongs to the service account and is shared by allowlisted senders.  
- Bot execution uses the same **Eino single/multi-agent** path as the web UI (`ProcessMessageForRobot`, with progress callbacks and process details stored in the DB); only the final reply is sent back to personal WeChat/DingTalk/Lark/WeCom in one message (no SSE). Default: `robot_default_agent_mode: eino_single`.
