# Kestrel RBAC Administration Guide


Kestrel can execute Agents, MCP tools, WebShell operations, C2 actions, and batch jobs. RBAC therefore applies beyond navigation visibility: it is enforced across HTTP APIs, resource queries, Agent contexts, built-in and external MCP tools, background jobs, and chatbot execution.

---

## 1. Two different kinds of roles

| Concept | Management location | Purpose |
|---------|---------------------|---------|
| **Platform role (RBAC Role)** | **Roles** page for basic custom roles; RBAC API (`/api/rbac/*`) for full scope, permission and assignment control | Controls which features and resources a user may access |
| **AI testing role (Agent Role)** | Agent role YAML files (`roles/*.yaml`) / `roles` config and `/api/roles` API | Controls Agent prompts, methodology, and candidate tools |

An AI testing role is not an authorization boundary. Selecting a penetration-testing role does not grant platform permissions, and granting RBAC permissions does not change the Agent prompt.

---

## 2. Authorization model

An operation is allowed only when all relevant checks pass:

```text
enabled account
  + required permission for the route/tool
  + scope attached to that permission
  + resource owner / explicit assignment / parent inheritance
  + additional rules for process-global operations
```

Request flow:

1. Login issues a Bearer token whose session contains user, roles, permissions, and per-permission scopes.
2. HTTP middleware maps the route to a permission, for example `GET /api/projects` → `project:read`.
3. Resource-ID requests also check ownership, explicit assignments, or supported parent inheritance.
4. Agent execution receives an immutable Principal through `context.Context`.
5. Built-in MCP tools authorize both the tool and resource IDs in tool arguments. External MCP has separate restrictions.
6. Denials are written to RBAC/audit logs.

Frontend button hiding is only a usability feature. The server is the security boundary.

---

## 3. Built-in platform roles

| Role | Scope | Default capability |
|------|-------|--------------------|
| **Administrator `admin`** | `all` | Every known permission, including RBAC, configuration, terminal, audit deletion, and global definition management |
| **Operator `operator`** | `assigned` | Normal read/write/execute work; excludes RBAC, core configuration, terminal, audit management, external MCP execution, and several global definition writes |
| **Auditor `auditor`** | `all` | Read permissions across modules plus `audit:read`; no writes |
| **Viewer `viewer`** | `assigned` | Read-only access within authorized resources |

System roles cannot be edited or deleted. Their grants are rebuilt from the current permission catalog during upgrade, preventing stale grants from older versions. Create custom roles for different job functions.

An account without a role can still authenticate but has almost no business capability; do not treat “no role” as a complete job profile.

---

## 4. Permission catalog

Permissions use `module:action`. Common actions are `read`, `write`, `delete`, and `execute`. The authoritative catalog for the running build is available from `GET /api/rbac/metadata`; the console's Roles page loads its permission and scope controls from that endpoint.

| Module | Permissions |
|--------|-------------|
| Account | `auth:self` |
| Dashboard | `dashboard:read` |
| Chat | `chat:read`, `chat:write`, `chat:delete` |
| Agent | `agent:execute`, `agent:local-execute` |
| HITL | `hitl:read`, `hitl:write` |
| Tasks | `tasks:read`, `tasks:write`, `tasks:delete` |
| Projects | `project:read`, `project:write`, `project:delete` |
| Vulnerabilities | `vulnerability:read`, `vulnerability:write`, `vulnerability:delete` |
| WebShell | `webshell:read`, `webshell:write`, `webshell:delete` |
| C2 | `c2:read`, `c2:write`, `c2:delete` |
| MCP | `mcp:read`, `mcp:execute`, `mcp:write`, `mcp:external:execute` |
| Knowledge | `knowledge:read`, `knowledge:write`, `knowledge:delete` |
| Skills | `skills:read`, `skills:write`, `skills:delete` |
| Markdown Agents | `agents:read`, `agents:write`, `agents:delete` |
| AI testing roles | `roles:read`, `roles:write`, `roles:delete` |
| Workflows | `workflow:read`, `workflow:execute`, `workflow:write`, `workflow:delete` |
| Configuration | `config:read`, `config:write` |
| Terminal | `terminal:execute` |
| Audit | `audit:read`, `audit:delete` |
| RBAC | `rbac:read`, `rbac:write` |
| Notifications | `notification:read`, `notification:write` |
| Robots | `robot:read`, `robot:write` |
| Files | `files:read`, `files:write`, `files:delete` |
| Attack chain | `attackchain:read`, `attackchain:write` |
| Network-space search / Reconnaissance | `fofa:execute` |
| OpenAPI | `openapi:read` |
| Monitor | `monitor:read`, `monitor:write`, `monitor:delete` |
| Local MITM proxy | `mitm:read`, `mitm:write` |

Important distinctions:

- `agent:execute` runs Agents but does not grant local filesystem, shell, or arbitrary configured command access.
- `agent:local-execute` is the local execution fallback and should be limited to trusted operators.
- `mcp:execute` protects the authenticated MCP HTTP entry point.
- `mcp:external:execute` allows Agent calls to external MCP tools and currently also requires `all` scope.
- `terminal:execute` is admin-only and gates all Web terminal command and interactive WebSocket endpoints; `security.terminal_disabled: true` removes the surface entirely regardless of permission.
- `fofa:execute` is kept for backward compatibility, but it now protects the **OSINT Search** page (`/osint`) for FOFA, ZoomEye, Quake, and Shodan searches.
- `mcp:write` manages external MCP configuration at `all` scope; it is separate from external tool execution. Callers without global `mcp:write` see credential-bearing URL components, raw args, env values, and header values redacted in external MCP responses.
- `robot:write` manages robot configuration and the test endpoint. Chatbot conversations use the bound user or configured service account's business permissions.

---

## 5. Resource scopes

Each role has one scope:

| Scope | Meaning | Typical use |
|-------|---------|-------------|
| `all` | All resources covered by the permission | Administrator, global auditor |
| `assigned` | Explicitly assigned resources and supported parent-resource inheritance | Project member, assigned asset operator |
| `own` | Primarily resources created by/owned by the user; some resource types also support explicit assignment or parent inheritance | Personal workspace, isolated robot identity |

Users may have multiple roles. Permissions are unioned, while scopes are merged **for the same permission only**:

```text
all > assigned > own
```

Example:

```text
Global audit role:  project:read  + all
Personal editor:    project:write + own

Effective:
project:read  → all
project:write → own
```

A global read role does not widen an unrelated write permission. Authorization code must use `ScopeFor(permission)`, not the user's broadest display scope.

### Process-global restrictions

Some definitions have no owner. Their mutations require the corresponding permission with `all` scope even if the user has a `write` key, and global RBAC management requires `all` scope for reads as well:

- AI testing roles, Skills, and Markdown Agents.
- External MCP configuration.
- Robot configuration.
- Workflow definitions, including seeding a playbook through the `install_playbook` MCP tool.
- Knowledge mutations other than search.
- Global HITL allowlist, reviewer, and audit policy.
- C2 Profile mutations.
- System configuration, tool-guard, storage cleanup, and run-budget resumption.
- RBAC users, platform roles, permissions metadata, and resource-assignment management (`/rbac/me` remains available with `auth:self`).
- The outbound traffic log (`/api/traffic*` and the `list_traffic` / `get_traffic` / `replay_traffic` MCP tools): reads, export, ingest, deletion and replay require their governing permission with `all` scope because recorded exchanges have no per-user owners.
- Live browser sessions (`/api/browser*` and the built-in browser MCP tools): the process hosts one shared session manager without per-user ownership, so `browser:read` or `browser:control` with `all` scope is required to list, view, drive or close a session. Exporting captured browser metadata to the traffic log additionally requires `audit:write` with `all` scope.
- Global monitor diagnostics and some aggregate monitor endpoints. `GET /api/monitor/status` and `/api/system/info` return counts scoped to the caller's accessible projects, conversations, assets, vulnerabilities and tool executions; process-global user/audit totals, provider failure diagnostics and paused-run conversation IDs are included only for `all` scope.
- Dashboard and system counts follow the same boundary: a non-`all` session sees only counts within its accessible projects/conversations/assets/vulnerabilities/findings and its own tool executions, not instance-wide totals.
- Auto-fix proposals are creator-owned for non-`all` sessions: list/get/approve/reject only see proposals whose `created_by_user_id` matches the session user; foreign or unowned proposal IDs return `404` and a missing session fails closed.
- Existing chat-upload attachments referenced through `serverPath` must be owned by the caller or belong to a conversation the caller can access; inline content still writes under the target conversation. Cross-user upload paths are rejected instead of being attached or moved into another conversation.
- Knowledge retrieval logs (`GET /api/knowledge/retrieval-logs`) are conversation-scoped for non-`all` sessions: only logs whose `conversation_id` belongs to a conversation the caller can access are returned, logs with missing/deleted conversations are hidden, and explicit foreign `conversationId` or `messageId` filters return `403`. The limit is applied after filtering, and a missing session fails closed.
- C2 listener, session, and task routes apply the permission-specific scope (`c2:read`, `c2:write`, `c2:delete`) and check per-resource access in addition to route-level RBAC; creating or reassigning a listener to a project requires access to that project, while an empty project is an unbound listener still owned/assigned to its creator.
- Batch task queue detail and mutation routes inherit project access the same way the queue list does: a project-assigned or project-owner caller can access queues bound to that project, and foreign queues fail closed.
- Skill package reads and writes resolve identifiers and relative paths under the skills root (rejecting traversal, dot segments and symlinked skill directories); conversation artifact virtual paths reject cross-conversation traversal and `.`/`..` rename targets; test-object status updates require the object to belong to the route project.

---

## 6. Ownership, assignments, and inheritance

Use the RBAC API (`GET/POST /api/rbac/resource-assignments`; the current React console has no resource-assignment form). Directly assignable resource types include:

- `project`
- `conversation`
- `vulnerability`
- `webshell`
- `batch_task`
- `c2_listener`

A batch request accepts at most 100 resources. Duplicate grants are skipped.

Supported inheritance includes:

| Child resource | Parent access source |
|----------------|----------------------|
| Conversation | Project |
| Vulnerability | Project or related conversation |
| Message, process detail, attack chain | Conversation |
| Batch task queue | Project |
| C2 Session | Listener |
| C2 Task/file/event | Session, Task, or Listener chain |

Assigning a project therefore usually avoids assigning each conversation, batch task queue, and vulnerability separately. The concrete route/tool server check remains authoritative. C2 listener/session/task mutations use the permission-specific scope and resource check, and creating or moving a listener into a project validates access to that project.

Finding aggregates and auxiliary data follow the same scope: SARIF/JSON report exports reject an explicit `project_id` outside the caller's access; suppressions, verification verdicts, finding evidence, and tool executions are filtered to accessible projects/findings; suppressing or unsuppressing a finding requires visibility of that finding and rejects a foreign `project_id` override; surface coverage requires project access. Public report share links and project badges are intentionally unauthenticated surfaces (share reports require a stored share token, while the badge renders aggregate counts by project ID and verifies a supplied share token).

---

## 7. Web administration workflow

The React console provides two RBAC screens under **Admin**. Role editing, resource assignments and password resets still require the API. There is no "Platform permissions" page and no top-right user menu; the sidebar footer shows the signed-in username and a **Sign out** button.

- **Users** (`/users`): list users; create a user with username, password (at least 8 characters), email, display name and roles; assign or revoke roles by clicking role badges; activate/deactivate; delete (except yourself). It shows the **Must Change Pwd** flag but has no password-reset or resource-assignment form.
- **Roles** (`/roles`): list RBAC roles; create a custom role with name, description, scope (`all`, `assigned`, or `own`) and permissions loaded from `/api/rbac/metadata`; delete non-system roles. It has no edit form, resource-assignment UI or password-reset UI.

### Create a user

1. Sign in as an administrator and open **Users**.
2. Select **+ Add User**, fill in username, password (8+ characters), optional email and display name, and select roles.
3. Select **Create**. Use the role badges in the table to assign or revoke roles later, and the status badge to activate or deactivate the account.

Or create a user through the API (required when you also want to set roles on creation or manage scopes and assignments):

```bash
curl -k -X POST https://127.0.0.1:8080/api/rbac/users \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "username": "operator01",
    "display_name": "Security Operator 01",
    "password": "change-me-123",
    "enabled": true,
    "roles": ["operator"]
  }'
```

To reset another user's password, `PUT /api/rbac/users/<user-id>` with `{"password":"new-password"}` (minimum 8 characters). Changes revoke that user's sessions.

### Create a custom role

1. Open **Roles** and select **+ Add Role**.
2. Enter a job-oriented name and description and choose a scope.
3. Select the required permissions from the catalog loaded from `/api/rbac/metadata`.
4. Select **Create**. System roles cannot be deleted; the console does not edit roles or manage resource assignments.

To update or delete an RBAC role, assign resources, reset a user's password, or (for AI testing roles, under `/api/roles`) bind a workflow, use the API or config files:

```bash
curl -k -X POST https://127.0.0.1:8080/api/rbac/roles \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Project Auditor",
    "description": "Read assigned projects",
    "scope": "assigned",
    "permissions": ["chat:read", "project:read", "vulnerability:read"]
  }'
```

Scope values are documented in [Section 5](#5-resource-scopes). Test list, detail, mutation, deletion, Agent and tool behavior with a test account before assigning a role to production users.

### When changes take effect

- Updating a user, password, enabled state, or role membership revokes that user's sessions; they must sign in again. Verify the effective permissions with `GET /api/rbac/me` or by signing in again.
- Updating or deleting a custom role revokes all sessions; all users must sign in again.
- Robots resolve the bound user/service account on every message, so disablement and role changes affect the next message.
- Background batch jobs resolve a Principal from the task owner rather than trusting frontend state.

---

## 8. Suggested role templates

### Read-only project member

```text
Scope: assigned
dashboard:read
chat:read
project:read
vulnerability:read
files:read
attackchain:read
```

### Daily security operator

```text
Scope: assigned
agent:execute
chat:read / chat:write
project:read / project:write
vulnerability:read / vulnerability:write
tasks:read / tasks:write
files:read / files:write
hitl:read / hitl:write
```

Add `agent:local-execute` or `terminal:execute` only when local commands are required. Add individual `:delete` permissions only when deletion is part of the job.

### Robot service account

```text
Scope: own (isolated workspace) or assigned (specific projects)
agent:execute
chat:read / chat:write
optional project, vulnerability, and knowledge permissions
```

`admin` can be used as a robot service account, but exact sender allowlisting still applies. Every allowlisted sender receives full permissions and shares admin-owned data. See the [Robot guide](robot.md).

---

## 9. Agent, MCP, and robot boundaries

### Agent

The HTTP user becomes an immutable Principal propagated to single-agent, multi-agent, workflow, and tool contexts. A long-running task may survive an SSE disconnect while retaining that identity.

### Built-in MCP

Every built-in tool requires an explicit authorization policy. WebShell tools check both `webshell:read/write/delete` and the target `connection_id`; project, vulnerability, task, and C2 tools validate resource arguments as well. An unregistered built-in policy fails closed. Other local/configured tools require `agent:local-execute`.

### External MCP

Agent calls to external MCP require `mcp:external:execute` with `all` scope because an external service's resource model is not protected by local ownership and assignments.

### Robots

- `user_binding`: each platform sender binds their own RBAC user.
- `service_account`: exact allowlisted senders share one RBAC user.
- Platform signature verification authenticates message origin, not business authorization.
- Run `whoami` to inspect the effective Principal.

---

## 10. RBAC API

All requests use:

```http
Authorization: Bearer <token>
```

Management routes require `rbac:read` or `rbac:write`; the resource picker requires `rbac:write`.

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/api/rbac/me` | Current user, roles, permissions, overall scope, per-permission scopes |
| GET | `/api/rbac/metadata` | Permission catalog, roles, grants, and scopes |
| GET/POST | `/api/rbac/users` | List/create users |
| GET/PUT/DELETE | `/api/rbac/users/:id` | Get/update (including password)/delete a user |
| POST/DELETE | `/api/rbac/users/:id/roles/:roleId` | Assign/revoke a user role |
| GET/POST | `/api/rbac/roles` | List/create roles |
| PUT/DELETE | `/api/rbac/roles/:id` | Update/delete a custom role |
| GET | `/api/rbac/resources?type=project&q=...` | Search assignable resources |
| GET/POST | `/api/rbac/resource-assignments` | List/create assignments |
| DELETE | `/api/rbac/resource-assignments/:id` | Revoke an assignment |

Create a user:

```bash
curl -k -X POST https://127.0.0.1:8080/api/rbac/users \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "username": "operator01",
    "display_name": "Security Operator 01",
    "password": "change-me-123",
    "enabled": true,
    "roles": ["operator"]
  }'
```

Reset a user's password (or change display name, enabled state, or roles):

```bash
curl -k -X PUT https://127.0.0.1:8080/api/rbac/users/USER_ID \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"password": "new-password-123"}'
```

Create a custom role:

```bash
curl -k -X POST https://127.0.0.1:8080/api/rbac/roles \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Project Auditor",
    "description": "Read assigned projects",
    "scope": "assigned",
    "permissions": ["chat:read", "project:read", "vulnerability:read"]
  }'
```

Assign projects:

```bash
curl -k -X POST https://127.0.0.1:8080/api/rbac/resource-assignments \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "user_id": "USER_ID",
    "resource_type": "project",
    "resource_ids": ["PROJECT_ID_1", "PROJECT_ID_2"]
  }'
```

`https://127.0.0.1:8080` is the shipped HTTPS self-signed default; use `-k` only against that local certificate or replace it with a trusted certificate, or use `http://127.0.0.1:8080` when running with `--http`.

---

## 11. Audit and operations recommendations

- Use individual administrator accounts instead of sharing one password.
- Name custom roles by job function and document purpose/owner.
- Review high-risk permissions separately: `terminal:execute`, `agent:local-execute`, `c2:write/delete`, `webshell:write/delete`, `rbac:write`, and `config:write`.
- Periodically review `all` roles, service accounts, robot allowlists, and dormant users.
- On offboarding, disable the account first, then revoke robot bindings, assignments, and sessions.
- Monitor RBAC denials, user/role changes, resource assignments, and robot service-account execution in audit logs.
- Pair RBAC with HITL for dangerous tools; permission to invoke does not bypass approval policy.

---

## 12. Troubleshooting

### A button is missing

The React console exposes user creation/status/role-badge management and custom role creation/deletion with the complete catalog and scopes (see Section 7); role editing, resource assignments and password resets require the API. The server is always the security boundary: direct API calls are rejected when permission is missing.

### Permission exists but the resource is denied

Inspect the scope for that specific permission, not only the overall display scope. Then check owner, explicit assignment, and parent assignment.

### Role changed but the user sees old access

Role changes revoke sessions. Sign in again. Robots resolve again on the next message.

### The built-in `admin` password is lost

Reset it from another administrator account with `rbac:write` via `PUT /api/rbac/users/<admin-id>` with `{"password":"new-password"}`. If no administrator session is available, use `./run.sh --reset-admin-password` or follow the [administrator password recovery procedure](troubleshooting.md#recover-a-forgotten-admin-password) on the server.

### A global mutation is denied despite `write`

Process-global definitions require the corresponding permission with `all` scope. Create a dedicated global administration role instead of widening unrelated permissions.

### Agent chat works but commands fail

`agent:execute` and `agent:local-execute` are separate. Grant local execution only when necessary and combine it with HITL, tool allowlists, and audit.

### External MCP requires global scope

The user needs `mcp:external:execute`, and that permission's scope must be `all`.
