---
schema_version: 1
charter:
  pr_id: PR-01
  programme_id: prog-mcp-apps
  slug: pr-01-hardening-and-backend
  title: Core Security Hardening, Audit Log, SSH Lock/Unlock & MCP App Backend
  branch: feat/pr-01-hardening-and-backend
  base_branch: main
  depends_on: []
  allowed_modules:
  - key_manager/**
  - tests/**
  - pyproject.toml
  - .gitignore
  required_skills:
  - mcp-app-development
  verification_floor:
  - /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest
    -v
  charter_locked: true
  charter_hash: b4460d91d149b5e3bac62b93b3b909b036beb6d2ca3eb5e73413d08e6da1d631
status: GRADUATED
approved_at: '2026-12-06T20:16:34.795986Z'
github_pr: 1
work_orders:
- id: WO-01.1
  slug: wo1-security-hardening
  title: Security & Filesystem Hardening (0o700/0o600, Slug Validation, UnlockRateLimiter)
  complexity: standard
  status: COMPLETED
  attempts: 1
  commit_sha: 16e65cbe144939ae440ef0f9edbd6248235dd31c
- id: WO-01.2
  slug: wo2-audit-log-and-ssh-lifecycle
  title: AuditLog Ring Buffer & SSH Lock/Unlock Lifecycle
  complexity: standard
  status: COMPLETED
  attempts: 1
  commit_sha: 6be4dfc06fcf579d65cd49af07f7f4fd92e20a67
- id: WO-01.3
  slug: wo3-mcp-app-backend
  title: MCP App Backend (ui_assets.py, ui:// Resources, open_vault, Upgraded request_unlock
    & km_app_* Tools)
  complexity: architect
  status: COMPLETED
  attempts: 1
  commit_sha: 42787cd9fb30194d5df3d0d8f46c96a481ddd36c
- id: WO-01.4
  slug: wo4-packaging-and-venv-hygiene
  title: Packaging Config (pyproject.toml, .gitignore) & .venv Entrypoint Hygiene
  complexity: mechanical
  status: COMPLETED
  attempts: 1
  commit_sha: f91b70b5eda371ab466ac493756d5fd45894151a
---

# PR-01 — Core Security Hardening, Audit Log, SSH Lock/Unlock & MCP App Backend

## 1. PR Charter: Scope, Goals, & Non-Goals

### Goals
1. **Security & Filesystem Hardening:**
   - Enforce `0o700` on `~/.key-manager` and `~/.key-manager/vault`, and `0o600` on `manifest.yaml`, `*.enc`, and `~/.key-manager/sock` (upon creation/save/socket bind).
   - Write `Vault.store` and `Manifest.save` atomically via a `0o600` temporary file in the target directory followed by `os.replace()`.
   - Add strict service-name validation (`validate_service_name`: `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`) across `Vault`, `Manifest`, `cli.py`, and `server.py` so path-traversal names like `../foo` or `/etc/passwd` are rejected everywhere.
   - Enforce strict full-match `parse_duration` validation (`^(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?$` or positive integer seconds), rejecting trailing garbage (e.g. `"4h foo"`) and non-positive durations (`<= 0`). Keep `CredentialStore.load(..., ttl_seconds=0)` working in-process for existing expiration unit tests while validating `ttl > 0` at IPC (`SocketServer._dispatch`), CLI, and MCP tool boundaries.
   - Harden `SocketServer` and `SocketClient`: enforce a per-connection `5.0s` socket timeout in `SocketServer._handle_connection`, validate IPC payload types (`service` slug, positive int `ttl`, valid base64), probe any existing socket path before unlinking on `SocketServer.start()` (refusing to hijack a live server socket; unlinking only stale sockets), and enforce socket timeout + `<= 1_000_000` byte response cap in `SocketClient`.
   - Add per-service `UnlockRateLimiter` (5 failed attempts -> 60 s cooldown, reset on success) in `key_manager/store.py` (or `key_manager/server.py`) for UI unlock attempts.
   - Harden `authenticated_request` against SSRF and header smuggling: pin full URLs in `path` strictly to `svc.auth.base_url`'s `(scheme, netloc)` (rejecting mismatched scheme/host/port, URL userinfo `@`, protocol-relative `//`, and missing `base_url`); enforce `follow_redirects=False`; strip case-insensitive caller overrides of `svc.auth.header`; allowlist HTTP methods (`GET`, `POST`, `PUT`, `DELETE`, `PATCH`, `HEAD`, `OPTIONS`); bound `timeout` (`1..300`); and cap response body size (`<= 512 KiB`).
   - Add output secret redaction (`scrub_secrets`) across `authenticated_request`, `run_with_credential`, and `ssh_command`: scrub all active unlocked non-marker secret values from `CredentialStore` (`len >= 4`, excluding `__ssh_agent__` / `__oauth__`, including raw UTF-8, standard/urlsafe base64, and URL-encoded variants) from `stdout`, `stderr`, HTTP bodies, and exception strings with `[REDACTED]`.
   - Harden `ssh_command` against SSH option injection: reject `host` starting with `-` (or containing whitespace/control characters), pass `--` before `host` to `ssh`, and bound `timeout` (`1..300`).
2. **Audit Log & SSH Lifecycle Fixes:**
   - Add an in-memory `AuditLog` ring buffer (max 100 entries) in `key_manager/store.py` recording `authenticated_request`, `run_with_credential`, and `ssh_command` invocations (`timestamp`, `service`, `tool`, sanitized `target` — e.g. HTTP method+path or command executable only — `ok`, `detail`), never storing secrets, headers, or bodies.
   - Fix SSH lock hygiene: when locking an SSH service (via `km_app_lock` or `cli.py` `cmd_lock` / `SocketServer`), also remove the key from `ssh-agent` (`ssh-add -d <key_path>`, best-effort if `ssh-agent` is reachable) in addition to clearing the store entry.
   - Add UI SSH unlock helper using an ephemeral `SSH_ASKPASS` script/pipe (`SSH_ASKPASS_REQUIRE=force`, temp helper `0o700` cleaned up in `finally` — never writing the passphrase to disk).
3. **MCP App Backend (`ui://` Resources, Capability-Gated Tools, Structured Output):**
   - Create `key_manager/ui_assets.py` to load HTML resources (`KEY_MANAGER_UI_DIR` override -> `key_manager/ui_dist/<name>` -> clean diagnostic fallback HTML so PR-01 is independently runnable and testable before PR-02 builds the Vite bundles).
   - Register `ui://key-manager/vault.html` and `ui://key-manager/unlock-card.html` with MIME `text/html;profile=mcp-app` and `meta={"ui": {"prefersBorder": False}}`.
   - Add `open_vault(filter: str | None = None, focus_service: str | None = None)` tool (`meta={"ui": {"resourceUri": "ui://key-manager/vault.html"}, "com.google.antigravity/ui": {"entrypoints": [{"type": "aux_pane", "title": "Key Manager"}, {"type": "global", "title": "Key Manager"}]}}`, `structured_output=False`) returning `CallToolResult(content=[...], structured_content=...)`.
   - Upgrade `request_unlock(service, ttl="4h", suggested_env_var=None, suggested_description=None)` with `meta={"ui": {"resourceUri": "ui://key-manager/unlock-card.html"}}` (inline only) returning `CallToolResult` with backward-compatible plain-text `content` + rich `structured_content` (`state`: `"already_unlocked" | "locked" | "unknown"`).
   - Upgrade `credential_status` to include `expires_at` and `has_vault_file` (non-secret).
   - Add app-only tools (`meta={"ui": {"visibility": ["app"]}}`), all guarded by a runtime check for `"io.modelcontextprotocol/ui"` in `ctx.client_capabilities.extensions`:
     - `km_app_state(ctx)`
     - `km_app_unlock(service, password, ttl="4h", ctx=...)` (always requires password — even when extending/refreshing an already-unlocked service)
     - `km_app_lock(service=None, all=False, ctx=...)`
     - `km_app_add_service(..., secret_value=None, vault_password=None, unlock_immediately=False, ctx=...)`
     - `km_app_import_secret(service, secret_value, vault_password, unlock_immediately=False, ttl="4h", ctx=...)`
     - `km_app_remove_service(service, delete_vault_file=False, ctx=...)`
4. **System Hygiene Fixes:**
   - Rebuild/repair `.venv` entrypoints (`uv sync --reinstall` or recreating `.venv` scripts) so `.venv/bin/pytest`, `activate`, etc. no longer point to `/Users/mcneillm/Documents/Projects/hermes/key-manager-mcp/.venv`, and ensure `~/.local/bin/key-manager` stays valid.
   - Update `pyproject.toml` (`package-data` / `hatch` or `setuptools` config) so `key_manager/ui_dist/*.html` is included in packaged distributions, and update `.gitignore` for `ui/node_modules/` and `ui/dist-tmp/` if needed.

### Non-Goals
- Building the TypeScript/Vite frontend UI bundles (`ui/**` and `key_manager/ui_dist/*.html` belong to `PR-02`).
- Packaging the Antigravity plugin (`plugin/**`, `scripts/install_plugin.py`, and `README.md` belong to `PR-03`).
- Passwordless TTL extension (explicitly prohibited by User Decision #3).

## 2. Architectural Requirements, Cross-PR Interfaces, & Required Skills/Tools

- **Cross-PR Contracts:** All `structured_content` keys (`ServiceSummary`, `AuditEvent`, `open_vault`, `request_unlock`, `km_app_*`) and resource URIs (`ui://key-manager/vault.html`, `ui://key-manager/unlock-card.html`) MUST strictly match `PROGRAM.md` §2.
- **One-Way Secret Flow:** All `km_app_*` tools, `open_vault`, `request_unlock`, `list_credentials`, `credential_status`, and `AuditLog` MUST never return or log secret values or passwords.
- **Capability Gating:** A shared helper `_require_ui_client(ctx)` MUST inspect `ctx.client_capabilities.extensions` (handling `None` safely for unit tests or legacy clients) and reject non-UI callers before touching `Vault` or `CredentialStore`.
- **Verification Floor:** All existing 79 unit tests plus comprehensive new unit tests covering permissions, atomic writes, slug validation, strict `parse_duration`, `SocketServer`/`SocketClient` timeouts & live-socket probe, `authenticated_request` SSRF/origin-pinning/header/redirect/size guards, `scrub_secrets` output redaction, `ssh_command` option-injection guards, `AuditLog`, `UnlockRateLimiter`, SSH lock/unlock, UI capability gating, `open_vault`, upgraded `request_unlock`, and all `km_app_*` tools must pass via `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`.
- **Required Skills:** `mcp-app-development` (read before implementing `ui://` resources, `_meta`, `CallToolResult`, and capability gating).
- **Work Order Amendment Required Before Approval:** Because Part I Charter was amended after initial planning, update `WO-01.1` (atomic writes, strict `parse_duration`, `SocketServer`/`SocketClient` timeouts, validation & live-socket probe) and `WO-01.3` (`authenticated_request` origin-pinning/header/redirect/size guards, `scrub_secrets` output redaction, `ssh_command` `--` & host validation) — and sync Part II of `PROJECT.md` — BEFORE running `pa pr approve-plan PR-01`.
- **Subagent Dispatch Workaround (Duplicate Tool Aliases):** `.agents/plugins/principal-architect/agents/pa-*.md` declares legacy+current tool alias pairs (`view_file`/`read_file`, etc.) that trigger `tool name conflict: multiple tools resolved with name "read_file"` on `invoke_subagent`. When dispatching Workers or the Cold-Firewall Auditor, use `TypeName: "self"` with the exact canonical spawn header (`PA_ROLE: engineer` / `PA_ROLE: auditor`, `WO_ID`, `PR_ID`, `PROGRAMME_ID`) so `pre_invocation.py` and `pre_tool_gate.py` bind the session and enforce full Rules R2–R5 governance.

## 3. Implementation Plan & Work Order Breakdown

PR-01 is decomposed into four sequential, single-writer Work Orders stacked on `feat/pr-01-hardening-and-backend`:

| WO-ID | Slug | Title | Complexity | Scope Summary |
|---|---|---|---|---|
| `WO-01.1` | `wo1-security-hardening` | Security & Filesystem Hardening (`0o700`/`0o600`, Slug Validation, `UnlockRateLimiter`) | `standard` | Enforce `0o700`/`0o600` permissions and atomic `os.replace()` writes (`Vault.store`, `Manifest.save`), add `validate_service_name` (`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`) across `Vault`, `Manifest`, `SocketServer`, and `cli.py`, enforce strict full-match `parse_duration` (`ttl > 0`), harden `SocketServer`/`SocketClient` (5.0s timeouts, IPC payload validation, live-socket probe, 1 MB cap), and add thread-safe `UnlockRateLimiter` (5 failures -> 60 s cooldown, reset on success) in `store.py` + unit tests. |
| `WO-01.2` | `wo2-audit-log-and-ssh-lifecycle` | `AuditLog` Ring Buffer & SSH Lock/Unlock Lifecycle | `standard` | Add `AuditEvent` & `AuditLog(maxlen=100)` with target sanitizers in `store.py`, create `key_manager/ssh.py` (`remove_ssh_key` via `ssh-add -d` + ephemeral `0o700` `SSH_ASKPASS` helper that passes passphrase via env var and cleans up in `finally`), wire `ssh-add -d` into `cli.py` `cmd_lock`, and add unit tests. |
| `WO-01.3` | `wo3-mcp-app-backend` | MCP App Backend (`ui_assets.py`, `ui://` Resources, `open_vault`, Upgraded `request_unlock`/`credential_status`, Audit Wiring & `km_app_*` Tools) | `architect` | Create `key_manager/ui_assets.py`, register `ui://key-manager/vault.html` & `unlock-card.html`, add `open_vault`, upgrade `request_unlock` (`CallToolResult` + `structured_content`) & `credential_status`, harden `authenticated_request` (origin-pinning, no redirects, auth-header strip, method/timeout bounds, `<= 512 KiB` body cap), add `scrub_secrets` redaction across execution tools, harden `ssh_command` (`--` & host/timeout validation), wire `audit_log`, add `_require_ui_client(ctx)` and all 6 capability-gated `km_app_*` tools, and add full unit tests. |
| `WO-01.4` | `wo4-packaging-and-venv-hygiene` | Packaging Config (`pyproject.toml`, `.gitignore`) & `.venv` Entrypoint Hygiene | `mechanical` | Add `[build-system]` and `[tool.setuptools.package-data]` (`ui_dist/*.html`) to `pyproject.toml`, add `ui/node_modules/` & `ui/dist-tmp/` to `.gitignore`, rebuild `.venv` entrypoints to remove stale `hermes/key-manager-mcp` shebangs while keeping `~/.local/bin/key-manager` valid, and add packaging/venv hygiene tests. |

### Execution Order & Dependencies
1. **`WO-01.1` (`wo1-security-hardening`)** establishes `validate_service_name`, directory/file permission invariants (`0o700`/`0o600`), atomic persistence, strict `parse_duration`, hardened `SocketServer`/`SocketClient`, and `UnlockRateLimiter`.
2. **`WO-01.2` (`wo2-audit-log-and-ssh-lifecycle`)** builds `AuditLog` in `store.py` and the shared `key_manager/ssh.py` lifecycle helpers used by both `cli.py` and `server.py`.
3. **`WO-01.3` (`wo3-mcp-app-backend`)** integrates `validate_service_name`, `UnlockRateLimiter`, `AuditLog`, and `key_manager/ssh.py` into `server.py` alongside `authenticated_request` SSRF/header/redirect/size guards, `scrub_secrets` output redaction, `ssh_command` option-injection defense, `key_manager/ui_assets.py`, `ui://` resources, `open_vault`, upgraded `request_unlock`/`credential_status`, and all capability-gated `km_app_*` tools.
4. **`WO-01.4` (`wo4-packaging-and-venv-hygiene`)** finalizes `pyproject.toml`, `.gitignore`, and `.venv` entrypoint hygiene before Step 6A Cold-Firewall Audit.

## 4. Outcome & Session Log

<!-- pa:graduation-summary start -->
### Graduation Summary (`PR-01` / `pr-01-hardening-and-backend` — `GRADUATED`)

- **Completed Date:** 2026-12-06
- **Graduation Mode:** `builtin`
- **Latest Audit:** Round 1 — `APPROVED` (`c40d4d9e0897`)

| WO-ID | Status | Attempts | Commit SHA |
|---|---|---|---|
| WO-01.1 | COMPLETED | 1 | `16e65cbe1449` |
| WO-01.2 | COMPLETED | 1 | `6be4dfc06fcf` |
| WO-01.3 | COMPLETED | 1 | `42787cd9fb30` |
| WO-01.4 | COMPLETED | 1 | `f91b70b5eda3` |
<!-- pa:graduation-summary end -->
