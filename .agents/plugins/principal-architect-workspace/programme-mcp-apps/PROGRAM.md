---
schema_version: 1
programme_id: prog-mcp-apps
title: Key Manager MCP Apps, System Hardening & Antigravity Plugin
base_branch: main
status: COMPLETED
prs:
- id: PR-01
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
  status: GRADUATED
  github_pr: null
- id: PR-02
  slug: pr-02-mcp-app-ui
  title: Interactive MCP App UI Bundles (Vault Dashboard & Inline Unlock Card)
  branch: feat/pr-02-mcp-app-ui
  base_branch: feat/pr-01-hardening-and-backend
  depends_on:
  - PR-01
  allowed_modules:
  - ui/**
  - key_manager/ui_dist/**
  - key_manager/ui_assets.py
  - tests/**
  - pyproject.toml
  - .gitignore
  required_skills:
  - mcp-app-development
  - modern-web-guidance
  status: GRADUATED
  github_pr: null
- id: PR-03
  slug: pr-03-antigravity-plugin
  title: Antigravity Plugin Packaging, Skill, Logo, Docs & Install Script
  branch: feat/pr-03-antigravity-plugin
  base_branch: feat/pr-02-mcp-app-ui
  depends_on:
  - PR-02
  allowed_modules:
  - plugin/**
  - scripts/**
  - README.md
  - tests/test_plugin_manifest.py
  required_skills:
  - plugin
  - mcp-app-development
  status: GRADUATED
  github_pr: null
- id: PR-04
  slug: pr-04-fix-mcp-app-structured-output
  title: Fix km_app_* structured_output Envelope Wrapping & Client Unwrapping
  branch: feat/pr-04-fix-mcp-app-structured-output
  base_branch: feat/pr-03-antigravity-plugin
  depends_on:
  - PR-03
  allowed_modules:
  - key_manager/server.py
  - ui/**
  - key_manager/ui_dist/**
  - tests/test_server.py
  - tests/test_ui_assets.py
  required_skills:
  - mcp-app-development
  status: GRADUATED
  github_pr: null
---

# Key Manager MCP Apps, System Hardening & Antigravity Plugin

## 1. Architectural Vision & System Invariants

Upgrade `key-manager-mcp` into a first-class Antigravity **MCP Apps** credential console and packaged **Antigravity plugin**, while hardening underlying vault/CLI/environment hygiene without breaking existing CLI or non-UI MCP workflows.

### System Invariants (Must Hold Across All PRs)
1. **One-way secret flow:** Plaintext secrets, passphrases, and vault decryption passwords flow strictly inward (`User -> <input type="password"> -> km_app_* -> Vault / CredentialStore / ssh-agent`) and are **NEVER** returned in `content`, `structuredContent`, `ui://` HTML, error messages, or audit logs.
2. **Non-UI client safety (`agy` CLI visibility bypass mitigation):** Because `agy` CLI ignores `_meta.ui.visibility` and exposes `visibility: ["app"]` tools to the model, every `km_app_*` tool MUST inspect `ctx.client_capabilities.extensions` for `"io.modelcontextprotocol/ui"` at runtime and hard-reject non-UI callers (`{"error": "UI client required..."}` + CLI guidance).
3. **Password-required TTL extension (User Decision #3):** Extending or refreshing the TTL of an already-unlocked credential MUST always require re-entering the vault decryption password (or SSH passphrase via `SSH_ASKPASS`). There is **no** passwordless `extend_ttl` tool or action.
4. **Brute-force rate limiting:** Every unlock path through the MCP App (`km_app_unlock`) uses a per-service `UnlockRateLimiter` (5 failed attempts -> 60 s cooldown, reset on successful unlock) layered on top of the 480,000-iteration PBKDF2-HMAC-SHA256 derivation in `Vault`.
5. **Zero-network strict CSP UI:** Both `ui://` HTML resources (`text/html;profile=mcp-app`) are single-file Vite bundles (`vite-plugin-singlefile`) running under Antigravity's default-deny CSP (`default-src 'none'`, zero external `connectDomains`, `resourceDomains`, or `frameDomains`), communicating exclusively via `@modelcontextprotocol/ext-apps` (`app.callServerTool()`, `app.sendMessage()`, `app.updateModelContext()`, `com.google.antigravity/toggle-aux-pane`).
6. **Backward compatibility & shared state:** The terminal CLI (`key-manager`) and Unix domain socket (`~/.key-manager/sock`) remain 100% compatible. Unlocking, locking, adding, or importing via CLI or MCP App mutates the exact same `~/.key-manager/` files and in-memory `CredentialStore`.
7. **Filesystem, socket, atomic persistence, duration/IPC, and SSH hardening:**
   - `~/.key-manager` and `~/.key-manager/vault`: mode `0o700`.
   - `manifest.yaml`, `*.enc`, and `~/.key-manager/sock`: mode `0o600`.
   - `Vault.store` and `Manifest.save` write atomically via a `0o600` temporary file in the target directory followed by `os.replace()`.
   - Service-name validation (`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`) enforced across `Vault`, `Manifest`, `cli.py`, and `server.py` to prevent path traversal.
   - `parse_duration` enforces strict full-match syntax (`^(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?$` or positive integer seconds), rejecting trailing garbage (e.g. `"4h foo"`) and non-positive durations (`<= 0`). `CredentialStore.load(..., ttl_seconds=0)` remains supported in-process for expiration unit tests while `ttl > 0` is enforced at IPC (`SocketServer._dispatch`), CLI, and MCP tool boundaries.
   - `SocketServer` enforces a per-connection socket timeout (`5.0s`), validates IPC payload types (`service` slug, positive int `ttl`, valid base64), and probes an existing socket path before unlinking (refusing to hijack a live server socket; unlinking only stale sockets). `SocketClient` enforces socket timeout and a `<= 1_000_000` byte response cap.
   - Locking an SSH service (`km_app_lock` and CLI `lock`) runs `ssh-add -d <key_path>` in addition to clearing the store entry.
   - Rebuild/fix stale `.venv/bin/` entrypoints (`pytest`, `activate*`, etc. still referencing moved `hermes/key-manager-mcp` path).
8. **Single-instance socket ownership:** The Antigravity plugin packages the server under namespace `key-manager_vault`, and the installation/migration script cleanly removes any standalone `key-manager` entry in `~/.gemini/config/mcp_config.json` (preserving `~/.key-manager/`) so two server instances never compete for `~/.key-manager/sock`.
9. **SSRF / Origin-pinning in `authenticated_request`:** Full URLs passed in `path` MUST strictly match `svc.auth.base_url`'s `(scheme, netloc)` (rejecting mismatched scheme/host/port, URL userinfo `@`, protocol-relative `//`, and missing `base_url`); enforce `follow_redirects=False`; strip case-insensitive caller overrides of `svc.auth.header`; allowlist HTTP methods (`GET`, `POST`, `PUT`, `DELETE`, `PATCH`, `HEAD`, `OPTIONS`); bound `timeout` (`1..300`); and cap response body size (`<= 512 KiB`).
10. **Output secret redaction (`scrub_secrets`):** `authenticated_request`, `run_with_credential`, and `ssh_command` MUST scrub all active unlocked non-marker secret values from `CredentialStore` (`len >= 4`, excluding `__ssh_agent__` / `__oauth__`, including raw UTF-8, standard/urlsafe base64, and URL-encoded forms) from `stdout`, `stderr`, HTTP response bodies, and exception strings (replacing matches with `[REDACTED]`).
11. **SSH option-injection defense:** `ssh_command` MUST reject `host` starting with `-` (or containing whitespace/control characters), pass `--` before `host` to `ssh`, and bound `timeout` (`1..300`).

---

## 2. Cross-PR Contracts & Interfaces

### Stacked PR DAG
```text
main
 └── feat/pr-01-hardening-and-backend (PR-01)
      └── feat/pr-02-mcp-app-ui (PR-02)
           └── feat/pr-03-antigravity-plugin (PR-03)
```

### MCP App UI Resources (Shared Between PR-01 & PR-02)
- `ui://key-manager/vault.html` — Full Vault Console (`aux_pane` + `global`, title `"Key Manager"`), bound to `open_vault`.
- `ui://key-manager/unlock-card.html` — Compact inline chat card (`inline` only, no `aux_pane`/`global` entrypoints), bound to `request_unlock`.
- MIME type: `text/html;profile=mcp-app`; `_meta.ui.prefersBorder = False`.
- HTML resolution order in `key_manager/ui_assets.py` (stub/fallback in PR-01, real bundles + `ui_assets.py` finalized in PR-02):
  1. `KEY_MANAGER_UI_DIR/<filename>` if `KEY_MANAGER_UI_DIR` env var is set (fast dev reload without server restart).
  2. `importlib.resources` / package `key_manager/ui_dist/<filename>`.
  3. Clean diagnostic fallback HTML if bundle not yet built (PR-01 before PR-02 merges).

### Exact Tool & `structured_content` JSON Contracts

1. **Service Status Object (`ServiceSummary`):**
   ```json
   {
     "service": "ota-signing-passphrase",
     "type": "secret | ssh | oauth",
     "description": "...",
     "status": "locked | unlocked",
     "ttl_remaining": "3h59m",
     "ttl_seconds": 14340,
     "loaded_at": "2026-12-06T19:00:00+00:00",
     "expires_at": "2026-12-06T23:00:00+00:00",
     "default_ttl": "4h",
     "env_var": "OTA_SIGN_PASS",
     "base_url": "http://...",
     "auth_header": "Authorization",
     "ssh_host": "...",
     "key_path": "...",
     "unlock_command": "...",
     "has_vault_file": true,
     "cli_unlock_command": "key-manager unlock ota-signing-passphrase 4h"
   }
   ```
   *(All optional fields omitted or `null` when absent; NEVER contains secret/password values.)*

2. **Audit Event Object (`AuditEvent`):**
   ```json
   {
     "timestamp": "2026-12-06T19:05:12+00:00",
     "service": "homeassistant-api",
     "tool": "authenticated_request | run_with_credential | ssh_command",
     "target": "GET /api/states",
     "ok": true,
     "detail": "HTTP 200"
   }
   ```
   *(In-memory ring buffer capped at 100 events in `AuditLog`; `target` stores only HTTP method+path or first token of command, never headers, bodies, or env values.)*

3. **Model-Facing UI Tools (`visibility: ["model", "app"]`):**
   - `open_vault(filter: str | None = None, focus_service: str | None = None)`
     - Meta: `_meta.ui.resourceUri = "ui://key-manager/vault.html"`, `com.google.antigravity/ui.entrypoints = [{"type": "aux_pane", "title": "Key Manager"}, {"type": "global", "title": "Key Manager"}]`.
     - Returns `CallToolResult(content=[TextContent(...)], structured_content={"services": [...], "audit_log": [...], "manifest_path": "...", "unlocked_count": int, "total_count": int, "filter": filter, "focus_service": focus_service})`.
   - `request_unlock(service: str, ttl: str = "4h", suggested_env_var: str | None = None, suggested_description: str | None = None)`
     - Meta: `_meta.ui.resourceUri = "ui://key-manager/unlock-card.html"` (inline only).
     - Returns `CallToolResult` with plain-text `content` (preserving CLI fallback & `hint` for unknown services) and `structured_content`:
       - Known unlocked: `{"state": "already_unlocked", "service": ..., "entry": ServiceSummary}`
       - Known locked: `{"state": "locked", "service": ..., "requested_ttl": ttl, "entry": ServiceSummary}`
       - Unknown: `{"state": "unknown", "service": ..., "requested_ttl": ttl, "suggested_env_var": ..., "suggested_description": ..., "available": [...], "cli_hint": "..."}`

4. **App-Only Tools (`visibility: ["app"]`, capability-gated to `"io.modelcontextprotocol/ui"`):**
   - `km_app_state(ctx)` -> `{"services": [...], "audit_log": [...], "manifest_path": "...", "unlocked_count": int, "total_count": int}`
   - `km_app_unlock(service: str, password: str, ttl: str = "4h", ctx=...)` -> unlocks `secret` (decrypts vault) or `ssh` (`SSH_ASKPASS` pipe + `ssh-add`) and updates/refreshes TTL (requires password every time, even when already unlocked); rate-limited; returns `{"ok": true, "entry": ServiceSummary}` or `{"ok": false, "error": "...", "retry_after_seconds": int}`.
   - `km_app_lock(service: str | None = None, all: bool = False, ctx=...)` -> unloads one or all entries (runs `ssh-add -d` for SSH services); returns `{"ok": true, "removed": bool, "count": int}`.
   - `km_app_add_service(service: str, type: str, description: str = "", ttl: str = "4h", env_var: str = "", base_url: str = "", auth_header: str = "Authorization", auth_prefix: str = "Bearer ", key_path: str = "", ssh_host: str = "", unlock_command: str = "", secret_value: str | None = None, vault_password: str | None = None, unlock_immediately: bool = False, ctx=...)` -> validates slug, saves manifest, optionally encrypts `secret_value` with `vault_password`, optionally loads into `CredentialStore` immediately.
   - `km_app_import_secret(service: str, secret_value: str, vault_password: str, unlock_immediately: bool = False, ttl: str = "4h", ctx=...)` -> encrypts/rotates `.enc` blob for an existing `secret` service.
   - `km_app_remove_service(service: str, delete_vault_file: bool = False, ctx=...)` -> unloads if unlocked, removes from manifest, optionally deletes `.enc`.

### Antigravity Plugin Contract (PR-03)
- Source bundle at `plugin/` (`plugin.json`, `mcp_config.json`, `assets/logo.svg`, `skills/key-manager/SKILL.md`, `rules/AGENTS.md`).
- Server key in `mcp_config.json`: `"vault"` under plugin `"name": "key-manager"` -> namespaced as `key-manager_vault`.
- Installer/migration script `scripts/install_plugin.py` validates, installs to `~/.gemini/config/plugins/key-manager/`, ensures `~/.local/bin/key-manager` symlink, and safely migrates any standalone `key-manager` entry out of `~/.gemini/config/mcp_config.json` (with `--dry-run` and timestamped backup).

---

## 3. Programme Session Log

| Date | Role | Action | Notes |
|---|---|---|---|
| 2026-12-06 | `chief` | Initialized `prog-mcp-apps` and defined invariants & cross-PR contracts | Incorporates user decisions: Phases 1+2 together, full plugin packaging, password-required TTL extension, and system hardening fixes (stale `.venv` shebangs, permissions, slug validation, SSH lock/unlock, `io.modelcontextprotocol/ui` gating). |
| 2026-12-06 | `chief` | Amended Charter invariants & dispatched `PR-01` | Added Invariants 9–11 & atomic/IPC/duration hardening (`Vault.store`/`Manifest.save` atomic writes, strict `parse_duration`, `SocketServer`/`SocketClient` timeouts & live-socket probe, `authenticated_request` origin-pinning/SSRF/redirect/size guards, `scrub_secrets` output redaction, `ssh_command` option-injection defense) and prepared `PR-01` execution. |
| 2026-12-06 | `chief` | Completed `prog-mcp-apps` | All stacked PRs graduated after Round 1 `APPROVED` Cold-Firewall Audits (`PR-01` #1 `20c0bfd`, `PR-02` #2 `0a81524`, `PR-03` #3 `ab66218`). |
| 2026-12-06 | `chief` | Chartered `PR-04` (`pr-04-fix-mcp-app-structured-output`) | Fix `mcp` v2.x `structured_output` `{"result": "<json>"}` wrapping on `km_app_*` tools + defensive unwrapping in `ui/src/shared/app-client.ts` & `ui/src/vault/main.ts`. |
