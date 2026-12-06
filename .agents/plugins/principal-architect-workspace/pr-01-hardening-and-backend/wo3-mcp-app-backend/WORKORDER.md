---
schema_version: 1
wo_id: WO-01.3
pr_id: PR-01
title: "MCP App Backend (ui_assets.py, ui:// Resources, open_vault, Upgraded request_unlock & km_app_* Tools)"
complexity: architect
status: PENDING
allowed_files:
  - key_manager/ui_assets.py
  - key_manager/server.py
  - tests/test_ui_assets.py
  - tests/test_server.py
forbidden_files:
  - key_manager/vault.py
  - key_manager/manifest.py
  - key_manager/store.py
  - key_manager/ssh.py
  - key_manager/cli.py
  - pyproject.toml
  - .gitignore
required_skills:
  - mcp-app-development
verification_command: "/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v"
max_attempts: 5
max_structural_failures: 2
spec_hash: null
completion: null
---

# WO-01.3 — MCP App Backend (ui_assets.py, ui:// Resources, open_vault, Upgraded request_unlock & km_app_* Tools)

## 1. Role & Objective

Build the complete PR-01 MCP App backend in `key_manager/ui_assets.py` and `key_manager/server.py`: `ui://` resource serving (`vault.html`, `unlock-card.html`), `open_vault` entrypoint tool, upgraded `request_unlock` (`CallToolResult` + `structured_content`) and `credential_status`, audit logging on `authenticated_request`/`run_with_credential`/`ssh_command`, and all 6 capability-gated `km_app_*` app-only tools (enforcing `io.modelcontextprotocol/ui`, `UnlockRateLimiter`, and password-required TTL extension).

## 2. Strict Boundary Box & Constraints

- **Allowed files:** `key_manager/ui_assets.py`, `key_manager/server.py`, `tests/test_ui_assets.py`, `tests/test_server.py`.
- **Forbidden files:** `key_manager/vault.py`, `key_manager/manifest.py`, `key_manager/store.py`, `key_manager/ssh.py`, `key_manager/cli.py`, `pyproject.toml`, `.gitignore`, and any file outside `allowed_files`.
- **Skill contract:** Read `mcp-app-development` `SKILL.md` injected on Turn 1 and follow exact MCP App `_meta`, `ui://` resource MIME (`text/html;profile=mcp-app`), and `CallToolResult` conventions.
- **mcp 2.x compatibility:** Keep the existing `try: from mcp.server.fastmcp import FastMCP as MCPServer ... except ModuleNotFoundError: from mcp.server.mcpserver import MCPServer` pattern and import `Context` alongside `MCPServer`, plus `CallToolResult` and `TextContent` from `mcp.types`. Note that in `mcp` 2.2.0 `CallToolResult` uses `structured_content=...` (snake_case) and `MCPServer.tool` uses `structured_output=False` when returning `CallToolResult` directly.
- **System invariants (non-negotiable):**
  - One-way secret flow: NEVER return, echo, or log secret values, passwords, or passphrases in `content`, `structured_content`, errors, or `audit_log`.
  - Non-UI client safety: EVERY `km_app_*` tool MUST call `_require_ui_client(ctx)` before reading/mutating `Vault`, `Manifest`, or `CredentialStore`.
  - Password-required TTL extension: `km_app_unlock` MUST always require non-empty `password` and re-verify it via `vault.load` / `add_ssh_key_with_askpass` even when the service is already unlocked.

## 3. Line-Item Instructions

1. **Create `key_manager/ui_assets.py`:**
   - Define constants:
     - `VAULT_RESOURCE_URI = "ui://key-manager/vault.html"`
     - `UNLOCK_CARD_RESOURCE_URI = "ui://key-manager/unlock-card.html"`
     - `UI_MIME_TYPE = "text/html;profile=mcp-app"`
   - Implement `load_ui_html(filename: str) -> str` with exact resolution order from `PROGRAM.md` §2:
     1. If `KEY_MANAGER_UI_DIR` env var is set and `(Path(env_dir) / filename).is_file()`, return its UTF-8 contents.
     2. Check `importlib.resources.files("key_manager").joinpath("ui_dist", filename)`: if `is_file()`, return its UTF-8 contents (catching `FileNotFoundError`, `ModuleNotFoundError`, `TypeError`).
     3. Return a clean, self-contained, zero-network diagnostic fallback HTML document (`<!doctype html>...`) displaying the requested bundle `filename` and noting that the PR-02 Vite UI bundle has not been built yet.
2. **Server state, startup hardening, & shared helpers (`key_manager/server.py`):**
   - Instantiate module-level `audit_log = AuditLog(maxlen=100)` and `rate_limiter = UnlockRateLimiter(max_attempts=5, cooldown_seconds=60)`.
   - In `_startup()`, enforce `os.chmod(KEY_MANAGER_DIR, 0o700)` after `KEY_MANAGER_DIR.mkdir(parents=True, exist_ok=True)`.
   - Add `_require_ui_client(ctx: Context | None) -> str | None`:
     - Safely retrieve `caps = getattr(ctx, "client_capabilities", None)` inside `try ... except (ValueError, AttributeError): caps = None`.
     - Check `caps is not None and isinstance(getattr(caps, "extensions", None), dict) and "io.modelcontextprotocol/ui" in caps.extensions`.
     - If missing, return `json.dumps({"ok": False, "error": "UI client required: this tool can only be called from an MCP Apps UI client supporting 'io.modelcontextprotocol/ui'. Use the `key-manager` CLI in your terminal instead."})`. Otherwise return `None`.
   - Add `_service_summary(svc: ServiceConfig) -> dict[str, Any]` matching `PROGRAM.md` §2 `ServiceSummary` exact keys (`service`, `type`, `description`, `status`, `ttl_remaining`, `ttl_seconds`, `loaded_at`, `expires_at`, `default_ttl`, `env_var`, `base_url`, `auth_header`, `ssh_host`, `key_path`, `unlock_command`, `has_vault_file`, `cli_unlock_command`), never including secrets.
   - Add `_build_vault_state(filter: str | None = None, focus_service: str | None = None) -> dict[str, Any]` returning `{"services": ..., "audit_log": audit_log.recent(), "manifest_path": str(manifest.path), "unlocked_count": ..., "total_count": ...}` (including `"filter": filter, "focus_service": focus_service` when building `open_vault` `structured_content`).
   - Enforce `validate_service_name` in `request_unlock`, `credential_status`, `authenticated_request`, `run_with_credential`, and all `km_app_*` tools taking `service` (returning clean JSON error on `ValueError`).
3. **Register `ui://` resources (`key_manager/server.py`):**
   - `@mcp.resource(VAULT_RESOURCE_URI, name="Key Manager Vault", mime_type=UI_MIME_TYPE, meta={"ui": {"prefersBorder": False}})` -> returns `load_ui_html("vault.html")`.
   - `@mcp.resource(UNLOCK_CARD_RESOURCE_URI, name="Key Manager Unlock Card", mime_type=UI_MIME_TYPE, meta={"ui": {"prefersBorder": False}})` -> returns `load_ui_html("unlock-card.html")`.
4. **Add `open_vault` and upgrade `request_unlock` & `credential_status`:**
   - `open_vault(filter: str | None = None, focus_service: str | None = None) -> CallToolResult`:
     - Decorator: `@mcp.tool(title="Key Manager", structured_output=False, meta={"ui": {"resourceUri": VAULT_RESOURCE_URI}, "com.google.antigravity/ui": {"entrypoints": [{"type": "aux_pane", "title": "Key Manager"}, {"type": "global", "title": "Key Manager"}]}})`.
     - Loads manifest, builds `structured_content` matching `PROGRAM.md` §2, and returns `CallToolResult(content=[TextContent(type="text", text=...)], structured_content=...)` with non-secret summary text.
   - Upgrade `request_unlock(service: str, ttl: str = "4h", suggested_env_var: str | None = None, suggested_description: str | None = None) -> CallToolResult`:
     - Decorator: `@mcp.tool(title="Request Credential Unlock", structured_output=False, meta={"ui": {"resourceUri": UNLOCK_CARD_RESOURCE_URI}})`.
     - Preserves backward-compatible JSON keys (`error`, `available`, `hint`, `status`, `service`, `ttl_remaining`, `message`, `command`, `note`) inside `content[0].text` AND populates `structured_content` per `PROGRAM.md` §2 (`state`: `"already_unlocked" | "locked" | "unknown"`).
     - Validates `service` slug cleanly (if invalid, returns error in `content` and `structured_content={"state": "error", "error": ...}` with `is_error=True`).
   - Upgrade `credential_status(service: str) -> str`:
     - Validates `service` slug, and includes `"has_vault_file": vault.exists(svc.name) if svc.type == ServiceType.SECRET else False` (and `"expires_at"` when unlocked) in both unlocked and locked JSON responses.
5. **Wire `audit_log` into existing execution tools (`key_manager/server.py`):**
   - `authenticated_request`: record `audit_log.record(service=service, tool="authenticated_request", target=sanitize_http_target(method, url), ok=(200 <= response.status_code < 400), detail=f"HTTP {response.status_code}")` on response, and `ok=False, detail=<error summary>` on timeout/connect/request exception (never logging `req_headers`, `body`, or tokens).
   - `run_with_credential`: record `audit_log.record(service=service, tool="run_with_credential", target=sanitize_command_target(command), ok=(result.returncode == 0), detail=f"exit {result.returncode}")` (and `ok=False` on timeout/exception).
   - `ssh_command`: record `audit_log.record(service=host, tool="ssh_command", target=f"{host}: {sanitize_command_target(command)}".strip(": "), ok=(result.returncode == 0), detail=f"exit {result.returncode}")` (and `ok=False` on timeout/exception).
6. **Add all 6 capability-gated app-only tools (`meta={"ui": {"visibility": ["app"]}}`):**
   - `km_app_state(ctx: Context | None = None) -> str`: gated by `_require_ui_client(ctx)`; loads manifest and returns `_build_vault_state()` (without `filter`/`focus_service`) as JSON.
   - `km_app_unlock(service: str, password: str, ttl: str = "4h", ctx: Context | None = None) -> str`:
     - Gated by `_require_ui_client(ctx)`.
     - Validates `service` slug, non-empty `password`, and `ttl` via `parse_duration(ttl)`.
     - Checks `retry_after = rate_limiter.check(service)`: if `retry_after > 0`, returns `{"ok": False, "error": f"Too many failed attempts for '{service}'. Try again in {retry_after}s.", "retry_after_seconds": retry_after}`.
     - Looks up `svc = manifest.get_service(service)` (error if unknown).
     - For `ServiceType.SECRET`: decrypts via `vault.load(service, password)` (on `ValueError`, calls `rate_limiter.record_failure(service)` and returns `{"ok": False, "error": ..., "retry_after_seconds": ...}`; on `FileNotFoundError`, returns `{"ok": False, "error": ...}` without secret). On success, calls `rate_limiter.record_success(service)`, loads into `store.load(service, plaintext, ttl_seconds)`, returns `{"ok": True, "entry": _service_summary(svc)}`.
     - For `ServiceType.SSH`: calls `ok, err = await asyncio.to_thread(add_ssh_key_with_askpass, svc.key_path, password, ttl_seconds)`; on failure calls `rate_limiter.record_failure(service)` and returns `{"ok": False, "error": err or "SSH unlock failed", "retry_after_seconds": retry}`; on success calls `rate_limiter.record_success(service)`, calls `store.load(service, b"__ssh_agent__", ttl_seconds)`, returns `{"ok": True, "entry": _service_summary(svc)}`.
     - For `ServiceType.OAUTH`: returns clear error instructing user to run `svc.unlock_command` in terminal (interactive OAuth flows are external).
   - `km_app_lock(service: str | None = None, all: bool = False, ctx: Context | None = None) -> str`:
     - Gated by `_require_ui_client(ctx)`.
     - If `all`: removes SSH keys for all `ServiceType.SSH` services via `await asyncio.to_thread(remove_ssh_key, svc.key_path)`, calls `count = store.unload_all()`, returns `{"ok": True, "removed": count > 0, "count": count}`.
     - Else validates `service` slug; if service is `ServiceType.SSH` in manifest with `key_path`, calls `await asyncio.to_thread(remove_ssh_key, svc.key_path)`; calls `removed = store.unload(service)`, returns `{"ok": True, "removed": removed, "count": 1 if removed else 0}`.
   - `km_app_add_service(service: str, type: str, description: str = "", ttl: str = "4h", env_var: str = "", base_url: str = "", auth_header: str = "Authorization", auth_prefix: str = "Bearer ", key_path: str = "", ssh_host: str = "", unlock_command: str = "", secret_value: str | None = None, vault_password: str | None = None, unlock_immediately: bool = False, ctx: Context | None = None) -> str`:
     - Gated by `_require_ui_client(ctx)`.
     - Validates `service` slug, `ServiceType(type)`, and `parse_duration(ttl)`.
     - Builds `ServiceConfig`, adds to `manifest`, saves `manifest`.
     - If `svc_type == ServiceType.SECRET` and `secret_value` is provided: requires non-empty `vault_password`, encrypts via `vault.store(service, secret_value.encode("utf-8"), vault_password)`, and if `unlock_immediately`, loads into `store.load(service, secret_value.encode("utf-8"), parse_duration(ttl))`.
     - Returns `{"ok": True, "entry": _service_summary(config)}` (never echoing `secret_value` or `vault_password`).
   - `km_app_import_secret(service: str, secret_value: str, vault_password: str, unlock_immediately: bool = False, ttl: str = "4h", ctx: Context | None = None) -> str`:
     - Gated by `_require_ui_client(ctx)`.
     - Validates `service` slug, exists in manifest as `ServiceType.SECRET`, non-empty `secret_value` and `vault_password`, `parse_duration(ttl)`.
     - Calls `vault.store(service, secret_value.encode("utf-8"), vault_password)`, updates `svc.vault_file = f"{service}.enc"` and saves manifest if unset, optionally loads into `store`, returns `{"ok": True, "entry": _service_summary(svc)}`.
   - `km_app_remove_service(service: str, delete_vault_file: bool = False, ctx: Context | None = None) -> str`:
     - Gated by `_require_ui_client(ctx)`.
     - Validates `service` slug, removes SSH key if `ServiceType.SSH`, calls `store.unload(service)`, removes from `manifest` and saves, optionally deletes `.enc` via `vault.delete(service)` when `delete_vault_file=True`, returns `{"ok": True, "service": service, "deleted_vault_file": ...}`.
7. **Update & expand unit tests (`tests/test_ui_assets.py` & `tests/test_server.py`):**
   - Update the 2 existing `request_unlock` tests in `tests/test_server.py` to unwrap `CallToolResult.content[0].text` and assert `structured_content` keys (`state`, `service`, `entry` / `available` / `cli_hint`).
   - Test `ui_assets.py` resolution order (`KEY_MANAGER_UI_DIR` override -> `ui_dist` -> diagnostic fallback HTML).
   - Test `MCPServer.list_resources()`, `read_resource(...)`, and `list_tools()` metadata (`mime_type == "text/html;profile=mcp-app"`, `prefersBorder == False`, `open_vault` entrypoints, `request_unlock` `resourceUri`, `km_app_*` `visibility == ["app"]`).
   - Test `_require_ui_client` rejects `ctx=None`, `client_capabilities=None`, and capabilities lacking `"io.modelcontextprotocol/ui"` across ALL 6 `km_app_*` tools.
   - Test `km_app_unlock` (secret + mocked SSH, password-required TTL extension on already-unlocked service, rate-limiter 5-fail 60 s cooldown & reset on success, zero secret leakage in responses).
   - Test `km_app_lock` (single, all, SSH `remove_ssh_key`), `km_app_add_service`, `km_app_import_secret`, `km_app_remove_service`, `km_app_state`, `open_vault`, `credential_status` (`has_vault_file` + `expires_at`), and `audit_log` population via `authenticated_request`, `run_with_credential`, and `ssh_command`.

## 4. Verification, Cryptographic Receipt & Issue Surfacing

- Run `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v` and confirm all tests pass.
- Run `pa wo verify WO-01.3` to stamp the verification receipt and commit `WO-01.3: MCP App Backend & Capability-Gated Tools`.
- If any blocker lies outside `allowed_files`, stop and escalate via `pa escalate --to-pa --wo-id WO-01.3 --summary "..."`.

## Completion Report
<!-- Written by the Tier 3 Worker at task completion -->

_Pending execution._