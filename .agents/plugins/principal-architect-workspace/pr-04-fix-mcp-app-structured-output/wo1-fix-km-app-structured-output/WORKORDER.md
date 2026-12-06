---
schema_version: 1
wo_id: WO-04.1
pr_id: PR-04
title: Fix km_app_* structured_output Envelope Wrapping & Client Unwrapping
complexity: standard
status: PENDING
allowed_files:
- key_manager/server.py
- ui/src/shared/app-client.ts
- ui/src/shared/app-client.test.ts
- ui/src/vault/main.ts
- key_manager/ui_dist/**
- tests/test_server.py
- tests/test_ui_assets.py
forbidden_files: []
required_skills:
- mcp-app-development
verification_command: cd ui && npm test && npm run build && cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
  -m pytest -v
max_attempts: 5
max_structural_failures: 2
spec_hash: c7034e042157fdcaf148a0a43ae8ba58f29d9be4e3c19cbfd960d851af9a1e9f
completion: null
---

# WO-04.1 — Fix km_app_* structured_output Envelope Wrapping & Client Unwrapping

## 1. Role & Objective

You are a Tier 3 Execution Worker (`pa-engineer`) implementing `WO-04.1` for `PR-04`.
In `mcp` v2.x, `@mcp.tool(meta={"ui": {"visibility": ["app"]}})` on `km_app_*` functions annotated `-> str` without `structured_output=False` automatically generates `output_schema: {"result": string}` and wraps the returned JSON string inside `structured_content = {"result": "<json string>"}`. Because `extractToolPayload()` in `ui/src/shared/app-client.ts` returned `result.structuredContent` verbatim, `{ result: "..." }` was passed directly into Zod schemas (`KmAppStatePayloadSchema`, `KmAppUnlockPayloadSchema`, etc.) and `ui/src/vault/main.ts`'s `onToolResult` read `result.structuredContent` directly.

Your objective is to fix both the server-side tool annotations/capability check and the client-side defensive envelope unwrapping, rebuild the Vite single-file UI bundles (`key_manager/ui_dist/*.html`), and add comprehensive regression tests.

## 2. Strict Boundary Box & Constraints

- **Allowed Files:** ONLY modify files matching:
  - `key_manager/server.py`
  - `ui/src/shared/app-client.ts`
  - `ui/src/shared/app-client.test.ts`
  - `ui/src/vault/main.ts`
  - `key_manager/ui_dist/**`
  - `tests/test_server.py`
  - `tests/test_ui_assets.py` (only if updates are needed; otherwise leave untouched)
- **Part II Ownership:** You may only update `status`, `completion`, and `## Completion Report` of this `WORKORDER.md` (handled cleanly via `pa wo verify WO-04.1` and your final Completion Report).
- **Non-Goals / Invariants:**
  - Do NOT alter the `ServiceSummary`, `AuditEvent`, `open_vault`, `request_unlock`, or `km_app_*` JSON field contracts defined in `PROGRAM.md` §2.
  - Do NOT weaken `_require_ui_client` rejection of non-UI callers or password-required TTL extension / one-way secret flow invariants.
  - Do NOT run branch/remote/PR git commands (`git push`, `git checkout`, `git switch`, `git branch`, `git rebase`, `git merge`, `gh pr *`).

## 3. Line-Item Instructions

1. **Server-Side Fix (`key_manager/server.py`):**
   - Pass `structured_output=False` to `@mcp.tool(...)` on all 6 app-only tools:
     - `km_app_state`
     - `km_app_unlock`
     - `km_app_lock`
     - `km_app_add_service`
     - `km_app_import_secret`
     - `km_app_remove_service`
     so `mcp` v2.x returns `content=[TextContent(type="text", text=<json>)]` with `structured_content=None` (and does not emit `{"result": string}` `output_schema` wrapping).
   - In `_require_ui_client(ctx)` (around line 208): check both `caps.extensions` and `caps.experimental` for `UI_EXTENSION_ID` (`"io.modelcontextprotocol/ui"`) defensively (e.g. `isinstance(extensions, dict) and UI_EXTENSION_ID in extensions`, and `isinstance(experimental, dict) and UI_EXTENSION_ID in experimental`) while continuing to return the JSON rejection payload when neither contains `UI_EXTENSION_ID`.

2. **Client-Side Defensive Unwrapping (`ui/src/shared/app-client.ts` & `ui/src/vault/main.ts`):**
   - In `ui/src/shared/app-client.ts` -> `extractToolPayload(result: ToolResultLike)`:
     - When `result.structuredContent !== undefined && result.structuredContent !== null`, check if `result.structuredContent` is a non-null plain object (not an array) whose sole key is `"result"` with a string value (`!Array.isArray(sc) && typeof sc === "object" && Object.keys(sc).length === 1 && typeof (sc as { result?: unknown }).result === "string"`).
     - If so, attempt `JSON.parse(sc.result)` and return the parsed value; if `JSON.parse` throws (not valid JSON), fall back gracefully (e.g., return `result.structuredContent` or handle cleanly without crashing non-JSON structuredContent).
     - Otherwise return `result.structuredContent`.
   - In `ui/src/vault/main.ts` -> `onToolResult` (around line 934):
     - Always route through `extractToolPayload(result as ToolResultLike)` (wrapped in `try { raw = extractToolPayload(result as ToolResultLike); } catch { raw = null; }`) instead of reading `result.structuredContent` directly first.

3. **Rebuild Single-File UI Bundles (`key_manager/ui_dist/**`):**
   - Run `cd ui && npm run build` so `key_manager/ui_dist/vault.html` and `key_manager/ui_dist/unlock-card.html` contain the updated `app-client.ts` and `vault/main.ts` logic.

4. **Regression Tests (`tests/test_server.py` & `ui/src/shared/app-client.test.ts`):**
   - In `tests/test_server.py`:
     - Add tests calling all 6 `km_app_*` tools **through `server.mcp.call_tool(...)`** (in addition to existing direct function calls):
       - Verify non-UI callers (no UI capability) return `structured_content is None` and `content[0].text` parses as JSON with `ok: False` and `"UI client required"` in `error`.
       - Verify mocked UI capability acceptance via **both** `extensions={"io.modelcontextprotocol/ui": {}}` and `experimental={"io.modelcontextprotocol/ui": {}}` when calling through `server.mcp.call_tool(...)` (inspect `server.mcp.call_tool` / `mcp` v2.x `Context` / request session mocking as needed so `ctx.client_capabilities` resolves cleanly during `call_tool`), confirming `res.structured_content is None` and `json.loads(res.content[0].text)` parses directly as the expected JSON payload (e.g. `services` in `km_app_state`, `ok: True` in `km_app_unlock`, `km_app_lock`, `km_app_add_service`, `km_app_import_secret`, `km_app_remove_service`).
       - Verify `output_schema` on all 6 `km_app_*` tools in `server.mcp.list_tools()` is `None` (no `{"result": ...}` wrapper schema).
   - In `ui/src/shared/app-client.test.ts`:
     - Add unit tests for `extractToolPayload` unwrapping `structuredContent: { result: '{"services": ...}' }` (valid JSON) and `structuredContent: { result: '{"ok": true, ...}' }` (including end-to-end through `fetchVaultState()` / `unlockService()`), plus preserving normal `structuredContent` and falling back gracefully when `{ result: "not-json" }`.

## 4. Verification, Cryptographic Receipt & Issue Surfacing

1. Run the verification command and verify all UI tests, Vite build, TypeScript checks, and Python pytest tests pass:
   ```bash
   cd ui && npx tsc --noEmit && npm test && npm run build && cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v
   ```
2. Run `pa wo verify WO-04.1` to check scope hygiene, execute `verification_command`, stamp the cryptographic receipt, and commit with `PA-WorkOrder` / `PA-Verified-Hash` trailers.
   *(Note: If `pa wo verify WO-04.1` reports uncommitted `.agents/` files outside `allowed_files` from prior PA/Chief operations, immediately report via `pa escalate --to-pa` or stop cleanly and message the PA.)*
3. Write a concise summary under `## Completion Report` below with the exact test counts, build output, receipt ID, and commit SHA.

## Completion Report
<!-- Written by the Tier 3 Worker at task completion -->

_Pending execution._
