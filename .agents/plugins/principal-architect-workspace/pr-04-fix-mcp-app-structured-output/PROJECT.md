---
schema_version: 1
charter:
  pr_id: PR-04
  programme_id: prog-mcp-apps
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
  verification_floor:
  - cd ui && npm test && npm run build && cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
    -m pytest -v
  charter_locked: true
  charter_hash: 31a41f7796daaf6843b1bef459237df57d39bcfc0229de7d314d4057f83377dd
status: GRADUATED
approved_at: '2026-12-06T22:22:23.651747Z'
github_pr: 4
work_orders:
- id: WO-04.1
  slug: wo1-fix-km-app-structured-output
  title: Fix km_app_* structured_output Envelope Wrapping & Client Unwrapping
  complexity: standard
  status: COMPLETED
  attempts: 3
  commit_sha: cbb42da4975e3d1f199602ab550a3dd2e353ca8b
---

# PR-04 — Fix km_app_* structured_output Envelope Wrapping & Client Unwrapping

## 1. PR Charter: Scope, Goals, & Non-Goals

### Root Cause
In `mcp` v2.x, `@mcp.tool(meta={"ui": {"visibility": ["app"]}})` on `km_app_*` functions annotated `-> str` without `structured_output=False` automatically generates `output_schema: {"result": string}` and wraps the JSON return string inside `structured_content = {"result": "<json string>"}`. `ui/src/shared/app-client.ts`'s `extractToolPayload()` preferred `result.structuredContent` verbatim, passing `{ result: "..." }` directly into `KmAppStatePayloadSchema` and `KmAppUnlockPayloadSchema`, producing the exact Zod validation errors observed when opening the Key Manager UI or unlocking a service.

### Goals
1. **Server-Side Fix (`key_manager/server.py`):**
   - Pass `structured_output=False` to `@mcp.tool(...)` on all 6 app-only tools (`km_app_state`, `km_app_unlock`, `km_app_lock`, `km_app_add_service`, `km_app_import_secret`, and `km_app_remove_service`) so `mcp` v2.x returns `content=[TextContent(type="text", text=<json>)]` with `structured_content=None`.
   - In `_require_ui_client(ctx)`, check both `caps.extensions` and `caps.experimental` for `UI_EXTENSION_ID` (`"io.modelcontextprotocol/ui"`) defensively while continuing to reject non-UI callers.
2. **Client-Side Defensive Unwrapping & Bundle Rebuild (`ui/src/shared/app-client.ts`, `ui/src/vault/main.ts`, `key_manager/ui_dist/**`):**
   - In `extractToolPayload(result)`, if `result.structuredContent` is a plain object whose sole key is `"result"` with a string value (`Object.keys(sc).length === 1 && typeof sc.result === "string"`), parse and return `JSON.parse(sc.result)` (falling back gracefully if not JSON) so both unwrapped and `mcp` v2.x-wrapped responses work seamlessly.
   - In `ui/src/vault/main.ts` `onToolResult`, always route through `extractToolPayload(result as ToolResultLike)` instead of reading `result.structuredContent` directly.
   - Rebuild both single-file bundles into `key_manager/ui_dist/vault.html` and `key_manager/ui_dist/unlock-card.html` via `cd ui && npm run build`.
3. **Regression Tests (`tests/test_server.py`, `ui/src/shared/app-client.test.ts`):**
   - In `tests/test_server.py`: add tests calling all 6 `km_app_*` tools **through `server.mcp.call_tool(...)`** (in addition to direct function calls) verifying `structured_content is None` and `content[0].text` parses directly as the expected JSON payload (covering both non-UI rejection and mocked UI capability acceptance via `extensions` and `experimental`).
   - In `ui/src/shared/app-client.test.ts`: test `extractToolPayload` unwrapping `structuredContent: { result: '{"services": ...}' }` and `{ result: '{"ok": true, ...}' }`.

### Non-Goals
- Changing the `ServiceSummary`, `AuditEvent`, `open_vault`, `request_unlock`, or `km_app_*` JSON field contracts defined in `PROGRAM.md` §2.
- Altering password-required TTL extension or one-way secret flow invariants.

## 2. Architectural Requirements, Cross-PR Interfaces, & Required Skills/Tools

- **Cross-PR Contracts:** All `km_app_*` tools MUST return unwrapped JSON (`structured_content=None` + JSON `TextContent`) when called via `MCPServer.call_tool`, and `extractToolPayload` MUST cleanly unwrap `{"result": "<json>"}` envelopes defensively.
- **Verification Floor:** `cd ui && npm test && npm run build && cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`.
- **Required Skills:** `mcp-app-development`.
- **Subagent Dispatch Workaround (Duplicate Tool Aliases):** `.agents/plugins/principal-architect/agents/pa-*.md` declares legacy+current tool alias pairs (`view_file`/`read_file`, etc.) that trigger `tool name conflict` on `invoke_subagent`. Dispatch Engineers and the Cold-Firewall Auditor using `TypeName: "self"` with canonical spawn headers (`PA_ROLE: engineer` / `PA_ROLE: auditor`, `WO_ID`, `PR_ID`, `PROGRAMME_ID`).

## 3. Implementation Plan & Work Order Breakdown

Single Work Order (`WO-04.1`) covering both the backend `structured_output=False` + `_require_ui_client` fix, the client-side defensive `extractToolPayload` + `vault/main.ts` unwrapping, rebuilding `key_manager/ui_dist/*.html`, and regression tests on both Python (`server.mcp.call_tool`) and TypeScript (`app-client.test.ts`):

| Work Order | Title | Complexity | Allowed Files | Status |
|---|---|---|---|---|
| `WO-04.1` | [Fix km_app_* structured_output Envelope Wrapping & Client Unwrapping](wo1-fix-km-app-structured-output/WORKORDER.md) | `standard` | `key_manager/server.py`, `ui/src/shared/app-client.ts`, `ui/src/shared/app-client.test.ts`, `ui/src/vault/main.ts`, `key_manager/ui_dist/**`, `tests/test_server.py`, `tests/test_ui_assets.py` | `PENDING` |

## 4. Outcome & Session Log

| Date | Role | Action | Notes |
|---|---|---|---|
| 2026-12-06 | `pa` | Authored `WO-04.1` plan and approved PR-04 | `pa pr approve-plan PR-04`; Part I Charter preserved untouched. |
| 2026-12-06 | `engineer` | Completed `WO-04.1` (`cbb42da`) | `structured_output=False` on all 6 `km_app_*` tools, defensive `extensions`/`experimental` capability check, `extractToolPayload` & `vault/main.ts` unwrapping, rebuilt `ui_dist` bundles; `npm test` (37/37) + `pytest` (294/294) passed (`rcpt_e890f6d4b698`). |
| 2026-12-06 | `auditor` | Round 1 Cold-Firewall Audit — `APPROVED` | Audited `6cdc0a8` (GitHub PR #4); 0 blocking, 0 non-blocking findings; full verification floor passed (37 Vitest + 294 pytest). |
| 2026-12-06 | `pa` | Graduated `PR-04` | `pa pr graduate PR-04`. |

<!-- pa:graduation-summary start -->
### Graduation Summary (`PR-04` / `pr-04-fix-mcp-app-structured-output` — `GRADUATED`)

- **Completed Date:** 2026-12-06
- **Graduation Mode:** `builtin`
- **Latest Audit:** Round 1 — `APPROVED` (`6cdc0a88160f`)

| WO-ID | Status | Attempts | Commit SHA |
|---|---|---|---|
| WO-04.1 | COMPLETED | 3 | `1db4f8093ed7` |
<!-- pa:graduation-summary end -->
