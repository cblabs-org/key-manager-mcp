---
schema_version: 1
pr_id: PR-04
github_pr: 4
audit_round: 1
head_sha: 6cdc0a88160fb8ed280d90e09291c275a941e306
auditor_harness: antigravity
verdict: APPROVED
findings: []
---

<!-- pa:audit pr_id=PR-04 round=1 head_sha=6cdc0a88160fb8ed280d90e09291c275a941e306 verdict=APPROVED blocking=0 major=0 minor=0 -->

**Audit Verdict:** APPROVED (0 blocking, 0 non-blocking)

# Cold-Firewall Audit Report — PR-04 (Round 1)

**PR:** `PR-04` (`pr-04-fix-mcp-app-structured-output`, GitHub PR #4)
**Branch:** `feat/pr-04-fix-mcp-app-structured-output` (base: `feat/pr-03-antigravity-plugin`)
**Audited HEAD SHA:** `6cdc0a88160fb8ed280d90e09291c275a941e306`
**Verdict:** `APPROVED`


## 1. Verification Floor & Runtime Checks

- `cd ui && npx tsc --noEmit`: exited `0` (0 type errors).
- `cd ui && npm test` (Vitest v3.2.7): **4 test files passed, 37 tests passed** (`src/vault/state.test.ts` 11, `src/unlock-card/state.test.ts` 9, `src/shared/app-client.test.ts` 5, `src/shared/ttl.test.ts` 12).
- `cd ui && npm run build` (Vite v6.4.6 + `vite-plugin-singlefile`): built `../key_manager/ui_dist/vault.html` (`405.03 kB | gzip: 96.04 kB`) and `../key_manager/ui_dist/unlock-card.html` (`385.65 kB | gzip: 91.08 kB`).
- `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`: **294 passed in 15.81s** (0 failures, 0 skipped).
- `git status --porcelain`: empty after running the full verification floor including `npm run build` (confirming committed `key_manager/ui_dist/` bundles match the build output cleanly).


## 2. Five-Axis Evaluation

1. **Spec Alignment (`spec_alignment`):**
   - `key_manager/server.py`: all 6 app-only tools (`km_app_state`, `km_app_unlock`, `km_app_lock`, `km_app_add_service`, `km_app_import_secret`, `km_app_remove_service`) pass `structured_output=False` alongside `meta={"ui": {"visibility": ["app"]}}`, eliminating `mcp` v2.x `{"result": string}` `output_schema` generation and `structured_content` envelope wrapping. `_require_ui_client(ctx)` checks both `caps.extensions` and `caps.experimental` for `UI_EXTENSION_ID` (`"io.modelcontextprotocol/ui"`) while continuing to reject non-UI callers with `{"ok": false, "error": ...}`.
   - `ui/src/shared/app-client.ts`: `extractToolPayload(result)` checks whether `result.structuredContent` is a non-null, non-array object whose sole own key is `"result"` with a string value, parses `JSON.parse(sc.result)`, and falls back gracefully to `sc` if `JSON.parse` throws.
   - `ui/src/vault/main.ts`: `onToolResult` routes all incoming tool results through `extractToolPayload(result as ToolResultLike)` inside a `try/catch` instead of reading `result.structuredContent` directly. (`ui/src/unlock-card/main.ts` already routes through `parseToolResultToState` -> `extractToolPayload`).
   - `key_manager/ui_dist/vault.html` and `key_manager/ui_dist/unlock-card.html`: rebuilt from the updated UI sources and committed cleanly.
2. **System Invariants (`invariants`):**
   - One-way secret flow, password-required TTL extension, brute-force rate limiting, zero-network strict CSP UI, and `open_vault`/`request_unlock`/`ServiceSummary`/`AuditEvent` contracts remain intact.
   - Non-UI client safety is upheld: `_require_ui_client` rejects callers lacking `"io.modelcontextprotocol/ui"` in both `extensions` and `experimental` before touching `Vault`, `Manifest`, or `CredentialStore`.
3. **Edge Cases (`edge_cases`):**
   - `extractToolPayload` safely guards against arrays, primitives, multi-key objects containing `"result"`, non-string `"result"` values, and invalid JSON strings inside `{ result: "..." }` without throwing or altering normal `structuredContent` objects.
   - `_require_ui_client` handles `None` context, missing/non-dict `extensions` or `experimental`, and unrelated extension keys cleanly.
4. **Test Quality (`test_quality`):**
   - `tests/test_server.py`: asserts `tool.output_schema is None` on all 6 `km_app_*` tools via `server.mcp.list_tools()`, and exercises all 6 tools end-to-end through `server.mcp.call_tool(...)` for non-UI rejection (asserting zero Vault/Manifest side effects) and for both `extensions` and `experimental` UI capabilities (asserting `structured_content is None` and unwrapped JSON payloads).
   - `ui/src/shared/app-client.test.ts`: tests `extractToolPayload` unwrapping `{ result: '<json>' }` envelopes for state and unlock payloads, graceful fallback on non-JSON `{ result: "not-json" }`, multi-key preservation, normal `structuredContent` preservation, and end-to-end client calls (`fetchVaultState()`, `unlockService()`).
5. **Scope Hygiene (`scope_hygiene`):**
   - Product diff (`git diff --name-only feat/pr-03-antigravity-plugin..HEAD`) touches only `key_manager/server.py`, `key_manager/ui_dist/unlock-card.html`, `key_manager/ui_dist/vault.html`, `tests/test_server.py`, `ui/src/shared/app-client.test.ts`, `ui/src/shared/app-client.ts`, and `ui/src/vault/main.ts` — all strictly within `charter.allowed_modules` — alongside PA governance artifacts under `.agents/plugins/principal-architect-workspace/`.
