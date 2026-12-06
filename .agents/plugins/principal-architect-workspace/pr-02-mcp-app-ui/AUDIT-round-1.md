---
schema_version: 1
pr_id: PR-02
github_pr: 2
audit_round: 1
head_sha: 6c8c0a886b0661ca9d290f14014681c07033996d
auditor_harness: antigravity
verdict: APPROVED
findings:
- id: NON-BLOCKING-1
  axis: scope_hygiene
  file_path: ui/src/shared/ttl.test.ts
  line_range: L320-L328
  summary: New unit tests in toFileUri() normalization hardcode a machine-local user
    home path (/Users/mcneillm/...), unlike ui/src/shared/app-client.test.ts and ui/src/vault/state.test.ts
    which use generic /Users/test/... paths. Not included in compiled key_manager/ui_dist/*.html
    bundles.
  remediation: Replace /Users/mcneillm/... in ui/src/shared/ttl.test.ts lines L320-L328
    with a generic placeholder path such as /Users/test/....
- id: NON-BLOCKING-2
  axis: edge_cases
  file_path: ui/src/vault/main.ts
  line_range: L297-L308, L436-L483
  summary: 'onAddService, onImportSecret, and onRemoveService call announce(...) before
    dialogs.ts closes the modal dialog, so announce() returns early on document.querySelector(''dialog[open]'')
    and suppresses the polite #vault-live-status screen-reader announcement.'
  remediation: Invoke announce(...) after the modal dialog closes (for example in
    the dialog close flow or after close() executes) so screen-reader live-region
    announcements fire once the main view is no longer inert.
---

<!-- pa:audit pr_id=PR-02 round=1 head_sha=6c8c0a886b0661ca9d290f14014681c07033996d verdict=APPROVED blocking=0 major=2 minor=0 -->

**Audit Verdict:** APPROVED (0 blocking, 2 non-blocking)

# Cold-Firewall Audit Report — PR-02 (Round 1)

**PR:** `PR-02` (`pr-02-mcp-app-ui`, GitHub PR #2)
**Branch:** `feat/pr-02-mcp-app-ui` (base: `feat/pr-01-hardening-and-backend`)
**Audited HEAD SHA:** `6c8c0a886b0661ca9d290f14014681c07033996d`
**Verdict:** `APPROVED`


## 1. Verification Floor & Runtime Checks

- `cd ui && npx tsc --noEmit && npm test && npm run build`:
  - `npx tsc --noEmit`: exited `0` (strict TypeScript compilation across `ui/src/**`).
  - `npm test` (`vitest run`): **4 test files passed, 36 tests passed** (`src/vault/state.test.ts` 11, `src/shared/ttl.test.ts` 12, `src/shared/app-client.test.ts` 4, `src/unlock-card/state.test.ts` 9).
  - `npm run build`: sequential single-file builds emitted `key_manager/ui_dist/vault.html` (`404,875` bytes, `404.88 kB` / `96.01 kB` gzip) and `key_manager/ui_dist/unlock-card.html` (`385,465` bytes, `385.47 kB` / `91.02 kB` gzip), matching committed `HEAD` deterministically (`git status --porcelain` remained clean).
- `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`: **250 passed in 15.98s** (0 failures, 0 skipped), including all 21 tests in `tests/test_ui_assets.py` covering `KEY_MANAGER_UI_DIR` override precedence, allowlisted filenames, path-traversal fallback, single-file CSP compliance, zero browser storage, wheel zip `importlib.resources` loading, and `server.mcp` resource registration.


## 2. Five-Axis Evaluation

1. **Spec Alignment (`spec_alignment`):**
   - `ui/` configures Vite + TypeScript + `vite-plugin-singlefile` + `@modelcontextprotocol/ext-apps` + `zod` with sequential `VITE_UI_ENTRY=vault|unlock-card` builds outputting self-contained single-file HTML bundles into `key_manager/ui_dist/`.
   - **Vault Console (`ui://key-manager/vault.html`):** Implements `KeyManagerAppClient` lifecycle registration before `app.connect()`, `applyDocumentTheme` / `applyHostStyleVariables` / `applyHostFonts` theming, `N / M unlocked` header counter, search + filter pills (`All`, `Unlocked`, `Locked`, `Secret`, `SSH`, `OAuth`) initialized from `open_vault.filter`, `focus_service` highlight/scroll, 1s client TTL ticker + progress bar urgency colors + 30s server resync preserving open drawers, password-required Unlock and Extend TTL flows (`km_app_unlock`), `"Not imported"` Import Secret trigger (`km_app_import_secret`), OAuth copy command, Lock / Lock All (`km_app_lock`), Delete confirmation `<dialog>` (`km_app_remove_service`), unified Add+Import+Unlock `<dialog>` (`km_app_add_service`), Audit Log tab with service + text filters, and capability-gated `aux_pane` actions (`updateModelContext`, `sendMessage`, `com.google.antigravity/toggle-aux-pane` with `-32601` / `isError` suppression).
   - **Unlock Card (`ui://key-manager/unlock-card.html`):** Handles `loading`, `cancelled`, `error`, `locked` (secret/SSH unlock form, unimported secret inline import & unlock, OAuth copy command + Refresh Status), `already_unlocked` / `unlocked` (live TTL countdown, capability-gated **Continue in chat** `sendMessage`, and password-required **Extend TTL** drawer), and `unknown` (**Register & Unlock** inline form pre-filled from `suggested_env_var`, `suggested_description`, and `requested_ttl`).
   - `key_manager/ui_assets.py` enforces `ALLOWED_UI_FILES` (`vault.html`, `unlock-card.html`) while preserving `KEY_MANAGER_UI_DIR` -> `importlib.resources` (`ui_dist`) -> escaped diagnostic fallback HTML, matching `pyproject.toml` package-data (`ui_dist/*.html`) and `key_manager/server.py` resource contracts.
2. **System Invariants (`invariants`):**
   - **One-way secret flow:** Password and secret inputs use `readAndClear()` / `clear()` immediately upon submission or dialog close, never enter client state, `updateModelContext`, or `sendMessage`.
   - **Password-required TTL extension:** Both Vault Console and Unlock Card always require password/passphrase re-entry via `km_app_unlock` to extend TTL.
   - **Zero-network strict CSP & no browser storage:** Both built HTML bundles inline all JS/CSS with zero `<script src=`, `<link rel="stylesheet">`, remote URLs, or `localStorage`/`sessionStorage`/`indexedDB`/`document.cookie` calls; `tests/test_ui_assets.py` verified zero storage tokens in `ui/src/**`.
   - **Safe DOM construction:** All views construct elements with `el()` / `textContent` and never use `innerHTML` or `outerHTML`.
3. **Edge Cases (`edge_cases`):**
   - Rate-limit cooldown (`Retry in Xs`) activates strictly when `retry_after_seconds > 0` and ticks down to re-enable submit; zero-crossing TTL triggers automatic resync; background 30s resync preserves open drawers and custom TTL selections while closing stale drawers if external CLI unlocks/locks a service; empty `auth_prefix` (`""`) is preserved across validation and `km_app_add_service` calls; disallowed/traversal filenames in `ui_assets.py` return HTML-escaped fallback. One non-blocking accessibility announcement ordering edge case recorded (`NON-BLOCKING-2`).
4. **Test Quality (`test_quality`):**
   - Vitest suites (`36` tests) and pytest (`250` tests, `21` in `tests/test_ui_assets.py`) exercise real schema parsing, duration parity, capability gating, state transitions, validation coupling, wheel zip resource loading, CSP patterns, and MCP server resource metadata with zero skipped or vacuous assertions.
5. **Scope Hygiene (`scope_hygiene`):**
   - All product changes in `git diff feat/pr-01-hardening-and-backend..HEAD` reside strictly within `charter.allowed_modules` (`.gitignore`, `key_manager/ui_assets.py`, `key_manager/ui_dist/**`, `tests/test_ui_assets.py`, `ui/**`), alongside PA control-plane files under `.agents/plugins/principal-architect-workspace/pr-02-mcp-app-ui/`. Working tree is clean with zero stray artifacts. One non-blocking fixture hygiene item recorded in `ui/src/shared/ttl.test.ts` (`NON-BLOCKING-1`).
