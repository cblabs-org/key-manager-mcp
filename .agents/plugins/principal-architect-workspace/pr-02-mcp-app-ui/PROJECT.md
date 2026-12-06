---
schema_version: 1
charter:
  pr_id: PR-02
  programme_id: prog-mcp-apps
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
  verification_floor:
  - cd ui && npm run build && cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
    -m pytest -v
  charter_locked: true
  charter_hash: d67a165a8518e48c59bc643d1345aa6fa6bc35e74a7e297c9e1d4a8c88842e2c
status: GRADUATED
approved_at: '2026-12-06T21:10:12.878754Z'
github_pr: 2
work_orders:
- id: WO-02.1
  slug: wo1-ui-scaffold-and-shared-sdk
  title: Scaffold Vite Single-File UI Build, Shared SDK Wrapper, Theme & TTL Helpers
  complexity: standard
  status: COMPLETED
  attempts: 1
  commit_sha: 1e9dfe56932a57c43bf8e383d6d298a5f892d3fe
- id: WO-02.2
  slug: wo2-vault-console-app
  title: Implement Full Vault Console MCP App (ui://key-manager/vault.html)
  complexity: architect
  status: COMPLETED
  attempts: 1
  commit_sha: 91174a6bafe018b5512639d8fc2f6e8a7b25623f
- id: WO-02.3
  slug: wo3-unlock-card-app
  title: Implement Inline Chat Unlock Card MCP App (ui://key-manager/unlock-card.html)
  complexity: standard
  status: COMPLETED
  attempts: 1
  commit_sha: d0d1a18f8ab2c8b022290ab06cd8dc5b2e127a47
- id: WO-02.4
  slug: wo4-ui-assets-packaging-and-tests
  title: Finalize UI Asset Loader, Package Data Config, and Bundle/CSP Verification
    Tests
  complexity: standard
  status: COMPLETED
  attempts: 1
  commit_sha: 89a01dca989f5a6f415f312928b5384a0c59b737
---

# PR-02 — Interactive MCP App UI Bundles (Vault Dashboard & Inline Unlock Card)

## 1. PR Charter: Scope, Goals, & Non-Goals

### Goals
1. **Frontend Build Pipeline (`ui/`):**
   - Set up Vite + TypeScript + `vite-plugin-singlefile` + `@modelcontextprotocol/ext-apps` + `zod` in `ui/` (`package.json`, `tsconfig.json`, `vite.config.ts`) compiling two self-contained single-file HTML bundles directly into `key_manager/ui_dist/`:
     - `key_manager/ui_dist/vault.html`
     - `key_manager/ui_dist/unlock-card.html`
   - Zero external network dependencies at runtime (all JS/CSS inlined into each HTML document; strict `default-src 'none'` CSP compatibility; each bundle well under 10 MiB and mounts cleanly within Antigravity's 100 ms inline resize window).
2. **Full Vault Console (`ui://key-manager/vault.html` for `aux_pane` & `global`):**
   - Connects via `App` from `@modelcontextprotocol/ext-apps`, registers `ontoolinput`, `ontoolresult`, `ontoolcancelled`, and `onhostcontextchanged` *before* `app.connect()`, and applies `applyDocumentTheme` + `applyHostStyleVariables` with sensible CSS fallbacks.
   - **Header & Controls:** Unlocked counter badge (`N / M unlocked`), search input + filter pills (`All`, `Unlocked`, `Locked`, `Secret`, `SSH`, `OAuth`), **+ Add Service** modal button, **Refresh**, and red **Lock All** panic button.
   - **Service Cards & Live TTL:**
     - Client-side 1-second countdown ticker computed from `expires_at` (with progress bar changing green -> amber < 15 m -> red < 5 m) and periodic 30 s server resync.
     - **Locked state:** Expandable password/passphrase + TTL selector (`30m`, `1h`, `4h`, `8h`, custom) + **Unlock** + **Copy CLI** (`key-manager unlock <service> <ttl>`). For `"Not imported"` secret services (missing `.enc` file), direct **Import Secret** trigger. For `oauth`, **Copy Unlock Command** button.
     - **Unlocked state:** Live TTL countdown, **Re-lock / Lock** button, **Extend TTL (Requires Password)** drawer calling `km_app_unlock` with password re-entry (per User Decision #3), and **Delete / Remove** with confirmation (`delete_vault_file` checkbox).
     - **Capability-gated `aux_pane` actions:** Check `app.getHostCapabilities()` so **"Pin to prompt"** (`app.updateModelContext`) and **"Notify agent"** (`app.sendMessage`) only render in `aux_pane` (hidden in `global` sidebar view), plus optional **"Open manifest.yaml"** via `com.google.antigravity/toggle-aux-pane` (catching `-32601` / `isError`).
   - **Unified Add & Import Wizard Modal:** Supports `secret` (env-var and/or HTTP `base_url` + header/prefix), `ssh` (`key_path` + `ssh_host`), and `oauth` (`unlock_command`), with optional inline **Secret Value + Vault Password + "Unlock immediately"** so new services can be registered, encrypted, and unlocked in one step.
   - **Audit Log Tab:** Live table of `audit_log` events (`timestamp`, `service`, `tool`, `target`, `ok`/`detail`) with service filter.
3. **Inline Chat Unlock Card (`ui://key-manager/unlock-card.html` for `request_unlock`):**
   - Compact auto-resizing inline view (`<= 360 px` typical height, well under `800 px` cap).
   - **Locked state:** Service badge, `env_var` / `base_url` metadata, password input, TTL selector pre-filled from `requested_ttl`, **Unlock** button, and **Copy CLI** fallback.
   - **Unlocked state:** Green confirmation banner with live TTL countdown + **"Continue in chat"** button (`app.sendMessage`, capability-gated).
   - **Unknown service state:** Inline **"Register & Unlock `<service>`"** compact form pre-filled with `service`, `suggested_env_var`, and `suggested_description`, allowing one-step add + import + unlock right inside chat!
4. **Asset Loader & Bundle Tests:**
   - Finalize `key_manager/ui_assets.py` (verifying `KEY_MANAGER_UI_DIR` override and bundled `key_manager/ui_dist/` HTML files) and add `tests/test_ui_assets.py` checking both HTML bundles exist, are non-empty, `< 10 MiB`, contain no external `http(s)://` script/style/fetch tags, and are served with `text/html;profile=mcp-app`.

### Non-Goals
- Modifying backend security invariants or MCP tool schemas defined in `PR-01` (unless surfaced via formal Chief escalation).
- Packaging `~/.gemini/config/plugins/key-manager/` or installation scripts (`PR-03`).

## 2. Architectural Requirements, Cross-PR Interfaces, & Required Skills/Tools

- **SDK & Lifecycle Compliance (`mcp-app-development`):** Use `@modelcontextprotocol/ext-apps` `App` class (do NOT hand-roll `postMessage`). Register all `app.on*` handlers *before* `await app.connect()`. Persist all mutations eagerly via `app.callServerTool()` (Antigravity does not send `ui/resource-teardown`). Never rely on `localStorage`/`IndexedDB`/cookies.
- **Host Capability Gating:** Gate `sendMessage`, `updateModelContext`, and `toggle-aux-pane` on `app.getHostCapabilities()` / surface context so `global` view never renders dead buttons.
- **Modern Web Standards (`modern-web-guidance`):** Use native `<dialog>` / popover or accessible semantic HTML + ARIA labels, native focus management, reduced-motion support, and Antigravity CSS token fallbacks (`--color-background-*`, `--color-text-*`, `--color-border-*`, `--color-ring-*`, `--font-sans`).
- **Verification Floor:** `cd ui && npm run build && cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v` (plus `npm test` / TypeScript `tsc --noEmit` check in `ui/`).
- **Required Skills:** `mcp-app-development`, `modern-web-guidance`.

## 3. Implementation Plan & Work Order Breakdown

PR-02 is decomposed into four sequential single-writer Work Orders executed strictly in order on stacked branches under `feat/pr-02-mcp-app-ui` (stacked on `feat/pr-01-hardening-and-backend`).

| WO-ID | Slug | Title | Complexity | Key Deliverables |
|---|---|---|---|---|
| `WO-02.1` | `wo1-ui-scaffold-and-shared-sdk` | Scaffold Vite Single-File UI Build, Shared SDK Wrapper, Theme & TTL Helpers | `standard` | `ui/` Vite + TS + `vite-plugin-singlefile` + `@modelcontextprotocol/ext-apps` + `zod` + Vitest setup; sequential per-entry build outputting `key_manager/ui_dist/*.html` with zero shared external chunks; `ui/src/shared/` (`types.ts`, `app-client.ts`, `ttl.ts`, `dom.ts`) & `ui/src/styles/tokens.css`; `.gitignore` (`ui/node_modules/`). |
| `WO-02.2` | `wo2-vault-console-app` | Implement Full Vault Console MCP App (`ui://key-manager/vault.html`) | `architect` | Full `aux_pane` + `global` Vault Console: 1s TTL ticker & 30s server resync, search/filter pills, password-required Unlock & Extend TTL, `"Not imported"` Import Secret trigger, OAuth copy command, Lock / Lock All panic button, unified Add+Import+Unlock `<dialog>`, Delete confirmation `<dialog>`, Audit Log tab, capability-gated `updateModelContext`/`sendMessage`/`toggle-aux-pane`. |
| `WO-02.3` | `wo3-unlock-card-app` | Implement Inline Chat Unlock Card MCP App (`ui://key-manager/unlock-card.html`) | `standard` | Compact auto-resizing inline card (`<= 360px` target height) handling `locked`, `already_unlocked`/`unlocked` (with capability-gated **Continue in chat** `sendMessage`), and `unknown` (**Register & Unlock** inline form pre-filled from `suggested_env_var` / `suggested_description`). |
| `WO-02.4` | `wo4-ui-assets-packaging-and-tests` | Finalize UI Asset Loader, Package Data Config, and Bundle/CSP Verification Tests | `standard` | Finalize `key_manager/ui_assets.py` & `key_manager/ui_dist/__init__.py`, verify `pyproject.toml` package-data inclusion, rebuild `key_manager/ui_dist/{vault,unlock-card}.html`, and add `tests/test_ui_assets.py` verifying bundle size `< 10 MiB`, strict `default-src 'none'` CSP hygiene, `KEY_MANAGER_UI_DIR` override, and server resource integration. |

### Dependency & Architecture Notes
- **True Single-File Builds (Zero Shared Chunks):** Vite's `vite-plugin-singlefile` emits external shared chunks if two HTML entrypoints are passed to a single Rollup invocation. `WO-02.1` configures `ui/vite.config.ts` parameterized by `VITE_UI_ENTRY=vault|unlock-card` and `npm run build` runs both sequentially into `../key_manager/ui_dist/` (`emptyOutDir: false`) so both `vault.html` and `unlock-card.html` are 100% self-contained.
- **SDK Lifecycle & Host Capability Gating:** `ui/src/shared/app-client.ts` registers `ontoolinput`, `ontoolresult`, `ontoolcancelled`, and `onhostcontextchanged` *before* `await app.connect()`, applies `applyDocumentTheme` + `applyHostStyleVariables`, persists state eagerly via `app.callServerTool()`, never touches `localStorage`/`IndexedDB`/cookies, and exposes capability checks so `global` views hide `message`/`updateModelContext` actions.
- **One-Way Secret Flow & Password-Required TTL Extension:** Password and secret inputs live only in transient DOM state, are cleared immediately upon submission, and extending an already-unlocked service always re-invokes `km_app_unlock` with password re-entry.

## 4. Outcome & Session Log

<!-- pa:graduation-summary start -->
### Graduation Summary (`PR-02` / `pr-02-mcp-app-ui` — `GRADUATED`)

- **Completed Date:** 2026-12-06
- **Graduation Mode:** `builtin`
- **Latest Audit:** Round 1 — `APPROVED` (`6c8c0a886b06`)

| WO-ID | Status | Attempts | Commit SHA |
|---|---|---|---|
| WO-02.1 | COMPLETED | 1 | `1e9dfe56932a` |
| WO-02.2 | COMPLETED | 1 | `91174a6bafe0` |
| WO-02.3 | COMPLETED | 1 | `d0d1a18f8ab2` |
| WO-02.4 | COMPLETED | 1 | `89a01dca989f` |
<!-- pa:graduation-summary end -->
