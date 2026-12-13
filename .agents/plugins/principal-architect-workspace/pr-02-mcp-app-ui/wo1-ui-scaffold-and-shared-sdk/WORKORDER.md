---
schema_version: 1
wo_id: WO-02.1
pr_id: PR-02
title: Scaffold Vite Single-File UI Build, Shared SDK Wrapper, Theme & TTL Helpers
complexity: standard
status: COMPLETED
allowed_files:
- ui/package.json
- ui/package-lock.json
- ui/tsconfig.json
- ui/vite.config.ts
- ui/vault.html
- ui/unlock-card.html
- ui/src/shared/**
- ui/src/styles/**
- ui/src/vault/main.ts
- ui/src/unlock-card/main.ts
- key_manager/ui_dist/**
- .gitignore
forbidden_files:
- key_manager/ui_assets.py
- key_manager/server.py
- key_manager/store.py
- key_manager/vault.py
- key_manager/manifest.py
- key_manager/cli.py
- tests/**
- pyproject.toml
required_skills:
- mcp-app-development
- modern-web-guidance
verification_command: cd ui && npm install --no-audit --no-fund && npx tsc --noEmit
  && npm test && npm run build
max_attempts: 5
max_structural_failures: 2
spec_hash: 4155eaf123e03834d93046688160faeb000070f96292fb865ae06794ff0552d1
completion:
  status: COMPLETED
  attempt_num: 1
  receipt_id: rcpt_852791bab363
  commit_sha: 1e9dfe56932a57c43bf8e383d6d298a5f892d3fe
  files_modified:
  - .gitignore
  - key_manager/ui_dist/unlock-card.html
  - key_manager/ui_dist/vault.html
  - ui/package-lock.json
  - ui/package.json
  - ui/src/shared/app-client.test.ts
  - ui/src/shared/app-client.ts
  - ui/src/shared/dom.ts
  - ui/src/shared/ttl.test.ts
  - ui/src/shared/ttl.ts
  - ui/src/shared/types.ts
  - ui/src/styles/tokens.css
  - ui/src/unlock-card/main.ts
  - ui/src/vault/main.ts
  - ui/tsconfig.json
  - ui/unlock-card.html
  - ui/vault.html
  - ui/vite.config.ts
  verification_summary: 'cd ui && npm install --no-audit --no-fund && npx tsc --noEmit
    && npm test && npm run build: ✓ built in 263ms'
  out_of_scope_findings: []
  escalation_request: null
  decisions_made: []
  dead_ends: []
---

# WO-02.1 — Scaffold Vite Single-File UI Build, Shared SDK Wrapper, Theme & TTL Helpers

## 1. Role & Objective

Establish the frontend TypeScript + Vite single-file build pipeline under `ui/`, shared MCP App SDK client wrapper (`@modelcontextprotocol/ext-apps` + `zod`), Antigravity theme/CSS token stylesheet, safe DOM/clipboard utilities, and live TTL calculation/formatting helpers. Also update `.gitignore` for `ui/node_modules/` and emit initial compiled single-file bundles (`key_manager/ui_dist/vault.html`, `key_manager/ui_dist/unlock-card.html`) from minimal placeholder entrypoints so downstream Work Orders `WO-02.2` and `WO-02.3` build cleanly on top of a verified pipeline.

## 2. Strict Boundary Box & Constraints

- **Allowed files only:** `ui/package.json`, `ui/package-lock.json`, `ui/tsconfig.json`, `ui/vite.config.ts`, `ui/vault.html`, `ui/unlock-card.html`, `ui/src/shared/**`, `ui/src/styles/**`, `ui/src/vault/main.ts`, `ui/src/unlock-card/main.ts`, `key_manager/ui_dist/**`, `.gitignore`.
- **Forbidden:** Do NOT modify `key_manager/ui_assets.py`, any Python backend files, `tests/**`, or `pyproject.toml`.
- **Zero-network CSP invariant:** Never reference external CDN scripts, stylesheets, fonts, or `fetch()`/`WebSocket` calls. All runtime assets must inline into each HTML output.
- **No browser persistence:** Never use `localStorage`, `sessionStorage`, `IndexedDB`, or `document.cookie`.
- **Modern Web Guidance:** Run `npx -y modern-web-guidance@latest search` / `retrieve` for CSS theming/color tokens and accessible form/dialog primitives before authoring `ui/src/styles/tokens.css` and `ui/src/shared/dom.ts`.
- **Single-file multi-entry constraint:** Do NOT pass both `vault.html` and `unlock-card.html` in a single `vite build` invocation (Rollup extracts shared chunks, breaking single-file CSP). Build them sequentially via `VITE_UI_ENTRY=vault` and `VITE_UI_ENTRY=unlock-card`.

## 3. Line-Item Instructions

1. **Update `.gitignore`:**
   - Ensure `.gitignore` contains `ui/node_modules/`, `ui/dist-tmp/`, `ui/dist/`, and `ui/.vite/` while preserving all existing lines (without duplicating `ui/node_modules/`).
2. **Create `ui/package.json` & `ui/tsconfig.json`:**
   - Runtime dependencies: `@modelcontextprotocol/ext-apps`, `zod`.
   - Dev dependencies: `typescript`, `vite`, `vite-plugin-singlefile`, `vitest`.
   - Scripts:
     - `"typecheck": "tsc --noEmit"`
     - `"test": "vitest run"`
     - `"build:vault": "VITE_UI_ENTRY=vault vite build"`
     - `"build:unlock": "VITE_UI_ENTRY=unlock-card vite build"`
     - `"build": "npm run build:vault && npm run build:unlock"`
   - `ui/tsconfig.json`: strict TypeScript (`"strict": true`, `"target": "ES2022"`, `"module": "ESNext"`, `"moduleResolution": "bundler"`, `"lib": ["ES2022", "DOM", "DOM.Iterable"]`, `"noEmit": true`, `"skipLibCheck": true`).
3. **Create `ui/vite.config.ts`, `ui/vault.html`, and `ui/unlock-card.html`:**
   - `vite.config.ts` selects entry `vault.html` or `unlock-card.html` based on `process.env.VITE_UI_ENTRY` (defaulting to `vault`), applies `viteSingleFile()`, sets `build.rollupOptions.input` to the resolved single HTML file so outputs land directly at `../key_manager/ui_dist/vault.html` and `../key_manager/ui_dist/unlock-card.html`, sets `build.outDir = "../key_manager/ui_dist"`, `build.emptyOutDir = false`, `build.assetsInlineLimit = 100_000_000`, `build.cssCodeSplit = false`, and `build.target = "es2022"`.
   - `ui/vault.html` and `ui/unlock-card.html` load `./src/vault/main.ts` and `./src/unlock-card/main.ts` respectively with semantic `<main id="app">` mount targets and `<meta charset="utf-8" />`, `<meta name="viewport" content="width=device-width, initial-scale=1.0" />`.
4. **Create `ui/src/styles/tokens.css`:**
   - Define Antigravity host CSS variable fallbacks for `--color-background-{primary,secondary,tertiary,inverse,disabled,info,danger,success,warning}`, `--color-text-{primary,secondary,tertiary,inverse,info,danger,success,warning,disabled}`, `--color-border-{primary,secondary,inverse,info,danger,success,warning}`, `--color-ring-{primary,info,danger,success,warning}`, and `--font-sans` with clean light defaults and `[data-theme="dark"]` / `:root[data-theme="dark"]` fallback values.
   - Include shared accessible component primitives: focus-visible rings, buttons (`.btn`, `.btn-primary`, `.btn-danger`, `.btn-ghost`, `.btn-sm`), status/type badges, form controls, `<dialog>` backdrop/surface styles, and `@media (prefers-reduced-motion: reduce)` handling.
5. **Create `ui/src/shared/types.ts`:**
   - Define `zod` schemas and inferred TS types matching `PROGRAM.md` §2 exactly:
     - `ServiceSummarySchema` (`service`, `type`, `description`, `status`, `ttl_remaining`, `ttl_seconds`, `loaded_at`, `expires_at`, `default_ttl`, `env_var`, `base_url`, `auth_header`, `ssh_host`, `key_path`, `unlock_command`, `has_vault_file`, `cli_unlock_command`, with optional/nullable fields safely handled).
     - `AuditEventSchema` (`timestamp`, `service`, `tool`, `target`, `ok`, `detail`).
     - `OpenVaultPayloadSchema` (`services`, `audit_log`, `manifest_path`, `unlocked_count`, `total_count`, `filter`, `focus_service`).
     - `RequestUnlockPayloadSchema`: discriminated union on `state` matching `server.py` (`"already_unlocked"` with `service`, `entry`; `"locked"` with `service`, `requested_ttl`, `entry`; `"unknown"` with `service`, `requested_ttl`, `suggested_env_var`, `suggested_description`, `available`, `cli_hint`; `"error"` with `error`).
     - `KmAppStatePayloadSchema`, `KmAppUnlockPayloadSchema` (note `retry_after_seconds` may be `0` or positive integer on error), `KmAppLockPayloadSchema`, `KmAppMutatePayloadSchema`, `KmAppRemovePayloadSchema`.
     - `SERVICE_NAME_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/` matching backend slug validation.
6. **Create `ui/src/shared/app-client.ts`:**
   - Wrap `@modelcontextprotocol/ext-apps` `App`:
     - Register `ontoolinput`, `ontoolresult`, `ontoolcancelled`, and `onhostcontextchanged` **before** calling `await app.connect()`.
     - Apply `applyDocumentTheme` and `applyHostStyleVariables` on initial `getHostContext()` and in `onhostcontextchanged`.
     - Expose capability helpers: `hasMessageCapability()`, `hasUpdateModelContextCapability()`, `hasServerToolsCapability()`.
     - Expose typed `callServerTool` wrappers parsing `result.structuredContent` when present and otherwise JSON-parsing `result.content` text blocks (since `km_app_*` tools return JSON strings in `content[0].text` while `open_vault`/`request_unlock` populate `structuredContent`), checking `result.isError` as well as `{ ok: false, error }`: `fetchVaultState()`, `unlockService(service, password, ttl)`, `lockService({ service?, all? })`, `addService(input)`, `importSecret(input)`, `removeService(service, deleteVaultFile)`.
     - Expose `sendMessage(text)`, `updateModelContext(text)`, and `toggleAuxPaneFile(pathOrFileUri)` (normalizing local paths to `file:///...` URIs before calling `app.request({ method: "com.google.antigravity/toggle-aux-pane", params: { tabType: "fileView", uri } }, ...)` and returning `{ ok, unsupported?, error? }` cleanly catching `-32601` and `isError`).
     - Never log or retain passwords/secrets in client state.
7. **Create `ui/src/shared/ttl.ts` & `ui/src/shared/dom.ts`:**
   - `ttl.ts`: `computeRemainingSeconds(expiresAtIso, nowMs?)`, `formatCountdown(seconds)`, `getTtlUrgency(seconds, totalSeconds?)` (`"ok"` >= 900s, `"warning"` < 900s, `"danger"` < 300s, `"expired"` <= 0), `computeProgressRatio(loadedAtIso, expiresAtIso, nowMs?)`, `isValidTtlInput(ttl)`.
   - `dom.ts`: Safe DOM element creation (`el(tag, attrs, children)` using `textContent`, never interpolating untrusted HTML via `innerHTML`), `copyToClipboard(text)` with `navigator.clipboard` + fallback, and `clearElement(node)`.
8. **Create minimal entrypoints (`ui/src/vault/main.ts`, `ui/src/unlock-card/main.ts`) and unit tests (`ui/src/shared/ttl.test.ts`):**
   - Minimal entrypoints mount via `app-client.ts` so `tsc --noEmit` and `npm run build` produce valid bundles.
   - `ttl.test.ts` tests countdown math, urgency thresholds (`15m`, `5m`, `0s`), progress ratios, `SERVICE_NAME_REGEX`, `ServiceSummarySchema`, `KmAppUnlockPayloadSchema`, and all 4 `RequestUnlockPayloadSchema` states (`locked`, `already_unlocked`, `unknown`, `error`).
9. **Install dependencies and verify:**
   - Run `cd ui && npm install --no-audit --no-fund && npx tsc --noEmit && npm test && npm run build` and verify both `key_manager/ui_dist/vault.html` and `key_manager/ui_dist/unlock-card.html` are emitted cleanly.

## 4. Verification, Cryptographic Receipt & Issue Surfacing

- Run exact `verification_command`:
  `cd ui && npm install --no-audit --no-fund && npx tsc --noEmit && npm test && npm run build`
- Confirm `key_manager/ui_dist/vault.html` and `key_manager/ui_dist/unlock-card.html` exist, contain no external `<script src=` or `<link href=` URLs, and are `< 10 MiB`.
- Run `pa wo verify WO-02.1` to stamp the cryptographic receipt and commit.

## Completion Report
<!-- Written by the Tier 3 Worker at task completion -->

_Pending execution._
