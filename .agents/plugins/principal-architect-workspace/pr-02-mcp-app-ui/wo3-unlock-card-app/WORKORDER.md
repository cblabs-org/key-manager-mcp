---
schema_version: 1
wo_id: WO-02.3
pr_id: PR-02
title: Implement Inline Chat Unlock Card MCP App (ui://key-manager/unlock-card.html)
complexity: standard
status: COMPLETED
allowed_files:
- ui/unlock-card.html
- ui/src/unlock-card/**
- ui/src/styles/**
- key_manager/ui_dist/**
forbidden_files:
- ui/src/vault/**
- ui/src/shared/**
- key_manager/ui_assets.py
- key_manager/server.py
- key_manager/store.py
- key_manager/vault.py
- key_manager/manifest.py
- key_manager/cli.py
- tests/**
- pyproject.toml
- .gitignore
required_skills:
- mcp-app-development
- modern-web-guidance
verification_command: cd ui && npx tsc --noEmit && npm test && npm run build
max_attempts: 5
max_structural_failures: 2
spec_hash: 8a4889d7397c7fa2cd8da431f2e06671126145b6091987a96a3a24233230e94e
completion:
  status: COMPLETED
  attempt_num: 1
  receipt_id: rcpt_feb8ece19834
  commit_sha: d0d1a18f8ab2c8b022290ab06cd8dc5b2e127a47
  files_modified:
  - key_manager/ui_dist/unlock-card.html
  - ui/src/styles/unlock-card.css
  - ui/src/unlock-card/controls.ts
  - ui/src/unlock-card/main.ts
  - ui/src/unlock-card/state.test.ts
  - ui/src/unlock-card/state.ts
  - ui/src/unlock-card/views.ts
  verification_summary: 'cd ui && npx tsc --noEmit && npm test && npm run build: ✓
    built in 265ms'
  out_of_scope_findings: []
  escalation_request: null
  decisions_made: []
  dead_ends: []
---

# WO-02.3 — Implement Inline Chat Unlock Card MCP App (`ui://key-manager/unlock-card.html`)

## 1. Role & Objective

Implement the compact, auto-resizing **Inline Chat Unlock Card** (`ui://key-manager/unlock-card.html`) bound to `request_unlock`. Render crisp inline views for all three `RequestUnlockPayload` states (`locked`, `already_unlocked`/`unlocked`, and `unknown`), allowing users to unlock, import & unlock, register & unlock unknown services, extend TTL with password re-entry, copy CLI commands, or continue the conversation via capability-gated `sendMessage`.

## 2. Strict Boundary Box & Constraints

- **Allowed files only:** `ui/unlock-card.html`, `ui/src/unlock-card/**`, `ui/src/styles/**`, `key_manager/ui_dist/**`.
- **Forbidden:** Do NOT modify `ui/src/shared/**`, `ui/src/vault/**`, any Python files, `tests/**`, `pyproject.toml`, or `.gitignore`.
- **Inline sizing discipline:** Keep the default `locked` and `unlocked` card heights compact (`<= 360px` typical, well within Antigravity's `800px` inline frame limit) and mount rapidly within the 100ms resize window.
- **One-way secret flow:** Clear `<input type="password">` values immediately upon submission; never echo secrets or passwords in DOM, error text, or `sendMessage`.
- **Password-required TTL extension:** Extending an already-unlocked service from the card MUST require password re-entry (`km_app_unlock`).
- **Capability gating:** Gate **Continue in chat** (`app.sendMessage`) on `hasMessageCapability()`.
- **Modern Web Guidance:** Run `npx -y modern-web-guidance@latest search` / `retrieve` for compact inline forms, validation, and accessible status banners before writing UI markup/styles.

## 3. Line-Item Instructions

1. **Lifecycle & Rendering (`ui/src/unlock-card/main.ts` + modular state/view helpers under `ui/src/unlock-card/`):**
   - Connect via `app-client.ts` (`ontoolinput`, `ontoolresult`, `ontoolcancelled`, `onhostcontextchanged` registered before `app.connect()`).
   - Parse `RequestUnlockPayload` safely (`locked` | `already_unlocked` | `unknown` | `error`).
   - Show a clean compact loading skeleton during `ontoolinput` before `ontoolresult` arrives, a clean cancelled banner on `ontoolcancelled`, and a clean inline error banner for `state === "error"`.
2. **State: `locked`:**
   - Display service header with type badge (`secret` / `ssh` / `oauth`) and non-secret metadata (`env_var`, `base_url`, `ssh_host`, `description`).
   - If `entry.type === "oauth"`: display `entry.unlock_command` and **Copy Unlock Command** button (plus **Refresh Status** calling `km_app_state` to detect completion).
   - If `entry.type === "secret"` and `entry.has_vault_file === false`: render compact inline **Import & Unlock** form (`secret_value`, `vault_password`, `ttl` pre-filled from `requested_ttl`) calling `km_app_import_secret(..., unlock_immediately: true)` and transitioning directly to the unlocked state on success.
   - Otherwise (`secret` with vault file, or `ssh`): render compact inline `<form>` with `<input type="password">`, TTL selector (`30m`, `1h`, `4h`, `8h`, custom) pre-filled from `requested_ttl` (or `entry.default_ttl` / `"4h"`), **Unlock** button calling `km_app_unlock(service, password, ttl)`, and **Copy CLI** (`entry.cli_unlock_command`) fallback.
   - Handle failed attempts cleanly: show server error and `retry_after_seconds` countdown timer only when `retry_after_seconds > 0`.
3. **State: `already_unlocked` / Post-Unlock `unlocked`:**
   - Green confirmation banner showing service name, live 1-second TTL countdown (`ttl.ts`) + color-coded progress bar, and non-secret metadata (`env_var`, `base_url`, `ssh_host`).
   - **Continue in chat** primary button (rendered only when `hasMessageCapability()` is true) invoking `sendMessage("Credential '<service>' is unlocked. Please continue.")`.
   - Compact **Extend TTL (Requires Password)** expandable row calling `km_app_unlock(service, password, ttl)` on submit and updating the countdown with the refreshed `entry`.
4. **State: `unknown`:**
   - Render compact inline **"Register & Unlock `<service>`"** form pre-filled with:
     - `service` (editable/validated against `SERVICE_NAME_REGEX`)
     - `type` (`secret` | `ssh` | `oauth`, defaulting to `secret`)
     - `env_var` pre-filled from `suggested_env_var` (for `secret`)
     - `description` pre-filled from `suggested_description`
     - `ttl` pre-filled from `requested_ttl`
     - For `secret`: `secret_value` + `vault_password` + `unlock_immediately` (default checked)
   - Submitting calls `km_app_add_service(...)`; when `unlock_immediately` succeeds for a `secret` service, transitions directly to the green `unlocked` confirmation state with **Continue in chat**; if `unlock_immediately` is unchecked or `type` is `ssh`/`oauth`, transitions to the `locked` state with the newly created `entry` so the user can enter their SSH passphrase or copy the OAuth unlock command.
   - Include a compact collapsible list of `available` service names (if non-empty) and **Copy CLI** button for `cli_hint`.
5. **Unit Tests (`ui/src/unlock-card/state.test.ts`):**
   - Test pre-fill resolution (`requested_ttl`, `suggested_env_var`, `suggested_description`), state transitions (`locked` -> `unlocked`, `unknown` -> `unlocked`), and rate-limit error state handling.
6. **Build & Verify:**
   - Run `cd ui && npx tsc --noEmit && npm test && npm run build`.

## 4. Verification, Cryptographic Receipt & Issue Surfacing

- Run exact `verification_command`:
  `cd ui && npx tsc --noEmit && npm test && npm run build`
- Confirm `key_manager/ui_dist/unlock-card.html` builds as a self-contained single-file HTML bundle and all TS/unit checks pass.
- Run `pa wo verify WO-02.3` to stamp the cryptographic receipt and commit.

## Completion Report
<!-- Written by the Tier 3 Worker at task completion -->

_Pending execution._
