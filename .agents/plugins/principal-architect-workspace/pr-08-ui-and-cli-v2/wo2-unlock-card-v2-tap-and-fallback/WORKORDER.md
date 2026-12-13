---
schema_version: 1
wo_id: WO-08.2
pr_id: PR-08
title: Upgrade Inline Unlock Card to Vault v2 Tap-to-Unlock, TTL Picker, and Fallback
complexity: standard
status: COMPLETED
allowed_files:
- ui/src/unlock-card/**
- ui/src/styles/unlock-card.css
- ui/src/styles/tokens.css
- key_manager/ui_dist/vault.html
- key_manager/ui_dist/unlock-card.html
forbidden_files:
- ui/src/shared/**
- ui/src/vault/**
- ui/src/styles/vault.css
- key_manager/cli.py
- key_manager/server.py
- plugin/**
- scripts/**
- README.md
- tests/**
required_skills:
- mcp-app-development
- modern-web-guidance
verification_command: cd ui && npm run typecheck && npm test && npm run build && cd
  .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest
  -v
max_attempts: 5
max_structural_failures: 2
spec_hash: f011926aa45d77692f620dca5be5af9c11f9b1e793316a610ac39a64f1fce7ea
completion:
  status: COMPLETED
  attempt_num: 2
  receipt_id: rcpt_89f4ea10e71c
  commit_sha: dba95f581c5f288bebf273d9f060655d6907288a
  files_modified:
  - key_manager/ui_dist/unlock-card.html
  - ui/src/styles/unlock-card.css
  - ui/src/unlock-card/controls.ts
  - ui/src/unlock-card/main.ts
  - ui/src/unlock-card/state.test.ts
  - ui/src/unlock-card/state.ts
  - ui/src/unlock-card/views.ts
  verification_summary: 'cd ui && npm run typecheck && npm test && npm run build &&
    cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m
    pytest -v: ============================= 637 passed in 30.19s ============================='
  out_of_scope_findings: []
  escalation_request: null
  decisions_made: []
  dead_ends: []
---

# WO-08.2 — Upgrade Inline Unlock Card to Vault v2 Tap-to-Unlock, TTL Picker, and Fallback

## 1. Role & Objective

Upgrade the inline chat Unlock Card MCP App (`ui/src/unlock-card/**`, `ui/src/styles/unlock-card.css`, `ui/src/styles/tokens.css`) to make **1-click biometric / hardware-key Tap-to-Unlock + TTL selection (`30m`, `1h`, `4h`, `8h`, `Custom...`)** the primary frictionless UX on Vault v2 (e.g., opening a `4h` Raspberry Pi session with a single click + Touch ID / Google Titan tap and zero password typing), with seamless inline **"Use Master Password"** toggle & automatic fallback preserving the selected TTL, 1-tap **Extend TTL**, and passwordless v2 secret import/registration.

## 2. Strict Boundary Box & Constraints

- **Allowed files only:** `ui/src/unlock-card/**`, `ui/src/styles/unlock-card.css`, `ui/src/styles/tokens.css`, `key_manager/ui_dist/vault.html`, `key_manager/ui_dist/unlock-card.html`.
- **Forbidden:** Do NOT modify `ui/src/shared/**`, `ui/src/vault/**`, `ui/src/styles/vault.css`, any Python files, `plugin/**`, `scripts/**`, `README.md`, or `tests/**`.
- **Mandatory skills:** Read `mcp-app-development` AND `modern-web-guidance` first. Before editing CSS or HTML DOM builders, run `npx -y modern-web-guidance@latest search` / `retrieve` for accessible inline disclosure toggles and compact form feedback (falling back to `npx --offline` if outbound network is restricted).
- **Zero-network CSP & zero browser storage:** Keep all assets inlined (`default-src 'none'`) and never use `localStorage`, `sessionStorage`, `indexedDB`, or `document.cookie`.
- **One-way secret flow:** Immediately clear all `<input type="password">` DOM values upon form submission (`readAndClear()`). Keep compact inline height (`<= 360px` typical) for Antigravity inline iframe auto-resize.

## 3. Line-Item Instructions

1. **Extend Unlock Card state machine & pure validators (`ui/src/unlock-card/state.ts`):**
   - Store `vaultSecurity: VaultSecuritySummary | null` on the `locked`, `unlocked`, and `unknown` variants of `UnlockCardState` (hydrated from `payload.vault_security ?? null`, preserved across transitions, and refreshed from `vaultState.vault_security ?? state.vaultSecurity` in `applyVaultStateRefresh`).
   - Add pure tap-eligibility helper `resolveTapEligibility(entry: ServiceSummary | null, vaultSecurity: VaultSecuritySummary | null)` returning:
     - `availableSlots`: `getEnrolledAvailableTapSlots(vaultSecurity)`
     - `isV2`: `vaultSecurity?.vault_version === "v2"`
     - `sessionSealed`: `Boolean(isV2 && vaultSecurity?.session_mode === "password_session_plus_tap" && !vaultSecurity.session_unsealed)`
     - `isLegacyV1Entry`: `entry?.vault_format === "v1"`
     - `isExternalUnvaultedSsh`: `Boolean(entry?.type === "ssh" && !entry.ssh_managed_in_vault && !entry.has_vault_file)`
     - `canTap`: `isV2 && availableSlots.length > 0 && !sessionSealed && !isLegacyV1Entry && !isExternalUnvaultedSsh`
     - `fallbackReason`: concise user-facing explanation when `isV2` is true but `canTap` is false (e.g., `"Workday session is sealed — use Master Password below or unseal in Key Manager Vault."`, `"Legacy v1 secret — unlock with its v1 password or migrate in Key Manager Vault."`, or `"External SSH key — enter its SSH passphrase."`).
   - Track `authMode: "tap" | "password"` and `selectedSlotId: string | null` on `locked` and `unlocked` states:
     - Initialize `authMode` to `"tap"` and `selectedSlotId` to `resolvePrimaryTapSlot(vaultSecurity)?.slot_id ?? null` whenever `canTap` is true; otherwise `"password"`.
     - **Automatic inline fallback preserving chosen TTL:** Extend `applyUnlockFailure(state, error, retryAfterSeconds?, nowMs?, options?: { fromTap?: boolean })` so that when `options?.fromTap` is true (e.g., Touch ID / Windows Hello cancelled, FIDO2 tap timed out, or session sealed), `authMode` transitions automatically to `"password"` while **preserving `ttlPreset`, `customTtl`, `extendTtlPreset`, and `extendCustomTtl`** untouched!
   - Upgrade `validateImportAndUnlockForm` and `validateUnknownRegisterForm` for Vault v2:
     - Accept optional v2 auth context `{ isV2?: boolean; authMode?: "tap" | "password"; slotId?: string | null }` (defaulting to v1 behavior when omitted so all existing unit tests remain compatible).
     - When `isV2 && authMode === "tap"`, do **not** require `vaultPassword`; return `ImportSecretInput` / `AddServiceInput` with `auth_method: "tap"`, `slot_id: slotId ?? undefined`, and `vault_password: ""` (or omitted on `AddServiceInput`).
     - When `isV2 && authMode === "password"`, require the **Master Password** (`"Master password is required."`) and set `auth_method: "password"`.

2. **Upgrade Locked, Import, Unknown & Unlocked Extend views (`ui/src/unlock-card/views.ts`, `ui/src/unlock-card/controls.ts`, `ui/src/unlock-card/main.ts`):**
   - **Locked View (`renderLockedUnlockForm`):**
     - When `canTap` is true and `state.authMode === "tap"`:
       - Render the **TTL Picker (`30m`, `1h`, `4h`, `8h`, `Custom...`)** side-by-side with:
         - A compact **Unlock Method `<select>`** (`id="uc-unlock-slot"`, `aria-label="Unlock method"`) **only when `availableSlots.length > 1`** (e.g., `Mac Touch ID` + `Google Titan Primary` + `Google Titan Backup`).
         - The 1-click primary button `formatTapUnlockCta(activeSlot, "unlock")` (e.g., **"Unlock with Touch ID"**, **"Tap Security Key"**, **"Unlock with Windows Hello"**; while `state.busy`, display `"Waiting for Touch ID..."` / `"Touch your security key..."` / `"Waiting for Windows Hello..."`).
       - Beside the primary button, render a secondary **"Use Master Password"** toggle button and **"Copy CLI"**.
       - Clicking the primary tap button validates the chosen TTL and invokes `callbacks.onUnlockTap(ttl, activeSlot.slot_id)`, which calls `client.unlockService(service, { ttl, authMethod: "tap", slotId })`; on failure, calls `applyUnlockFailure(state, res.error, res.retry_after_seconds, Date.now(), { fromTap: true })` so the Master Password form opens inline immediately with the same TTL!
     - When `state.authMode === "password"`:
       - Label the password input `"Master Password"` on v2 secrets (`"Vault Password"` on v1 secrets, `"SSH Passphrase"` on external SSH keys), show `fallbackReason` as a subtle hint when present, and if `canTap` is true, include a **"Use Touch ID / Security Key"** toggle button to switch back to `"tap"` mode without losing TTL.
   - **Unlocked View — 1-Tap Extend TTL (`renderUnlockedView`):**
     - Label the drawer toggle `"Extend TTL"` when `canTap` is true (keeping `"Extend TTL (Requires Password)"` when `!canTap`).
     - Inside `#uc-extend-drawer`, support 1-click Tap-to-Extend (`formatTapUnlockCta(activeSlot, "extend")` + slot selector when 2+ slots + TTL picker + **"Use Master Password"** toggle), falling back inline to Master Password on tap failure while preserving `extendTtlPreset` / `extendCustomTtl`.
   - **Import & Unknown Registration Views (`renderLockedImportBody`, `renderUnknownView`):**
     - When `vaultSecurity?.vault_version === "v2"`:
       - Default to passwordless v2 encryption (`"Encrypted with Vault v2"` badge/hint + 1-tap `Import & Unlock` / `Register & Unlock` when `canTap` is true, with a `"Use Master Password"` toggle; or `"Master Password"` field when `!canTap`), eliminating per-service password creation!
     - When `vaultSecurity?.vault_version === "uninitialized"` or `"v1_legacy"`, display a brief non-blocking tip noting that Vault v2 1-tap Touch ID / FIDO2 setup is available in **Key Manager Vault** (`open_vault`) or `key-manager init`.
   - **Styles (`ui/src/styles/unlock-card.css`, `ui/src/styles/tokens.css`):**
     - Add clean responsive layout rules for `.uc-tap-row`, `.uc-slot-select`, `.uc-auth-toggle`, and live tap prompt status pills respecting light/dark host tokens, `@media (forced-colors: active)`, `@media (pointer: coarse)`, and `@media (prefers-reduced-motion: reduce)`.

3. **Expand Vitest unit tests (`ui/src/unlock-card/state.test.ts`) and build bundles:**
   - Preserve all existing tests and add comprehensive tests covering:
     - `resolveTapEligibility` across `v2` Touch ID, multiple FIDO2 Titan keys, Windows Hello, sealed workday sessions (`password_session_plus_tap` + `session_unsealed: false`), unmigrated `vault_format: "v1"` entries, and external SSH keys.
     - Automatic `"tap"` -> `"password"` fallback on tap cancellation/timeout/error preserving `4h` and custom (`2h30m`) TTL selections in both `locked` and `unlocked` (Extend TTL) states.
     - Passwordless v2 `validateImportAndUnlockForm` and `validateUnknownRegisterForm` (`auth_method: "tap"` + `slot_id` vs `auth_method: "password"`).
   - Run `cd ui && npm run build` to refresh `key_manager/ui_dist/unlock-card.html` and `key_manager/ui_dist/vault.html`.

## 4. Verification, Cryptographic Receipt & Issue Surfacing

- Run the exact `verification_command`:
  `cd ui && npm run typecheck && npm test && npm run build && cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`
- Verify `git status` modifies only `allowed_files`.
- Run `pa wo verify WO-08.2` to stamp the cryptographic receipt and commit.

## Completion Report
<!-- Written by the Tier 3 Worker at task completion -->

### Summary
Upgraded the inline chat Unlock Card MCP App (`ui/src/unlock-card/**`, `ui/src/styles/unlock-card.css`, `key_manager/ui_dist/unlock-card.html`) to Vault v2 1-click Tap-to-Unlock + TTL selection with seamless inline Master Password fallback, 1-tap Extend TTL, and passwordless Vault v2 secret import/registration, following **Modern Web Guidance** for accessible form validation feedback and disclosure controls.

### Changes Made
- **`ui/src/unlock-card/state.ts`**:
  - Added `vaultSecurity: VaultSecuritySummary | null`, `authMode: "tap" | "password"`, and `selectedSlotId: string | null` across `locked`, `unlocked`, and `unknown` states, hydrated from `RequestUnlockPayload` and refreshed in `applyVaultStateRefresh`.
  - Added pure helpers `resolveTapEligibility(entry, vaultSecurity)` and `formatTapWaitingLabel(slot)` handling `macos_touchid`, multi-key `fido2_hmac`, `windows_hello`, sealed workday sessions (`password_session_plus_tap` + `session_unsealed: false`), unmigrated `vault_format: "v1"` entries, and external vs. vault-managed SSH keys.
  - Extended `applyUnlockFailure` with `{ fromTap?: boolean; sessionSealed?: boolean }` to automatically fall back from `"tap"` to `"password"` while preserving `ttlPreset`, `customTtl`, `extendTtlPreset`, and `extendCustomTtl`.
  - Upgraded `validateImportAndUnlockForm` and `validateUnknownRegisterForm` with optional `V2AuthContext` for passwordless v2 tap (`auth_method: "tap"`, `slot_id`) and Master Password (`auth_method: "password"`) validation while preserving backward compatibility for all v1 tests.
- **`ui/src/unlock-card/controls.ts`**, **`ui/src/unlock-card/views.ts`**, **`ui/src/unlock-card/main.ts`**:
  - Added `createSlotSelectField`, `createTapStatusPill`, and `createV2UpgradeTip` helpers.
  - Upgraded `renderLockedUnlockForm` to default to 1-click Tap-to-Unlock + TTL picker (and conditional `#uc-unlock-slot` selector when 2+ slots are available), live waiting status pill, `"Use Master Password"` toggle, and automatic inline Master Password fallback on tap failure preserving the selected TTL.
  - Upgraded `renderUnlockedView` to label the drawer `"Extend TTL"` when tap-eligible and support 1-tap Extend TTL with inline Master Password fallback.
  - Upgraded `renderLockedImportBody` and `renderUnknownView` for passwordless Vault v2 encryption (`Encrypted with Vault v2` badge + 1-tap submit + Master Password toggle) and a non-blocking v2 setup tip on `uninitialized` / `v1_legacy` vaults.
  - Wired `onAuthModeChange`, `onSlotChange`, `onUnlockTap`, and `onExtendTtlTap` in `main.ts`.
- **`ui/src/styles/unlock-card.css`**:
  - Added responsive container-query styles for `.uc-tap-row`, `.uc-slot-select`, `.uc-auth-toggle`, `.uc-tap-status`, `.uc-v2-banner`, and `.uc-v2-tip`, respecting light/dark host tokens, `@media (pointer: coarse)`, `@media (forced-colors: active)`, and `@media (prefers-reduced-motion: reduce)`.
- **`ui/src/unlock-card/state.test.ts` & `key_manager/ui_dist/unlock-card.html`**:
  - Preserved all existing tests and added comprehensive Vault v2 tap eligibility, TTL-preserving fallback, `vaultSecurity` refresh, and passwordless import/registration validation tests.
  - Rebuilt single-file zero-network CSP bundle `key_manager/ui_dist/unlock-card.html`.

### Decisions Made
- Updated primary tap CTA button text inline when changing the `#uc-unlock-slot` / `#uc-extend-slot` `<select>` instead of triggering a full card re-render so keyboard focus remains on the `<select>` and typed secrets in import/unknown forms are never cleared.
- Tracked `authMode` and `selectedSlotId` on the `unknown` state variant in addition to `locked` and `unlocked` so passwordless v2 secret registration shares the exact same toggle and tap-failure inline fallback mechanics.

### Dead Ends
- None.

### Verification
- `cd ui && npm run typecheck && npm test && npm run build && cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`
  - TypeScript (`tsc --noEmit`): passed
  - Vitest: 4 test files, 46 passed (13 in `src/unlock-card/state.test.ts`)
  - Vite single-file build: `key_manager/ui_dist/vault.html` (411.05 kB), `key_manager/ui_dist/unlock-card.html` (406.23 kB)
  - Pytest: 637 passed in 30.71s

### Out-of-Scope Observations
- None.
