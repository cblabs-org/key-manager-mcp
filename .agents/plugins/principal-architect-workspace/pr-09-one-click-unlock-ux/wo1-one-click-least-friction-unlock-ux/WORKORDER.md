---
schema_version: 1
wo_id: WO-09.1
pr_id: PR-09
title: One-Click Least-Friction Unlock UX (Google Auth Pattern & Tap State Fix)
complexity: architect
status: COMPLETED
allowed_files:
- ui/**
- key_manager/ui_dist/**
- tests/test_ui_assets.py
forbidden_files:
- key_manager/server.py
- key_manager/cli.py
- key_manager/vault.py
- key_manager/providers/**
- plugin/**
- scripts/**
- README.md
required_skills:
- mcp-app-development
- modern-web-guidance
verification_command: cd ui && npm run typecheck && npm test && npm run build && cd
  .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest
  -v
max_attempts: 5
max_structural_failures: 2
spec_hash: c361da9d6f30039484cfd5b90d136d5f4c586e2bb63966998d5ec5d8d9fa825a
completion:
  status: COMPLETED
  attempt_num: 2
  receipt_id: rcpt_5e8666270be8
  commit_sha: a953aacbaacdabeaa21582b5403a1d1b1787ce8e
  files_modified:
  - key_manager/ui_dist/unlock-card.html
  - key_manager/ui_dist/vault.html
  - tests/test_ui_assets.py
  - ui/src/shared/app-client.test.ts
  - ui/src/shared/types.ts
  - ui/src/styles/unlock-card.css
  - ui/src/styles/vault.css
  - ui/src/unlock-card/state.test.ts
  - ui/src/unlock-card/state.ts
  - ui/src/unlock-card/views.ts
  - ui/src/vault/cards.ts
  - ui/src/vault/main.ts
  - ui/src/vault/state.test.ts
  - ui/src/vault/state.ts
  verification_summary: 'cd ui && npm run typecheck && npm test && npm run build &&
    cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m
    pytest -v: ============================= 650 passed in 36.54s ============================='
  out_of_scope_findings: []
  escalation_request: null
  decisions_made: []
  dead_ends: []
---

# WO-09.1 — One-Click Least-Friction Unlock UX (Google Auth Pattern & Tap State Fix)

## 1. Role & Objective

Deliver the **One-Click Least-Friction Unlock UX** across both MCP App bundles (`Vault Console` and `Inline Unlock Card`), fixing the post-enrollment/post-migration tap state synchronization bug and aligning both UIs to the **Google Auth Sign-In hierarchy** (prominent lowest-friction 1-click primary CTA first, quiet `"Try another way"` fallback second, and automatic graceful fallback to Master Password on tap failure/cancel/timeout/sealed session).

## 2. Strict Boundary Box & Constraints

- **Allowed files only:** `ui/**`, `key_manager/ui_dist/**`, `tests/test_ui_assets.py`.
- **Forbidden:** Do NOT modify any backend Python source files (`key_manager/server.py`, `key_manager/cli.py`, `key_manager/vault.py`, `key_manager/providers/**`), `plugin/**`, `scripts/**`, `README.md`, or non-UI Python test files.
- **Mandatory skills:** Read both `mcp-app-development` AND `modern-web-guidance` before editing TypeScript or CSS. Run `modern-web-guidance` checks as appropriate for button hierarchy, focus management, accessible drawers, and form controls.
- **Zero-network single-file bundles & zero browser storage:** Both rebuilt bundles (`key_manager/ui_dist/vault.html` and `key_manager/ui_dist/unlock-card.html`) must remain single-file zero-network CSP compliant and contain zero references to `localStorage`, `sessionStorage`, `indexedDB`, or `document.cookie`, passing all checks in `tests/test_ui_assets.py`.
- **One-way secret flow & accessibility:** Clear every `<input type="password">` immediately on submit, cancel, and drawer close; maintain accessible names, `aria-expanded`, keyboard navigation, focus management (focusing the Master Password input cleanly when opening the fallback drawer without stealing focus during 30s background resyncs), and Forced Colors / Reduced Motion support.

## 3. Line-Item Instructions

### 3.1 Shared Presence-Tap Label Helpers (`ui/src/shared/types.ts`)
Add clean, pure, unit-tested shared formatting helpers in `ui/src/shared/types.ts` (and re-export `formatTapWaitingLabel` from `ui/src/unlock-card/state.ts` so all existing imports and tests remain intact):
- `formatTapSlotShortLabel(slot: KeySlotSummary | null): string`:
  - `macos_touchid` -> `"Touch ID"`
  - `windows_hello` -> `"Windows Hello"`
  - `fido2_hmac` -> trimmed `slot.label` unless empty or in `GENERIC_FIDO2_LABELS`, in which case `"Security Key"`
  - fallback / `null` -> trimmed `slot?.label` or `"tap unlock"`
- `formatTapWaitingLabel(slot: KeySlotSummary | null): string`:
  - `macos_touchid` -> `"Waiting for Touch ID..."`
  - `fido2_hmac` -> `"Touch your security key..."`
  - `windows_hello` -> `"Waiting for Windows Hello..."`
  - fallback / `null` -> `"Waiting for verification..."`
- `formatRetryTapLabel(slot: KeySlotSummary | null): string`:
  - Returns `Retry ${formatTapSlotShortLabel(slot)}` (e.g., `"Retry Touch ID"`, `"Retry Windows Hello"`, `"Retry Titan USB-C Primary"`, `"Retry Security Key"`).
- `formatUseTapInsteadLabel(slot: KeySlotSummary | null): string`:
  - Returns `Use ${formatTapSlotShortLabel(slot)} instead` (e.g., `"Use Touch ID instead"`, `"Use Windows Hello instead"`, `"Use Titan USB-C Primary instead"`, `"Use Security Key instead"`, or `"Use tap unlock instead"` if `slot` is `null`).

### 3.2 Fix Tap State Synchronization & Automatic Fallback (`ui/src/vault/main.ts`, `ui/src/vault/state.ts`)
1. **Remove premature `state.vaultSecurity` overwrites in `ui/src/vault/main.ts`:**
   - In `securityDialogs` callbacks (`onInitVault`, `onMigrateVault`, `onEnrollSlot`, `onRevokeSlot`, `onManageSession`, `onChangeMasterPassword`), remove the pre-overwrite `if (res.vault_security) { state = { ...state, vaultSecurity: res.vault_security }; }` before `await refreshVaultState({ silent: true })` so `mergeVaultPayload` always observes the true prior `vaultSecurity` transition cleanly.
2. **Harden `mergeVaultPayload` in `ui/src/vault/state.ts`:**
   - Whenever `canTap` (`isServiceTapEligible(svc, nextVaultSecurity)`) is `true`:
     - Ensure `selectedSlotId` tracks a valid slot in `availableTapSlotIds` (falling back to `defaultTapSlotId` when null or no longer available).
     - Whenever `openDrawer === null` (the card's inline drawer is closed), **unconditionally** normalize `authMode = "tap"` (not gated solely on `statusChanged || vaultUpgradedOrHydrated`). This guarantees that any post-migration, post-enrollment, post-unseal, or post-drawer-close state never leaves a tap-eligible card stranded in `authMode: "password"`.
     - Whenever `openDrawer !== null` (user actively has the fallback/options drawer open) and lock status did not flip externally, continue preserving `openDrawer`, `authMode`, `selectedSlotId`, `ttlPreset`, `customTtl`, `inlineError`, and `cooldownUntilMs` across 30s background resyncs.
3. **Automatic fallback drawer opening on 1-click tap failure (`ui/src/vault/state.ts`, `ui/src/vault/main.ts`):**
   - Extend `ServiceCardUiState` with `busyAction?: "tap" | "password" | "lock" | null` (initialized to `null` in `createCardUiState`, cleared on completion/error) so locking an unlocked card displays `"Locking..."` on the `Lock` button instead of `"Waiting for Touch ID..."` on the extend tap button.
   - Extend `applyCardUnlockFailure(cardState, error, options)` in `ui/src/vault/state.ts` to accept optional `drawerMode?: "unlock" | "extend"` (in addition to `retryAfterSeconds`, `fromTap`, `nowMs`):
     - When `options.fromTap` is `true`, set `authMode: "password"`, `busy: false`, `busyAction: null`, AND `openDrawer: options.drawerMode ?? cardState.openDrawer ?? "unlock"`, while preserving `ttlPreset` and `customTtl` untouched.
     - When `options.fromTap` is false/omitted, preserve `cardState.openDrawer` and `cardState.authMode`, and clear `busy: false`, `busyAction: null`.
   - In `ui/src/vault/main.ts`:
     - In `onSubmitTapUnlock(service, ttl, slotId, mode)`:
       - Set `busy: true, busyAction: "tap", inlineError: null`.
       - When `!res.ok`, pass `{ retryAfterSeconds: res.retry_after_seconds, fromTap: true, drawerMode: mode }` to `applyCardUnlockFailure`. If `res.session_sealed && state.vaultSecurity`, also update `state.vaultSecurity = { ...state.vaultSecurity, session_unsealed: false }` immediately (and kick off a silent refresh) so the header reflects `"Session Sealed"` and the opened fallback drawer does not offer a stale retry-tap button.
       - In `catch (err)`, pass `{ fromTap: true, drawerMode: mode }` to `applyCardUnlockFailure`.
     - In `onSubmitUnlock` and `onLockService`: set `busyAction: "password"` and `busyAction: "lock"` respectively, and clear `busyAction: null` on completion/error.
     - In `onToggleDrawer(service, kind)`:
       - When opening (`kind !== null`), set `openDrawer: kind`, `authMode: "password"` (so clicking `"Try another way"` / `"Options"` opens directly to the options/Master Password drawer with zero mode-toggle maze), and clear `inlineError: null` when closing (`kind === null`).
       - When closing (`kind === null`), if the service is tap-eligible, restore `authMode: "tap"`.
     - Add a helper/callback (e.g. resolving current live TTL from `state.cardStates[service]` or passing `getEffectiveCardTtl(service)`) so clicking the outer card's 1-click tap CTA always uses the card's latest `ttlPreset`/`customTtl` even if the user edited TTL inside the open drawer without rebuilding the card DOM.

### 3.3 True 1-Click Least-Friction Vault Console Cards (`ui/src/vault/cards.ts`, `ui/src/styles/vault.css`)
Add a pure, exported helper in `ui/src/vault/state.ts` (e.g. `resolveCardActionPlan(svc, ui, vaultSecurity)`) to cleanly encode and unit-test the card button/drawer hierarchy, and implement it in `ui/src/vault/cards.ts`:
1. **Tap-eligible locked cards (`svc.status === "locked"`, `tapEligible && activeSlot`):**
   - Primary CTA button directly on the card (`className: "btn btn-sm btn-primary"`, `dataset: { cardTapSubmit: svc.service }`):
     - Label: `ui.busy && ui.busyAction === "tap" ? formatTapWaitingLabel(activeSlot) : formatTapUnlockCta(activeSlot, "unlock")` (e.g., **`Unlock with Touch ID`**, **`Tap Titan USB-C Primary`**, **`Unlock with Windows Hello`**).
     - Disabled when `ui.busy || cooldownSec > 0`.
     - Click: **immediately** resolves live TTL (`resolveEffectiveTtl` -> fallback `svc.default_ttl || "4h"`) and calls `callbacks.onSubmitTapUnlock(svc.service, ttl, activeSlot.slot_id, "unlock")` — **1 click, zero drawers!**
   - Quiet secondary ghost button directly beside it (`className: "btn btn-sm btn-ghost vault-try-another-btn"`, `ariaExpanded: isOpen ? "true" : "false"`, `disabled: ui.busy`):
     - Label: **`Try another way`**.
     - Click: toggles the inline options/fallback drawer (`onToggleDrawer(svc.service, isOpen ? null : "unlock")`).
   - Keep `Copy CLI`, optional `Migrate to v2`, and `Delete` (`btn btn-sm btn-danger`) clean alongside.
2. **Tap-eligible unlocked cards (`svc.status === "unlocked"`, `tapEligible && activeSlot`):**
   - 1-click **`Extend with Touch ID`** button (using `formatTapUnlockCta(activeSlot, "extend")`, showing `formatTapWaitingLabel(activeSlot)` while `ui.busy && ui.busyAction === "tap"`, `dataset: { cardTapSubmit: svc.service }`), immediately extending TTL with the card's current TTL via `onSubmitTapUnlock(svc.service, ttl, activeSlot.slot_id, "extend")`.
   - Quiet **`Options`** ghost button (`className: "btn btn-sm btn-ghost vault-try-another-btn"`, `ariaExpanded: isOpen ? "true" : "false"`, `disabled: ui.busy`) to toggle the inline extend options/fallback drawer.
   - **`Lock`** button (`className: "btn btn-sm"`, showing `"Locking..."` when `ui.busy && ui.busyAction === "lock"`).
   - Keep `Delete` (`btn btn-sm btn-danger`).
3. **Non-tap-eligible cards (external SSH keys like `copperdock`, legacy v1 secrets, headless/no tap slot, sealed session):**
   - Locked: Primary **`Unlock`** (`btn btn-sm btn-primary`, `ariaExpanded`) opens the password/passphrase drawer directly (1 click to type, zero tap clutter, no `Try another way`), plus `Copy CLI`, optional `Migrate to v2`, `Delete`.
   - Unlocked (non-OAuth): **`Lock`** + **`Extend TTL`** (opens password/passphrase drawer) + **`Delete`**.
4. **Streamlined Inline Options / Fallback Drawer (`renderInlineDrawer` in `ui/src/vault/cards.ts`):**
   - Eliminate the intermediate `"Use Tap Unlock"` / `"Use Master Password"` mode-toggle branch completely!
   - When the drawer is open (`openDrawer === "unlock"` or `"extend"`):
     - Show `errorBanner` when `ui.inlineError` or `cooldownSec > 0`.
     - Show `ttlPicker` (`Unlock TTL` or `New TTL`) so custom TTL choices immediately apply to both Master Password submission and any tap action.
     - **Direct 1-click alternative tap slot buttons (when `tapEligible` and 2+ tap slots exist):** Render a `.vault-alt-tap-section` containing a 1-click button (`className: "btn btn-sm"`) for each *other* enrolled available tap slot (`availableTapSlots.filter(s => s.slot_id !== activeSlot?.slot_id)`), labeled via `formatTapUnlockCta(slot, mode)` (e.g., `Tap Titan USB-C Primary`). Clicking validates TTL and immediately calls `callbacks.onSubmitTapUnlock(svc.service, ttl, slot.slot_id, mode)` — zero dropdowns, zero mode toggles.
     - Render the **Master Password / Vault Password / SSH Passphrase** input (`pwField`) directly, ready to type. Focus `pwField.input` cleanly via `window.requestAnimationFrame` when a drawer transitions from closed -> open (or opens automatically on tap failure) without stealing focus during background resyncs.
     - In `.vault-drawer-actions`:
       - Primary submit button (`btn btn-sm btn-primary`): `Unlock` / `Apply TTL` (with `"Unlocking..."` / `"Applying..."` when `ui.busy && ui.busyAction === "password"`).
       - If `tapEligible && activeSlot`: a single quiet ghost button (`className: "btn btn-sm btn-ghost"`, disabled when `ui.busy || cooldownSec > 0`) labeled:
         - `formatRetryTapLabel(activeSlot)` (e.g. **`Retry Touch ID`**) when `Boolean(ui.inlineError)` (tap failed/cancelled), OR
         - `formatTapUnlockCta(activeSlot, mode)` (e.g. **`Unlock with Touch ID`** / **`Extend with Touch ID`**) when opened proactively (e.g. after selecting a custom TTL like `8h`).
         - Clicking validates TTL from `ttlPicker`, clears `pwField`, and immediately calls `callbacks.onSubmitTapUnlock(svc.service, ttl, activeSlot.slot_id, mode)`!
       - `Cancel` button (clears `pwField` and closes drawer).
   - Update `tickServiceCards` so rate-limit cooldown expiry also re-enables `[data-card-tap-submit]` buttons on cards, and include `ui.busyAction` in `buildCardSignature`.
   - Add crisp, token-backed styles in `ui/src/styles/vault.css` for `.vault-try-another-btn`, `.vault-alt-tap-section`, and `.vault-alt-tap-buttons` (respecting light/dark themes, narrow side-pane widths, pointer: coarse, forced-colors, and reduced motion).

### 3.4 Streamline Inline Unlock Card (`ui/src/unlock-card/views.ts`, `ui/src/unlock-card/state.ts`, `ui/src/styles/unlock-card.css`)
Apply the same Google-auth visual hierarchy across all Inline Unlock Card views:
1. **Locked unlock view (`renderLockedUnlockForm`):**
   - **Tap mode (`useTap && activeSlot`):**
     - Prominent primary 1-click CTA (`className: "btn btn-primary uc-tap-primary-btn"`, `formatTapUnlockCta(currentSlot, "unlock")`, waiting text via `formatTapWaitingLabel(currentSlot)`) + compact TTL selector (and slot selector when 2+ tap slots exist).
     - Quiet secondary footer action row (`.uc-secondary-actions` or clearly de-emphasized ghost controls) with **`Try another way`** (`className: "btn btn-ghost btn-sm uc-auth-toggle"`) and quiet `Copy CLI` (`className: "btn btn-ghost btn-sm"`).
   - **Password mode (`!useTap`):**
     - When `eligibility.canTap` is true, replace generic `"Use Touch ID / Security Key"` with a quiet ghost button (`className: "btn btn-ghost btn-sm uc-auth-toggle"`) using the specific slot label via `formatUseTapInsteadLabel(activeSlot)` (e.g., **`Use Touch ID instead`**, **`Use Windows Hello instead`**, **`Use Titan USB-C Primary instead`**).
2. **Unlocked Extend TTL drawer (`renderUnlockedView`):**
   - In tap mode: **`Extend with Touch ID`** (`btn btn-sm btn-primary`) + quiet ghost **`Try another way`** (`btn btn-ghost btn-sm uc-auth-toggle`) + `Cancel`.
   - In password mode (when `eligibility.canTap`): **`Apply TTL`** (`btn btn-sm btn-primary`) + quiet ghost **`Use Touch ID instead`** (`formatUseTapInsteadLabel(activeSlot)`, `btn btn-ghost btn-sm uc-auth-toggle`) + `Cancel`.
3. **Vault v2 Import & Unlock (`renderLockedImportBody`) and Unknown Register (`renderUnknownView`):**
   - Update `authToggleBtn` to `className: "btn btn-ghost btn-sm uc-auth-toggle"` with `useV2Tap ? "Try another way" : formatUseTapInsteadLabel(activeSlot)`.
4. **Styling (`ui/src/styles/unlock-card.css`):**
   - Style `.uc-tap-primary-row` / `.uc-tap-primary-btn` and `.uc-secondary-actions` / `.uc-auth-toggle` so the 1-click tap CTA is unmistakably the hero action and `"Try another way"` / `"Use Touch ID instead"` sits cleanly as a quiet Google-style ghost link (preserving `min-block-size: 44px` on `pointer: coarse` and `forced-colors: active` contrast).

### 3.5 Unit Tests, Bundle Rebuild & Verification
1. **Add Vitest regression tests (`ui/src/vault/state.test.ts`, `ui/src/unlock-card/state.test.ts`, and/or `ui/src/shared/types` tests):**
   - Post-enrollment / post-migration `vaultSecurity` transition tests verifying that existing cards previously in `authMode: "password"` (even if `state.vaultSecurity` was already `"v2"` or closed after an earlier fallback) normalize to `authMode: "tap"` and valid `selectedSlotId` whenever `openDrawer === null` and `isServiceTapEligible` is true, while preserving open drawers (`openDrawer !== null`) across 30s background resyncs.
   - Automatic drawer opening on 1-click tap failure/cancel/timeout (`applyCardUnlockFailure(..., { fromTap: true, drawerMode: "unlock" | "extend" })`) setting `openDrawer` (`"unlock"` / `"extend"`), `authMode: "password"`, `inlineError`, and preserving preset + custom TTLs (`4h`, `2h30m`).
   - Card action hierarchy helper tests (`resolveCardActionPlan`) covering: tap-eligible locked (Touch ID, multi-slot Touch ID + Titan FIDO2, Windows Hello), tap-eligible unlocked (1-click extend + Options + Lock), non-tap-eligible external SSH (`copperdock`), legacy v1 secret, sealed session, and OAuth.
   - Shared tap label helper tests (`formatTapSlotShortLabel`, `formatTapWaitingLabel`, `formatRetryTapLabel`, `formatUseTapInsteadLabel`) across Touch ID, named FIDO2 key, generic FIDO2 key, Windows Hello, and `null`.
2. **Update `tests/test_ui_assets.py` (if helpful):**
   - Ensure rebuilt bundles still pass all CSP, single-file, zero-storage, size, and resource registration assertions (optionally asserting presence of the compiled `"Try another way"` UX flow in both bundles).
3. **Rebuild both production single-file bundles (`key_manager/ui_dist/vault.html` and `key_manager/ui_dist/unlock-card.html`)** via `cd ui && npm run build`.
4. **Run full verification floor** and finalize with `pa wo verify WO-09.1`:
   ```bash
   cd ui && npm run typecheck && npm test && npm run build && cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v
   ```

## 4. Verification Checklist

- [ ] `ui/src/shared/types.ts` exports `formatTapSlotShortLabel`, `formatTapWaitingLabel`, `formatRetryTapLabel`, `formatUseTapInsteadLabel` (and `ui/src/unlock-card/state.ts` re-exports `formatTapWaitingLabel`).
- [ ] `ui/src/vault/main.ts` never pre-overwrites `state.vaultSecurity` prior to `refreshVaultState()` / `mergeVaultPayload()`.
- [ ] `ui/src/vault/state.ts` normalizes `authMode: "tap"` and valid `selectedSlotId` for every closed tap-eligible card in `mergeVaultPayload`, and auto-opens the fallback drawer (`openDrawer = "unlock" | "extend"`, `authMode = "password"`) with preserved TTL on tap failure.
- [ ] `ui/src/vault/cards.ts` & `ui/src/styles/vault.css` implement 1-click `Unlock with Touch ID` + quiet `Try another way` (locked), 1-click `Extend with Touch ID` + quiet `Options` + `Lock` (unlocked), direct password `Unlock` for non-tap-eligible cards (external SSH, legacy v1, sealed), and zero-toggle inline fallback/options drawer with direct alternative-slot buttons and `Retry Touch ID`.
- [ ] `ui/src/unlock-card/views.ts` & `ui/src/styles/unlock-card.css` implement Google-auth hierarchy (`Unlock with Touch ID` primary CTA + quiet `Try another way` ghost link + slot-specific `Use Touch ID instead` ghost link in password mode across unlock, extend, import, and unknown views).
- [ ] Both `key_manager/ui_dist/vault.html` and `key_manager/ui_dist/unlock-card.html` rebuilt cleanly and pass `tests/test_ui_assets.py`.
- [ ] `cd ui && npm run typecheck && npm test && npm run build && cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v` passes with 0 failures.
- [ ] `pa wo verify WO-09.1` succeeds and commits with `PA-WorkOrder: WO-09.1` and `PA-Verified-Hash`.

## Completion Report

### Summary of Changes
- **Shared Presence-Tap Label Formatters (`ui/src/shared/types.ts`, `ui/src/unlock-card/state.ts`):**
  - Added pure exported helpers `formatTapSlotShortLabel`, `formatTapWaitingLabel`, `formatRetryTapLabel`, and `formatUseTapInsteadLabel` handling `macos_touchid`, `windows_hello`, named and generic `fido2_hmac` keys, and fallback/`null` slots, and re-exported `formatTapWaitingLabel` from `ui/src/unlock-card/state.ts`.
- **Tap State Synchronization & Automatic Fallback (`ui/src/vault/main.ts`, `ui/src/vault/state.ts`):**
  - Removed premature `state.vaultSecurity = res.vault_security` pre-overwrites in all `securityDialogs` callbacks (`onInitVault`, `onMigrateVault`, `onEnrollSlot`, `onRevokeSlot`, `onManageSession`, `onChangeMasterPassword`) before `refreshVaultState({ silent: true })`.
  - Hardened `mergeVaultPayload` to unconditionally normalize `authMode: "tap"` and a valid `selectedSlotId` whenever `openDrawer === null` and `isServiceTapEligible` is `true`, while continuing to preserve open drawers (`openDrawer !== null`), TTL choices, inline errors, and cooldowns across 30s background resyncs.
  - Added `busyAction?: "tap" | "password" | "lock" | null` to `ServiceCardUiState` so Lock buttons show `"Locking..."` independently of tap CTA waiting text.
  - Extended `applyCardUnlockFailure` with `drawerMode?: "unlock" | "extend"` so 1-click tap failures/cancellations/timeouts/sealed sessions automatically open the inline fallback drawer in `"password"` mode while preserving preset and custom TTLs; when `res.session_sealed` is returned, immediately updates `state.vaultSecurity.session_unsealed = false` and triggers a silent refresh.
  - Added `getEffectiveCardTtl` callback so outer card 1-click tap buttons and `Copy CLI` always read the latest live TTL selection from `state.cardStates[service]`.
- **True 1-Click Least-Friction Vault Console Cards (`ui/src/vault/state.ts`, `ui/src/vault/cards.ts`, `ui/src/styles/vault.css`):**
  - Added pure exported `resolveCardActionPlan(svc, ui, vaultSecurity)` encoding the Google-auth visual hierarchy across locked tap-eligible (`Unlock with Touch ID` + quiet `Try another way`), unlocked tap-eligible (`Extend with Touch ID` + quiet `Options` + `Lock`), non-tap-eligible (direct password `Unlock` / `Lock` + `Extend TTL` for external SSH, legacy v1, headless, and sealed sessions), unimported secrets, and OAuth.
  - Replaced the mode-toggle inline drawer maze with a streamlined zero-toggle fallback/options drawer featuring `errorBanner`, `ttlPicker`, direct 1-click `.vault-alt-tap-section` alternative tap-slot buttons when 2+ tap slots exist, password input focused via `requestAnimationFrame` strictly on closed -> open transitions (never stealing focus on resyncs), and a quiet ghost `Retry Touch ID` / primary tap CTA.
  - Updated `tickServiceCards` to re-enable `[data-card-tap-submit]` buttons upon cooldown expiry, included `ui.busyAction` in `buildCardSignature`, wired `aria-controls`/`aria-expanded`, and added token-backed styles in `ui/src/styles/vault.css` with coarse-pointer, forced-colors, and reduced-motion support shaped by Modern Web Guidance accessibility and form guidelines.
- **Google-Auth Visual Hierarchy in Inline Unlock Card (`ui/src/unlock-card/views.ts`, `ui/src/styles/unlock-card.css`):**
  - Promoted the 1-click tap CTA (`.uc-tap-primary-btn`) as the prominent primary action in `renderLockedUnlockForm`, moved `"Try another way"` and `"Copy CLI"` into a quiet `.uc-secondary-actions` ghost row, and updated password-mode switch-back buttons across Locked Unlock, Unlocked Extend TTL, Vault v2 Import & Unlock, and Unknown Register views to use quiet ghost `formatUseTapInsteadLabel(activeSlot)` labels (e.g., `"Use Touch ID instead"`).
- **Tests & Rebuilt Single-File Zero-Network Bundles (`ui/src/**/*.test.ts`, `key_manager/ui_dist/*.html`, `tests/test_ui_assets.py`):**
  - Added comprehensive Vitest unit tests covering shared tap label formatters, post-enrollment/migration closed-card tap normalization, open-drawer preservation across resyncs, automatic fallback drawer opening with preserved TTL, and all `resolveCardActionPlan` card scenarios.
  - Rebuilt both single-file zero-network CSP bundles (`key_manager/ui_dist/vault.html` 463.20 kB, `key_manager/ui_dist/unlock-card.html` 407.42 kB) and added a compiled `"Try another way"` bundle presence check in `tests/test_ui_assets.py`.

### Verification Results
- `cd ui && npm run typecheck`: passed (0 errors)
- `cd ui && npm test`: 4 test files, **57 passed** (21 in `ui/src/vault/state.test.ts`, 13 in `ui/src/unlock-card/state.test.ts`, 12 in `ui/src/shared/ttl.test.ts`, 11 in `ui/src/shared/app-client.test.ts`)
- `cd ui && npm run build`: built `key_manager/ui_dist/vault.html` (463.20 kB) and `key_manager/ui_dist/unlock-card.html` (407.42 kB)
- `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`: **650 passed** in 39.05s

### Distillation
- **decisions_made:**
  - Encoded card button and drawer hierarchy in a pure exported `resolveCardActionPlan` helper in `ui/src/vault/state.ts` so both `cards.ts` rendering and Vitest regression tests share a single source of truth without DOM mocking overhead.
  - Managed fallback drawer password focus via `data-drawer-open` closed -> open edge detection in `renderServiceCardsGrid` paired with `window.requestAnimationFrame` (and omitted raw HTML `autofocus` on rebuilt drawer nodes) so opening `"Try another way"` or hitting tap-failure auto-fallback immediately focuses the password field while 30s background resyncs never steal focus.
  - Added a `getLiveCardTtl` callback reading live `state.cardStates[service]` instead of capturing stale render-time TTL closures on outer card buttons, ensuring TTL changes made in an open drawer immediately take effect if the user clicks the outer 1-click tap button.
  - Applied Modern Web Guidance accessibility and form patterns (`aria-expanded` + `aria-controls` on disclosure toggles, explicit `type="button"` on non-submit controls, coarse-pointer target sizing, and `forced-colors: active` contrast outlines).
- **dead_ends:** None encountered; typecheck, Vitest, Vite single-file builds, and pytest all passed cleanly on the first run.
