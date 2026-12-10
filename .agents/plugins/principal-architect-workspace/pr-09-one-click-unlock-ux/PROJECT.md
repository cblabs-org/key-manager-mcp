---
schema_version: 1
charter:
  pr_id: PR-09
  programme_id: prog-vault-v2-system-auth
  slug: pr-09-one-click-unlock-ux
  title: One-Click Least-Friction Unlock UX (Google Auth Pattern & Tap State Fix)
  branch: feat/pr-09-one-click-unlock-ux
  base_branch: feat/pr-08-ui-and-cli-v2
  depends_on:
  - PR-08
  allowed_modules:
  - ui/**
  - key_manager/ui_dist/**
  - tests/test_ui_assets.py
  required_skills:
  - mcp-app-development
  - modern-web-guidance
  verification_floor:
  - cd ui && npm run typecheck && npm test && npm run build && cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
    -m pytest -v
  charter_locked: true
  charter_hash: bb3dec74b3b45c3a8863916f2ac8a8253c3998bc3b222e713c1368b9b81d28a7
status: GRADUATED
approved_at: '2026-12-10T16:55:43.669980Z'
github_pr: null
work_orders:
- id: WO-09.1
  slug: wo1-one-click-least-friction-unlock-ux
  title: One-Click Least-Friction Unlock UX (Google Auth Pattern & Tap State Fix)
  complexity: architect
  status: COMPLETED
  attempts: 2
  commit_sha: a953aacbaacdabeaa21582b5403a1d1b1787ce8e
---

# PR-09 — One-Click Least-Friction Unlock UX (Google Auth Pattern & Tap State Fix)

## 1. PR Charter: Scope, Goals, & Non-Goals

### Root Cause
Users migrating to Vault v2 and enrolling Touch ID encountered a 3-click unlock maze in the Vault Console (`Unlock` → drawer stuck in Master Password mode with `Use Tap Unlock` → switches drawer to `Unlock with Touch ID`), and even without the state bug, unlocking a tap-eligible service required opening a drawer first before clicking `Unlock with Touch ID`.
1. **State transition bug (`ui/src/vault/main.ts` + `ui/src/vault/state.ts`):** `onInitVault`, `onMigrateVault`, `onEnrollSlot`, `onRevokeSlot`, `onManageSession`, and `onChangeMasterPassword` overwrote `state.vaultSecurity = res.vault_security` *before* calling `refreshVaultState()`. When `mergeVaultPayload` ran, `vaultUpgradedOrHydrated` saw `state.vaultSecurity` already had tap enabled and returned `false`, leaving existing cards permanently stuck in `authMode: "password"`.
2. **Inverted click hierarchy (`ui/src/vault/cards.ts`, `ui/src/unlock-card/views.ts`):** Least-friction unlock (Touch ID / Windows Hello / FIDO2 Security Key) was hidden behind an intermediate `Unlock` button and competing equal-weight mode toggle buttons instead of being the immediate 1-click primary action (Google sign-in dialog pattern: primary lowest-friction CTA first, quiet `"Try another way"` fallback).

### Goals
1. **Fix Post-Enrollment / Post-Migration Tap State Synchronization (`ui/src/vault/main.ts`, `ui/src/vault/state.ts`):**
   - Stop pre-overwriting `state.vaultSecurity` prior to `mergeVaultPayload` (or recompute card tap eligibility/default `authMode` whenever `vaultSecurity` changes).
   - Whenever a card's drawer is closed (`openDrawer === null`) and the service is tap-eligible (`isServiceTapEligible(svc, vaultSecurity)`), automatically ensure `authMode` defaults to `"tap"` and `selectedSlotId` tracks the primary available tap slot.
2. **True 1-Click Least-Friction Unlock on Vault Console Cards (`ui/src/vault/cards.ts`, `ui/src/styles/vault.css`):**
   - **Tap-eligible locked cards:**
     - Replace the generic drawer-opening `Unlock` button with a **direct 1-click primary CTA** right on the card: e.g. **`Unlock with Touch ID`** (or **`Tap <Key Label>`** / **`Unlock with Windows Hello`** via `formatTapUnlockCta`), which **immediately** calls `onSubmitTapUnlock(svc.service, defaultTtl, activeSlot.slot_id, "unlock")` on click — zero drawers, zero extra clicks! Show busy state directly on the button (e.g. `Waiting for Touch ID...`).
     - Place a single quiet ghost/link button **`Try another way`** beside it (matching Google's auth dialog hierarchy) to open the inline fallback/options drawer ONLY when the user wants to:
       - pick a custom **TTL** (`30m`, `1h`, `4h`, `8h`, `Custom`),
       - switch to another enrolled tap slot (shown directly as 1-click alternative button(s) when 2+ tap slots exist, e.g. Touch ID + Google Titan FIDO2 key, without extra dropdown/mode-toggle clicks), or
       - enter the **Master Password** directly (focused immediately, no intermediate "Use Tap Unlock" / "Use Master Password" toggle maze).
     - **Automatic Graceful Fallback:** If the 1-click tap fails, is cancelled, times out, or the session is sealed, **automatically open the inline drawer (`openDrawer = "unlock"`, `authMode = "password"`)** displaying the error banner, the Master Password input ready to type (preserving TTL), and a quiet **`Retry Touch ID`** (or active slot label) button so the user is never stranded.
   - **Tap-eligible unlocked cards (Extend TTL):**
     - Offer 1-click **`Extend with Touch ID`** (or primary tap slot label) using the card's TTL, plus a quiet **`Options`** (or **`Try another way`**) toggle for custom TTL / Master Password extend, alongside **`Lock`**.
   - **Non-tap-eligible cards (external SSH keys like `copperdock`, legacy v1 secrets, headless/no tap slot, sealed session):**
     - Primary button **`Unlock`** opens the password/passphrase drawer directly (1 click to type, autofocused, zero tap clutter).
3. **Streamline Inline Unlock Card (`ui/src/unlock-card/views.ts`, `ui/src/styles/unlock-card.css`):**
   - Keep 1-click primary CTA (`Unlock with Touch ID` / `Tap Security Key` / `Unlock with Windows Hello`) prominent at the top with compact TTL selector.
   - Style the secondary alternative action as a quiet Google-auth-style **`Try another way`** ghost link (and when in Master Password mode, **`Use Touch ID instead`** / specific slot label as a quiet ghost link instead of generic `"Use Touch ID / Security Key"`).
   - Ensure consistent behavior across Locked unlock, Unlocked Extend TTL, and Vault v2 Import & Unlock views.
4. **Rebuild Single-File Bundles & Update Tests (`key_manager/ui_dist/*.html`, `ui/src/**/*.test.ts`, `tests/test_ui_assets.py`):**
   - Add Vitest regression tests covering: (a) post-enrollment/post-migration `vaultSecurity` transitions resetting cards to `"tap"`, (b) automatic drawer opening (`openDrawer = "unlock"`) on 1-click tap failure/cancel while preserving TTL, and (c) Google-auth hierarchy helpers.
   - Rebuild zero-network single-file bundles `key_manager/ui_dist/vault.html` and `key_manager/ui_dist/unlock-card.html`.

### Non-Goals
- Modifying backend Python crypto, providers, `vault.meta.json`, or `key_manager/server.py` MCP tool schemas.
- Changing external SSH key (`ssh_managed_in_vault: false`) storage semantics.

## 2. Architectural Requirements, Cross-PR Interfaces, & Required Skills/Tools

- **Mandatory Skills:** Read `mcp-app-development` AND `modern-web-guidance` before editing frontend TypeScript/CSS.
- **Strict Zero-Network Single-File Bundles:** Both `key_manager/ui_dist/vault.html` and `key_manager/ui_dist/unlock-card.html` MUST pass `tests/test_ui_assets.py`.
- **One-Way Secret Flow & Accessibility:** Password fields continue to clear immediately on submit/cancel/mode-switch; all buttons retain semantic accessible names, `aria-expanded`, keyboard navigation, and focus management; no secret material ever leaks to DOM/logs/messages.
- **Verification Floor:** `cd ui && npm run typecheck && npm test && npm run build && cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`.
- **Subagent Dispatch Workaround:** Dispatch Engineers and the Cold-Firewall Auditor using `TypeName: "self"` with leading newline + canonical spawn headers (`PA_ROLE: engineer` / `PA_ROLE: auditor`, `WO_ID`, `PR_ID: PR-09`, `PROGRAMME_ID: prog-vault-v2-system-auth`).

## 3. Implementation Plan & Work Order Breakdown

PR-09 is scoped to a single cohesive Work Order (`WO-09.1`) touching only frontend UI sources (`ui/**`), rebuilt single-file MCP App bundles (`key_manager/ui_dist/**`), and UI asset verification tests (`tests/test_ui_assets.py`):

| Work Order | Slug | Complexity | Scope & Key Deliverables |
|---|---|---|---|
| `WO-09.1` | `wo1-one-click-least-friction-unlock-ux` | `architect` | Fix `vaultSecurity` pre-overwrite & `mergeVaultPayload` closed-card tap normalization; implement true 1-click `Unlock with Touch ID` / `Extend with Touch ID` + quiet `Try another way` / `Options` & automatic fallback drawer on Vault Console cards; streamline Inline Unlock Card to Google-auth visual hierarchy (`Try another way` + slot-specific `Use Touch ID instead`); add Vitest regression tests; rebuild zero-network `vault.html` and `unlock-card.html` bundles. |

### Execution Order & Verification
1. Lock `WO-09.1` via `pa pr approve-plan PR-09` and branch `pr-09-one-click-unlock-ux/wo1-one-click-least-friction-unlock-ux`.
2. Execute `WO-09.1` via Tier 3 Engineer (`Model: "inherit"`), verifying with `cd ui && npm run typecheck && npm test && npm run build && cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v` and stamping receipt via `pa wo verify WO-09.1`.
3. Fast-forward `feat/pr-09-one-click-unlock-ux`, open/sync GitHub PR, run Step 6A Cold-Firewall Audit (`Model: "inherit"`), and graduate via `pa pr graduate PR-09`.

## 4. Outcome & Session Log

<!-- pa:graduation-summary start -->
### Graduation Summary (`PR-09` / `pr-09-one-click-unlock-ux` — `GRADUATED`)

- **Completed Date:** 2026-12-10
- **Graduation Mode:** `builtin`
- **Latest Audit:** Round 1 — `APPROVED` (`d5af44cc0990`)

| WO-ID | Status | Attempts | Commit SHA |
|---|---|---|---|
| WO-09.1 | COMPLETED | 2 | `a953aacbaacd` |
<!-- pa:graduation-summary end -->
