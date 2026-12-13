---
schema_version: 1
wo_id: WO-08.3
pr_id: PR-08
title: Upgrade Vault Console to v2 Setup/Migration Wizard, Slot Manager & Bundles
complexity: architect
status: COMPLETED
allowed_files:
- ui/src/vault/**
- ui/src/styles/vault.css
- ui/src/styles/tokens.css
- key_manager/ui_dist/vault.html
- key_manager/ui_dist/unlock-card.html
- tests/test_ui_assets.py
forbidden_files:
- ui/src/shared/**
- ui/src/unlock-card/**
- ui/src/styles/unlock-card.css
- key_manager/cli.py
- key_manager/server.py
- plugin/**
- scripts/**
- README.md
- tests/test_cli.py
- tests/test_plugin_manifest.py
required_skills:
- mcp-app-development
- modern-web-guidance
verification_command: cd ui && npm run typecheck && npm test && npm run build && cd
  .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest
  -v
max_attempts: 5
max_structural_failures: 2
spec_hash: bf602ed133247f859b6b556572fa58fafe090c30a67f942bf8d3682d71183aba
completion:
  status: COMPLETED
  attempt_num: 3
  receipt_id: rcpt_085f7f428e59
  commit_sha: 8c8ddfc8144ebbb05802d67b0be20a2d90fde2d8
  files_modified:
  - key_manager/ui_dist/unlock-card.html
  - key_manager/ui_dist/vault.html
  - tests/test_ui_assets.py
  - ui/src/styles/tokens.css
  - ui/src/styles/vault.css
  - ui/src/vault/cards.ts
  - ui/src/vault/dialogs.ts
  - ui/src/vault/main.ts
  - ui/src/vault/security-dialogs.ts
  - ui/src/vault/state.test.ts
  - ui/src/vault/state.ts
  verification_summary: 'cd ui && npm run typecheck && npm test && npm run build &&
    cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m
    pytest -v: ============================= 638 passed in 29.99s ============================='
  out_of_scope_findings: []
  escalation_request: null
  decisions_made: []
  dead_ends: []
---

# WO-08.3 — Upgrade Vault Console to v2 Setup/Migration Wizard, Slot Manager & Bundles

## 1. Role & Objective

Upgrade the full Vault Console MCP App (`ui/src/vault/**`, `ui/src/styles/vault.css`, `ui/src/styles/tokens.css`) to deliver the complete **Vault v2 Management Experience**:
1. Top Vault Security posture pill & callout banner with a guided **Initialize Vault v2** & **Migrate Legacy v1 Secrets** `<dialog>` wizard.
2. **Security & Key Slots** `<dialog>` (view enrolled slots, enroll macOS Touch ID / multiple Google Titan or YubiKey FIDO2 security keys / Windows Hello, revoke non-password slots while enforcing the last-password-slot safety invariant, rotate the Master Password, switch `session_mode`, and seal/unseal workday sessions).
3. Service card 1-click **Tap-to-Unlock / Tap-to-Extend** + TTL picker, simplified passwordless v2 **+ Add Service** / **Import Secret** `<dialog>` flows, and advanced service security policy controls (`lock_on_sleep`, `confirm_each_use`, `allowed_commands`, vault-managed SSH key import).
4. Rebuilt production single-file zero-network CSP bundles (`key_manager/ui_dist/vault.html`, `key_manager/ui_dist/unlock-card.html`) verified by `tests/test_ui_assets.py` and Vitest.

## 2. Strict Boundary Box & Constraints

- **Allowed files only:** `ui/src/vault/**`, `ui/src/styles/vault.css`, `ui/src/styles/tokens.css`, `key_manager/ui_dist/vault.html`, `key_manager/ui_dist/unlock-card.html`, `tests/test_ui_assets.py`.
- **Forbidden:** Do NOT modify `ui/src/shared/**`, `ui/src/unlock-card/**`, `ui/src/styles/unlock-card.css`, `key_manager/cli.py`, `key_manager/server.py`, `plugin/**`, `scripts/**`, `README.md`, or non-UI Python test files.
- **Mandatory skills:** Read `mcp-app-development` AND `modern-web-guidance` first. Run `npx -y modern-web-guidance@latest search` / `retrieve` for native modal `<dialog>` workflows, accessible tab/disclosure controls, and form validation before authoring new dialogs and styles (using `npx --offline` if network is sandboxed).
- **Zero-network CSP & zero browser storage:** Never reference external scripts/styles/fonts or `fetch`/`WebSocket`, and never use `localStorage`, `sessionStorage`, `indexedDB`, or `document.cookie`.
- **One-way secret flow & background resync resilience:** Clear every `<input type="password">` immediately upon submission and on `<dialog>` close; ensure 30-second background `fetchVaultState()` resyncs never clobber open modal `<dialog>`s or active inline card drawers.

## 3. Line-Item Instructions

1. **Extend Vault state management & pure form validators (`ui/src/vault/state.ts`):**
   - Add `vaultSecurity: VaultSecuritySummary | null` to `VaultState` (initialized to `null` and updated in `mergeVaultPayload` from `payload.vault_security ?? state.vaultSecurity`).
   - Extend `ServiceCardUiState` with `authMode: "tap" | "password"` and `selectedSlotId: string | null`:
     - Default `authMode` to `"tap"` (and `selectedSlotId` to `resolvePrimaryTapSlot(vaultSecurity)?.slot_id ?? null`) when `vault_version === "v2"`, at least one presence slot is available, workday session is unsealed, and the service is not an unmigrated `vault_format === "v1"` file or external unvaulted SSH key; otherwise `"password"`.
     - Preserve `openDrawer`, `ttlPreset`, `customTtl`, `authMode`, `selectedSlotId`, `inlineError`, and `cooldownUntilMs` across 30s background resyncs when lock status is unchanged, and automatically transition `authMode` from `"tap"` to `"password"` on tap cancel/failure while preserving `ttlPreset` and `customTtl`.
   - Add pure validators and helpers in `ui/src/vault/state.ts`:
     - `parseAllowedCommandsInput(raw: string): string[]` — splits comma- or newline-delimited executable names/paths, trims whitespace, and deduplicates non-empty entries.
     - `validateVaultInitForm(values)` -> `FormValidationResult<VaultInitInput>` (validates non-empty Master Password + matching Confirm Master Password, `session_mode`, and optional `enroll_slot_type` / `slot_label`).
     - `validateVaultMigrateForm(values)` -> `FormValidationResult<VaultMigrateInput>` (validates Master Password + confirmation when `vault_version !== "v2"`, shared `default_v1_password` and/or non-empty `per_service_passwords` covering `legacy_v1_services`, and optional immediate `enroll_slot_type`).
     - `validateChangeMasterPasswordForm(values)` -> `FormValidationResult<ChangeMasterPasswordInput>` (validates `current_password`, `new_password`, and matching confirmation, rejecting identical or empty new passwords).
     - Upgrade `validateAddServiceForm` and `validateImportSecretForm` with optional Vault v2 context (`{ isV2?: boolean; authMode?: "tap" | "password"; slotId?: string | null }`):
       - Preserve exact v1 behavior when `isV2` is false/omitted.
       - On Vault v2 (`isV2: true`), allow encrypting `secret` values (and optional vault-managed SSH private keys/passphrases when `sshManagedInVault` is checked) via `"tap"` (`auth_method: "tap"`, `slot_id`, no password input required!) or `"password"` (`auth_method: "password"`, Master Password).
       - Map advanced policy inputs `lockOnSleep` -> `lock_on_sleep`, `confirmEachUse` -> `confirm_each_use`, `allowedCommandsRaw` -> `allowed_commands` (when non-empty), and `sshManagedInVault` -> `ssh_managed_in_vault`.

2. **Add Vault Security Header Pill, Setup/Migration Banner & Security Dialogs (`ui/src/vault/main.ts`, `ui/src/vault/dialogs.ts`, and optional modular `ui/src/vault/security-dialogs.ts`):**
   - **Header Security Pill & Callout Banner (`main.ts`):**
     - Render a live security status badge + button in `.vault-header`:
       - `uninitialized`: warning badge `"Vault v2 Not Set Up"` + **"Set Up Vault v2"** button (and dismissible/actionable top setup callout when services exist or vault is empty).
       - `v1_legacy` (or `v2` with non-empty `legacy_v1_services`): warning badge `"Legacy v1 (N to migrate)"` + **"Migrate to v2"** button.
       - `v2`: success badge summarizing active security (e.g., `"Vault v2 · Touch ID"` or `"Vault v2 · 2 Keys"`, or warning `"Session Sealed"` with quick **"Unseal"** action when `session_mode === "password_session_plus_tap" && !session_unsealed`) + **"Security & Slots"** button.
   - **Guided Setup & Legacy Migration `<dialog>`:**
     - **Initialize Vault v2 mode:** Master Password + Confirm Master Password, `session_mode` radio cards (*OS Keychain + Tap* [recommended default: 1-tap Touch ID / FIDO2 across restarts] vs. *Workday Password Session + Tap* [enter Master Password once per workday, then 1-tap]), and optional immediate enrollment selector for available providers (`Touch ID`, `FIDO2 Security Key`, `Windows Hello`) + custom slot label -> calls `client.initVault(...)` and refreshes vault state.
     - **Migrate Legacy v1 Secrets mode:** Lists `legacy_v1_services`, accepts a **single shared v1 password** across all legacy `.enc` files plus an expandable **"Override password per service"** section (and highlights per-service errors from `failed_services` if any individual `.enc` file used a different password), accepts Master Password (+ confirmation if upgrading from `v1_legacy`), and offers optional immediate Touch ID / Titan FIDO2 / Windows Hello enrollment -> calls `client.migrateVault(...)`.
   - **Security & Key Slots `<dialog>`:**
     - **Key Slots table/cards:** Lists all enrolled `slots` (`label`, `slot_type` badge, `slot_id`, `created_at`).
       - Mechanically disable **Revoke** on `"password"` slots when `slots.filter(s => s.slot_type === "password").length <= 1` (displaying `"Required fallback slot"`).
       - For revocable slots (`macos_touchid`, `fido2_hmac`, `windows_hello`), prompt inline for Master Password confirmation and call `client.revokeSlot(...)`.
     - **Enroll New Unlock Method:** Show available providers from `vault_security.providers` (noting unavailable ones cleanly with their `detail` string, e.g., headless SSH or no FIDO2 key detected). Support enrolling **multiple** `fido2_hmac` keys with distinct user labels (e.g., `"Titan USB-C Primary"`, `"Titan Backup"`), prompting for Master Password and showing live `"Touch sensor / Tap security key..."` progress during `client.enrollSlot(...)`.
     - **Session Mode & Workday Session Controls:** Switch `session_mode` (`client.manageVaultSession({ action: "set_mode", ... })`), unseal a sealed workday session (`action: "unseal"` with TTL picker default `8h` + Master Password), or immediately **Seal Workday Session** (`action: "seal"`).
     - **Change Master Password:** Collapsible or sectioned form (`current_password`, `new_password`, `confirm_new_password`) calling `client.changeMasterPassword(...)`.

3. **Upgrade Service Cards & Add/Import Dialogs (`ui/src/vault/cards.ts`, `ui/src/vault/dialogs.ts`, `ui/src/styles/vault.css`):**
   - **Service Cards (`cards.ts`):**
     - Include `svc.vault_format`, `svc.lock_on_sleep`, `svc.confirm_each_use`, `svc.allowed_commands`, `svc.ssh_managed_in_vault`, `ui.authMode`, `ui.selectedSlotId`, and tap-slot availability in `buildCardSignature` so cards update cleanly without losing focus.
     - Render concise metadata/policy pills when active (`v1 legacy`, `Lock on sleep`, `Confirm each use`, `Allowed cmds: ...`). On `v1` cards when Vault v2 is initialized, offer a `"Migrate to v2"` action button opening the Migration `<dialog>`.
     - Upgrade `renderInlineDrawer` (`"unlock"` and `"extend"` modes): when tap unlock is eligible and `ui.authMode === "tap"`, display 1-click `formatTapUnlockCta(activeSlot, mode)` + slot `<select>` (when 2+ tap slots are available) + **TTL Picker (`30m`, `1h`, `4h`, `8h`, `Custom...`)** + **"Use Master Password"** toggle! If tap fails or is cancelled, switch `ui.authMode` to `"password"` inline without resetting `ui.ttlPreset` / `ui.customTtl`.
   - **+ Add Service & Import Secret Dialogs (`dialogs.ts`):**
     - Pass current `VaultSecuritySummary | null` into `dialogs` when opening `+ Add Service` or `Import Secret`.
     - When `vault_version === "v2"`, replace per-service `"Vault encryption password"` creation with v2 encryption: default to 1-tap Touch ID / FIDO2 (`auth_method: "tap"`, no password field required!) when tap slots are available (with `"Use Master Password instead"` toggle), or prompt for `"Master Password"` (`auth_method: "password"`) when no tap slot is active.
     - Add a collapsible **"Advanced Security Policy"** `<details>` section in `+ Add Service`:
       - `lock_on_sleep` checkbox (default unchecked so long background tasks survive display/lid sleep unless opted in).
       - `confirm_each_use` checkbox (require live user presence tap on each proxy execution).
       - `allowed_commands` text input for `secret` services (comma-separated executable allowlist for `run_with_credential`).
       - Optional vault-managed SSH key/passphrase support (`ssh_managed_in_vault` checkbox + secret input when registering an `ssh` service).

4. **Rebuild Production Single-File Bundles & Verify Tests (`key_manager/ui_dist/*.html`, `ui/src/vault/state.test.ts`, `tests/test_ui_assets.py`):**
   - Expand `ui/src/vault/state.test.ts` to cover `validateVaultInitForm`, `validateVaultMigrateForm`, `validateChangeMasterPasswordForm`, `parseAllowedCommandsInput`, v2 passwordless `validateAddServiceForm` / `validateImportSecretForm`, and `mergeVaultPayload` preservation of `vaultSecurity` and `authMode`/`selectedSlotId`.
   - Run `cd ui && npm run build` to compile both `key_manager/ui_dist/vault.html` and `key_manager/ui_dist/unlock-card.html`.
   - Extend `tests/test_ui_assets.py` with assertions verifying both rebuilt v2 bundles pass all zero-network CSP, `< 10 MiB` size, zero-browser-storage, and `ui://` resource checks and include compiled v2 tool bindings (`km_app_vault_init`, `km_app_slot_enroll`, `km_app_unlock`).

## 4. Verification, Cryptographic Receipt & Issue Surfacing

- Run the exact `verification_command`:
  `cd ui && npm run typecheck && npm test && npm run build && cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`
- Confirm `git status` touches strictly `allowed_files`.
- Run `pa wo verify WO-08.3` to stamp the cryptographic receipt and commit.

## Completion Report
<!-- Written by the Tier 3 Worker at task completion -->

### Summary of Changes
- **Vault Console State & Pure Validators (`ui/src/vault/state.ts`, `ui/src/vault/state.test.ts`):**
  - Added `vaultSecurity: VaultSecuritySummary | null` and `setupBannerDismissed` to `VaultState`, and `authMode` / `selectedSlotId` to `ServiceCardUiState` with `isVaultTapAvailable`, `isServiceTapEligible`, and `applyCardUnlockFailure` (preserving `ttlPreset`/`customTtl` on tap->password fallback and across 30s background resyncs).
  - Added pure validators & parsers: `parseAllowedCommandsInput`, `validateVaultInitForm`, `validateVaultMigrateForm`, `validateChangeMasterPasswordForm`, and upgraded `validateAddServiceForm` / `validateImportSecretForm` for Vault v2 passwordless tap encryption, advanced security policies (`lock_on_sleep`, `confirm_each_use`, `allowed_commands`), and vault-managed SSH keys (`ssh_managed_in_vault`).
  - Expanded `ui/src/vault/state.test.ts` to 18 unit tests covering all new v2 validators, policy parsing, and resync/fallback invariants.
- **Vault Security Header Pill, Callout Banner & v2 Security Dialogs (`ui/src/vault/main.ts`, `ui/src/vault/security-dialogs.ts`):**
  - Added live header posture badge (`Vault v2 Not Set Up`, `Legacy v1 (N to migrate)`, `Session Sealed`, or active `Vault v2 · Touch ID / N Keys`), dismissible setup/migration callout banner, and quick actions.
  - Implemented native `<dialog>` **Initialize Vault v2 / Migrate Legacy v1 Secrets** wizard (Master Password + confirmation, `session_mode` radio cards, optional immediate Touch ID / FIDO2 / Windows Hello enrollment, shared v1 password + expandable per-service override `<details>` with `failed_services` error highlighting).
  - Implemented native `<dialog>` **Security & Key Slots** manager (slot list enforcing disabled Revoke + `"Required fallback slot"` on the last password slot, inline Master Password revoke confirmation, multi-FIDO2 key enrollment with live `"Touch sensor / Tap security key..."` progress and unavailable provider details, `session_mode` switcher + workday Seal/Unseal controls, and collapsible Change Master Password form).
- **Service Cards, v2 Add/Import Dialogs & Styles (`ui/src/vault/cards.ts`, `ui/src/vault/dialogs.ts`, `ui/src/styles/vault.css`, `ui/src/styles/tokens.css`):**
  - Upgraded service cards with v2 policy/metadata pills (`v1 legacy`, `Vault SSH`, `Lock on sleep`, `Confirm each use`, `Allowed cmds`), `"Migrate to v2"` action on v1 cards, and 1-click Tap-to-Unlock / Tap-to-Extend inline drawers with slot selector, TTL picker, and seamless `"Use Master Password"` fallback.
  - Upgraded `+ Add Service` and `Import Secret` dialogs with passwordless Vault v2 tap encryption, collapsible `<details>` **Advanced Security Policy** controls, and vault-managed SSH key support, following Modern Web Guidance patterns for native `<dialog>`, `<details>`, and form validation.
  - Ensured every `<input type="password">` clears immediately on submit and on `<dialog>` close, and 30s background resyncs never clobber open dialogs or inline drawers.
- **Rebuilt Single-File Bundles & Asset Verification (`key_manager/ui_dist/vault.html`, `key_manager/ui_dist/unlock-card.html`, `tests/test_ui_assets.py`):**
  - Rebuilt both zero-network single-file CSP bundles (`vault.html` 457.66 kB, `unlock-card.html` 406.29 kB) and added `test_built_v2_bundles_include_compiled_v2_tool_bindings_and_no_storage` in `tests/test_ui_assets.py`.

### Verification Results
- `cd ui && npm run typecheck`: passed (0 errors)
- `cd ui && npm test`: 4 test files, **53 passed** (18 in `ui/src/vault/state.test.ts`, 13 in `ui/src/unlock-card/state.test.ts`, 12 in `ui/src/shared/ttl.test.ts`, 10 in `ui/src/shared/app-client.test.ts`)
- `cd ui && npm run build`: built `key_manager/ui_dist/vault.html` (457.66 kB) and `key_manager/ui_dist/unlock-card.html` (406.29 kB)
- `pytest -v`: **638 passed** in 30.53s

### Distillation
- **decisions_made:**
  - Separated Vault v2 Setup/Migration and Security & Key Slots dialogs into a dedicated module `ui/src/vault/security-dialogs.ts` mounted under its own sub-container (`#vault-security-dialogs`) inside `#vault-dialogs` so service CRUD dialogs and security dialogs never overwrite each other's DOM nodes.
  - Kept optional policy fields (`lock_on_sleep`, `confirm_each_use`, `allowed_commands`, `ssh_managed_in_vault`) omitted from `validateAddServiceForm` output when undefined/empty to preserve 100% backward compatibility with existing v1 payloads and unit tests.
  - Shared a single encryption fieldset between `secret` and vault-managed `ssh` (`ssh_managed_in_vault`) in the Add Service dialog so sensitive DOM inputs are cleared through one centralized path on type switch, submit, and dialog close.
  - Applied Modern Web Guidance native `<dialog>` (no redundant `role="dialog"`/`aria-modal`, `returnValue` reset on close, `overscroll-behavior: contain`), `<details>`/`<summary>` disclosure controls (no headings inside `<summary>`, CSS `::before` rotating marker with `prefers-reduced-motion` guard), and accessible form validation (`aria-invalid` + `aria-describedby` + focus routing).
- **dead_ends:** None encountered; typecheck, Vitest, Vite single-file builds, and pytest all passed on the first run.
