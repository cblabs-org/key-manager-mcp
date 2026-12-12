---
schema_version: 1
wo_id: WO-10.1
pr_id: PR-10
title: Compact Unlock-Ready Cards, [hidden] CSS Fix & Read-Only Manifest Modal
complexity: architect
status: COMPLETED
allowed_files:
- key_manager/server.py
- ui/**
- key_manager/ui_dist/**
- tests/test_server.py
- tests/test_ui_assets.py
forbidden_files:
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
spec_hash: bac80c373131a2a6a779fe014a4f95f58d6cdf098609d4690dc2f1d173dfa838
completion:
  status: COMPLETED
  attempt_num: 1
  receipt_id: rcpt_b0db6e4664b2
  commit_sha: 4342453daabffd36f6034ca41dd6ef2b73614217
  files_modified:
  - key_manager/server.py
  - key_manager/ui_dist/unlock-card.html
  - key_manager/ui_dist/vault.html
  - tests/test_server.py
  - tests/test_ui_assets.py
  - ui/src/shared/app-client.test.ts
  - ui/src/shared/types.ts
  - ui/src/styles/tokens.css
  - ui/src/styles/unlock-card.css
  - ui/src/styles/vault.css
  - ui/src/unlock-card/state.test.ts
  - ui/src/unlock-card/views.ts
  - ui/src/vault/cards.ts
  - ui/src/vault/dialogs.ts
  - ui/src/vault/main.ts
  - ui/src/vault/state.test.ts
  - ui/src/vault/state.ts
  - ui/src/vault/ttl-picker.ts
  verification_summary: 'cd ui && npm run typecheck && npm test && npm run build &&
    cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m
    pytest -v: ============================= 651 passed in 35.17s ============================='
  out_of_scope_findings: []
  escalation_request: null
  decisions_made: []
  dead_ends: []
---

# WO-10.1 — Compact Unlock-Ready Cards, [hidden] CSS Fix & Read-Only Manifest Modal

## 1. Role & Objective

Polish the Vault Console and Inline Unlock Card MCP Apps and add non-secret `manifest_yaml` state support so that:
1. `[hidden]` elements actually hide across all components (`tokens.css`).
2. The Vault Console header uses one dedicated `Security & Slots` button plus one contextual action button (`Set Up Vault v2` / `Migrate to v2` / `Unseal`) with zero duplicates.
3. The broken `Open manifest.yaml` button is replaced with a **`View manifest.yaml`** modal working across every MCP App surface (`global` sidebar and `aux_pane`).
4. Vault Console service cards present a clean, compact unlock-ready face (`Unlock` + inline TTL `<select>`, plus `Details ▾` disclosure for metadata, policy badges, alternate unlock methods, `Copy CLI`, `Migrate to v2`, aux-pane actions, and `Delete`), with automatic expansion and password focus on tap failure or non-tap unlock/extend.
5. The Inline Unlock Card aligns to the same concise `Unlock` / `Extend` + compact TTL picker + quiet `Try another way` hierarchy.

## 2. Strict Boundary Box & Constraints

- **Allowed files only:** `key_manager/server.py`, `ui/**`, `key_manager/ui_dist/**`, `tests/test_server.py`, `tests/test_ui_assets.py`.
- **Forbidden:** Do NOT modify `key_manager/cli.py`, `key_manager/vault.py`, `key_manager/providers/**`, `plugin/**`, `scripts/**`, `README.md`, or other test files.
- **Mandatory skills:** Read BOTH `mcp-app-development` AND `modern-web-guidance` before editing frontend TypeScript/CSS.
- **Strict Zero-Network Single-File Bundles & Zero Browser Storage:** Rebuilt `key_manager/ui_dist/vault.html` and `key_manager/ui_dist/unlock-card.html` must remain single-file, zero-network CSP compliant, contain zero references to `localStorage`, `sessionStorage`, `indexedDB`, or `document.cookie`, and pass `tests/test_ui_assets.py`.
- **One-Way Secret Flow & Accessibility:** Never log, persist, or leak plaintext secrets; clear every `<input type="password">` immediately on submit, cancel, and panel close; `manifest_yaml` contains strictly non-secret `manifest.yaml` text; preserve semantic accessible names, `aria-expanded`, `aria-controls`, keyboard navigation, focus management (never stealing focus on 30s background resyncs), and Forced Colors / Reduced Motion support.

## 3. Line-Item Instructions

### 3.1 Fix `[hidden]` CSS Specificity (`ui/src/styles/tokens.css`)
- Add `[hidden] { display: none !important; }` to `ui/src/styles/tokens.css` so `.btn` (`inline-flex`), `.km-banner` (`flex`), `.vault-loading-pill` (`inline-flex`), `<input hidden>`, and all `element.hidden = true` controls hide cleanly.

### 3.2 Header Cleanup (`ui/src/vault/main.ts`)
- Remove the duplicate `securityPrimaryBtn` + `securitySecondaryBtn` pattern.
- Replace with:
  1. One dedicated **`Security & Slots`** button (`className: "btn btn-sm"`), visible (`hidden = false`) whenever `sec && sec.vault_version === "v2"`, opening `securityDialogs.openSecuritySlotsDialog(state.vaultSecurity)`.
  2. One separate contextual action button (`className: "btn btn-sm btn-primary"`), visible (`hidden = false`) only when applicable:
     - `sec.vault_version === "uninitialized"` -> **`Set Up Vault v2`** (opens setup wizard `"init"`).
     - `sec.vault_version === "v1_legacy" || sec.legacy_v1_services.length > 0` -> **`Migrate to v2`** (opens setup wizard `"migrate"`).
     - `sec.vault_version === "v2"` and `sec.session_mode === "password_session_plus_tap" && !sec.session_unsealed` -> **`Unseal`** (opens `securityDialogs.openSecuritySlotsDialog(state.vaultSecurity)`).
     - Hidden (`hidden = true`) in all other states (including `!sec` and unsealed Vault v2 with no legacy v1 services).

### 3.3 Read-Only `manifest.yaml` Viewer Modal (`key_manager/server.py`, `ui/src/shared/types.ts`, `ui/src/vault/state.ts`, `ui/src/vault/dialogs.ts`, `ui/src/vault/main.ts`, `ui/src/styles/vault.css`)
1. **Backend (`key_manager/server.py`):**
   - In `_build_vault_state`, add additive non-secret field `"manifest_yaml"`:
     `manifest.path.read_text(encoding="utf-8") if manifest.path.is_file() else ""`
     (strictly non-secret `manifest.yaml` metadata; both `open_vault` and `km_app_state` inherit it).
2. **Schema & State (`ui/src/shared/types.ts`, `ui/src/vault/state.ts`):**
   - In `KmAppStatePayloadSchema`, add `manifest_yaml: z.string().optional().default("")` (so `OpenVaultPayloadSchema` inherits it too).
   - Add `manifestYaml: string` (default `""`) to `VaultState` and update `mergeVaultPayload` to sync `manifestYaml: payload.manifest_yaml ?? state.manifestYaml` (or update when provided so empty manifest files also stay accurate: `typeof payload.manifest_yaml === "string" ? payload.manifest_yaml : state.manifestYaml`).
   - Update any existing test payload fixtures in `ui/src/vault/state.test.ts` and `ui/src/unlock-card/state.test.ts` if needed for `tsc --noEmit` compatibility.
3. **Modal & Header Trigger (`ui/src/vault/dialogs.ts`, `ui/src/vault/main.ts`, `ui/src/styles/vault.css`):**
   - Replace `Open manifest.yaml` in `ui/src/vault/main.ts` with **`View manifest.yaml`**, enabled and visible whenever `state.manifestPath` is known (`hidden = !state.manifestPath`, `disabled = !state.isConnected`), working identically on `global` sidebar and `aux_pane`.
   - Add `openManifestDialog(options: { manifestPath: string; manifestYaml: string; canOpenInEditor: boolean; onOpenInEditor?: () => Promise<void> })` to `VaultDialogsController` in `ui/src/vault/dialogs.ts`:
     - Renders a native `<dialog class="km-dialog km-dialog--wide">` with title `manifest.yaml (Read-Only)`, close button, full `manifestPath` display (`<code>`), **`Copy Path`** button with transient confirmation feedback (`"Copied path"`), **`Copy YAML`** button with transient confirmation feedback (`"Copied YAML"`), read-only `<pre class="vault-manifest-pre"><code>...</code></pre>` preview (safe text node / `textContent`, handling empty YAML gracefully with a hint), and optional **`Open in Editor`** button calling `toggleAuxPaneFile` (hidden when unsupported or if `toggleAuxPaneFile` returns `unsupported`/`isError`).

### 3.4 Compact Unlock-Ready Service Cards + 1-Click `Details ▾` Disclosure (`ui/src/vault/cards.ts`, `ui/src/vault/state.ts`, `ui/src/vault/main.ts`, `ui/src/styles/vault.css`)
1. **State Model (`ui/src/vault/state.ts`):**
   - Add `detailsOpen: boolean` (default `false`) to `ServiceCardUiState` and `createCardUiState`.
   - Preserve `detailsOpen` across 30s background resyncs in `mergeVaultPayload` (closing `openDrawer = null` and `detailsOpen = false` when an unlocked/locked status flip clears an active auth drawer; otherwise preserving `detailsOpen` and `openDrawer` + TTL + errors + cooldown).
   - Update `applyCardUnlockFailure`: when `options.fromTap` is `true`, set `detailsOpen: true`, `openDrawer: options.drawerMode ?? cardState.openDrawer ?? "unlock"`, `authMode: "password"`, `busy: false`, `busyAction: null`, preserving `ttlPreset` and `customTtl`.
   - Update `resolveCardActionPlan`:
     - `tap_unlock`: concise `label: "Unlock"`, `waitingLabel: formatTapWaitingLabel(activeSlot)` (do NOT repeat `"with Touch ID"` on every card).
     - `tap_extend`: concise `label: "Extend"`, `waitingLabel: formatTapWaitingLabel(activeSlot)`.
     - Non-tap unlocked extend action: concise `"Extend"` label alongside `"Lock"`.
2. **Collapsed Card Face (`ui/src/vault/cards.ts`, `ui/src/styles/vault.css`):**
   - **Header:** service name + type/status badges (`Secret`/`SSH`/`OAuth`, `Locked`/`Unlocked`/`Not imported`) + quiet **`Details ▾`** disclosure button (`className: "btn btn-sm btn-ghost vault-details-toggle"`, `ariaExpanded: ui.detailsOpen ? "true" : "false"`, `ariaControls: detailsId`).
   - **Single-line description** (when present; cleanly truncated to 1 line when collapsed, full text when expanded).
   - **Unlock-Ready action bar:**
     - **Locked (v2 tap-eligible):** Primary **`Unlock`** button + compact inline TTL `<select>` (`30m`, `1h`, `4h`, `8h`, `Custom...`, defaulting to `svc.default_ttl || "4h"`, with inline custom input + error message when `Custom...` is picked) right beside **`Unlock`**. Clicking **`Unlock`** immediately fires `onSubmitTapUnlock` using the selected inline TTL (validating custom TTL first).
     - **Locked (non-tap: external SSH, legacy v1, sealed, headless):** Primary **`Unlock`** button + compact inline TTL `<select>`. Clicking **`Unlock`** expands the card (`detailsOpen: true`, `openDrawer: "unlock"`) directly to the focused Master Password / SSH Passphrase input while preserving the selected TTL.
     - **Unlocked:** Live TTL countdown + progress bar, **`Lock`** button, and (for non-OAuth) **`Extend`** button + inline TTL `<select>` (1-click tap extend on v2 tap-eligible cards, or expands card to focused password/passphrase input on non-tap cards).
     - **Not imported (`secret` without vault file):** Primary **`Import Secret`** button.
     - **OAuth (locked):** Primary **`Copy Unlock Command`** button.
3. **Expanded Card Panel (1 click on `Details ▾` or auto-expanded for auth/fallback):**
   - Identified by `id={detailsId}`, rendered when `ui.detailsOpen` is `true` (or `ui.openDrawer !== null`):
     - Technical metadata (`Env Var`, `Base URL`, `Auth Header`, `SSH Host`, `Key Path`, `Default TTL`) and policy badges (`Lock on sleep`, `Confirm each use`, `Allowed cmds`, `Vault SSH`, `v1 legacy`).
     - **Other Unlock Methods** section (when locked with vault file, or when unlocked non-OAuth so user can extend via password/alternate tap slot):
       - Error banner + rate-limit cooldown countdown when `ui.inlineError` or cooldown is active.
       - Direct 1-click buttons for alternate enrolled tap slots (when 2+ tap slots exist, e.g., `Tap Titan USB-C Primary`) + quiet **`Retry Touch ID`** / primary tap button when expanded after a tap failure (`plan.drawerTapButton` when `ui.inlineError` or `ui.openDrawer !== null`).
       - Master Password / SSH Passphrase / Vault Password input & submit button (`Unlock` or `Apply TTL`, using the card's inline selected TTL and clearing the password input immediately on submit/cancel/collapse).
     - **Utilities & Danger row** (moved off the collapsed face): `Copy CLI`, `Migrate to v2` (when `plan.showMigrateToV2`), aux-pane `Pin to prompt` / `Notify agent` (capability-gated), and **`Delete`** aligned right (`margin-inline-start: auto`).
   - **Focus management:** Focus the password input ONLY when newly expanding directly for password auth (`openDrawer` transitioning from `null` to `"unlock"`/`"extend"`, e.g. non-tap `Unlock`/`Extend` click or automatic tap-failure fallback) — NOT when merely clicking `Details ▾` to inspect metadata, and NEVER during 30s background resyncs.
   - **Automatic Graceful Fallback:** If 1-click `Unlock` or `Extend` tap fails, cancels, times out, or returns `session_sealed`, automatically set `detailsOpen: true`, `openDrawer: mode`, `authMode: "password"` with the error banner and focused Master Password input while preserving the inline TTL selection.

### 3.5 Consistent Inline Unlock Card (`ui/src/unlock-card/views.ts`, `ui/src/styles/unlock-card.css`)
- In `renderLockedUnlockForm` (tap mode) and `renderUnlockedView` (extend tap mode):
  - Simplify the primary tap CTA label to clean **`Unlock`** (and **`Extend`** when extending), showing `formatTapWaitingLabel(currentSlot)` when busy.
  - Place the primary CTA alongside the compact TTL picker (`uc-tap-inline-row`), with quiet **`Try another way`** ghost button for Master Password / alternate security key switching (and in password fallback mode, keep quiet tap switch-back / alternate slot options accessible).

### 3.6 Tests & Single-File Bundles (`tests/test_server.py`, `tests/test_ui_assets.py`, `ui/src/**/*.test.ts`)
- Add Pytest coverage in `tests/test_server.py` verifying `manifest_yaml` is included in `km_app_state` / `open_vault` with actual `manifest.yaml` text (and `""` when missing) without leaking secrets.
- Update `tests/test_ui_assets.py` to assert `[hidden]{display:none!important}` (or compiled `[hidden]` rule) is present in both built HTML bundles, `View manifest.yaml` and `Details` disclosure exist in `vault.html`, and `Try another way` exists in `unlock-card.html`.
- Add/update Vitest tests in `ui/src/vault/state.test.ts` (and `ui/src/unlock-card/state.test.ts` / `ui/src/shared/app-client.test.ts` as appropriate) covering `manifest_yaml` schema parsing, `detailsOpen` toggle & resync preservation, concise `Unlock` / `Extend` action plans, inline TTL selection, and automatic fallback expanding `detailsOpen` + `openDrawer`.
- Rebuild `key_manager/ui_dist/vault.html` and `key_manager/ui_dist/unlock-card.html`, run full `verification_command`, and finish with `pa wo verify WO-10.1`.

## 4. Verification Checklist

- [ ] `[hidden] { display: none !important; }` in `ui/src/styles/tokens.css` and compiled bundles
- [ ] Header has single `Security & Slots` button + single contextual action button (`Set Up Vault v2` / `Migrate to v2` / `Unseal`)
- [ ] `_build_vault_state` returns non-secret `manifest_yaml` and `KmAppStatePayloadSchema` parses it
- [ ] `View manifest.yaml` modal opens on all surfaces with Copy Path, Copy YAML, read-only YAML preview, and optional Open in Editor
- [ ] Compact collapsed card face (`Details ▾`, 1-line description, `Unlock`/`Extend` + inline TTL `<select>`) and expanded details panel (`Other Unlock Methods`, metadata/policy badges, `Utilities & Danger` row with right-aligned `Delete`)
- [ ] Automatic fallback on tap fail/cancel/timeout/sealed expands card + focuses Master Password while preserving TTL
- [ ] Inline Unlock Card primary tap CTA simplified to `Unlock` / `Extend` beside compact TTL picker + quiet `Try another way`
- [ ] `cd ui && npm run typecheck && npm test && npm run build` passes cleanly
- [ ] `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v` passes all tests
- [ ] `pa wo verify WO-10.1` succeeds cleanly

## Completion Report

- **Summary:** Implemented all WO-10.1 UI polish and `manifest_yaml` viewer items: added `[hidden] { display: none !important; }` in `tokens.css`; refactored Vault Console header to a single `Security & Slots` button plus a single contextual action button (`Set Up Vault v2` / `Migrate to v2` / `Unseal`); added non-secret `manifest_yaml` to `_build_vault_state` (`key_manager/server.py`) and `KmAppStatePayloadSchema` (`ui/src/shared/types.ts`) with a read-only `View manifest.yaml` modal in `ui/src/vault/dialogs.ts` (`Copy Path`, `Copy YAML`, `<pre><code>`, optional `Open in Editor`); redesigned Vault service cards (`ui/src/vault/cards.ts`, `ui/src/vault/state.ts`, `ui/src/vault/ttl-picker.ts`, `ui/src/styles/vault.css`) with concise `Unlock`/`Extend` + inline TTL `<select>`, 1-click `Details ▾` disclosure, `Other Unlock Methods`, right-aligned `Delete` in `Utilities & Danger`, and automatic tap-failure expansion with Master Password focus; and aligned Inline Unlock Card (`ui/src/unlock-card/views.ts`, `ui/src/styles/unlock-card.css`) to `Unlock`/`Extend` + `.uc-tap-inline-row` + quiet `Try another way` and switch-back controls.
- **Decisions made:**
  - Placed a single inline TTL picker (`createTtlPicker({ inline: true })`) on the collapsed card face and read it from both 1-click tap actions and the expanded `Other Unlock Methods` password/alt-tap handlers, avoiding duplicate TTL selectors on the same card and keeping TTL selections synchronized.
  - Restored keyboard focus to `.vault-details-toggle` when `replaceChild` replaces a card solely due to `Details ▾` toggling (`data-drawer-open` unchanged), while focusing `input[type="password"]` only when `data-drawer-open` transitions from `"false"` to `"true"` (never on `Details ▾` inspection or 30s resyncs).
  - Updated `KmAppStatePayload` test fixtures in `ui/src/vault/state.test.ts`, `ui/src/unlock-card/state.test.ts`, and `ui/src/shared/app-client.test.ts` for `manifest_yaml: z.string().optional().default("")` strictness under `tsc --noEmit`.
- **Dead ends:** None encountered.
- **Verification:** `cd ui && npm run typecheck && npm test && npm run build` (57/57 Vitest tests passed, singlefile `vault.html` & `unlock-card.html` rebuilt) and `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v` (651/651 Pytest tests passed).
