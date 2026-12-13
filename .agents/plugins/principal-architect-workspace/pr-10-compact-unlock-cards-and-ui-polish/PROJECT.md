---
schema_version: 1
charter:
  pr_id: PR-10
  programme_id: prog-vault-v2-system-auth
  slug: pr-10-compact-unlock-cards-and-ui-polish
  title: Compact Unlock-Ready Cards, [hidden] CSS Fix & Read-Only Manifest Modal
  branch: feat/pr-10-compact-unlock-cards-and-ui-polish
  base_branch: feat/pr-09-one-click-unlock-ux
  depends_on:
  - PR-09
  allowed_modules:
  - key_manager/server.py
  - ui/**
  - key_manager/ui_dist/**
  - tests/test_server.py
  - tests/test_ui_assets.py
  required_skills:
  - mcp-app-development
  - modern-web-guidance
  verification_floor:
  - cd ui && npm run typecheck && npm test && npm run build && cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
    -m pytest -v
  charter_locked: true
  charter_hash: 41ff1a1a45712c52a281abaf9602493591bc4cc531f2c32c80113519e5e4c54d
status: GRADUATED
approved_at: '2026-12-12T22:23:21.889858Z'
github_pr: 9
work_orders:
- id: WO-10.1
  slug: wo1-compact-unlock-cards-and-ui-polish
  title: Compact Unlock-Ready Cards, [hidden] CSS Fix & Read-Only Manifest Modal
  complexity: architect
  status: COMPLETED
  attempts: 1
  commit_sha: 4342453daabffd36f6034ca41dd6ef2b73614217
---

# PR-10 — Compact Unlock-Ready Cards, [hidden] CSS Fix & Read-Only Manifest Modal

## 1. PR Charter: Scope, Goals, & Non-Goals

### Root Cause
Visual review of the Vault Console UI revealed four compounding issues:
1. **Broken `[hidden]` CSS override (`ui/src/styles/tokens.css`):** `.btn { display: inline-flex }`, `.km-banner { display: flex }`, and `.vault-loading-pill { display: inline-flex }` override the browser user-agent `[hidden] { display: none }` rule, causing hidden elements (duplicate `Security & Slots` button, empty yellow `Set Up Vault v2` banner, empty grey `Dismiss` banner, stuck `Syncing...` pill) to remain visible.
2. **Header duplicate button architecture (`ui/src/vault/main.ts`):** Two pre-mounted `Security & Slots` buttons (`securityPrimaryBtn` and `securitySecondaryBtn`) were reused across four states instead of a single dedicated `Security & Slots` button and a separate contextual action button.
3. **Broken `Open manifest.yaml` action (`ui/src/vault/main.ts`):** `toggle-aux-pane` (`fileView`) is unavailable on the full-page `global` sidebar surface, making the button a silent no-op.
4. **Card density & TTL accessibility (`ui/src/vault/cards.ts`, `ui/src/vault/state.ts`, `ui/src/unlock-card/views.ts`):** Repeating `"Unlock with Touch ID"` on every card is verbose, inline TTL selection wasn't directly accessible on the unlock-ready card face, and secondary details/utilities (`Env Var`, `Copy CLI`, `Delete`) cluttered the collapsed card instead of sitting behind a clean 1-click `Details ▾` disclosure.

### Goals
1. **Fix `[hidden]` CSS Bug (`ui/src/styles/tokens.css`):**
   - Add `[hidden] { display: none !important; }` so `.btn`, `.km-banner`, `.vault-loading-pill`, and all `element.hidden = true` controls actually hide cleanly.
2. **Clean Up Header (`ui/src/vault/main.ts`):**
   - Replace the duplicate `securityPrimaryBtn` + `securitySecondaryBtn` pattern with one dedicated `Security & Slots` button (shown when Vault v2 is initialized) plus one separate contextual action button (`Set Up Vault v2` / `Migrate to v2` / `Unseal`) shown only when applicable.
3. **Read-Only `manifest.yaml` Viewer Modal (`key_manager/server.py`, `ui/src/shared/types.ts`, `ui/src/vault/dialogs.ts`, `ui/src/vault/main.ts`):**
   - In `key_manager/server.py` (`_build_vault_state`), add additive non-secret field `"manifest_yaml"` containing `manifest.path.read_text(encoding="utf-8")` if the file exists else `""` (never any secrets; `manifest.yaml` is strictly metadata).
   - Add optional `manifest_yaml: z.string().optional().default("")` to `KmAppStatePayloadSchema` (and `OpenVaultPayloadSchema` via merge/extension) in `ui/src/shared/types.ts`.
   - Replace the broken `Open manifest.yaml` button with **`View manifest.yaml`**, which opens a native `<dialog>` modal showing the full `manifest_path`, a **`Copy Path`** button (with transient confirmation feedback so the user can edit it externally), a **`Copy YAML`** button, and a read-only `<pre><code>` YAML preview. (Optionally include an `Open in Editor` button inside the modal that calls `toggleAuxPaneFile` and hides itself if unsupported.)
4. **Compact Unlock-Ready Service Cards + 1-Click `Details ▾` Disclosure (`ui/src/vault/cards.ts`, `ui/src/vault/state.ts`, `ui/src/styles/vault.css`):**
   - **Default (collapsed) card face:**
     - Header: service name + type/status badges (`Secret`/`SSH`/`OAuth`, `Locked`/`Unlocked`/`Not imported`) + quiet **`Details ▾`** button (`aria-expanded`, `aria-controls`).
     - Single-line description (when present).
     - **Unlock-Ready action bar:**
       - **Locked (v2 tap-eligible):** Primary **`Unlock`** button (concise — do NOT repeat `"with Touch ID"` on every card; show `"Unlocking..."` / waiting state while busy) + compact inline TTL `<select>` (`[ 4h ▾ ]`, presets `30m`, `1h`, `4h`, `8h`, `Custom...`, defaulting to `svc.default_ttl || "4h"`, with inline custom input if `Custom...` is picked) right beside **`Unlock`**. Clicking **`Unlock`** immediately triggers 1-click tap unlock using the selected inline TTL.
       - **Locked (non-tap: external SSH like `copperdock`, legacy v1, sealed, headless):** Primary **`Unlock`** button + compact inline TTL `<select>` (`[ 4h ▾ ]`). Clicking **`Unlock`** expands the card directly to the focused password/passphrase input.
       - **Unlocked:** Live TTL countdown + progress bar, **`Lock`** button, **`Extend`** button + inline TTL `<select>` (`[ 4h ▾ ]`, 1-click tap extend on v2 tap-eligible cards, or expands to password/passphrase on non-tap cards).
       - **Not imported (`secret` without vault file):** Primary **`Import Secret`** button.
       - **OAuth:** Primary **`Copy Unlock Command`** button.
   - **Expanded card panel (1 click on `Details ▾`):**
     - Technical metadata (`Env Var`, `Base URL`, `Auth Header`, `SSH Host`, `Key Path`, `Default TTL`) and policy badges (`Lock on sleep`, `Confirm each use`, `Allowed cmds`, `Vault SSH`, `v1 legacy`).
     - **Other Unlock Methods** section (when locked or extending): direct 1-click buttons for alternate enrolled tap slots (when 2+ tap slots exist) + Master Password / SSH Passphrase input & submit button (using the card's selected TTL), plus quiet **`Retry Touch ID`** / primary tap button when expanded after a tap failure.
     - **Utilities & Danger row** (moved off the collapsed card face so `Delete` is never an accidental click): `Copy CLI`, `Migrate to v2` (when v1), aux-pane `Pin to prompt` / `Notify agent`, and `Delete` aligned right.
   - **Automatic Graceful Fallback:** If 1-click `Unlock` or `Extend` tap fails, cancels, times out, or is sealed, automatically expand the card to show the error banner + focused Master Password input while preserving the inline TTL selection.
5. **Consistent Inline Unlock Card (`ui/src/unlock-card/views.ts`, `ui/src/styles/unlock-card.css`):**
   - Simplify primary tap CTA to clean **`Unlock`** (and **`Extend`** when extending) alongside the compact TTL picker, with quiet **`Try another way`** ghost button for Master Password / alternate security key.

### Non-Goals
- Modifying core Vault v2 cryptography, key slot formats, or provider backends.
- Changing external SSH key (`ssh_managed_in_vault: false`) storage semantics.

## 2. Architectural Requirements, Cross-PR Interfaces, & Required Skills/Tools

- **Mandatory Skills:** Read `mcp-app-development` AND `modern-web-guidance` before editing frontend TypeScript/CSS.
- **Strict Zero-Network Single-File Bundles:** Both `key_manager/ui_dist/vault.html` and `key_manager/ui_dist/unlock-card.html` MUST pass `tests/test_ui_assets.py`.
- **One-Way Secret Flow & Accessibility:** Password fields continue to clear immediately on submit/cancel/mode-switch; `manifest_yaml` contains strictly non-secret metadata from `manifest.yaml`; all buttons and disclosures retain semantic accessible names, `aria-expanded`, `aria-controls`, keyboard navigation, and focus management.
- **Verification Floor:** `cd ui && npm run typecheck && npm test && npm run build && cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`.
- **Subagent Dispatch Workaround:** Dispatch Engineers and the Cold-Firewall Auditor using `TypeName: "self"` with leading newline + canonical spawn headers (`PA_ROLE: engineer` / `PA_ROLE: auditor`, `WO_ID`, `PR_ID: PR-10`, `PROGRAMME_ID: prog-vault-v2-system-auth`).

## 3. Implementation Plan & Work Order Breakdown

PR-10 is scoped to a single cohesive Work Order (`WO-10.1`) touching `key_manager/server.py`, `ui/**`, `key_manager/ui_dist/**`, `tests/test_server.py`, and `tests/test_ui_assets.py`:

| Work Order | Slug | Complexity | Scope & Key Deliverables |
|---|---|---|---|
| `WO-10.1` | `wo1-compact-unlock-cards-and-ui-polish` | `architect` | Fix `[hidden] { display: none !important; }` in `tokens.css`; clean up Vault header to single `Security & Slots` + single contextual action button; add non-secret `manifest_yaml` to `_build_vault_state` and `KmAppStatePayloadSchema` with `View manifest.yaml` read-only modal; implement compact Unlock-Ready cards (`Unlock` / `Extend` + inline TTL `<select>`) with 1-click `Details ▾` disclosure, `Other Unlock Methods`, `Utilities & Danger` row, and auto-fallback expansion; simplify Inline Unlock Card CTA to `Unlock` / `Extend` beside compact TTL picker; update Vitest + Pytest coverage and rebuild zero-network bundles. |

### Execution Order & Verification
1. Lock `WO-10.1` via `pa pr approve-plan PR-10` and branch `pr-10-compact-unlock-cards-and-ui-polish/wo1-compact-unlock-cards-and-ui-polish`.
2. Execute `WO-10.1` via Tier 3 Engineer (`Model: "inherit"`), verifying with `cd ui && npm run typecheck && npm test && npm run build && cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v` and stamping receipt via `pa wo verify WO-10.1`.
3. Fast-forward `feat/pr-10-compact-unlock-cards-and-ui-polish`, open/sync GitHub PR, run Step 6A Cold-Firewall Audit (`Model: "inherit"`), and graduate via `pa pr graduate PR-10`.

## 4. Outcome & Session Log

<!-- pa:graduation-summary start -->
### Graduation Summary (`PR-10` / `pr-10-compact-unlock-cards-and-ui-polish` — `GRADUATED`)

- **Completed Date:** 2026-12-12
- **Graduation Mode:** `builtin`
- **Latest Audit:** Round 1 — `APPROVED` (`ceed4e8bf684`)

| WO-ID | Status | Attempts | Commit SHA |
|---|---|---|---|
| WO-10.1 | COMPLETED | 1 | `4342453daabf` |
<!-- pa:graduation-summary end -->
