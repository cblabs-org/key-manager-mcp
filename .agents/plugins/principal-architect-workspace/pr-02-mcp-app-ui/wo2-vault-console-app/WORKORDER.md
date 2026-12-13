---
schema_version: 1
wo_id: WO-02.2
pr_id: PR-02
title: Implement Full Vault Console MCP App (ui://key-manager/vault.html)
complexity: architect
status: COMPLETED
allowed_files:
- ui/vault.html
- ui/src/vault/**
- ui/src/styles/**
- key_manager/ui_dist/**
forbidden_files:
- ui/src/unlock-card/**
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
spec_hash: 4286616a34afa096acb18122057af613807826088a8b805b4c0b30a4c321e553
completion:
  status: COMPLETED
  attempt_num: 1
  receipt_id: rcpt_a47331083a33
  commit_sha: 91174a6bafe018b5512639d8fc2f6e8a7b25623f
  files_modified:
  - key_manager/ui_dist/vault.html
  - ui/src/styles/vault.css
  - ui/src/vault/audit-table.ts
  - ui/src/vault/cards.ts
  - ui/src/vault/dialogs.ts
  - ui/src/vault/main.ts
  - ui/src/vault/state.test.ts
  - ui/src/vault/state.ts
  - ui/src/vault/ttl-picker.ts
  - ui/vault.html
  verification_summary: 'cd ui && npx tsc --noEmit && npm test && npm run build: ✓
    built in 246ms'
  out_of_scope_findings: []
  escalation_request: null
  decisions_made: []
  dead_ends: []
---

# WO-02.2 — Implement Full Vault Console MCP App (`ui://key-manager/vault.html`)

## 1. Role & Objective

Implement the complete interactive **Key Manager Vault Console** (`ui://key-manager/vault.html`) supporting both Antigravity `aux_pane` and `global` sidebar surfaces. Provide live 1-second TTL countdowns, search and status/type filters, password-required Unlock and Extend TTL flows, Import Secret for `"Not imported"` entries, OAuth unlock command copying, Lock / Lock All, Delete with confirmation, a unified Add + Import + Unlock wizard `<dialog>`, an Audit Log tab, and capability-gated `aux_pane` integrations (`updateModelContext`, `sendMessage`, `com.google.antigravity/toggle-aux-pane`).

## 2. Strict Boundary Box & Constraints

- **Allowed files only:** `ui/vault.html`, `ui/src/vault/**`, `ui/src/styles/**`, `key_manager/ui_dist/**`.
- **Forbidden:** Do NOT modify `ui/src/shared/**`, `ui/src/unlock-card/**`, any Python files, `tests/**`, `pyproject.toml`, or `.gitignore`.
- **One-way secret flow:** Password/secret `<input type="password">` fields MUST be cleared immediately on submit/cancel and NEVER stored in module state, DOM attributes, `updateModelContext`, or `sendMessage`.
- **Password-required TTL extension:** Extending or refreshing an already-unlocked credential MUST require password re-entry and invoke `km_app_unlock(service, password, ttl)`.
- **Capability gating:** Check `hasUpdateModelContextCapability()` and `hasMessageCapability()` from `app-client.ts`; never render dead **"Pin to prompt"** or **"Notify agent"** buttons in `global` sidebar views.
- **Modern Web Guidance:** Run `npx -y modern-web-guidance@latest search` / `retrieve` for modal `<dialog>`, accessible tabs (`tablist`), live regions, and responsive card/table layouts before coding.
- **Strict CSP:** Zero external URLs, zero `innerHTML` with dynamic data, zero `localStorage`/`IndexedDB`.

## 3. Line-Item Instructions

1. **Application State & Lifecycle (`ui/src/vault/main.ts` + modular view/state modules under `ui/src/vault/`):**
   - Connect using `app-client.ts`:
     - Handle `ontoolinput` (show subtle loading indicator and preserve `filter` / `focus_service` arguments).
     - Handle `ontoolresult` (`OpenVaultPayload`) to hydrate `services`, `audit_log`, `manifest_path`, `filter`, and `focus_service`.
     - If launched from `aux_pane` `+` menu or `global` sidebar with empty `{}` (or once connected without prior tool result), call `fetchVaultState()` (`km_app_state`) immediately if needed.
     - Run a 30-second periodic resync (`km_app_state`) and a 1-second TTL tick loop updating only countdown labels/progress bars in place (avoid blowing away open password inputs or modal state on tick/resync!). Trigger an automatic `km_app_state` refresh when an unlocked service's `expires_at` crosses zero.
2. **Header, Surface Controls & Tab Bar:**
   - Top bar with title **Key Manager Vault**, live unlocked badge (`N / M unlocked`), **Refresh**, **+ Add Service**, optional **Open manifest.yaml** (only when `manifest_path` is present; calls `toggleAuxPaneFile(manifestPath)` and hides/suppresses cleanly if `-32601` or `isError` is returned, e.g. in `global` sidebar view), and red **Lock All** panic button (`km_app_lock({ all: true })`, disabled when `unlocked_count === 0`).
   - Accessible `role="tablist"` switching between **Vault** (`services`) and **Audit Log** (`audit_log`), with keyboard Left/Right navigation.
3. **Search & Filter Controls (`Vault` tab):**
   - Search `<input type="search">` filtering live across `service`, `description`, `env_var`, `base_url`, and `ssh_host`.
   - Filter pills (`All`, `Unlocked`, `Locked`, `Secret`, `SSH`, `OAuth`), initialized case-insensitively from `open_vault.filter` if provided (falling back to populating the search input if a non-pill filter string is passed).
4. **Service Cards & Actions:**
   - Highlight and scroll to `focus_service` when specified by `open_vault`.
   - Display service name, type badge (`secret` / `ssh` / `oauth`), status badge (`unlocked` / `locked` / `"Not imported"`), description, and non-secret metadata (`env_var`, `base_url`, `auth_header`, `ssh_host`, `key_path`).
   - **Unlocked state:**
     - Live 1s countdown (`formatCountdown`) + progress bar transitioning green (`>= 15m`) -> amber (`< 15m`) -> red (`< 5m`).
     - **Lock** button (`km_app_lock({ service })`).
     - **Extend TTL** toggle opening inline password/passphrase `<input type="password">` + TTL selector (`30m`, `1h`, `4h`, `8h`, custom) -> submits `km_app_unlock(service, password, ttl)` (requiring password every time).
     - **Delete** button opening confirmation `<dialog>`.
   - **Locked state (`secret` with `has_vault_file === true`, or `ssh`):**
     - Expandable password/passphrase `<input type="password">` + TTL selector (`30m`, `1h`, `4h`, `8h`, custom, pre-selected from `default_ttl`) + **Unlock** (`km_app_unlock`) + **Copy CLI** (`cli_unlock_command` or `key-manager unlock <service> <ttl>`).
     - Show inline error banner and live rate-limit cooldown countdown (`Retry in Xs`) when `retry_after_seconds !== undefined && retry_after_seconds > 0` (since `0` means no cooldown yet).
   - **Locked `secret` without vault file (`has_vault_file === false`):**
     - Clear `"Not imported"` badge + **Import Secret** button opening the Import Secret `<dialog>` (`secret_value`, `vault_password`, `ttl`, `unlock_immediately` checkbox -> `km_app_import_secret`).
   - **OAuth service:**
     - Show `unlock_command` and **Copy Unlock Command** button (no vault password form).
   - **Capability-gated `aux_pane` actions:**
     - If `hasUpdateModelContextCapability()`: render **Pin to prompt** button calling `updateModelContext(...)` with non-secret summary (service name, type, status, `env_var`/`base_url`/`ssh_host`).
     - If `hasMessageCapability()`: render **Notify agent** button calling `sendMessage(...)` with concise non-secret status message.
5. **Unified Add & Import Wizard `<dialog>` and Delete Confirmation `<dialog>`:**
   - **Add Service `<dialog>` (`showModal()`):**
     - Type selector (`secret` | `ssh` | `oauth`), validated `service` slug (`SERVICE_NAME_REGEX`), `description`, `default_ttl`.
     - Dynamic fields by type: `secret` (`env_var`, `base_url`, `auth_header`, `auth_prefix`), `ssh` (`key_path`, `ssh_host`), `oauth` (`unlock_command`).
     - For `secret`: optional **"Set & encrypt secret now"** section (`secret_value`, `vault_password`, `unlock_immediately` checkbox) calling `km_app_add_service` in one step (validating client-side that `vault_password` is provided whenever `secret_value` is non-empty, and both `secret_value` + `vault_password` are provided when `unlock_immediately` is checked).
   - **Delete Confirmation `<dialog>` (`showModal()`):**
     - Confirms removal of `<service>`, includes `delete_vault_file` checkbox (`false` by default, only enabled when `has_vault_file`), calls `km_app_remove_service`.
6. **Audit Log Tab:**
   - Filterable table (`All services` or specific service dropdown + text search) displaying `timestamp`, `service`, `tool`, `target`, `ok` badge, and `detail`.
7. **Unit Tests (`ui/src/vault/state.test.ts`):**
   - Test search/filter pill matching, slug validation helper, form validation for Add/Import wizard, and state merge preserving active inline drawers on background resync.
8. **Build & Verify:**
   - Run `cd ui && npx tsc --noEmit && npm test && npm run build`.

## 4. Verification, Cryptographic Receipt & Issue Surfacing

- Run exact `verification_command`:
  `cd ui && npx tsc --noEmit && npm test && npm run build`
- Confirm `key_manager/ui_dist/vault.html` builds cleanly and passes all unit tests and strict TypeScript checks.
- Run `pa wo verify WO-02.2` to stamp the cryptographic receipt and commit.

## Completion Report
<!-- Written by the Tier 3 Worker at task completion -->

_Pending execution._
