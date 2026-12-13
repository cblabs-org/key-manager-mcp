---
schema_version: 1
charter:
  pr_id: PR-08
  programme_id: prog-vault-v2-system-auth
  slug: pr-08-ui-and-cli-v2
  title: MCP App UI v2 (Setup, Tap-to-Unlock, Slot Manager), CLI v2 & Plugin Docs
  branch: feat/pr-08-ui-and-cli-v2
  base_branch: feat/pr-07-fido2-and-windows-hello
  depends_on:
  - PR-07
  allowed_modules:
  - ui/**
  - key_manager/ui_dist/**
  - key_manager/cli.py
  - key_manager/server.py
  - plugin/**
  - scripts/**
  - README.md
  - tests/**
  required_skills:
  - mcp-app-development
  - modern-web-guidance
  - plugin
  verification_floor:
  - cd ui && npm test && npm run build && cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
    -m pytest -v
  charter_locked: true
  charter_hash: bcb06a789b6ffe218bb1d123baaab27777807423ec369cddd13ae9d660dc5bc9
status: GRADUATED
approved_at: '2026-12-07T13:22:27.271463Z'
github_pr: 8
work_orders:
- id: WO-08.1
  slug: wo1-ui-v2-schemas-and-app-client
  title: Extend MCP App Shared Zod Schemas, Vault v2 Types, and App Client Methods
  complexity: standard
  status: COMPLETED
  attempts: 3
  commit_sha: 2ce1afdb6ccaebd7473376afa31a4e517048b621
- id: WO-08.2
  slug: wo2-unlock-card-v2-tap-and-fallback
  title: Upgrade Inline Unlock Card to Vault v2 Tap-to-Unlock, TTL Picker, and Fallback
  complexity: standard
  status: COMPLETED
  attempts: 2
  commit_sha: dba95f581c5f288bebf273d9f060655d6907288a
- id: WO-08.3
  slug: wo3-vault-console-v2-and-bundles
  title: Upgrade Vault Console to v2 Setup/Migration Wizard, Slot Manager & Bundles
  complexity: architect
  status: COMPLETED
  attempts: 3
  commit_sha: 8c8ddfc8144ebbb05802d67b0be20a2d90fde2d8
- id: WO-08.4
  slug: wo4-cli-v2-plugin-and-docs
  title: Upgrade CLI to Vault v2, Cross-Platform Plugin Launcher, Rules, Skill & Docs
  complexity: standard
  status: COMPLETED
  attempts: 4
  commit_sha: 73403e54a44c03546b01777eb321ca1e7e4151d8
---

# PR-08 — MCP App UI v2 (Setup, Tap-to-Unlock, Slot Manager), CLI v2 & Plugin Docs

## 1. PR Charter: Scope, Goals, & Non-Goals

### Goals
1. **MCP App Shared Client & Zod Schemas v2 (`ui/src/shared/types.ts`, `ui/src/shared/app-client.ts`):**
   - Extend Zod schemas (`ServiceSummarySchema`, `VaultSecuritySummarySchema`, `KmAppStatePayloadSchema`, `RequestUnlockStructuredSchema`) with additive v2 fields (`vault_security`, `vault_format`, `allowed_commands`, `allow_shell`, `lock_on_sleep`, `confirm_each_use`, `ssh_managed_in_vault`) while keeping optional/default fallbacks backward-compatible.
   - Add typed client methods on `KeyManagerAppClient` for `unlockService` (`auth_method`, `slot_id`, optional `password`), `initVault`, `migrateVault`, `manageVaultSession`, `enrollSlot`, `revokeSlot`, and `changeMasterPassword`.
2. **Inline Unlock Card v2 (`ui/src/unlock-card/**`, `ui/styles/unlock-card.css`):**
   - **1-Click Tap-to-Unlock Primary Flow:** When `vault_security.vault_version === "v2"` and at least one presence slot (`Touch ID`, `FIDO2 Security Key`, `Windows Hello`) is enrolled and available, show the primary **"Unlock with Touch ID"** (or **"Tap Security Key"** / slot selector when multiple tap slots are enrolled) button alongside the **TTL Picker (`30m`, `1h`, `4h`, `8h`, Custom)**—requiring **zero password typing** to unlock a service for e.g. `4h`!
   - **Seamless Inline Fallback:** Always display a **"Use Master Password"** toggle beside the tap button; if a tap is cancelled, times out, or `session_unsealed` is false in `password_session_plus_tap` mode, reveal the Master Password input inline without losing the chosen TTL.
   - **Extend TTL & Inline Setup/Import:** Allow extending an active service's TTL via 1-tap Touch ID / FIDO2 (or Master Password); allow importing/registering unknown services on a v2 vault without inventing a per-service encryption password; guide uninitialized / legacy v1 services cleanly.
3. **Vault Console v2 (`ui/src/vault/**`, `ui/styles/vault.css`, `key_manager/ui_dist/*.html`):**
   - **Vault Security Banner & Setup / Migration Wizard:** Detect `uninitialized` or `v1_legacy` vaults and provide a guided **Initialize Vault v2** / **Migrate Legacy v1 Secrets** dialog (supporting single shared password across all v1 `.enc` files + per-service override + optional immediate Touch ID / FIDO2 enrollment).
   - **Security & Key Slots Dialog / Tab:** View enrolled slots (`Master Password`, `Mac Touch ID`, multiple `FIDO2 Security Keys` e.g. Google Titan primary & backup, `Windows Hello`), enroll new Touch ID / FIDO2 / Windows Hello slots, revoke non-password slots, rotate the Master Password, toggle `session_mode` (*Keychain + Tap* vs. *Workday Password Session + Tap*), and seal/unseal workday sessions.
   - **Service Cards & Dialogs v2:** 1-click Tap-to-Unlock + TTL picker on locked service cards, simplified v2 Add/Import Secret flows (no per-service password prompt needed when Vault v2 is active!), and advanced policy checkboxes/fields (`lock_on_sleep`, `allowed_commands`, vault-managed SSH key import).
   - Rebuild single-file zero-network CSP bundles into `key_manager/ui_dist/vault.html` and `key_manager/ui_dist/unlock-card.html`.
4. **CLI v2, Cross-Platform Plugin Launcher & Docs (`key_manager/cli.py`, `plugin/**`, `scripts/**`, `README.md`):**
   - Upgrade `key_manager/cli.py` with `key-manager init`, `key-manager migrate`, `key-manager slot list|add|remove`, `key-manager passwd`, and upgraded `key-manager unlock <service> [ttl] [--password | --slot <id>]` (using server-side tap/unlock IPC with automatic `getpass` Master Password fallback on headless terminals), plus `--lock-on-sleep` and `--allow-cmd` flags on `key-manager add`.
   - Add cross-platform launcher support in `plugin/` & `scripts/install_plugin.py` (optional `build_macos_helper` step on macOS, Windows-friendly Python launcher fallback), and update `plugin/rules/AGENTS.md`, `plugin/skills/key-manager/SKILL.md`, and `README.md` (keeping `plugin/rules/AGENTS.md` `< 8192` bytes with no YAML frontmatter and passing `agy plugin validate plugin --strict` when `agy` is on `PATH`).

### Non-Goals
- Changing core v2 cryptographic primitives or `vault.meta.json` binary/JSON layout established in `PR-05`–`PR-07`.

## 2. Architectural Requirements, Cross-PR Interfaces, & Required Skills/Tools

- **Mandatory Skills:** Read `mcp-app-development` AND `modern-web-guidance` before authoring frontend HTML/CSS/TS (`<dialog>`, accessible focus management, CSS tokens, strict zero-network single-file CSP), and read `plugin` before editing `plugin/**`.
- **Strict Zero-Network Single-File Bundles:** Both `key_manager/ui_dist/vault.html` and `key_manager/ui_dist/unlock-card.html` MUST pass single-file asset and CSP verification tests (`tests/test_ui_assets.py`).
- **Plugin Rule Size Invariant:** `plugin/rules/AGENTS.md` MUST remain `< 8192` bytes, valid UTF-8, and free of YAML frontmatter (`---`).
- **Verification Floor:** `cd ui && npm test && npm run build && cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`.
- **Required Skills:** `mcp-app-development`, `modern-web-guidance`, `plugin`.
- **Subagent Dispatch Workaround:** Dispatch Engineers and the Cold-Firewall Auditor using `TypeName: "self"` with canonical spawn headers (`PA_ROLE: engineer` / `PA_ROLE: auditor`, `WO_ID`, `PR_ID`, `PROGRAMME_ID`).

## 3. Implementation Plan & Work Order Breakdown

`PR-08` is decomposed into four sequential single-writer Work Orders stacked on `feat/pr-07-fido2-and-windows-hello` under `feat/pr-08-ui-and-cli-v2`:

| WO-ID | Slug | Title | Complexity | Primary Scope |
|---|---|---|---|---|
| `WO-08.1` | `wo1-ui-v2-schemas-and-app-client` | Extend MCP App Shared Zod Schemas, Vault v2 Types, and App Client Methods | `standard` | `ui/src/shared/types.ts`, `ui/src/shared/app-client.ts`, `ui/src/shared/app-client.test.ts`, `key_manager/ui_dist/*.html` |
| `WO-08.2` | `wo2-unlock-card-v2-tap-and-fallback` | Upgrade Inline Unlock Card to Vault v2 Tap-to-Unlock, TTL Picker, and Fallback | `standard` | `ui/src/unlock-card/**`, `ui/src/styles/unlock-card.css`, `ui/src/styles/tokens.css`, `key_manager/ui_dist/*.html` |
| `WO-08.3` | `wo3-vault-console-v2-and-bundles` | Upgrade Vault Console to v2 Setup/Migration Wizard, Slot Manager & Bundles | `architect` | `ui/src/vault/**`, `ui/src/styles/vault.css`, `ui/src/styles/tokens.css`, `key_manager/ui_dist/*.html`, `tests/test_ui_assets.py` |
| `WO-08.4` | `wo4-cli-v2-plugin-and-docs` | Upgrade CLI to Vault v2, Cross-Platform Plugin Launcher, Rules, Skill & Docs | `standard` | `key_manager/cli.py`, `key_manager/server.py`, `plugin/**`, `scripts/**`, `README.md`, `tests/test_cli.py`, `tests/test_plugin_manifest.py`, `tests/test_server.py` |

### Key Design & Sequencing Invariants

1. **Cross-WO TypeScript & Bundle Hygiene (`WO-08.1` -> `WO-08.3`):**
   - `WO-08.1` adds additive optional v2 fields (`vault_security`, `vault_format`, `allowed_commands`, `allow_shell`, `lock_on_sleep`, `confirm_each_use`, `ssh_managed_in_vault`), presence-slot selector helpers (`getEnrolledAvailableTapSlots`, `resolvePrimaryTapSlot`, `formatTapUnlockCta`), and overloaded `KeyManagerAppClient.unlockService` (`(service, options)` + legacy `(service, password, ttl)`) plus `initVault`, `migrateVault`, `manageVaultSession`, `enrollSlot`, `revokeSlot`, and `changeMasterPassword`. Existing `unlock-card` and `vault` files compile and pass Vitest unchanged until upgraded in `WO-08.2` and `WO-08.3`.
   - Each frontend Work Order (`WO-08.1`–`WO-08.3`) includes `key_manager/ui_dist/*.html` in `allowed_files` and executes `cd ui && npm run typecheck && npm test && npm run build && cd .. && ... pytest -v` so single-file zero-network CSP bundles remain continuously verified at every stacked commit.
2. **1-Click Tap-to-Unlock + Seamless Inline Password Fallback (`WO-08.2` & `WO-08.3`):**
   - Whenever `vault_version === "v2"`, at least one enrolled user-presence slot (`Touch ID`, `FIDO2 Security Key` such as Google Titan / YubiKey, or `Windows Hello`) is available, the workday session is unsealed, and the service is not an unmigrated legacy `v1` file, both the inline Unlock Card and Vault Console drawers present a 1-click primary Tap CTA alongside the **TTL Picker (`30m`, `1h`, `4h`, `8h`, `Custom...`)** (plus a slot dropdown when 2+ tap slots are enrolled).
   - A **"Use Master Password"** toggle sits beside every tap CTA, and any tap cancellation, timeout, or sealed-session failure automatically expands the Master Password input inline **without losing the selected TTL**.
   - Adding or importing secrets on an initialized v2 vault encrypts under `VMK` via 1-tap or Master Password—eliminating per-service encryption password invention.
3. **Vault Setup, Legacy v1 Migration & Key Slot Safety (`WO-08.3`):**
   - The Vault Console header displays live v2 security posture and opens a guided **Initialize Vault v2 / Migrate Legacy v1 Secrets** `<dialog>` (supporting a single shared v1 password across all legacy `.enc` files plus per-service password overrides and optional immediate Touch ID / Titan FIDO2 enrollment) as well as a **Security & Key Slots** `<dialog>` enforcing the `Slot 1` invariant (disabling revocation of the last `"password"` slot), multi-key FIDO2 enrollment, Master Password rotation, and `session_mode` / workday session seal/unseal controls.
4. **CLI v2, Cross-Platform Plugin Launcher & Documentation (`WO-08.4`):**
   - `key-manager` CLI gains `init`, `migrate`, `slot list|add|remove`, `passwd`, `--lock-on-sleep` / `--confirm-each-use` / `--allow-cmd` on `add`, passwordless/tap v2 `import`, and 1-tap `unlock <service> [ttl] [--password | --slot <id>]` with automatic `getpass` Master Password fallback on headless SSH terminals.
   - `plugin/scripts/launch_vault.py` (`0o755`) provides cross-platform POSIX/Windows stdio launching alongside `launch-vault.sh`, `scripts/install_plugin.py` supports optional dry-run-safe macOS Swift helper pre-compilation without touching `~/.key-manager/vault/` or `~/.gemini/config/config.json`, and `plugin/rules/AGENTS.md` stays strictly `< 8192` bytes without YAML frontmatter.

## 4. Outcome & Session Log

| Date | Role | Action | Notes |
|---|---|---|---|
| 2026-12-07 | `pa` | Authored `PR-08` Implementation Plan & Work Orders `WO-08.1`–`WO-08.4` | Left `PROJECT.md` `status: PLANNED` and all `WORKORDER.md` specs `status: PENDING` awaiting human plan review prior to execution. |

<!-- pa:graduation-summary start -->
### Graduation Summary (`PR-08` / `pr-08-ui-and-cli-v2` — `GRADUATED`)

- **Completed Date:** 2026-12-07
- **Graduation Mode:** `builtin`
- **Latest Audit:** Round 2 — `APPROVED` (`428d44d9aa61`)

| WO-ID | Status | Attempts | Commit SHA |
|---|---|---|---|
| WO-08.1 | COMPLETED | 3 | `2ce1afdb6cca` |
| WO-08.2 | COMPLETED | 2 | `dba95f581c5f` |
| WO-08.3 | COMPLETED | 3 | `8c8ddfc8144e` |
| WO-08.4 | COMPLETED | 4 | `73403e54a44c` |
<!-- pa:graduation-summary end -->
