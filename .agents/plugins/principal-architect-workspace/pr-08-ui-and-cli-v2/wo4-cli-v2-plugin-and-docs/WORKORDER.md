---
schema_version: 1
wo_id: WO-08.4
pr_id: PR-08
title: Upgrade CLI to Vault v2, Cross-Platform Plugin Launcher, Rules, Skill & Docs
complexity: standard
status: COMPLETED
allowed_files:
- key_manager/cli.py
- key_manager/server.py
- plugin/**
- scripts/**
- README.md
- tests/test_cli.py
- tests/test_plugin_manifest.py
- tests/test_server.py
forbidden_files:
- ui/**
- key_manager/ui_dist/**
- key_manager/vault.py
- key_manager/slots.py
- key_manager/store.py
- key_manager/manifest.py
- key_manager/ssh.py
- key_manager/providers/**
- pyproject.toml
required_skills:
- plugin
- mcp-app-development
verification_command: cd ui && npm run typecheck && npm test && cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
  -m pytest -v
max_attempts: 5
max_structural_failures: 2
spec_hash: 31f7efb2eebd84bff2db5962a786c5569c14cc44fbe2f890fa1c716890898a2f
completion:
  status: COMPLETED
  attempt_num: 4
  receipt_id: rcpt_272e9fd708b5
  commit_sha: 73403e54a44c03546b01777eb321ca1e7e4151d8
  files_modified:
  - README.md
  - key_manager/cli.py
  - key_manager/server.py
  - plugin/mcp_config.json
  - plugin/plugin.json
  - plugin/rules/AGENTS.md
  - plugin/scripts/launch-vault.sh
  - plugin/scripts/launch_vault.py
  - plugin/skills/key-manager/SKILL.md
  - scripts/install_plugin.py
  - tests/test_cli.py
  - tests/test_plugin_manifest.py
  - tests/test_server.py
  verification_summary: 'cd ui && npm run typecheck && npm test && cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
    -m pytest -v: ============================= 649 passed in 35.12s ============================='
  out_of_scope_findings: []
  escalation_request: null
  decisions_made: []
  dead_ends: []
---

# WO-08.4 — Upgrade CLI to Vault v2, Cross-Platform Plugin Launcher, Rules, Skill & Docs

## 1. Role & Objective

Complete the terminal CLI v2 experience (`key_manager/cli.py` + server IPC unlock wiring in `key_manager/server.py` if not already exposed), cross-platform Antigravity plugin launcher & installer enhancements (`plugin/**`, `scripts/install_plugin.py`), updated plugin operating rules & skill (`plugin/rules/AGENTS.md`, `plugin/skills/key-manager/SKILL.md`), and comprehensive `README.md` documentation for Vault v2 Envelope Encryption & System Biometric/FIDO2 2FA.

## 2. Strict Boundary Box & Constraints

- **Allowed files only:** `key_manager/cli.py`, `key_manager/server.py`, `plugin/**`, `scripts/**`, `README.md`, `tests/test_cli.py`, `tests/test_plugin_manifest.py`, `tests/test_server.py`.
- **Forbidden:** Do NOT modify `ui/**`, `key_manager/ui_dist/**`, `key_manager/vault.py`, `key_manager/slots.py`, `key_manager/store.py`, `key_manager/manifest.py`, `key_manager/ssh.py`, `key_manager/providers/**`, or `pyproject.toml`.
- **Mandatory skills:** Read `plugin` AND `mcp-app-development` before editing `plugin/**`, `scripts/install_plugin.py`, or `key_manager/server.py`.
- **Plugin validation invariants (`Rule` + `scripts/install_plugin.py`):**
  - `plugin/rules/AGENTS.md` MUST be valid UTF-8, strictly `< 8192` bytes, and MUST NOT start with YAML frontmatter (`---`).
  - `plugin/plugin.json` MUST use only allowlisted top-level keys (`ALLOWED_PLUGIN_FIELDS`) and `1..3` non-empty `suggestedPrompts`.
  - Every script referenced via `${PLUGIN_ROOT}/scripts/...` in `plugin/mcp_config.json` MUST exist inside `plugin/scripts/` with executable permission (`0o755`).
  - `agy plugin validate plugin --strict` MUST pass (tested automatically via `tests/test_plugin_manifest.py` when `agy` is on `PATH`).
- **Test isolation invariant:** Unit tests in `tests/test_cli.py` and `tests/test_plugin_manifest.py` MUST run strictly inside `tmp_path` with mocked `getpass` / providers / IPC and MUST NEVER touch live `~/.key-manager/`, `~/.gemini/`, or `~/.local/bin/` or pop interactive OS Touch ID / FIDO2 / Keychain dialogs!

## 3. Line-Item Instructions

1. **Inspect PR-05–PR-07 backend APIs & wire CLI <-> Server IPC unlock (`key_manager/server.py`, `key_manager/cli.py`):**
   - Inspect `key_manager/vault.py`, `key_manager/slots.py`, `key_manager/providers/__init__.py`, `key_manager/manifest.py`, `key_manager/store.py`, and `key_manager/server.py` on the stacked branch first so CLI subcommands call the exact `PR-05`–`PR-07` method names and IPC token/transport conventions.
   - Ensure `key_manager/server.py` supports an authenticated local IPC unlock action on `socket_server` (if `PR-05` did not already register one) so `key-manager unlock <service> [ttl] [--password | --slot <id>]` can request live server-side v2 unlock (preserving `VaultSessionStore`, `PrivateSshAgent` key loading, `PinnedPolicy` snapshot pinning, and `UnlockRateLimiter` inside the running server process, using a 65s socket timeout for interactive Touch ID / FIDO2 tap prompts), while keeping `SERVER_INSTRUCTIONS` updated for Vault v2 CLI commands.

2. **Upgrade `key_manager/cli.py` to Vault v2:**
   - Preserve full backward compatibility for existing commands (`status`, `lock [<service> | --all]`, `add`, `import`, `unlock`, `encrypt`, `generate`, `remove`) and strict slug/TTL pre-validation (`_validate_service`, `_parse_ttl` exiting with code `1` before touching disk).
   - Add new Vault v2 subcommands in `build_parser()` and `main()`:
     - **`key-manager init [--session-mode {keychain_plus_tap,password_session_plus_tap}] [--enroll {macos_touchid,fido2_hmac,windows_hello}] [--slot-label <label>]`**:
       - Prompts via `getpass.getpass` for Master Password + confirmation, initializes `vault.meta.json` (`Slot 1` Argon2id Master Password), and optionally enrolls an immediate Touch ID / FIDO2 / Windows Hello presence slot.
     - **`key-manager migrate [--enroll {macos_touchid,fido2_hmac,windows_hello}] [--slot-label <label>]`**:
       - Discovers legacy v1 `.enc` files; initializes Vault v2 first if not yet initialized (prompting for new Master Password + confirm) or verifies existing Master Password; prompts once via `getpass` for the shared legacy v1 password and falls back to per-service `getpass` prompts for any service whose v1 password differs; migrates each service atomically to v2 `KMV2\x02` and optionally enrolls a tap slot.
     - **`key-manager slot list` | `key-manager slot add <slot_type> [--label <label>]` | `key-manager slot remove <slot_id>`**:
       - `slot list`: displays Vault v2 status, `session_mode`, enrolled slots (`slot_id`, `slot_type`, `label`, `created_at`), and probed provider availability (`Touch ID`, `FIDO2 Security Key`, `Windows Hello`).
       - `slot add`: verifies Master Password via `getpass` and enrolls `macos_touchid`, `fido2_hmac` (supporting multiple Titan/YubiKey keys with custom labels), or `windows_hello`.
       - `slot remove`: mechanically refuses to remove the last `"password"` slot with a clear error (`exit 1`); otherwise verifies Master Password via `getpass` and revokes the slot (cleaning up OS Keychain/DPAPI state).
     - **`key-manager passwd`**:
       - Prompts via `getpass` for current Master Password, new Master Password, and confirmation, rotating the `"password"` slot's Argon2id-wrapped `VMK` without re-encrypting service `.enc` files.
   - Upgrade existing subcommands for Vault v2:
     - **`key-manager add`**: add `--lock-on-sleep` (`action="store_true"`), `--confirm-each-use` (`action="store_true"`), and repeatable `--allow-cmd <executable>` (`action="append"`, populating `config.allowed_commands`) flags.
     - **`key-manager import <service> [--password | --slot <id>]`**:
       - Reads secret via `getpass`. When Vault v2 is initialized, encrypts under `VMK` using an enrolled tap slot (or Master Password via `getpass` when `--password` is given, headless SSH is detected, or no tap slot is available) instead of asking the user to invent and confirm a separate per-file password! Falls back cleanly to v1 password + confirm when Vault v2 is uninitialized.
     - **`key-manager unlock <service> [ttl] [--password] [--slot <slot_id>]`**:
       - On a v2 vault with an available tap slot (and without `--password` or headless SSH unavailability), triggers 1-tap Touch ID / FIDO2 / Windows Hello unlock for `ttl`; if tap is unavailable, sealed, or cancelled (or `--password` is passed, or the file is legacy v1), prompts interactively via `getpass` for the Master Password (or v1 password / SSH passphrase) and loads the service into the running server.
     - **`key-manager status`**: include a concise Vault security summary line above the service table (`Vault v2` / `Legacy v1` / `Uninitialized`, enrolled slot count, and running server status).

3. **Add cross-platform plugin launcher & macOS helper pre-build (`plugin/scripts/**`, `scripts/install_plugin.py`):**
   - Create `plugin/scripts/launch_vault.py` (`#!/usr/bin/env python3`, `chmod 0o755`): a stdlib-only cross-platform stdio launcher that locates the repo/installed Python interpreter across macOS, Linux, and Windows (`.venv/bin/python`, `.venv/Scripts/python.exe`, `KEY_MANAGER_REPO_ROOT`, `~/.local/bin/key-manager`, `uv`, or `sys.executable` with `import key_manager`) and launches `key_manager.server` over clean stdio without writing any diagnostic text to `stdout`.
   - Keep `plugin/scripts/launch-vault.sh` (`chmod 0o755`) working cleanly on POSIX (delegating to or aligned with `launch_vault.py`) and keep `plugin/mcp_config.json` valid under `validate_plugin_bundle` and `agy plugin validate plugin --strict`.
   - Enhance `scripts/install_plugin.py`:
     - Support cross-platform `.venv` CLI path detection (`.venv/bin/key-manager` on POSIX and `.venv/Scripts/key-manager.exe` on Windows).
     - On macOS (`sys.platform == "darwin"`), add an optional `ensure_macos_helper(...)` step (skippable via `--skip-macos-helper`) that checks if `scripts/build_macos_helper.py` / `native/macos/km-darwin-auth.swift` (from `PR-06`) and `swiftc` exist in `repo_root`:
       - In `--dry-run` mode: log `[dry-run]` only and **never write any files to disk**.
       - When `build_macos_helper.py` / Swift source is absent (such as in isolated `fake_repo` unit tests) or `swiftc` is absent: skip cleanly without error.
       - Never read or modify `~/.key-manager/vault/`, `manifest.yaml`, or `~/.gemini/config/config.json`.

4. **Update `plugin/plugin.json`, `plugin/rules/AGENTS.md`, `plugin/skills/key-manager/SKILL.md`, & `README.md`:**
   - Bump `plugin/plugin.json` `version` to `"0.2.0"` and update `description` to mention Vault v2 biometric / FIDO2 hardware-key tap unlock and policy-pinned execution proxy (keeping exact `ALLOWED_PLUGIN_FIELDS` and 3 `suggestedPrompts`).
   - Update `plugin/rules/AGENTS.md` (plain markdown, **NO YAML frontmatter**, strictly `< 8192` bytes):
     - Never ask for plaintext secrets, Master Passwords, or SSH passphrases in chat.
     - Never run interactive CLI commands (`unlock`, `import`, `init`, `migrate`, `slot`, `passwd`, `encrypt`, `generate`) via `run_command`.
     - Never inspect `~/.key-manager/vault/*.enc`, `vault.meta.json`, `ipc.token`, `ipc.json`, `sock`, or `ssh-agent.sock`.
     - Respect live user-presence / Master Password TTL extension (extending TTL always requires a live Touch ID / FIDO2 / Windows Hello tap or Master Password in the MCP App UI or user terminal — never unattended agent extension).
   - Update `plugin/skills/key-manager/SKILL.md` and `README.md` to document Vault v2 envelope architecture (`VMK`, `Argon2id` Master Password fallback, Split-Key 2FA `Share_session XOR Share_tap`), macOS Touch ID + Keychain, Google Titan / YubiKey FIDO2 `hmac-secret`, Windows Hello + DPAPI, isolated `PrivateSshAgent`, policy & command pinning (`allowed_commands`), system-sleep vs. display-lock behavior (`lock_on_sleep`), MCP App UI v2 workflows, and CLI v2 commands.

5. **Expand CLI & Plugin Unit Tests (`tests/test_cli.py`, `tests/test_plugin_manifest.py`):**
   - In `tests/test_cli.py`: test `init`, `migrate` (shared v1 password + per-service fallback), `slot list|add|remove` (including mechanical rejection of revoking the last `"password"` slot), `passwd` rotation, `add --lock-on-sleep --confirm-each-use --allow-cmd`, v2 `import` (tap vs `--password`), and v2 `unlock` (1-tap IPC unlock + automatic `getpass` Master Password fallback on headless/cancelled tap).
   - In `tests/test_plugin_manifest.py`: verify `plugin/scripts/launch_vault.py` exists, is executable, and resolves POSIX + Windows `.venv` paths cleanly; verify `ensure_macos_helper` dry-run and non-Darwin/missing-source skip behavior; verify `plugin/rules/AGENTS.md` `< 8192` bytes & no frontmatter; and verify `validate_plugin_bundle` passes.

## 4. Verification, Cryptographic Receipt & Issue Surfacing

- Run the exact `verification_command`:
  `cd ui && npm run typecheck && npm test && cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`
- Confirm `git status` touches strictly `allowed_files` (leaving `ui/**` and `key_manager/ui_dist/**` clean).
- Run `pa wo verify WO-08.4` to stamp the cryptographic receipt and commit.

## Completion Report
<!-- Written by the Tier 3 Worker at task completion -->

### Summary of Changes
- **Server Vault v2 Tap Selection, Multi-Key FIDO2 & Authenticated IPC Unlock (`key_manager/server.py`):**
  - Wired `_vault_security_summary` to `provider_registry.select_default_tap_slot(meta)` so `default_tap_slot_id` reflects live provider availability and priority (`macos_touchid` > `fido2_hmac` > `windows_hello`).
  - Wired `_acquire_vmk` to `provider_registry.request_auto_tap_share(meta.vault_id, meta, reason, slot_id=slot_id)` so multi-key FIDO2 `allowList` matching (`request_tap_for_enrolled_slots`) is active end-to-end and loads the matched slot's session share, while still checking `vault_session_store.get_share()` before prompting in `password_session_plus_tap` mode.
  - Added `_allocate_slot_id` in `_enroll_slot_for_v2` so enrolling multiple `fido2_hmac` keys generates unique suffixed IDs (`fido2-hmac`, `fido2-hmac-2`, ...) and falls back to `provider_params["device_label"]` when no explicit label is supplied.
  - Extracted `_unlock_service_internal` and added `_ServerSocketServer` (subclassing `SocketServer` without editing forbidden `key_manager/store.py`) to expose an authenticated local IPC `"unlock"` action (preserving `VaultSessionStore`, `PrivateSshAgent`, `PinnedPolicy`, `manifest_mac`, `UnlockRateLimiter`, and `AuditLog`) and keep `PrivateSshAgent` synchronized on IPC `unload`/`unload_all`. Updated `SERVER_INSTRUCTIONS` with Vault v2 CLI commands.
- **CLI v2 Upgrade (`key_manager/cli.py`):**
  - Added `init`, `migrate`, `slot list|add|remove` (mechanically refusing to remove the last `"password"` slot and displaying `device_label`), and `passwd` subcommands.
  - Upgraded `add` with `--lock-on-sleep`, `--confirm-each-use`, and repeatable `--allow-cmd`; upgraded `import` with `--password` / `--slot` for Vault v2 VMK encryption; upgraded `unlock` with `--password` / `--slot`, 65s authenticated IPC unlock, and automatic `getpass` Master Password fallback on cancelled/unavailable/sealed tap or headless SSH; added Vault security posture line to `status`.
- **Cross-Platform Plugin Launcher & Installer (`plugin/scripts/launch_vault.py`, `plugin/scripts/launch-vault.sh`, `plugin/mcp_config.json`, `scripts/install_plugin.py`):**
  - Added stdlib-only executable (`0o755`) `plugin/scripts/launch_vault.py` resolving POSIX and Windows `.venv`, `KEY_MANAGER_REPO_ROOT`, `PLUGIN_ROOT`, `~/.local/bin/key-manager`, `uv`, and `sys.executable` over clean stdio; updated `plugin/mcp_config.json` and aligned `plugin/scripts/launch-vault.sh` to delegate to it.
  - Enhanced `scripts/install_plugin.py` with cross-platform `resolve_venv_cli(...)` and optional dry-run-safe `ensure_macos_helper(...)` (`--skip-macos-helper`).
- **Plugin Bundle, Rules, Skill & Docs (`plugin/plugin.json`, `plugin/rules/AGENTS.md`, `plugin/skills/key-manager/SKILL.md`, `README.md`):**
  - Bumped `plugin/plugin.json` to `0.2.0`; updated `plugin/rules/AGENTS.md` (plain markdown, no frontmatter, `< 8192` bytes), `plugin/skills/key-manager/SKILL.md`, and `README.md` for Vault v2 envelope encryption, Split-Key 2FA, Touch ID / FIDO2 / Windows Hello, `PrivateSshAgent`, policy pinning, `lock_on_sleep`, MCP App UI v2, and CLI v2.
- **Tests (`tests/test_server.py`, `tests/test_cli.py`, `tests/test_plugin_manifest.py`):**
  - Added isolated unit tests covering live tap priority, multi-key FIDO2 `allowList` unlock, authenticated IPC `"unlock"`, all CLI v2 subcommands/flags/fallbacks, `launch_vault.py` POSIX/Windows resolution, and `ensure_macos_helper` dry-run/skip paths.

### Decisions Made
- **decisions_made:**
  - Subclassed `SocketServer` as `_ServerSocketServer` in `key_manager/server.py` rather than modifying forbidden `key_manager/store.py`, and explicitly attached the `0o600` bearer token from `client.token_path` in `cli._ipc_unlock` because `SocketClient._send_request` only auto-attaches tokens for `MUTATING_IPC_ACTIONS`.
  - Checked `vault_session_store.get_share()` before calling `provider_registry.request_auto_tap_share` in `password_session_plus_tap` mode so sealed sessions fail fast with `session_sealed: True` without prompting for a physical tap.
  - Used `transport="tcp"` in `test_server_ipc_unlock_action_enforces_token_and_unlocks_v2` to avoid macOS's 104-byte `AF_UNIX` path limit on long pytest `tmp_path` directories.

### Dead Ends
- **dead_ends:**
  - Initial `test_server_ipc_unlock_action_enforces_token_and_unlocks_v2` using default `AF_UNIX` socket inside pytest `tmp_path` hit `OSError: AF_UNIX path too long` on macOS; switched test socket server to `transport="tcp"` (loopback `127.0.0.1`).

### Verification
- `cd ui && npm run typecheck && npm test` (4 test files, 53 tests passed)
- `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v` (649 tests passed)
- `agy plugin validate plugin --strict` (`Validation passed`)
- Verified via `pa wo verify WO-08.4`
