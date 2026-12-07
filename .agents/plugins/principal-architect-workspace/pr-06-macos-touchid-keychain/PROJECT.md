---
schema_version: 1
charter:
  pr_id: PR-06
  programme_id: prog-vault-v2-system-auth
  slug: pr-06-macos-touchid-keychain
  title: macOS Touch ID + Keychain Split-Key Unlock & Sleep Lifecycle Provider
  branch: feat/pr-06-macos-touchid-keychain
  base_branch: feat/pr-05-vault-v2-core-and-hardening
  depends_on:
  - PR-05
  allowed_modules:
  - key_manager/**
  - native/macos/**
  - scripts/**
  - tests/**
  - pyproject.toml
  - .gitignore
  required_skills:
  - mcp-app-development
  verification_floor:
  - /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest
    -v
  charter_locked: true
  charter_hash: 505648f15bfcf2f36a4300078c2656aa97c6c740d350bcf47982687d848e3ea5
status: GRADUATED
approved_at: '2026-12-07T13:22:26.921696Z'
github_pr: 6
work_orders:
- id: WO-06.1
  slug: wo1-swift-touchid-keychain-helper
  title: Native Swift Touch ID & Keychain Helper, On-Demand SHA-256 Builder & Darwin
    Probe Smoke Tests
  complexity: architect
  status: COMPLETED
  attempts: 3
  commit_sha: 3bbfc68b3e58658f5e340db1186be594ceb37cdc
- id: WO-06.2
  slug: wo2-macos-touchid-provider
  title: MacOSTouchIDProvider Split-Key UnlockProvider, Headless Detection & ProviderRegistry
    Wiring
  complexity: standard
  status: COMPLETED
  attempts: 5
  commit_sha: 9b3d5ec32363491efdbfdc696e8c06ce6ed8e2c0
- id: WO-06.3
  slug: wo3-system-sleep-lifecycle-monitor
  title: System-Sleep vs. Screen-Lock Lifecycle Monitor & Server Wake Auto-Lock Integration
  complexity: standard
  status: COMPLETED
  attempts: 2
  commit_sha: 5b5d2853f0773ca57f5977b2a29654aaa7ab558f
---

# PR-06 — macOS Touch ID + Keychain Split-Key Unlock & Sleep Lifecycle Provider

## 1. PR Charter: Scope, Goals, & Non-Goals

### Goals
1. **Native macOS Touch ID & Keychain Helper (`native/macos/km-darwin-auth.swift`, `scripts/build_macos_helper.py`):**
   - Implement a self-contained, zero-dependency Swift CLI helper (`native/macos/km-darwin-auth.swift`) using macOS `LocalAuthentication` (`LAContext`) and `Security` (`SecItemAdd`, `SecItemCopyMatching`, `SecItemDelete`).
   - Support structured JSON stdin/stdout subcommands (never passing raw 32-byte key shares on command-line `argv` where `ps` could observe them!):
     - `probe`: reports Touch ID / Apple Watch / device-owner authentication availability (`canEvaluatePolicy`, `biometryType`), Data Protection Keychain availability, and helper version.
     - `enroll` / `store-share`: stores `Share_session` and/or `Share_tap` inside macOS Keychain (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`; uses Data Protection Keychain + `SecAccessControl(.userPresence)` when code-signed with entitlements, and seamlessly supports ad-hoc local compilation via `LAContext.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)` + Keychain item scoped to `com.antigravity.key-manager.<vault_id>` so no paid Apple Developer account is required).
     - `request-tap`: triggers the native macOS Touch ID / Apple Watch / System Password sheet displaying the exact human-readable `reason` (e.g., `"Unlock 'pi' for 4h in Key Manager"`), returning base64 `Share_tap` over stdout pipe only after live user presence succeeds.
     - `load-session` / `delete`: retrieves `Share_session` or purges Keychain items on slot revocation.
   - Provide on-demand compilation & integrity verification in Python (`~/.key-manager/bin/km-darwin-auth`, `0o700`, verifying SHA-256 of embedded `km-darwin-auth.swift` source so stale or tampered helper binaries are rebuilt automatically via `/usr/bin/swiftc -O`) plus an explicit `scripts/build_macos_helper.py` build utility.
2. **`MacOSTouchIDProvider` Integration (`key_manager/providers/macos.py`, `key_manager/providers/__init__.py`):**
   - Implement `MacOSTouchIDProvider` (`slot_type = "macos_touchid"`, `enforces_user_presence = True`) conforming to `UnlockProvider` (`PROGRAM.md` §2.B).
   - Degrade gracefully (`available=False` with clear `detail`) on non-Darwin platforms, headless SSH sessions without WindowServer/GUI session (`SSH_CONNECTION` / `CGSession` / `LAContext` interaction-not-allowed), or machines lacking `swiftc` and a prebuilt helper—never crashing server startup.
   - Register `MacOSTouchIDProvider` as the default primary presence provider on macOS in `ProviderRegistry`.
3. **System-Sleep vs. Screen-Lock Lifecycle Monitor (`key_manager/sleep_monitor.py`, `key_manager/server.py`):**
   - Implement a background `SleepMonitor` that distinguishes **full system suspend/sleep** (e.g., laptop lid closed, detected via monotonic-vs-wall-clock jump threshold + optional macOS `ioreg`/`pmset` or power-state check) from **display sleep / screen lock** (which MUST NOT interrupt active multi-hour agent tasks like `4h` Raspberry Pi runs!).
   - On system sleep wake: unload only `CredentialStore` entries whose pinned policy has `lock_on_sleep=True` (unloading any corresponding SSH keys from `PrivateSshAgent`), clear cached in-memory `VaultSessionStore` `Share_session` if `auto_lock_on_system_sleep=True`, and record an audit event.
4. **Comprehensive Unit & macOS Probe Tests (`tests/test_macos_provider.py`, `tests/test_sleep_monitor.py`):**
   - Mocked subprocess JSON-pipe tests covering `probe`, `enroll`, `request_tap_share` (success, user cancel `LAErrorUserCancel`, biometry lockout, timeout, headless SSH fallback), source-hash binary rebuild verification, non-macOS graceful unavailability, and `SleepMonitor` monotonic/wall-clock drift behavior (verifying `lock_on_sleep=False` Pi services stay unlocked across sleep while `lock_on_sleep=True` services auto-lock!).
   - On macOS with `/usr/bin/swiftc`, compile `km-darwin-auth.swift` in a test temp dir and run non-interactive `probe` smoke test (never triggering interactive Touch ID popups during automated `pytest`!).

### Non-Goals
- `python-fido2` Google Titan / YubiKey `hmac-secret` and Windows Hello providers (`PR-07`).
- Frontend Vite UI rebuilds and CLI v2 subcommands (`PR-08`).

## 2. Architectural Requirements, Cross-PR Interfaces, & Required Skills/Tools

- **No Interactive Prompts in Automated Tests:** `pytest` MUST NEVER pop a live macOS Touch ID or Keychain dialog; live `swiftc` compilation + `probe` is non-interactive, and all `enroll`/`request-tap`/Keychain mutations in tests must mock the helper execution or run against isolated mock harnesses.
- **Zero Argv Secrets:** Key shares (`Share_session`, `Share_tap`) MUST flow strictly over `stdin`/`stdout` pipes to `km-darwin-auth` with `0o700` binary permissions, never via CLI flags or environment variables.
- **Verification Floor:** `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`.
- **Required Skills:** `mcp-app-development`.
- **Subagent Dispatch Workaround:** Dispatch Engineers and the Cold-Firewall Auditor using `TypeName: "self"` with canonical spawn headers (`PA_ROLE: engineer` / `PA_ROLE: auditor`, `WO_ID`, `PR_ID`, `PROGRAMME_ID`).

## 3. Implementation Plan & Work Order Breakdown

`PR-06` is decomposed into three sequential, single-writer Work Orders stacked on `feat/pr-06-macos-touchid-keychain` (based on `feat/pr-05-vault-v2-core-and-hardening`), with strictly disjoint `allowed_files` boundaries:

| WO-ID | Slug | Title | Complexity | Allowed Files & Scope Summary |
|---|---|---|---|---|
| `WO-06.1` | `wo1-swift-touchid-keychain-helper` | Native Swift Touch ID & Keychain Helper, On-Demand SHA-256 Builder & Darwin Probe Smoke Tests | `architect` | `native/macos/km-darwin-auth.swift`, `key_manager/macos_helper.py`, `scripts/build_macos_helper.py`, `pyproject.toml`, `.gitignore`, `tests/test_macos_helper_build.py`. Self-contained Swift 6-compatible CLI helper (`LocalAuthentication` + `Security`) using strict stdin/stdout JSON pipes (zero `argv`/env secrets) for `probe`, `enroll`, `store-share`, `request-tap` (enforcing live per-unlock user presence with human `reason` and supporting Data Protection Keychain `.userPresence` when signed plus `LAContext` + Keychain out-of-the-box for ad-hoc `/usr/bin/swiftc -O` builds), `load-session`, and `delete`; dual source+binary SHA-256 integrity verifier and fresh-inode `0o700` compiler in `~/.key-manager/bin/`; non-interactive Darwin `swiftc` compile + `probe` smoke test. |
| `WO-06.2` | `wo2-macos-touchid-provider` | MacOSTouchIDProvider Split-Key UnlockProvider, Headless Detection & ProviderRegistry Wiring | `standard` | `key_manager/providers/macos.py`, `key_manager/providers/__init__.py`, `tests/test_macos_provider.py`. Implement `MacOSTouchIDProvider` (`slot_type = "macos_touchid"`, `enforces_user_presence = True`) conforming to `UnlockProvider` (`PROGRAM.md` §2.B); detect non-Darwin and headless remote SSH / missing GUI sessions cleanly (`available=False` with Master Password fallback detail); map `LAError` / Keychain codes (`UserCancelledError`, biometry lockout, interactive-not-allowed, timeout) without leaking shares; zero-fill temporary mutable buffers; register `MacOSTouchIDProvider` as primary default presence provider on Darwin in `ProviderRegistry`; mocked IPC + Vault v2 split-key round-trip tests. |
| `WO-06.3` | `wo3-system-sleep-lifecycle-monitor` | System-Sleep vs. Screen-Lock Lifecycle Monitor & Server Wake Auto-Lock Integration | `standard` | `key_manager/sleep_monitor.py`, `key_manager/server.py`, `tests/test_sleep_monitor.py`. Implement `SleepMonitor` distinguishing full **system suspend/sleep** (`CLOCK_UPTIME_RAW`/monotonic vs. wall-clock drift threshold + Darwin `kern.waketime` kernel wake token) from **display sleep / screen lock** (preserving multi-hour `4h` Raspberry Pi background runs); on system-sleep wake, unload only `CredentialStore` entries with `lock_on_sleep == True` (and remove their SSH keys from `PrivateSshAgent`), seal RAM `VaultSessionStore` when `auto_lock_on_system_sleep == True`, record sanitized `system_sleep_lock` events in `AuditLog`, and wire `start()`/`stop()` into `server._startup()` / `_shutdown()`. |

### Execution Order & Architectural Dependencies

1. **`WO-06.1` (`wo1-swift-touchid-keychain-helper`)** builds and verifies the foundational native Swift helper (`native/macos/km-darwin-auth.swift`), on-demand SHA-256 compiler/verifier, and pipe-only JSON IPC transport (`key_manager/macos_helper.py` + `scripts/build_macos_helper.py`).
2. **`WO-06.2` (`wo2-macos-touchid-provider`)** layers `MacOSTouchIDProvider` on top of `key_manager.macos_helper` and `PR-05`'s `UnlockProvider` / `ProviderRegistry` contract without touching `server.py` or Swift sources.
3. **`WO-06.3` (`wo3-system-sleep-lifecycle-monitor`)** implements `SleepMonitor` and integrates selective wake auto-locking (`lock_on_sleep` + `auto_lock_on_system_sleep`) into `key_manager/server.py` (`_startup()` / `_shutdown()`) ahead of Step 6A Cold-Firewall Audit.

## 4. Outcome & Session Log

| Date | Role | Action | Notes |
|---|---|---|---|
| 2026-12-07 | `pa` | Authored `PR-06` Implementation Plan & Work Orders (`WO-06.1`..`WO-06.3`) | Decomposed locked `PR-06` Charter into 3 sequential single-writer Work Orders (`status: PLANNED` / `PENDING`), preserving `charter_hash` (`505648f15bfcf2f36a4300078c2656aa97c6c740d350bcf47982687d848e3ea5`) and pausing for human plan approval. |

<!-- pa:graduation-summary start -->
### Graduation Summary (`PR-06` / `pr-06-macos-touchid-keychain` — `GRADUATED`)

- **Completed Date:** 2026-12-07
- **Graduation Mode:** `builtin`
- **Latest Audit:** Round 1 — `APPROVED` (`2d108c046c3b`)

| WO-ID | Status | Attempts | Commit SHA |
|---|---|---|---|
| WO-06.1 | COMPLETED | 3 | `3bbfc68b3e58` |
| WO-06.2 | COMPLETED | 5 | `9b3d5ec32363` |
| WO-06.3 | COMPLETED | 2 | `5b5d2853f077` |
<!-- pa:graduation-summary end -->
