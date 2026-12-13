---
schema_version: 1
charter:
  pr_id: PR-07
  programme_id: prog-vault-v2-system-auth
  slug: pr-07-fido2-and-windows-hello
  title: FIDO2 Hardware Key (hmac-secret for Titan/YubiKey) & Windows Hello Unlock
    Providers
  branch: feat/pr-07-fido2-and-windows-hello
  base_branch: feat/pr-06-macos-touchid-keychain
  depends_on:
  - PR-06
  allowed_modules:
  - key_manager/**
  - tests/**
  - pyproject.toml
  - uv.lock
  required_skills:
  - mcp-app-development
  verification_floor:
  - /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest
    -v
  charter_locked: true
  charter_hash: c35d096200eac1a14810c340f73742791cf1dff2063fd76fcf5f645803084c0e
status: GRADUATED
approved_at: '2026-12-07T13:22:27.083912Z'
github_pr: 7
work_orders:
- id: WO-07.1
  slug: wo1-fido2-hmac-titan-provider
  title: FIDO2 CTAP2 hmac-secret Provider for Google Titan & YubiKey (HID + Windows
    WebAuthn)
  complexity: architect
  status: COMPLETED
  attempts: 3
  commit_sha: 907414a9c5e106bfcca7c7b9d6737b2783f4ed37
- id: WO-07.2
  slug: wo2-windows-hello-dpapi-and-registry
  title: Windows Hello WinRT + Win32 DPAPI Unlock Provider & ProviderRegistry Auto-Tap
    Priority
  complexity: standard
  status: COMPLETED
  attempts: 3
  commit_sha: 8f98a7abe00e2aa1bdfe5752af76a68515dbd1a2
---

# PR-07 — FIDO2 Hardware Key (hmac-secret for Titan/YubiKey) & Windows Hello Unlock Providers

## 1. PR Charter: Scope, Goals, & Non-Goals

### Goals
1. **Cross-Platform FIDO2 Hardware Security Key Provider — Google Titan & YubiKey (`key_manager/providers/fido2_provider.py`, `pyproject.toml`, `uv.lock`):**
   - Add `fido2>=1.2.0,<3.0` to `pyproject.toml` dependencies and sync `uv.lock`.
   - Implement `Fido2HmacProvider` (`slot_type = "fido2_hmac"`, `enforces_user_presence = True`) conforming to `UnlockProvider` (`PROGRAM.md` §2.B) using CTAP2 **`hmac-secret`** (`HmacSecretExtension(allow_hmac_secret=True)`):
     - **Dual Transport Selection (Mac/Linux HID + Windows `webauthn.dll`):**
       - On **Windows (`sys.platform == "win32"`)**: prefer `fido2.client.windows.WindowsClient(..., allow_hmac_secret=True)` whenever `WindowsClient.is_available()` and not running elevated as Administrator, routing cleanly through native Windows `webauthn.dll` without requiring Admin rights!
       - On **macOS & Linux** (or fallback): enumerate USB/NFC authenticators via `CtapHidDevice.list_devices()` with `Fido2Client(..., extensions=[HmacSecretExtension(allow_hmac_secret=True)])`.
     - **Multi-Key Enrollment & Deterministic Tap Derivation:**
       - `enroll(...)`: registers a non-discoverable (`resident_key="discouraged"`, `user_verification="discouraged"` so simple physical touch works without forcing a FIDO PIN unless token requires it, falling back cleanly if token mandates UV) credential under RP ID `"key-manager.local"`, generates a random 32-byte `hmac_salt`, performs initial assertion (or two-step enroll+verify tap) to obtain the deterministic 32-byte `Share_tap`, and persists `{credential_id_b64, hmac_salt_b64, rp_id, device_info}` in `provider_params`.
       - Supports enrolling **multiple** FIDO2 keys (e.g., primary Google Titan USB-C key + backup Titan key) as distinct `fido2-<shortid>` slots in `vault.meta.json`, and during `"auto"` tap unlock iterates/matches connected credentials (`allowList` of enrolled `credential_id`s!) so tapping *any* enrolled Titan/YubiKey unlocks the vault!
     - **Session Share Storage Across Platforms:** Store `Share_session` in the platform OS keystore helper (macOS Keychain on Darwin, Windows DPAPI file `~/.key-manager/vault/.dpapi-<slot_id>` on Windows, or Freedesktop Secret Service / `password_session_plus_tap` fallback on Linux).
2. **Windows Hello + DPAPI Native Provider (`key_manager/providers/windows.py`, `key_manager/providers/__init__.py`):**
   - Implement `WindowsHelloProvider` (`slot_type = "windows_hello"`, `enforces_user_presence = True`):
     - Protects key shares at rest on Windows using Win32 **DPAPI** (`CryptProtectData` / `CryptUnprotectData` via stdlib `ctypes.windll.crypt32` with `CRYPTPROTECT_UI_FORBIDDEN` + per-vault entropy—zero compiled C extension dependencies!).
     - Enforces live human user presence on every unlock via Windows Hello `Windows.Security.Credentials.UI.UserConsentVerifier` (`RequestVerificationAsync(reason)` invoked via bounded PowerShell WinRT command with strict stdin/env reason passing so no shell injection is possible).
     - Degrades cleanly (`available=False`) on non-Windows platforms or Windows machines without Windows Hello configured.
   - Register `Fido2HmacProvider` and `WindowsHelloProvider` in `ProviderRegistry` alongside `MacOSTouchIDProvider` (priority order on `"auto"` tap: `macos_touchid` on Darwin -> `fido2_hmac` when an enrolled FIDO2 key is present -> `windows_hello` on Win32).
3. **Comprehensive Cross-Platform Unit Tests (`tests/test_fido2_provider.py`, `tests/test_windows_provider.py`):**
   - Test `Fido2HmacProvider` across mocked macOS/Linux HID devices AND mocked `WindowsClient` (`allow_hmac_secret=True`), multi-Titan-key `allowList` matching, missing `hmac-secret` extension rejection, user timeout/cancel handling, and deterministic 32-byte `Share_tap` reconstruction.
   - Test `WindowsHelloProvider` DPAPI wrap/unwrap, `UserConsentVerifier` approval vs. cancellation/unavailable states, reason-string sanitization (zero PowerShell injection), and non-Windows graceful `available=False` probing.

### Non-Goals
- Modifying TypeScript/Vite MCP App frontend bundles or CLI v2 command parser (`PR-08`).

## 2. Architectural Requirements, Cross-PR Interfaces, & Required Skills/Tools

- **Zero Hardware Required for CI/`pytest`:** All unit tests MUST run deterministically on macOS, Windows, and Linux without requiring a physical Titan key plugged in or triggering interactive OS prompts.
- **Google Titan Compatibility:** Always pass `allow_hmac_secret=True` on both `HmacSecretExtension` (HID) and `WindowsClient` (Win32 `webauthn.dll`), default `resident_key_requirement="discouraged"` (preserving scarce on-key discoverable credential slots on Titan keys!), and support `allowList` with multiple enrolled FIDO2 slots.
- **Verification Floor:** `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`.
- **Required Skills:** `mcp-app-development`.
- **Subagent Dispatch Workaround:** Dispatch Engineers and the Cold-Firewall Auditor using `TypeName: "self"` with canonical spawn headers (`PA_ROLE: engineer` / `PA_ROLE: auditor`, `WO_ID`, `PR_ID`, `PROGRAMME_ID`).

## 3. Implementation Plan & Work Order Breakdown

`PR-07` is decomposed into two sequential, single-writer Work Orders stacked on `feat/pr-07-fido2-and-windows-hello` (atop `feat/pr-06-macos-touchid-keychain`):

| WO-ID | Slug | Title | Complexity | Scope Summary |
|---|---|---|---|---|
| `WO-07.1` | `wo1-fido2-hmac-titan-provider` | FIDO2 CTAP2 hmac-secret Provider for Google Titan & YubiKey (HID + Windows WebAuthn) | `architect` | Add `fido2>=1.2.0,<3.0` to `pyproject.toml` and sync `uv.lock`; implement `Fido2HmacProvider` (`slot_type = "fido2_hmac"`, `enforces_user_presence = True`) in `key_manager/providers/fido2_provider.py` with dual transport (`WindowsClient(..., allow_hmac_secret=True)` on non-Admin Win32 `webauthn.dll` + `CtapHidDevice` / `Fido2Client(..., extensions=[HmacSecretExtension(allow_hmac_secret=True)])` on macOS/Linux/fallback), headless-safe `UserInteraction` (zero `sys.stdin`/`sys.stdout` access), Google Titan slot-preserving enrollment (`residentKey="discouraged"`, `userVerification="discouraged"` with auto-retry to `"preferred"`), multi-key `allowList` matching across multiple enrolled Titan/YubiKey slots, cross-platform `Share_session` persistence (macOS Keychain, Win32 DPAPI `.dpapi-<slot_id>.bin`, Linux `secret-tool` / `password_session_plus_tap` fallback), and full hardware-free unit tests in `tests/test_fido2_provider.py`. |
| `WO-07.2` | `wo2-windows-hello-dpapi-and-registry` | Windows Hello WinRT + Win32 DPAPI Unlock Provider & ProviderRegistry Auto-Tap Priority | `standard` | Implement 64-bit-safe `ctypes` Win32 DPAPI helpers (`CryptProtectData` / `CryptUnprotectData` with `CRYPTPROTECT_UI_FORBIDDEN`, per-vault/per-slot domain-separated entropy, Win32 heap `memset` zeroing before `LocalFree`, and atomic user-ACL `.dpapi-<slot_id>.bin` / `.dpapi-<slot_id}-tap.bin` storage) and `WindowsHelloProvider` (`slot_type = "windows_hello"`, `enforces_user_presence = True`) invoking WinRT `UserConsentVerifier` via a static PowerShell script with `KM_HELLO_REASON` env-var passing (zero command/script injection) in `key_manager/providers/windows.py`; register `Fido2HmacProvider` and `WindowsHelloProvider` alongside `MacOSTouchIDProvider` in `key_manager/providers/__init__.py` with deterministic default `"auto"` tap priority (`macos_touchid` -> `fido2_hmac` -> `windows_hello`) and multi-key FIDO2 dispatch; and add full cross-platform unit tests in `tests/test_windows_provider.py`. |

### Execution Order & Single-Writer Dependency Rationale
1. **`WO-07.1` (`wo1-fido2-hmac-titan-provider`, `complexity: architect`)** lands `fido2>=1.2.0,<3.0` (`pyproject.toml`, `uv.lock`) and `key_manager/providers/fido2_provider.py` + `tests/test_fido2_provider.py` first with zero file overlap against `WO-07.2`. Its Windows `Share_session` path lazy-imports `dpapi_store_share` / `dpapi_load_share` / `dpapi_delete_share` from `key_manager.providers.windows` when available (with an identical self-contained `ctypes` fallback using `km:v2:dpapi:session:<vault_id>:<slot_id>` and `.dpapi-<slot_id>.bin`), allowing `WO-07.1` to verify cleanly in isolation.
2. **`WO-07.2` (`wo2-windows-hello-dpapi-and-registry`, `complexity: standard`)** lands `key_manager/providers/windows.py`, wires `Fido2HmacProvider` and `WindowsHelloProvider` into `ProviderRegistry` in `key_manager/providers/__init__.py` (`DEFAULT_TAP_PRIORITY = ("macos_touchid", "fido2_hmac", "windows_hello")`), and verifies end-to-end provider registration, DPAPI interoperability, injection-proof WinRT consent gating, and auto-tap priority in `tests/test_windows_provider.py` prior to Step 6A Cold-Firewall Audit.

## 4. Outcome & Session Log

| Date | Role | Action | Notes |
|---|---|---|---|
| 2026-12-07 | `pa` | Authored `PR-07` Part II Plan & Work Orders (`WO-07.1`, `WO-07.2`) | Decomposed `PR-07` into 2 sequential single-writer Work Orders (`wo1-fido2-hmac-titan-provider`, `wo2-windows-hello-dpapi-and-registry`); left `status: PLANNED` awaiting human plan sign-off. |
| 2026-12-10 | `pa` | Step 6A Cold-Firewall Audit (Round 1) & Step 6B Graduation | Cold-Firewall Auditor returned `APPROVED` across all 5 axes (`637 passed, 0 failed, 0 skipped`) at `7abec01`; published `AUDIT-round-1.md` to GitHub PR #7 and graduated `PR-07` (`builtin` memory updated). |

<!-- pa:graduation-summary start -->
### Graduation Summary (`PR-07` / `pr-07-fido2-and-windows-hello` — `GRADUATED`)

- **Completed Date:** 2026-12-07
- **Graduation Mode:** `builtin`
- **Latest Audit:** Round 1 — `APPROVED` (`7abec01bbf11`)

| WO-ID | Status | Attempts | Commit SHA |
|---|---|---|---|
| WO-07.1 | COMPLETED | 3 | `907414a9c5e1` |
| WO-07.2 | COMPLETED | 3 | `8f98a7abe00e` |
<!-- pa:graduation-summary end -->
