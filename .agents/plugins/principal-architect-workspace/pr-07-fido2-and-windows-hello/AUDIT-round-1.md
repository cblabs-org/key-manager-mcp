---
schema_version: 1
pr_id: PR-07
github_pr: 7
audit_round: 1
head_sha: 7abec01bbf11021795c3e6919937d77529af2ade
auditor_harness: antigravity
verdict: APPROVED
findings: []
---

<!-- pa:audit pr_id=PR-07 round=1 head_sha=7abec01bbf11021795c3e6919937d77529af2ade verdict=APPROVED blocking=0 major=0 minor=0 -->

**Audit Verdict:** APPROVED (0 blocking, 0 non-blocking)

# Cold-Firewall Audit Report — PR-07 (Round 1)

- **PR:** `PR-07` (`pr-07-fido2-and-windows-hello`, GitHub PR #7)
- **Branch:** `feat/pr-07-fido2-and-windows-hello` (base: `feat/pr-06-macos-touchid-keychain`)
- **HEAD:** `7abec01bbf11021795c3e6919937d77529af2ade`
- **Verdict:** `APPROVED`


## Verification Floor Summary

Executed `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`:
- **Passed:** `637`
- **Failed:** `0`
- **Skipped:** `0`
- **Duration:** `31.64s` (zero physical hardware keys or interactive OS prompts required)


## Axis Evaluation

### 1. `spec_alignment` — `PASS`
- `pyproject.toml` adds `fido2>=1.2.0,<3.0` and `uv.lock` pins `fido2==2.2.1`.
- `key_manager/providers/fido2_provider.py` implements `Fido2HmacProvider` (`slot_type = "fido2_hmac"`, `enforces_user_presence = True`) conforming to `UnlockProvider` (`PROGRAM.md` §2.B) with dual transport selection: `WindowsClient(..., allow_hmac_secret=True)` on non-Admin `win32` when `WindowsClient.is_available()`, and `CtapHidDevice.list_devices()` + `Fido2Client(..., extensions=[HmacSecretExtension(allow_hmac_secret=True)])` on macOS/Linux/elevated fallback.
- Enrollment uses RP ID `"key-manager.local"`, `residentKey="discouraged"`, `requireResidentKey=False`, `userVerification="discouraged"` (auto-retrying `"preferred"` when required by token), random 32-byte `hmac_salt`, and deterministic 32-byte `Share_tap` derivation. Multi-key `allowList` matching is supported via `request_tap_for_enrolled_slots(...)`, and `Share_session` persists across macOS Keychain helper, Win32 DPAPI (`.dpapi-<slot_id>.bin`), and Linux `secret-tool` (with `password_session_plus_tap` fallback guidance).
- `key_manager/providers/windows.py` implements 64-bit-safe `ctypes` Win32 DPAPI helpers (`CryptProtectData` / `CryptUnprotectData` with `CRYPTPROTECT_UI_FORBIDDEN`, domain-separated entropy `km:v2:dpapi:{purpose}:{vault_id}:{slot_id}`, and atomic `0o600` file storage) plus `WindowsHelloProvider` (`slot_type = "windows_hello"`, `enforces_user_presence = True`) invoking WinRT `UserConsentVerifier` via static PowerShell scripts and degrading cleanly to `available=False` on non-Windows hosts.
- `key_manager/providers/__init__.py` registers `MacOSTouchIDProvider`, `Fido2HmacProvider`, and `WindowsHelloProvider` with `probe=False` at discovery time and implements `DEFAULT_TAP_PRIORITY = ("macos_touchid", "fido2_hmac", "windows_hello")`, `select_default_tap_slot`, and `request_auto_tap_share`.

### 2. `invariants` — `PASS`
- **One-way secret flow:** Plaintext key shares, salts, and DPAPI buffers never appear in `ProviderStatus`, exceptions, or logs; `_clean_text` bounds error strings.
- **Ephemeral zeroed buffers:** `Fido2HmacProvider.enroll`, `_decode_share_b64`, `WindowsHelloProvider.enroll`, and `windows.py` DPAPI helpers (`pt_buf`, `ent_buf`, and Win32 heap `out_blob.pbData` before `LocalFree`) explicitly zero-fill sensitive buffers in `finally:` blocks; `dpapi_delete_share` zero-overwrites files before unlinking.
- **Presence enforcement:** Both providers enforce live user presence (`enforces_user_presence = True`); `WindowsHelloProvider.request_tap_share` requires `UserConsentVerifier` `"Verified"` before touching `.dpapi-<slot_id>-tap.bin`.
- **Headless stdio & injection safety:** `_HeadlessFidoInteraction` never reads `sys.stdin` or writes `sys.stdout`. `_PS_CHECK_AVAILABILITY` and `_PS_REQUEST_VERIFICATION` are 100% static strings; `reason` is sanitized by `_sanitize_reason` and passed exclusively via `KM_HELLO_REASON` with `shell=False` and `stdin=subprocess.DEVNULL`.

### 3. `edge_cases` — `PASS`
- Missing/denied `hmacCreateSecret` or missing `hmacGetSecret.output1` rejected cleanly on both HID and Windows WebAuthn.
- CTAP/Client/Win32 cancellation and timeout errors translate to `UserCancelledError`; `NO_CREDENTIALS` skips non-matching HID devices.
- Multi-key FIDO2 handles both silent `ctap2` `up=False` precheck (single touch) and non-precheck `allowList` fallback with secondary assertion when a backup key has a distinct `hmac_salt`.
- Invalid `slot_id` values (path traversal, leading dot/dash, >64 chars) are rejected by `SLOT_ID_RE` across all DPAPI and provider entrypoints.
- Atomic DPAPI writes clean up temp files on `os.replace` failure; `revoke` and `dpapi_delete_share` are idempotent; `fido2` 1.x fallback without `DefaultClientDataCollector` is covered.

### 4. `test_quality` — `PASS`
- `tests/test_fido2_provider.py` (1,114 lines) and `tests/test_windows_provider.py` (775 lines) provide comprehensive, deterministic, hardware-free coverage across macOS, Linux, and Windows transports, DPAPI ctypes argtypes/restype and heap zeroing, PowerShell injection resistance, multi-key Titan `allowList`, Vault v2 split-slot integration, and `ProviderRegistry` auto-tap priority.
- `tests/test_providers_base.py` cleanly updates discovery expectations for Linux while retaining missing-module fault-isolation assertions.

### 5. `scope_hygiene` — `PASS`
- Diff against `feat/pr-06-macos-touchid-keychain` touches only `key_manager/providers/__init__.py`, `key_manager/providers/fido2_provider.py`, `key_manager/providers/windows.py`, `pyproject.toml`, `uv.lock`, `tests/test_fido2_provider.py`, `tests/test_providers_base.py`, `tests/test_windows_provider.py`, and PA workspace metadata files — strictly within `PR-07`'s `allowed_modules` (`key_manager/**`, `tests/**`, `pyproject.toml`, `uv.lock`).
- No `ui/**`, `key_manager/cli.py`, or `key_manager/server.py` modifications; working tree is clean at `7abec01bbf11021795c3e6919937d77529af2ade`.


## Non-Blocking Findings
1. **`PR-08` server wiring:** `key_manager/server.py` (`_build_vault_security_summary`, `_unlock_vmk_via_tap`) still calls `meta.default_tap_slot()` and `provider.request_tap_share()` directly instead of `provider_registry.select_default_tap_slot(meta)` and `provider_registry.request_auto_tap_share(...)`. Wire this in `PR-08` (which owns `key_manager/server.py`) so live-availability priority and multi-key FIDO2 `allowList` matching are active end-to-end in MCP App tool calls.
2. **Metadata key naming:** `Fido2HmacProvider.enroll()` stores `"device_label"` (plus `"user_verification"`) in `provider_params` rather than `"device_info"` as informally mentioned in `PROJECT.md` §1. Keep `"device_label"` consistent in `PR-08` UI/CLI displays.
3. **Fallback DPAPI duplication:** `Fido2HmacProvider` keeps a standalone `ctypes` DPAPI fallback (`_dpapi_crypt_protect` / `_dpapi_crypt_unprotect`) that is superseded whenever `key_manager.providers.windows` is importable; harmless defensive code that can be simplified later if desired.
