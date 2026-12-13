---
schema_version: 1
wo_id: WO-07.2
pr_id: PR-07
title: Windows Hello WinRT + Win32 DPAPI Unlock Provider & ProviderRegistry Auto-Tap
  Priority
complexity: standard
status: COMPLETED
allowed_files:
- key_manager/providers/windows.py
- key_manager/providers/__init__.py
- tests/test_windows_provider.py
- tests/test_providers_base.py
forbidden_files:
- key_manager/providers/fido2_provider.py
- key_manager/providers/base.py
- key_manager/providers/macos.py
- pyproject.toml
- uv.lock
- key_manager/server.py
- key_manager/cli.py
- ui/**
- key_manager/ui_dist/**
required_skills: []
verification_command: /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
  -m pytest -v
max_attempts: 5
max_structural_failures: 2
spec_hash: b0811b5e6c3b21956f3b950b0361e1e95a126f5fc651cc060c22bfa38b32b2b4
completion:
  status: COMPLETED
  attempt_num: 3
  receipt_id: rcpt_303b413535aa
  commit_sha: 907414a9c5e106bfcca7c7b9d6737b2783f4ed37
  files_modified:
  - key_manager/providers/__init__.py
  - key_manager/providers/windows.py
  - tests/test_providers_base.py
  - tests/test_windows_provider.py
  verification_summary: '/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
    -m pytest -v: ============================= 637 passed in 29.90s ============================='
  out_of_scope_findings: []
  escalation_request: null
  decisions_made: []
  dead_ends: []
---

# WO-07.2 — Windows Hello WinRT + Win32 DPAPI Unlock Provider & ProviderRegistry Auto-Tap Priority

## 1. Role & Objective

Implement `WindowsHelloProvider` (`slot_type = "windows_hello"`, `enforces_user_presence = True`) and reusable stdlib `ctypes` Win32 DPAPI helpers (`CryptProtectData` / `CryptUnprotectData` with `CRYPTPROTECT_UI_FORBIDDEN` and per-vault entropy) in `key_manager/providers/windows.py`, register both `Fido2HmacProvider` and `WindowsHelloProvider` alongside `MacOSTouchIDProvider` in `key_manager/providers/__init__.py` with deterministic default `"auto"` tap priority (`macos_touchid` -> `fido2_hmac` -> `windows_hello`) and multi-key FIDO2 slot resolution, and add comprehensive cross-platform unit tests in `tests/test_windows_provider.py`.

## 2. Strict Boundary Box & Constraints

- **Allowed files:** `key_manager/providers/windows.py`, `key_manager/providers/__init__.py`, `tests/test_windows_provider.py`, `tests/test_providers_base.py`.
- **Forbidden files:** `key_manager/providers/fido2_provider.py`, `key_manager/providers/base.py`, `key_manager/providers/macos.py`, `pyproject.toml`, `uv.lock`, `key_manager/server.py`, `key_manager/cli.py`, `ui/**`, `key_manager/ui_dist/**`, and any file outside `allowed_files`.
- **Orientation First:** Read `key_manager/providers/base.py`, `key_manager/providers/__init__.py`, `key_manager/providers/macos.py`, `key_manager/providers/fido2_provider.py` (from `WO-07.1`), `key_manager/platform_sec.py`, and `key_manager/vault.py` before editing so all `ProviderRegistry` methods, DPAPI session-share helpers, and exception contracts integrate cleanly without breaking any `PR-05`, `PR-06`, or `WO-07.1` tests.
- **Zero Command / PowerShell Injection:** Never interpolate `reason`, `slot_id`, or `vault_id` into a PowerShell script string or invoke `shell=True`. Pass `reason` strictly through an isolated environment variable (`KM_HELLO_REASON`) read by a constant PowerShell script (`$env:KM_HELLO_REASON`).
- **Zero Compiled C Extensions & Cross-Platform Import Safety:** `key_manager/providers/windows.py` MUST import cleanly on macOS, Linux, and Windows using only Python stdlib (`ctypes`, `subprocess`, `os`, `tempfile`, `pathlib`) without requiring `pywin32`, and unit tests MUST run deterministically on macOS/Linux/Windows with zero live OS popups.
- **One-Way Secret Flow & Memory Hygiene:** Zero-fill Win32 heap output buffers (`ctypes.memset(out_blob.pbData, 0, out_blob.cbData)`) before `LocalFree` in `dpapi_unprotect`, wipe mutable Python `bytearray` share buffers in `finally:` blocks, and never leak share bytes in error strings or logs.

## 3. Line-Item Instructions

1. **64-Bit-Safe Win32 DPAPI Wrapper (`key_manager/providers/windows.py`):**
   - Define `CRYPTPROTECT_UI_FORBIDDEN = 0x01`, `SHARE_LEN = 32`, and `SLOT_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")`.
   - Define `DATA_BLOB(ctypes.Structure)` with `_fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]` (using `ctypes.c_uint32` so the structure imports identically on POSIX and Windows).
   - Implement `dpapi_protect(plaintext: bytes | bytearray, entropy: bytes, *, crypt32: Any | None = None, kernel32: Any | None = None) -> bytes` and `dpapi_unprotect(ciphertext: bytes, entropy: bytes, *, crypt32: Any | None = None, kernel32: Any | None = None) -> bytes`:
     - When `crypt32 is None` or `kernel32 is None`, resolve `ctypes.windll.crypt32` and `ctypes.windll.kernel32` only when `hasattr(ctypes, "windll")` (raising `ProviderError("Win32 DPAPI is only available on Windows")` on non-Windows when mocks are not injected).
     - Explicitly configure 64-bit-safe `argtypes` and `restype` on `CryptProtectData`, `CryptUnprotectData`, and `LocalFree` (avoiding 64-bit `HLOCAL` pointer truncation on `win-amd64`/`win-arm64`):
       - `CryptProtectData.argtypes = [ctypes.POINTER(DATA_BLOB), ctypes.c_wchar_p, ctypes.POINTER(DATA_BLOB), ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(DATA_BLOB)]`, `restype = ctypes.c_int`.
       - `CryptUnprotectData.argtypes = [ctypes.POINTER(DATA_BLOB), ctypes.POINTER(ctypes.c_wchar_p), ctypes.POINTER(DATA_BLOB), ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(DATA_BLOB)]`, `restype = ctypes.c_int`.
       - `LocalFree.argtypes = [ctypes.c_void_p]`, `restype = ctypes.c_void_p`.
     - Pass `CRYPTPROTECT_UI_FORBIDDEN` (`0x01`) and `entropy_blob` (non-empty per-vault/per-slot entropy) on both protect and unprotect calls.
     - In `finally:` blocks: during `dpapi_unprotect`, if `out_blob.pbData` is non-null and `out_blob.cbData > 0`, call `ctypes.memset(out_blob.pbData, 0, out_blob.cbData)` to wipe decrypted share bytes from the Win32 heap before freeing `kernel32.LocalFree(ctypes.cast(out_blob.pbData, ctypes.c_void_p))`; during `dpapi_protect`, always call `LocalFree` on `out_blob.pbData`. Also zero-fill temporary Python `c_ubyte` input arrays holding plaintext shares in `finally:`.
     - Raise `ProviderError` (never leaking plaintext/ciphertext) if `CryptProtectData` or `CryptUnprotectData` returns `0`.
   - Export reusable file-backed DPAPI share helpers (shared with `Fido2HmacProvider` on Windows!):
     - `dpapi_store_share(vault_dir: Path, vault_id: str, slot_id: str, share: bytes, *, purpose: str = "session", crypt32: Any | None = None, kernel32: Any | None = None) -> Path`:
       - Validates `slot_id` via `SLOT_ID_RE` and `len(share) == SHARE_LEN`.
       - Uses deterministic domain-separated entropy `f"km:v2:dpapi:{purpose}:{vault_id}:{slot_id}".encode("utf-8")` (for `purpose == "session"`, file is `vault_dir / f".dpapi-{slot_id}.bin"`, matching `WO-07.1` byte-for-byte; for `purpose == "tap"`, file is `vault_dir / f".dpapi-{slot_id}-tap.bin"`).
       - Writes DPAPI ciphertext atomically via `tempfile.NamedTemporaryFile(dir=vault_dir, prefix=".tmp-dpapi-", suffix=".bin", delete=False)`, applies user-only permissions/ACLs via `platform_sec.secure_chmod_file` (and `platform_sec.secure_mkdir(vault_dir)`), flushes, and `os.replace(tmp_path, target_path)` (cleaning up `tmp_path` on error).
     - `dpapi_load_share(vault_dir: Path, vault_id: str, slot_id: str, *, purpose: str = "session", crypt32: Any | None = None, kernel32: Any | None = None) -> bytes`:
       - Validates `slot_id`, reads `target_path` (raising `ProviderError` if missing or unreadable), unprotects with `f"km:v2:dpapi:{purpose}:{vault_id}:{slot_id}".encode("utf-8")`, validates `len(raw) == SHARE_LEN`, and returns `raw`.
     - `dpapi_delete_share(vault_dir: Path, slot_id: str, *, purpose: str = "session") -> None`:
       - Validates `slot_id`, best-effort overwrites existing file bytes with zeros, and unlinks (`missing_ok=True`).

2. **`WindowsHelloProvider` with Zero-Injection WinRT `UserConsentVerifier` (`key_manager/providers/windows.py`):**
   - Define constant `SLOT_TYPE = "windows_hello"`.
   - Define **100% static constant PowerShell WinRT scripts** (`_PS_CHECK_AVAILABILITY` and `_PS_REQUEST_VERIFICATION`) with zero format placeholders:
     - Load WinRT bridge (`Add-Type -AssemblyName System.Runtime.WindowsRuntime` + `[Windows.Security.Credentials.UI.UserConsentVerifier, Windows.Security.Credentials.UI, ContentType=WindowsRuntime] | Out-Null`), reflect `System.WindowsRuntimeSystemExtensions.AsTask` for `IAsyncOperation<T>`, await completion, and write ONLY the enum result name (`Available`, `Verified`, `Canceled`, `DeviceNotPresent`, `NotConfiguredForUser`, `DisabledByPolicy`, `DeviceBusy`, `RetriesExhausted`) to stdout.
     - In `_PS_REQUEST_VERIFICATION`, read the prompt string strictly from `$reason = [string]$env:KM_HELLO_REASON` (defaulting to `"Unlock Key Manager credential"` if empty) and pass `$reason` directly to `[Windows.Security.Credentials.UI.UserConsentVerifier]::RequestVerificationAsync($reason)`.
   - Sanitize `reason` in `_sanitize_reason(reason: str) -> str`: strip ASCII control characters (`0x00..0x1F`, `0x7F`, replacing newlines/tabs with single spaces), strip outer whitespace, default empty strings to `"Authenticate Key Manager operation"`, and cap length to `200` characters.
   - Invoke PowerShell via injectable `runner` (defaulting to `subprocess.run`) with `["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script]`, `shell=False`, `stdin=subprocess.DEVNULL`, `capture_output=True`, `text=True`, bounded timeout (`probe_timeout: float = 10.0`, `verify_timeout: float = 60.0`), and isolated environment passing `KM_HELLO_REASON`.
   - Implement `UnlockProvider` methods on `WindowsHelloProvider` (with injectable `vault_dir`, `platform_name`, `runner`, `which_fn`, `crypt32`, `kernel32` for deterministic cross-platform tests):
     - `probe() -> ProviderStatus`:
       - Always sets `slot_type = "windows_hello"`, `label = "Windows Hello"`, `enforces_user_presence = True`.
       - If `effective_platform != "win32"`, returns `available=False`, `detail="Windows Hello is only supported on Windows"`.
       - If `powershell.exe` cannot be located via `which_fn("powershell.exe")`, returns `available=False`, `detail="powershell.exe not found for Windows Hello WinRT bridge"`.
       - Runs `_PS_CHECK_AVAILABILITY`: returns `available=True`, `detail="Windows Hello ready"` when stdout token is `"Available"` (or `"0"`); returns `available=False`, `detail=f"Windows Hello unavailable: {token}"` for `DeviceNotPresent`, `NotConfiguredForUser`, `DisabledByPolicy`, non-zero exit, or timeout.
     - `enroll(vault_id: str, slot_id: str, label: str, reason: str) -> tuple[bytes, dict[str, Any]]`:
       - Validates `slot_id` (`SLOT_ID_RE`) and non-empty `vault_id`.
       - Calls `_verify_user_consent(reason or f"Enroll Windows Hello ({label or slot_id})")` **first** so enrollment requires live Windows Hello user presence.
       - Generates `share_tap = bytearray(os.urandom(SHARE_LEN))`, persists it via `dpapi_store_share(..., purpose="tap")`, builds `provider_params = {"mode": "dpapi_plus_hello", "dpapi_session_file": f".dpapi-{slot_id}.bin", "dpapi_tap_file": f".dpapi-{slot_id}-tap.bin"}`, and returns `(bytes(share_tap), provider_params)` while zero-filling `share_tap` in `finally:`.
     - `request_tap_share(vault_id: str, slot_id: str, provider_params: dict[str, Any], reason: str) -> bytes`:
       - Validates `slot_id`.
       - Calls `_verify_user_consent(reason)` **before** touching disk/DPAPI!
         - `"Verified"` -> proceeds to `dpapi_load_share(..., purpose="tap")` and returns the 32-byte `Share_tap`.
         - `"Canceled"` or `subprocess.TimeoutExpired` -> raises `UserCancelledError` (never reading or unprotecting `.dpapi-<slot_id}-tap.bin`!).
         - Any other WinRT status or non-zero exit -> raises `ProviderError` (never unprotecting `.dpapi-<slot_id}-tap.bin`!).
     - `store_session_share(vault_id, slot_id, share_session, provider_params) -> None`:
       - Calls `dpapi_store_share(..., share_session, purpose="session")`.
     - `load_session_share(vault_id, slot_id, provider_params) -> bytes`:
       - Returns `dpapi_load_share(..., purpose="session")`.
     - `revoke(vault_id, slot_id, provider_params) -> None`:
       - Calls `dpapi_delete_share(..., purpose="tap")` and `dpapi_delete_share(..., purpose="session")`.

3. **Register `Fido2HmacProvider` & `WindowsHelloProvider` in `ProviderRegistry` (`key_manager/providers/__init__.py`):**
   - Inspect existing `ProviderRegistry` in `key_manager/providers/__init__.py` (created in `PR-05` and updated with `MacOSTouchIDProvider` in `PR-06`) and preserve 100% of its public API and mock-injection hooks.
   - Register default concrete providers: `MacOSTouchIDProvider`, `Fido2HmacProvider`, and `WindowsHelloProvider` (passing `vault_dir` through if `ProviderRegistry` accepts `vault_dir`), and re-export `Fido2HmacProvider` and `WindowsHelloProvider` in `__all__`.
   - Enforce deterministic `"auto"` tap slot selection priority across platforms:
     - `DEFAULT_TAP_PRIORITY = ("macos_touchid", "fido2_hmac", "windows_hello")`.
     - When selecting the default tap slot among enrolled non-password slots (`enforces_user_presence == True` and `provider.probe().available == True`):
       - On **Darwin**: selects `macos_touchid` first, falling back to `fido2_hmac` if an enrolled FIDO2 key is available (e.g., Mac in clamshell mode or headless without Touch ID).
       - On **Windows (`win32`)**: `macos_touchid` is unavailable, so selects `fido2_hmac` first whenever an enrolled Titan/YubiKey is available, falling back to `windows_hello`!
       - On **Linux**: selects `fido2_hmac` whenever an enrolled Titan/YubiKey is available.
   - Wire multi-key `fido2_hmac` awareness if `ProviderRegistry` (or its tap-dispatch helper) resolves `"auto"` tap across multiple enrolled slots of the same `slot_type`: when multiple `fido2_hmac` slots are enrolled and `slot_id is None`, allow `Fido2HmacProvider.request_tap_for_enrolled_slots(...)` to match whichever enrolled Titan/YubiKey is plugged in and tapped!
   - Update `tests/test_providers_base.py::TestProviderRegistry::test_discover_default_providers_ignores_missing_modules` so it remains 100% hermetic once `Fido2HmacProvider` is registered on all platforms (including `"linux"`): e.g., monkeypatch `_DEFAULT_PROVIDER_IMPORTS` with a nonexistent module tuple to verify missing modules are skipped cleanly without probing real hardware, while asserting `discover_default_providers(platform_name="linux")` registers `fido2_hmac` (checking `registry.get("fido2_hmac")` without calling `probe()`).

4. **Comprehensive Cross-Platform Unit Tests (`tests/test_windows_provider.py`):**
   - **Mocked Win32 DPAPI round-trip & security tests:**
     - Build a realistic `ctypes`-compatible mock `crypt32` / `kernel32` harness verifying `CryptProtectData` & `CryptUnprotectData` receive `CRYPTPROTECT_UI_FORBIDDEN` (`0x01`) and exact domain-separated entropy (`session` vs `tap`, `vault_id`, `slot_id`), `LocalFree` is called on every allocation, decrypted Win32 buffer bytes are zeroed via `memset` before `LocalFree`, wrong `vault_id`/`slot_id`/purpose entropy fails with `ProviderError`, and atomic `.dpapi-<slot_id>.bin` / `.dpapi-<slot_id}-tap.bin` writes leave no `.tmp-dpapi-*` files behind.
     - Verify invalid `slot_id` (`../evil`, `/etc/passwd`, empty string) is rejected with `ValueError`.
   - **`WindowsHelloProvider` lifecycle & zero-injection tests:**
     - Non-Windows host (`platform_name="darwin"` / `"linux"`): `probe()` returns `available=False`, `enforces_user_presence=True` without invoking `powershell.exe`.
     - Windows host `probe()`: tests `"Available"` (`available=True`), `"NotConfiguredForUser"` (`available=False`), `"DeviceNotPresent"` (`available=False`), missing `powershell.exe` (`available=False`), and subprocess timeout (`available=False`).
     - `enroll()`, `store_session_share()`, `load_session_share()`, `request_tap_share()`, and `revoke()` full round-trip: verifies `request_tap_share` returns the exact 32-byte `Share_tap` when `UserConsentVerifier` outputs `"Verified"`, raises `UserCancelledError` on `"Canceled"` or timeout **without** calling `CryptUnprotectData` on `.dpapi-<slot_id}-tap.bin`, raises `ProviderError` on `"RetriesExhausted"` / `"DisabledByPolicy"` without unprotecting the tap share, and `revoke()` deletes both `.dpapi-<slot_id>.bin` and `.dpapi-<slot_id}-tap.bin`.
     - **Shell/PowerShell Injection Regression Test:** Pass hostile `reason` strings containing `"; Start-Process calc.exe; #"`, `"$(Remove-Item -Recurse C:\\)"`, backticks `` "`n`r$env:USERNAME" ``, single/double quotes, and control bytes `\x00\x1b`; assert that `subprocess.run` receives `shell=False`, the `-Command` script argument is byte-for-byte constant (never containing `reason`), and `KM_HELLO_REASON` contains the control-stripped, `<= 200`-char sanitized string.
   - **`ProviderRegistry` registration & default tap priority tests:**
     - Verify default `ProviderRegistry` exposes `"macos_touchid"`, `"fido2_hmac"`, and `"windows_hello"`.
     - Verify deterministic auto-tap priority order:
       - Darwin with both `macos_touchid` and `fido2_hmac` enrolled & available -> picks `macos_touchid`; if `macos_touchid` unavailable -> picks `fido2_hmac`.
       - Windows with both `fido2_hmac` and `windows_hello` enrolled & available -> picks `fido2_hmac`; when FIDO2 key is unplugged (`fido2_hmac` `available=False`) -> seamlessly picks `windows_hello`!
       - Linux with `fido2_hmac` enrolled & available -> picks `fido2_hmac`.
     - Verify `Fido2HmacProvider` on mocked Windows uses `windows.dpapi_store_share` / `dpapi_load_share` / `dpapi_delete_share` seamlessly for `Share_session`.

## 4. Verification, Cryptographic Receipt & Issue Surfacing

- Run `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v` and confirm all tests pass with zero hardware dependencies or interactive popups.
- Run `pa wo verify WO-07.2` to stamp the verification receipt and commit `WO-07.2: Windows Hello WinRT + Win32 DPAPI Unlock Provider & ProviderRegistry Auto-Tap Priority`.
- If any required change lies outside `allowed_files`, stop immediately and escalate via `pa escalate --to-pa --wo-id WO-07.2 --summary "..."`.

## Completion Report
<!-- Written by the Tier 3 Worker at task completion -->

### Summary of Changes
1. **`key_manager/providers/windows.py` (new):**
   - Implemented 64-bit-safe stdlib `ctypes` Win32 DPAPI wrappers (`DATA_BLOB` with `c_uint32`, `CRYPTPROTECT_UI_FORBIDDEN = 0x01`, `SHARE_LEN = 32`, `SLOT_ID_RE`, explicit `argtypes`/`restype` for `CryptProtectData`, `CryptUnprotectData`, and `LocalFree` returning `c_void_p`, `ctypes.memset` zero-fill of decrypted Win32 heap buffers before `LocalFree`, and `finally:` zeroing of temporary `c_ubyte` plaintext/entropy buffers).
   - Exported `dpapi_protect`, `dpapi_unprotect`, `dpapi_store_share`, `dpapi_load_share`, and `dpapi_delete_share` with domain-separated entropy `km:v2:dpapi:{purpose}:{vault_id}:{slot_id}`, atomic temp-file writes (`.tmp-dpapi-*.bin`) with `platform_sec.secure_mkdir` / `platform_sec.secure_chmod_file`, and matching `.dpapi-<slot_id>.bin` / `.dpapi-<slot_id>-tap.bin` paths for seamless `Fido2HmacProvider` interoperability.
   - Implemented `WindowsHelloProvider` (`slot_type = "windows_hello"`, `label = "Windows Hello"`, `enforces_user_presence = True`) with static zero-interpolation PowerShell WinRT bridge scripts (`_PS_CHECK_AVAILABILITY`, `_PS_REQUEST_VERIFICATION`), `_sanitize_reason` stripping ASCII control bytes and bounding length to 200 chars passed solely via `KM_HELLO_REASON` env var (`shell=False`, `stdin=subprocess.DEVNULL`), `probe()`, `enroll()`, `request_tap_share()` (consent-gated before any DPAPI unprotect), `store_session_share()`, `load_session_share()`, and `revoke()`.
2. **`key_manager/providers/__init__.py`:**
   - Fixed `_DEFAULT_PROVIDER_IMPORTS` to point to `key_manager.providers.fido2_provider` and `key_manager.providers.windows`, exported `DEFAULT_TAP_PRIORITY = ("macos_touchid", "fido2_hmac", "windows_hello")`, `Fido2HmacProvider`, and `WindowsHelloProvider` in `__all__`, added optional `vault_dir` forwarding on `ProviderRegistry` / `discover_default_providers()`, and added `select_default_tap_slot()` and `request_auto_tap_share()` enforcing deterministic `"auto"` tap priority and multi-key `Fido2HmacProvider.request_tap_for_enrolled_slots()` dispatch.
3. **`tests/test_providers_base.py` & `tests/test_windows_provider.py`:**
   - Updated `test_discover_default_providers_ignores_missing_modules` to remain hermetic when `Fido2HmacProvider` is registered cross-platform while asserting `fido2_hmac` discovery on Linux.
   - Added 35 hardware-free unit tests in `tests/test_windows_provider.py` covering mocked 64-bit DPAPI round-trips, heap `memset` zeroing before `LocalFree`, cross-vault/purpose entropy failure, atomic temp-file cleanup, invalid `slot_id` rejection, `WindowsHelloProvider` non-Windows/Windows probes, consent cancellation/failure gating before DPAPI unprotect, PowerShell injection regression tests, `ProviderRegistry` auto-tap priority across Darwin/Windows/Linux, multi-key FIDO2 dispatch, and `Fido2HmacProvider` DPAPI integration.

### Verification Results
- `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`: 637 passed (0 failed, 0 skipped), zero physical hardware or interactive OS prompts.

### Notes / Deviations
- None.

### Distillation Notes
- **decisions_made:** Kept `key_manager/providers/windows.py` 100% stdlib (`ctypes` with `c_uint32` `DATA_BLOB` instead of `ctypes.wintypes.DWORD` where helpful for POSIX importability) and isolated `KM_HELLO_REASON` in a per-subprocess `env` copy without mutating `os.environ`. Added `select_default_tap_slot()` and `request_auto_tap_share()` on `ProviderRegistry` so `DEFAULT_TAP_PRIORITY` and multi-key `fido2_hmac` dispatch are enforced cleanly without modifying forbidden `server.py`.
- **dead_ends:** None.
