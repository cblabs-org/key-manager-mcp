---
schema_version: 1
wo_id: WO-07.1
pr_id: PR-07
title: FIDO2 CTAP2 hmac-secret Provider for Google Titan & YubiKey (HID + Windows
  WebAuthn)
complexity: architect
status: COMPLETED
allowed_files:
- pyproject.toml
- uv.lock
- key_manager/providers/fido2_provider.py
- tests/test_fido2_provider.py
forbidden_files:
- key_manager/providers/windows.py
- key_manager/providers/__init__.py
- key_manager/providers/base.py
- key_manager/providers/macos.py
- key_manager/server.py
- key_manager/cli.py
- ui/**
- key_manager/ui_dist/**
required_skills: []
verification_command: /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
  -m pytest -v
max_attempts: 5
max_structural_failures: 2
spec_hash: 5d81e44b280021133541590f6cc95c8a18f504ddb0733832db5e1b23dbdbf801
completion:
  status: COMPLETED
  attempt_num: 3
  receipt_id: rcpt_84b156827d7e
  commit_sha: ceb6bf28a1a9838b66adc38d284523cda58b7fd6
  files_modified:
  - key_manager/providers/fido2_provider.py
  - pyproject.toml
  - tests/test_fido2_provider.py
  - uv.lock
  verification_summary: '/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
    -m pytest -v: ============================= 602 passed in 29.41s ============================='
  out_of_scope_findings: []
  escalation_request: null
  decisions_made: []
  dead_ends: []
---

# WO-07.1 — FIDO2 CTAP2 hmac-secret Provider for Google Titan & YubiKey (HID + Windows WebAuthn)

## 1. Role & Objective

Add `python-fido2` (`fido2>=1.2.0,<3.0`) to project dependencies and implement `Fido2HmacProvider` (`slot_type = "fido2_hmac"`, `enforces_user_presence = True`) in `key_manager/providers/fido2_provider.py`, conforming to `UnlockProvider` (`PROGRAM.md` §2.B) with full **Google Titan Security Key** and **YubiKey** CTAP2 `hmac-secret` compatibility across macOS/Linux USB/NFC HID (`CtapHidDevice` + `Fido2Client`), Windows native WebAuthn (`WindowsClient` via `webauthn.dll` without Administrator privileges), multi-key `allowList` matching, cross-platform `Share_session` persistence, and comprehensive hardware-free unit tests in `tests/test_fido2_provider.py`.

## 2. Strict Boundary Box & Constraints

- **Allowed files:** `pyproject.toml`, `uv.lock`, `key_manager/providers/fido2_provider.py`, `tests/test_fido2_provider.py`.
- **Forbidden files:** `key_manager/providers/windows.py`, `key_manager/providers/__init__.py`, `key_manager/providers/base.py`, `key_manager/providers/macos.py`, `key_manager/server.py`, `key_manager/cli.py`, `ui/**`, `key_manager/ui_dist/**`, and any file outside `allowed_files`.
- **Orientation First:** Before writing code, read `key_manager/providers/base.py`, `key_manager/providers/__init__.py`, `key_manager/providers/macos.py`, `key_manager/platform_sec.py`, `key_manager/slots.py`, and `key_manager/vault.py` (landed in upstream `PR-05` and `PR-06`) so exception types (`ProviderError`, `UserCancelledError`), `ProviderStatus`, `UnlockProvider` signatures, `zero_bytes`, and macOS Keychain helper calls align seamlessly.
- **Zero Hardware Required for CI/`pytest`:** Unit tests MUST NEVER touch physical USB HID devices, invoke live `webauthn.dll` dialogs, or trigger OS Keychain prompts; all hardware transports and OS keystore helpers must be injectable/mockable.
- **Headless MCP `stdio` Safety:** Never use `fido2`'s default `CliInteraction` (which calls `getpass()` / `input()` on `sys.stdin` and would corrupt or deadlock the MCP JSON-RPC `stdio` transport!). Implement a custom non-stdin `UserInteraction` handler that never reads from `sys.stdin` or writes prompts to `sys.stdout`.
- **One-Way Secret Flow & Ephemeral Buffer Hygiene:** Never log or include `Share_tap`, `Share_session`, `output1`, or raw symmetric key material in exceptions, logs, or `ProviderStatus.detail`. Zero-fill intermediate mutable `bytearray` secret buffers in `finally:` blocks.

## 3. Line-Item Instructions

1. **Add `fido2` Dependency & Sync Lockfile (`pyproject.toml`, `uv.lock`):**
   - Add `"fido2>=1.2.0,<3.0"` to `[project] dependencies` in `pyproject.toml`.
   - Run `uv sync` (updating/creating `uv.lock` and installing `fido2` into `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv`) while keeping existing dependencies and `[tool.setuptools]` packaging intact.
   - Confirm `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -c "import fido2"` succeeds.

2. **Dual Transport Layer & `python-fido2` v1.2/v2.x Compatibility (`key_manager/providers/fido2_provider.py`):**
   - Define constants:
     - `SLOT_TYPE = "fido2_hmac"`
     - `DEFAULT_RP_ID = "key-manager.local"`
     - `DEFAULT_RP_NAME = "Key Manager MCP"`
     - `HMAC_SALT_LEN = 32`
     - `SHARE_LEN = 32`
     - `SLOT_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")`
   - Implement `_HeadlessFidoInteraction(UserInteraction)` (subclassing `fido2.client.UserInteraction` when `fido2` is available):
     - `prompt_up(self) -> None`: invokes optional `on_prompt` callback or logs to `stderr` (`logger.info` / `sys.stderr`, NEVER `sys.stdout`).
     - `request_uv(self, permissions, rd_id) -> bool`: invokes optional `on_prompt` callback and returns `True` (allowing on-device biometric keys such as YubiKey Bio to verify fingerprint without terminal input).
     - `request_pin(self, permissions, rd_id) -> str | None`: if an optional `pin_provider` callback was explicitly injected (e.g., for CLI or unit tests), returns `pin_provider()`; otherwise raises `ProviderError("FIDO2 security key requires a PIN, which cannot be read interactively over headless MCP stdio; use Windows WebAuthn UI or Master Password fallback")`. Never reads `sys.stdin`.
   - Implement dual transport selection with injectable hooks on `Fido2HmacProvider`:
     - Constructor parameters (all optional with production defaults for deterministic unit testing):
       - `vault_dir: Path | None = None` (defaults to `Path.home() / ".key-manager" / "vault"`)
       - `rp_id: str = DEFAULT_RP_ID`
       - `rp_name: str = DEFAULT_RP_NAME`
       - `platform_name: str | None = None` (defaults to `sys.platform`)
       - `hid_device_lister: Callable[[], Iterable[Any]] | None = None` (defaults to `CtapHidDevice.list_devices`)
       - `fido2_client_factory: Callable[[Any, str], Any] | None = None`
       - `windows_client_factory: Callable[[str], Any] | None = None`
       - `windows_client_available: Callable[[], bool] | None = None`
       - `is_windows_admin: Callable[[], bool] | None = None`
       - `session_store_backend: Any | None = None` (optional override for cross-platform `Share_session` storage in tests)
     - **Windows `webauthn.dll` Transport (`_should_use_windows_client()`):**
       - Returns `True` when `effective_platform == "win32"`, `WindowsClient.is_available()` is `True`, and `not is_windows_admin()` (defaulting to `bool(ctypes.windll.shell32.IsUserAnAdmin())` wrapped in `try/except (AttributeError, OSError)` returning `False`). This routes FIDO2 operations through native `webauthn.dll` with `allow_hmac_secret=True`, avoiding Windows 10 1903+ / Windows 11 raw HID Administrator privilege blocks!
       - Instantiate `WindowsClient` supporting `python-fido2` v2.x (`WindowsClient(client_data_collector=DefaultClientDataCollector(f"https://{rp_id}"), allow_hmac_secret=True)`) with graceful fallback to v1.2 positional `WindowsClient(f"https://{rp_id}", allow_hmac_secret=True)` if `DefaultClientDataCollector` is absent.
     - **macOS / Linux / Fallback CTAP2 HID Transport (`_iter_hmac_hid_clients()`):**
       - Enumerates authenticators via `CtapHidDevice.list_devices()`.
       - Wraps each device in `Fido2Client` with `HmacSecretExtension(allow_hmac_secret=True)` and `_HeadlessFidoInteraction` (using `client_data_collector=DefaultClientDataCollector(f"https://{rp_id}")` on `fido2>=2.0`, falling back to `origin=f"https://{rp_id}"` on `fido2` 1.x).
       - Inspects `getattr(client.info, "extensions", ())` and filters to devices advertising `"hmac-secret"`. Always closes unused raw HID device handles (`dev.close()` if present) cleanly in `finally:` blocks.

3. **`probe() -> ProviderStatus`:**
   - Never blocks on user touch or prompts for presence.
   - Always sets `slot_type = "fido2_hmac"`, `label = "FIDO2 Security Key"`, `enforces_user_presence = True`.
   - If `fido2` cannot be imported, returns `ProviderStatus(slot_type="fido2_hmac", available=False, label="FIDO2 Security Key", enforces_user_presence=True, detail="python-fido2 dependency is not installed")`.
   - If `_should_use_windows_client()` is `True`, returns `available=True` with `detail="Windows WebAuthn (webauthn.dll) ready for FIDO2 security key"`.
   - Otherwise enumerates `hid_device_lister()` safely:
     - If >= 1 connected authenticator supports `"hmac-secret"`, returns `available=True` with `detail` summarizing count and detected device product name/label.
     - If >= 1 device is connected but none advertises `"hmac-secret"`, returns `available=False` with `detail="Connected FIDO2 authenticator does not support CTAP2 hmac-secret"`.
     - If 0 devices are connected, returns `available=False` with `detail="No FIDO2 security key detected over USB/HID"`.
     - Any `OSError` / CTAP transport error is caught and reported via `available=False` with sanitized `detail`.

4. **Google Titan & YubiKey Enrollment (`enroll(vault_id, slot_id, label, reason) -> tuple[bytes, dict[str, Any]]`):**
   - Validate `slot_id` against `SLOT_ID_RE` (raising `ValueError` on invalid slug) and require non-empty `vault_id`.
   - Build WebAuthn `PublicKeyCredentialCreationOptions` dict:
     - `rp = {"id": self._rp_id, "name": self._rp_name}` (`"key-manager.local"`, `"Key Manager MCP"`).
     - `user = {"id": hashlib.sha256(f"km:v2:fido2-user:{vault_id}:{slot_id}".encode("utf-8")).digest()[:32], "name": f"key-manager:{slot_id}", "displayName": label or f"Key Manager ({slot_id})"}`.
     - `challenge = os.urandom(32)`.
     - `pubKeyCredParams = [{"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -8}, {"type": "public-key", "alg": -257}]` (ES256, EdDSA, RS256).
     - `authenticatorSelection = {"residentKey": "discouraged", "requireResidentKey": False, "userVerification": "discouraged"}` — **critical for Google Titan keys so scarce on-key discoverable credential slots are not consumed!**
     - `attestation = "none"`.
     - `extensions = {"hmacCreateSecret": True}`.
   - **Automatic UV Retry:** Attempt `client.make_credential(create_options)` with `userVerification="discouraged"` first. If the authenticator rejects `"discouraged"` because on-device User Verification is mandatory (`CtapError` with `UNSUPPORTED_OPTION` / `PIN_REQUIRED` / `PUAT_REQUIRED` / `UV_REQUIRED`, or `ClientError` with `CONFIGURATION_UNSUPPORTED` / `BAD_REQUEST` due to UV), retry once with `userVerification="preferred"` and record the effective `effective_uv` (`"discouraged"` or `"preferred"`).
   - Verify `hmacCreateSecret` extension approval in `reg_result.client_extension_results` (supporting both mapping `.get("hmacCreateSecret")` and attribute `.hmac_create_secret`; if explicitly `False` or missing on HID, raise `ProviderError("Authenticator did not enable hmac-secret for the enrolled credential")`).
   - Extract `credential_id: bytes` from `reg_result` (supporting `reg_result.response.attestation_object.auth_data.credential_data.credential_id`, `reg_result.attestation_object.auth_data.credential_data.credential_id`, and `reg_result.raw_id`).
   - Generate random 32-byte `hmac_salt = os.urandom(HMAC_SALT_LEN)`.
   - Perform the initial assertion ceremony (`_assertion_hmac_secret`) against the newly registered `credential_id` with `hmac_salt` and `effective_uv` to obtain the deterministic 32-byte `Share_tap` (`output1`), verifying `isinstance(output1, (bytes, bytearray))` and `len(output1) == 32`.
   - Extract non-secret `device_label` (e.g. `getattr(getattr(dev, "descriptor", None), "product_name", None)` or `"Google Titan / FIDO2 Key"`, or `"Windows WebAuthn Security Key"` on `WindowsClient`).
   - Construct `provider_params`:
     ```python
     {
         "credential_id_b64": base64.urlsafe_b64encode(credential_id).decode("ascii"),
         "hmac_salt_b64": base64.urlsafe_b64encode(hmac_salt).decode("ascii"),
         "rp_id": self._rp_id,
         "user_verification": effective_uv,
         "device_label": device_label,
     }
     ```
   - Zero-fill any mutable temporary buffers in `finally:` and return `(share_tap_bytes, provider_params)`.

5. **Deterministic Tap Derivation & Multi-Key `allowList` Support (`request_tap_share` & `request_tap_for_enrolled_slots`):**
   - Implement `request_tap_share(self, vault_id: str, slot_id: str, provider_params: dict[str, Any], reason: str) -> bytes`:
     - Validate `slot_id`, decode `credential_id` (`urlsafe_b64decode` with padding tolerance) and 32-byte `hmac_salt` from `provider_params` (raising `ProviderError` on missing/corrupt metadata), and read `rp_id = provider_params.get("rp_id") or self._rp_id` and `uv = provider_params.get("user_verification") or "discouraged"`.
     - Also accept optional `provider_params.get("allow_credentials")` (sequence of additional enrolled `{slot_id, credential_id_b64, hmac_salt_b64}` descriptors) when provided.
     - Request assertion with `allowCredentials=[{"type": "public-key", "id": credential_id}]` and `extensions={"hmacGetSecret": {"salt1": hmac_salt}}` (retrying `userVerification="preferred"` once if `"discouraged"` fails with a UV-required CTAP/ClientError).
     - On HID when multiple USB keys are connected simultaneously: iterate connected `"hmac-secret"` HID authenticators, skipping any device that raises `CTAP2_ERR_NO_CREDENTIALS` (`0x2E`) or `ClientError.ERR.DEVICE_INELIGIBLE` so the enrolled Titan/YubiKey is matched automatically; if no connected key recognizes the credential, raise `ProviderError("No connected FIDO2 security key matched the enrolled credential")`.
     - Extract `output1` from the assertion response (`resp = result.get_response(0)` if `hasattr(result, "get_response")` else `result`; support `resp.client_extension_results.hmac_get_secret.output1`, `resp.client_extension_results["hmacGetSecret"]["output1"]`, and `bytes` conversion), validate `len(output1) == 32`, and return the 32-byte `Share_tap`.
   - Implement multi-key helper `request_tap_for_enrolled_slots(self, vault_id: str, enrolled_slots: Sequence[Mapping[str, Any]], reason: str) -> tuple[str, bytes]`:
     - Enables enrolling **multiple** FIDO2 keys (e.g., primary Google Titan USB-C key + backup Google Titan USB-A/NFC key as separate `fido2_hmac` slots in `vault.meta.json`) and unlocking by tapping *any* enrolled key!
     - Accepts `enrolled_slots` items containing `slot_id` and `provider_params` (or `KeySlot` objects / dicts with `.slot_id` and `.provider_params`).
     - If `len(enrolled_slots) == 1`, delegates directly to `request_tap_share` and returns `(slot_id, share_tap)`.
     - If `len(enrolled_slots) > 1`:
       - Build the combined `allowList` (`allowCredentials`) across all enrolled `fido2_hmac` `credential_id`s.
       - On HID: if a connected device's underlying CTAP2 interface supports a non-interactive pre-check (`options={"up": False}`) or per-device `NO_CREDENTIALS` filtering before/during assertion, resolve which enrolled `credential_id` resides on the connected key so its exact `hmac_salt` is used on the first touch; otherwise (and on `WindowsClient`) issue `get_assertion` with the full `allowCredentials` list of all enrolled `credential_id`s and `slots[0]`'s `hmac_salt`, inspect the returned assertion's `credential["id"]` (or `raw_id`) to identify `matched_slot`, and if `matched_slot`'s `hmac_salt` equals the salt already evaluated, return `(matched_slot_id, output1)` in a single tap—or if `matched_slot` uses a distinct `hmac_salt`, perform the targeted `request_tap_share` for `matched_slot` and return `(matched_slot_id, share_tap)`.
   - **Cancellation & Timeout Error Mapping:**
     - Map user cancellation and touch timeouts (`ClientError.ERR.TIMEOUT`, `ClientError.ERR.OTHER_ERROR` when wrapping cancel, `CtapError` codes `KEEPALIVE_CANCEL` `0x2D`, `OPERATION_DENIED` `0x27`, `USER_ACTION_TIMEOUT` `0x2F`, `ACTION_TIMEOUT` `0x3A`, or Windows WebAuthn `ERROR_CANCELLED` / `NTE_USER_CANCELLED`) cleanly to `UserCancelledError` from `key_manager.providers.base`.
     - Map all other transport, missing-device, missing-extension, or ineligible-credential failures to `ProviderError`.

6. **Cross-Platform `Share_session` Persistence & Revocation (`store_session_share`, `load_session_share`, `revoke`):**
   - Validate `slot_id` against `SLOT_ID_RE` and `len(share_session) == 32` on store/load.
   - If `self._session_store_backend` is injected, delegate to it.
   - Otherwise dispatch by `effective_platform`:
     - **macOS (`"darwin"`)**: Delegate to the macOS Keychain helper from `key_manager.providers.macos` (inspect `PR-06`'s `MacOSTouchIDProvider` / helper API for storing, loading, and deleting a `Share_session` item under service `f"com.antigravity.key-manager.{vault_id}"` and account `f"fido2-session:{slot_id}"`, passing base64 share bytes strictly over stdin/stdout pipes—never CLI argv!).
     - **Windows (`"win32"`)**: Prefer lazy-importing `dpapi_store_share`, `dpapi_load_share`, `dpapi_delete_share` from `key_manager.providers.windows` when present, with a built-in self-contained `ctypes.windll.crypt32` (`CryptProtectData` / `CryptUnprotectData`, `CRYPTPROTECT_UI_FORBIDDEN = 0x01`, explicit 64-bit `argtypes`/`restype`, `LocalFree` cleanup, entropy `f"km:v2:dpapi:session:{vault_id}:{slot_id}".encode("utf-8")`, and atomic file `self._vault_dir / f".dpapi-{slot_id}.bin"` secured via `platform_sec.secure_chmod_file`) fallback so `Fido2HmacProvider` works standalone in `WO-07.1` and shares the exact same file path and entropy contract with `WO-07.2`!
     - **Linux / Other POSIX**: When `shutil.which("secret-tool")` is present and `os.environ.get("DBUS_SESSION_BUS_ADDRESS")` is set, store/lookup/clear base64 `Share_session` via `secret-tool` (`service com.antigravity.key-manager vault_id <vault_id> slot_id <slot_id> share_kind session`, passing secret via `input=` stdin pipe with `shell=False` and `10s` timeout). If `secret-tool` or D-Bus Secret Service is unavailable, raise `ProviderError("OS keystore unavailable on headless Linux; configure vault session_mode='password_session_plus_tap'")` on `store_session_share`/`load_session_share` (and no-op cleanly on `revoke`).
   - `revoke(vault_id, slot_id, provider_params)`: removes any stored OS keystore / `.dpapi-<slot_id>.bin` `Share_session` artifact (`missing_ok=True`); note that non-discoverable (`residentKey="discouraged"`) FIDO2 credentials store zero state on the Titan/YubiKey itself, so revoking the slot in `vault.meta.json` and purging `Share_session` permanently invalidates the key without leaving orphaned on-key slots!

7. **Comprehensive Hardware-Free Unit Tests (`tests/test_fido2_provider.py`):**
   - Test `probe()` across:
     - macOS/Linux HID with 1+ `"hmac-secret"` Titan/YubiKey devices (`available=True`, `enforces_user_presence=True`).
     - macOS/Linux HID with a legacy U2F-only key lacking `"hmac-secret"` (`available=False`, clear detail).
     - macOS/Linux HID with 0 devices (`available=False`).
     - Windows non-Admin with `WindowsClient.is_available() == True` (`available=True`, uses `webauthn.dll` without enumerating raw HID).
     - Windows elevated Admin (`is_windows_admin=True`) falling back cleanly to `CtapHidDevice` HID enumeration.
   - Test `enroll()` across both mocked HID `Fido2Client` (`HmacSecretExtension(allow_hmac_secret=True)`) and mocked `WindowsClient(..., allow_hmac_secret=True)`:
     - Verifies `rp={"id": "key-manager.local", "name": "Key Manager MCP"}`, `residentKey="discouraged"`, `requireResidentKey=False`, `userVerification="discouraged"`, and `extensions={"hmacCreateSecret": True}`.
     - Verifies automatic retry from `userVerification="discouraged"` to `"preferred"` when a mock authenticator raises UV-required error, persisting `"user_verification": "preferred"` in `provider_params`.
     - Verifies rejection (`ProviderError`) when `hmacCreateSecret` is not granted by the authenticator.
     - Verifies deterministic 32-byte `Share_tap` output and complete `provider_params` (`credential_id_b64`, `hmac_salt_b64`, `rp_id`, `user_verification`, `device_label`).
   - Test `request_tap_share()` and multi-key `request_tap_for_enrolled_slots()`:
     - Reconstructs identical deterministic 32-byte `Share_tap` across repeated assertions with the stored `hmac_salt_b64`.
     - Multi-Titan-key setup (Primary USB-C Titan slot + Backup USB-A Titan slot): verifies unlocking succeeds when *only* the backup Titan key is plugged in (both via multi-device HID `NO_CREDENTIALS` skipping/pre-check and via `WindowsClient` `allowCredentials` `allowList` matching!).
     - Verifies user timeout / cancel (`ClientError.ERR.TIMEOUT`, `CtapError(KEEPALIVE_CANCEL)`) raises `UserCancelledError`.
     - Verifies `_HeadlessFidoInteraction.request_pin` raises `ProviderError` without touching `sys.stdin`.
   - Test cross-platform `Share_session` persistence (`store_session_share`, `load_session_share`, `revoke`) across mocked Darwin Keychain, mocked Win32 DPAPI (`.dpapi-<slot_id>.bin`), mocked Linux `secret-tool`, headless Linux fallback `ProviderError`, and invalid `slot_id` path-traversal rejection (`../evil`).

## 4. Verification, Cryptographic Receipt & Issue Surfacing

- Run `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v` and confirm the entire test suite (all upstream tests plus `tests/test_fido2_provider.py`) passes with zero live hardware or OS popups.
- Run `pa wo verify WO-07.1` to stamp the verification receipt and commit `WO-07.1: FIDO2 CTAP2 hmac-secret Provider for Google Titan & YubiKey (HID + Windows WebAuthn)`.
- If any required change lies outside `allowed_files`, stop immediately and escalate via `pa escalate --to-pa --wo-id WO-07.1 --summary "..."`.

## Completion Report
<!-- Written by the Tier 3 Worker at task completion -->

### Summary of Changes
1. **`pyproject.toml` & `uv.lock`:** Added `"fido2>=1.2.0,<3.0"` to `[project] dependencies` and ran `uv sync` (`fido2==2.2.1` installed into `.venv`, lockfile updated cleanly).
2. **`key_manager/providers/fido2_provider.py` (new):** Implemented `Fido2HmacProvider` (`slot_type="fido2_hmac"`, `label="FIDO2 Security Key"`, `enforces_user_presence=True`) conforming to `UnlockProvider`:
   - Implemented `_HeadlessFidoInteraction` subclassing `fido2.client.UserInteraction` so prompts go strictly to `on_prompt`/`sys.stderr` (never `sys.stdout`), `request_uv` returns `True` for biometric tokens, and `request_pin` returns an injected `pin_provider()` or raises `ProviderError` without touching `sys.stdin`.
   - Implemented dual transport selection: non-Admin `win32` uses `WindowsClient(..., allow_hmac_secret=True)` via lazy `fido2.client.windows` import (avoiding `ctypes.HRESULT` import failure on macOS/Linux), while macOS/Linux/elevated Admin enumerates `CtapHidDevice.list_devices()` with `Fido2Client` + `HmacSecretExtension(allow_hmac_secret=True)`, closing all raw HID handles in `finally:` blocks and supporting both `fido2` v2.x `DefaultClientDataCollector` and v1.x `origin` constructors.
   - Implemented `probe()`, Google Titan slot-preserving `enroll()` (`residentKey="discouraged"`, `requireResidentKey=False`, `userVerification="discouraged"` with automatic one-shot retry to `"preferred"` on UV-required errors, `hmacCreateSecret` validation, initial assertion for 32-byte `Share_tap`), `request_tap_share()` (padding-tolerant base64url, `allow_credentials`, multi-HID `NO_CREDENTIALS` skipping), `request_tap_for_enrolled_slots()` (CTAP2 `up=False` non-interactive pre-check when available + `allowList` matching across multiple enrolled Titan/YubiKey slots on HID and `WindowsClient`), and cancellation/timeout mapping to `UserCancelledError`.
   - Implemented cross-platform `Share_session` persistence (`store_session_share`, `load_session_share`, `revoke`) supporting injected `session_store_backend`, macOS Keychain via `key_manager.macos_helper` (`fido2-session:<slot_id>`), Windows DPAPI via lazy `key_manager.providers.windows` helpers or built-in 64-bit-safe `ctypes.windll.crypt32` (`CRYPTPROTECT_UI_FORBIDDEN`, `km:v2:dpapi:session:<vault_id>:<slot_id>` entropy, `.dpapi-<slot_id>.bin` atomic file), and Linux `secret-tool` over stdin with clean headless error/no-op behavior.
3. **`tests/test_fido2_provider.py` (new, 45 tests):** 100% hardware-free tests covering `UnlockProvider` conformance, `probe()` across HID/Windows/Admin/missing-`fido2`/U2F-only/error states, `enroll()` and `Vault` split-slot integration, UV `"discouraged"` -> `"preferred"` retry, multi-Titan `allowList` matching (CTAP2 pre-check, HID fallback, `WindowsClient`), `UserCancelledError` mapping, headless `UserInteraction` stdio isolation, secret hygiene, and Darwin/Win32 DPAPI/Linux `secret-tool`/headless/invalid-`slot_id` session persistence.

### Verification Results
- `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -c "import fido2"`: succeeded.
- `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`: 602 passed (all upstream tests + 45 new tests in `tests/test_fido2_provider.py`), zero live hardware or OS prompts.

### Notes / Deviations
- `fido2.client.windows` raises `AttributeError: module 'ctypes' has no attribute 'HRESULT'` when imported on macOS/Linux (via `fido2.client.win_api`), so it is imported lazily inside `_import_windows_client_cls()` only when Windows WebAuthn transport is queried.
- In `fido2==2.2.1`, `AuthenticationExtensionsClientOutputs["hmacGetSecret"]["output1"]` returns a base64url string while attribute access `ext.hmac_get_secret.output1` returns raw `bytes`; `_extract_hmac_output1` handles both attribute and mapping access (and decodes base64url strings when needed).

### Distillation Notes
- **decisions_made:** Lazy-importing `fido2.client.windows` keeps `fido2_provider.py` importable on macOS/Linux while supporting `WindowsClient(..., allow_hmac_secret=True)` natively on Windows and via `windows_client_factory` injection in cross-platform tests. Supporting both attribute (`hmac_get_secret.output1`) and mapping (`["hmacGetSecret"]["output1"]`) extension access ensures compatibility across `fido2` v1.x/v2.x and simple dict mocks.
- **dead_ends:** Top-level `from fido2.client.windows import WindowsClient` fails on macOS/Linux because `fido2.client.win_api` evaluates `ctypes.HRESULT` at module import time; rejected in favor of lazy import.

