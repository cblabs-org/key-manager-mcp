---
schema_version: 1
wo_id: WO-06.2
pr_id: PR-06
title: MacOSTouchIDProvider Split-Key UnlockProvider, Headless Detection & ProviderRegistry
  Wiring
complexity: standard
status: COMPLETED
allowed_files:
- key_manager/providers/macos.py
- key_manager/providers/__init__.py
- tests/test_macos_provider.py
- tests/test_providers_base.py
forbidden_files:
- native/macos/km-darwin-auth.swift
- key_manager/macos_helper.py
- key_manager/server.py
- key_manager/sleep_monitor.py
- pyproject.toml
- .gitignore
required_skills: []
verification_command: /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
  -m pytest -v
max_attempts: 5
max_structural_failures: 2
spec_hash: 0e1c9af8f755b06e98542b65fabed462fa70f560fe97f85c7996479443adfdfc
completion:
  status: COMPLETED
  attempt_num: 5
  receipt_id: rcpt_473ec704806e
  commit_sha: 9b3d5ec32363491efdbfdc696e8c06ce6ed8e2c0
  files_modified:
  - key_manager/providers/__init__.py
  - key_manager/providers/macos.py
  - tests/test_macos_provider.py
  - tests/test_providers_base.py
  verification_summary: '/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
    -m pytest -v: ============================= 533 passed in 29.56s ============================='
  out_of_scope_findings: []
  escalation_request: null
  decisions_made: []
  dead_ends: []
---

# WO-06.2 — MacOSTouchIDProvider Split-Key UnlockProvider, Headless Detection & ProviderRegistry Wiring

## 1. Role & Objective

Implement `MacOSTouchIDProvider` (`slot_type = "macos_touchid"`, `enforces_user_presence = True`) in `key_manager/providers/macos.py` conforming to `UnlockProvider` (`PROGRAM.md` §2.B), wire it into `ProviderRegistry` in `key_manager/providers/__init__.py` as the primary default tap provider on Darwin, and add comprehensive mocked IPC + split-key round-trip tests in `tests/test_macos_provider.py`.

## 2. Strict Boundary Box & Constraints

- **Allowed files:**
  - `key_manager/providers/macos.py`
  - `key_manager/providers/__init__.py`
  - `tests/test_macos_provider.py`
  - `tests/test_providers_base.py` (PA amendment, esc_8c45d7865e2c: ONLY to update the PR-05 assumption in `TestProviderRegistry::test_discover_default_providers_ignores_missing_modules` so it is hermetic — e.g. pass `platform_name="linux"` and/or monkeypatch the macOS helper — and never runs or compiles the real helper; all other PR-05 assertions must be preserved)
- **Forbidden files:** `native/macos/km-darwin-auth.swift`, `key_manager/macos_helper.py`, `key_manager/providers/base.py`, `key_manager/server.py`, `key_manager/sleep_monitor.py`, `pyproject.toml`, `.gitignore`, and any file outside `allowed_files`.
- **Inspect Landed `PR-05` Contracts First:**
  - Read `key_manager/providers/base.py`, `key_manager/providers/__init__.py`, `key_manager/platform_sec.py`, and `key_manager/vault.py` / `key_manager/slots.py` from `PR-05` before editing so `MacOSTouchIDProvider` and `ProviderRegistry` match all landed types (`ProviderStatus`, `UnlockProvider`, `ProviderError`, `UserCancelledError`, `zero_bytes`, and registry registration hooks) and preserve 100% of `PR-05` exports and tests.
- **No Interactive Prompts in Automated Tests (`PR-06` §2):**
  - All `enroll`, `request_tap_share`, `store_session_share`, `load_session_share`, and `revoke` tests in `tests/test_macos_provider.py` MUST use injected mock helper invokers—never popping live macOS Touch ID dialogs or mutating the developer's real login Keychain.
- **One-Way Secret Flow & Buffer Zeroing (`PROGRAM.md` Invariants #1 & #2):**
  - Never include `share_b64`, `Share_tap`, or `Share_session` bytes in `ProviderError` / `UserCancelledError` messages or log output.
  - Decode base64 share payloads through temporary mutable `bytearray` buffers and zero-fill temporary buffers in `finally:` blocks.

## 3. Line-Item Instructions

1. **`MacOSTouchIDProvider` Implementation (`key_manager/providers/macos.py`):**
   - Import `ProviderStatus`, `ProviderError`, `UserCancelledError` (and `UnlockProvider`) from `key_manager.providers.base`, `zero_bytes` (or equivalent zeroing helper) from `key_manager.platform_sec`, and `HelperBuildError`, `HelperInvocationError`, `ensure_macos_helper`, `invoke_macos_helper` from `key_manager.macos_helper`.
   - Define `KEYCHAIN_SERVICE_PREFIX = "com.antigravity.key-manager"` and `SHARE_LEN = 32`.
   - Implement `MacOSTouchIDProvider`:
     - Class/instance attributes:
       - `slot_type: str = "macos_touchid"`
       - `label: str = "Touch ID"`
       - `enforces_user_presence: bool = True`
     - Dependency-injectable `__init__`:
       ```python
       def __init__(
           self,
           *,
           bin_dir: Path | None = None,
           helper_ensurer: Callable[..., Path] | None = None,
           helper_invoker: Callable[..., dict[str, Any]] | None = None,
           platform_name: str | None = None,
           environ: Mapping[str, str] | None = None,
       ) -> None:
       ```
       - Default `helper_ensurer` to `ensure_macos_helper`, `helper_invoker` to `invoke_macos_helper`, `platform_name` to `sys.platform`, and `environ` to `os.environ`.
     - **Platform & Headless SSH Guard (`_check_environment(self) -> str | None`):**
       - If `self._platform != "darwin"`, return `"Touch ID is only available on macOS"`.
       - Inspect `env = self._environ`: if `(env.get("SSH_CONNECTION") or env.get("SSH_CLIENT") or env.get("SSH_TTY"))` and `env.get("KM_ALLOW_TOUCHID_OVER_SSH") != "1"`, return `"Touch ID unavailable in headless/remote SSH session; unlock with Master Password"`.
       - Return `None` when eligible to invoke the Darwin helper.
     - **`probe(self) -> ProviderStatus`:**
       - Never raise exceptions—degrade gracefully to `available=False` with a clear `detail` string so MCP server startup never crashes.
       - If `_check_environment()` returns a reason string, return `ProviderStatus(slot_type="macos_touchid", available=False, label=self.label, enforces_user_presence=True, detail=reason)`.
       - Call `helper_path = self._helper_ensurer(bin_dir=self._bin_dir)` and `resp = self._helper_invoker({"action": "probe"}, helper_path=helper_path, bin_dir=self._bin_dir, timeout=10.0)`, catching `(HelperBuildError, HelperInvocationError, OSError, ValueError)` and returning `ProviderStatus(..., available=False, enforces_user_presence=True, detail=str(exc))`.
       - If `not resp.get("ok")` or `resp.get("error_code") == "interactive_not_allowed"` or `not resp.get("can_evaluate_device_owner")`:
         return `ProviderStatus(slot_type="macos_touchid", available=False, label=self.label, enforces_user_presence=True, detail=str(resp.get("detail") or resp.get("error") or "macOS user presence authentication unavailable"))`.
       - Otherwise return `ProviderStatus(slot_type="macos_touchid", available=True, label=self.label, enforces_user_presence=True, detail=str(resp.get("detail") or "Touch ID ready"))`.
     - **`enroll(self, vault_id: str, slot_id: str, label: str, reason: str) -> tuple[bytes, dict[str, Any]]`:**
       - Validate `vault_id` and `slot_id` are non-empty strings; check `_check_environment()` (raising `ProviderError(env_reason)` if unavailable).
       - Generate a fresh 32-byte random `share_tap_buf = bytearray(os.urandom(32))`.
       - Build `keychain_service = f"{KEYCHAIN_SERVICE_PREFIX}.{vault_id}"`, `tap_account = f"{slot_id}:tap"`, `session_account = f"{slot_id}:session"`, and `prompt_reason = (reason or "").strip() or f"Enroll '{label or self.label}' in Key Manager"`.
       - Invoke helper with `{"action": "enroll", "keychain_service": keychain_service, "account": tap_account, "label": label or "Mac Touch ID", "reason": prompt_reason, "share_b64": base64.b64encode(share_tap_buf).decode("ascii")}` (`timeout=60.0`).
       - Map errors via `_raise_for_helper_error(resp, default_context="Touch ID enrollment failed")`.
       - Decode returned `"share_b64"` (or use `bytes(share_tap_buf)` after verifying helper echoed/stored 32 bytes), validate length == `32`, construct:
         ```python
         provider_params = {
             "mode": "keychain_plus_tap",
             "keychain_service": keychain_service,
             "tap_account": tap_account,
             "session_account": session_account,
             "helper_mode": str(resp.get("helper_mode") or "la_keychain"),
         }
         ```
         and zero-fill `share_tap_buf` and any temporary decoded `bytearray` in `finally:`.
     - **`request_tap_share(self, vault_id: str, slot_id: str, provider_params: dict[str, Any], reason: str) -> bytes`:**
       - Check `_check_environment()` (raising `ProviderError(env_reason)` if non-Darwin or headless SSH).
       - Resolve `keychain_service`, `tap_account`, and `helper_mode` from `provider_params` (falling back cleanly to `f"{KEYCHAIN_SERVICE_PREFIX}.{vault_id}"`, `f"{slot_id}:tap"`, and `"la_keychain"`).
       - Ensure `prompt_reason = (reason or "").strip() or "Authenticate in Key Manager"`.
       - Invoke helper with `{"action": "request-tap", "keychain_service": keychain_service, "account": tap_account, "helper_mode": helper_mode, "reason": prompt_reason}` (`timeout=60.0`).
       - Map errors via `_raise_for_helper_error(resp, default_context="Touch ID unlock failed")`.
       - Decode `resp["share_b64"]` via temporary `bytearray`, validate length == `32` (raising `ProviderError` on invalid base64 or wrong byte length), extract `bytes(buf)`, and zero-fill `buf` in `finally:`.
     - **`store_session_share(self, vault_id: str, slot_id: str, share_session: bytes, provider_params: dict[str, Any]) -> None`:**
       - Check `_check_environment()` (Note: storing/loading Keychain session shares requires Darwin; raise `ProviderError` off-Darwin).
       - Validate `isinstance(share_session, (bytes, bytearray))` and `len(share_session) == 32` (raising `ProviderError` otherwise).
       - Resolve `keychain_service` and `session_account = provider_params.get("session_account") or f"{slot_id}:session"`.
       - Invoke helper with `{"action": "store-share", "keychain_service": keychain_service, "account": session_account, "label": "Key Manager Session Share", "share_b64": base64.b64encode(bytes(share_session)).decode("ascii")}` (`timeout=15.0`) and call `_raise_for_helper_error(...)`.
     - **`load_session_share(self, vault_id: str, slot_id: str, provider_params: dict[str, Any]) -> bytes`:**
       - Check `self._platform == "darwin"` (raising `ProviderError` off-Darwin).
       - Resolve `keychain_service` and `session_account = provider_params.get("session_account") or f"{slot_id}:session"`.
       - Invoke helper with `{"action": "load-session", "keychain_service": keychain_service, "account": session_account}` (`timeout=15.0`), call `_raise_for_helper_error(...)`, decode via zero-filled temporary `bytearray`, validate length == `32`, and return `bytes`.
     - **`revoke(self, vault_id: str, slot_id: str, provider_params: dict[str, Any]) -> None`:**
       - If `self._platform != "darwin"`, return cleanly (no-op off-Darwin) or raise `ProviderError` only on helper execution errors when on Darwin.
       - Resolve `keychain_service`, `tap_account`, and `session_account`, invoke `{"action": "delete", "keychain_service": keychain_service, "accounts": [tap_account, session_account]}` (`timeout=15.0`), treating `"item_not_found"` as idempotent success.
     - **Error Translation Helper (`_raise_for_helper_error`):**
       - When `resp.get("ok") is True`, return.
       - Inspect `code = resp.get("error_code")`:
         - `"user_cancelled"` -> raise `UserCancelledError("Touch ID authentication was cancelled by the user.")`
         - `"biometry_lockout"` -> raise `ProviderError("Touch ID is locked out after too many failed attempts; unlock macOS or use your Master Password.")`
         - `"interactive_not_allowed"` -> raise `ProviderError("Interactive Touch ID prompt is not allowed in this session (headless/locked UI); use your Master Password.")`
         - `"item_not_found"` -> raise `ProviderError("Keychain share not found for this Touch ID slot; re-enroll Touch ID or unlock with your Master Password.")`
         - Any other code / `HelperInvocationError` / `HelperBuildError` -> raise `ProviderError` with a clean non-secret message.

2. **`ProviderRegistry` Default Darwin Registration (`key_manager/providers/__init__.py`):**
   - Re-export `MacOSTouchIDProvider` in `__all__` alongside `PR-05`'s `ProviderStatus`, `UnlockProvider`, `ProviderError`, `UserCancelledError`, and `ProviderRegistry`.
   - Update `ProviderRegistry`'s default factory / default initialization so that `MacOSTouchIDProvider()` is registered by default on Darwin (and ranked first as the primary default presence provider when `sys.platform == "darwin"`), while keeping custom/mock provider injection in `PR-05` tests 100% backward-compatible! (If `ProviderRegistry` is instantiated with explicit providers in `PR-05` unit tests, honor the explicit argument; when instantiated with default platform providers, register `MacOSTouchIDProvider()` on Darwin—or unconditionally register `MacOSTouchIDProvider()` if `PR-05`'s registry probes registered providers and filters by `available=True`, ensuring `sys.platform == "darwin"` lists `"macos_touchid"` first).

3. **Unit & Integration Tests (`tests/test_macos_provider.py`):**
   - Test `probe()` across:
     - Darwin with `can_evaluate_biometrics=True`, `can_evaluate_device_owner=True` -> `available=True`, `enforces_user_presence=True`, `slot_type="macos_touchid"`.
     - Darwin with `can_evaluate_biometrics=False`, `can_evaluate_device_owner=True` (e.g. Mac mini / clamshell with Apple Watch or System Password) -> `available=True`, `enforces_user_presence=True`.
     - Non-Darwin (`platform_name="linux"`) -> `available=False`, zero subprocess/helper calls.
     - Headless SSH (`environ={"SSH_CONNECTION": "10.0.0.2 54321 10.0.0.1 22"}`) -> `available=False` with Master Password fallback hint; `KM_ALLOW_TOUCHID_OVER_SSH="1"` allows probing helper.
     - Helper returning `interactive_not_allowed` or `can_evaluate_device_owner=False` -> `available=False`.
     - Helper build failure (`HelperBuildError("swiftc missing")`) -> `available=False`, never raises.
   - Test `enroll()`:
     - Verifies `keychain_service == f"com.antigravity.key-manager.{vault_id}"`, `account == f"{slot_id}:tap"`, 32-byte `share_tap`, and both `"la_keychain"` and `"se_data_protection"` `helper_mode` round-trips.
     - Verifies `"user_cancelled"` raises `UserCancelledError`.
   - Test `request_tap_share()`:
     - Verifies exact human-readable `reason` (e.g. `"Unlock 'pi' for 4h in Key Manager"`) is sent to helper and 32-byte `Share_tap` is returned.
     - Verifies `"user_cancelled"` -> `UserCancelledError`; `"biometry_lockout"`, `"interactive_not_allowed"`, `"item_not_found"`, `HelperInvocationError("timeout")`, and wrong-length (`16`-byte) `share_b64` -> `ProviderError`.
     - Verifies secret share base64 strings never leak into exception text.
   - Test `store_session_share()`, `load_session_share()`, and `revoke()`:
     - Round-trip against an in-memory mock Keychain dictionary (`{(service, account): share_b64}`), confirming `revoke()` deletes both `<slot_id>:tap` and `<slot_id>:session` and succeeds idempotently when called twice.
   - Test end-to-end Split-Key Vault v2 integration:
     - Using `PR-05`'s `Vault` (or slot wrapping APIs) + `MacOSTouchIDProvider` wired to an in-memory fake helper dictionary, enroll a `"macos_touchid"` slot alongside `"master-password"`, store a v2 secret for `"pi"`, unlock `"pi"` via the Touch ID split-key (`Share_session XOR Share_tap`) flow, revoke the Touch ID slot, confirm Keychain shares are wiped, and confirm Master Password fallback still unlocks `"pi"`.
   - Test `ProviderRegistry`:
     - Confirm `ProviderRegistry` registers `MacOSTouchIDProvider` as primary default presence provider on Darwin.

## 4. Verification, Cryptographic Receipt & Issue Surfacing

- Run `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v` and confirm all tests pass without interactive dialogs.
- Run `pa wo verify WO-06.2` to stamp the cryptographic verification receipt and commit `WO-06.2: MacOSTouchIDProvider Split-Key UnlockProvider, Headless Detection & ProviderRegistry Wiring`.
- If any blocker requires modifying files outside `allowed_files`, stop and escalate cleanly via `pa escalate --to-pa --wo-id WO-06.2 --summary "..."`.

## Completion Report
<!-- Written by the Tier 3 Worker at task completion -->

### Summary of Changes
1. **`key_manager/providers/macos.py` (new):** `MacOSTouchIDProvider` (`slot_type="macos_touchid"`, `label="Touch ID"`, `enforces_user_presence=True`) with injectable `bin_dir` / `helper_ensurer` / `helper_invoker` / `platform_name` / `environ`, `KEYCHAIN_SERVICE_PREFIX`, and `SHARE_LEN`. `_check_environment` checks for non-Darwin and for headless SSH (`SSH_CONNECTION`/`SSH_CLIENT`/`SSH_TTY`, with a `KM_ALLOW_TOUCHID_OVER_SSH=1` override). `probe()` never raises and degrades to `available=False` with a clear `detail`. `enroll`, `request_tap_share`, `store_session_share`, `load_session_share` and `revoke` follow the spec payloads and timeouts (10 s / 60 s / 15 s). Base64 shares are decoded through `bytearray` buffers that are zeroed in `finally:`, lengths are validated as 32 bytes, and error messages never contain share material. `_raise_for_helper_error` maps the canonical error codes; `revoke` treats `item_not_found` as success and is a no-op off-Darwin. On `load-session`, `interactive_not_allowed` (the cdhash-change-after-rebuild case) maps to a `ProviderError` asking to re-enroll or use the Master Password.
2. **`key_manager/providers/__init__.py`:** re-exports `MacOSTouchIDProvider`. `_DEFAULT_PROVIDER_IMPORTS` now points at `key_manager.providers.macos` (previously the nonexistent `.macos_touchid`) and is platform-gated (macOS = `darwin`, listed first; Windows Hello = `win32`; FIDO2 = any). `register(provider, *, probe=True)` gains `probe=False`, which validates the declared `enforces_user_presence` attribute instead of probing. `discover_default_providers(*, platform_name=None)` uses `probe=False` and skips providers that fail to construct, so MCP server startup never executes or compiles the helper. Explicit-provider construction and registration from PR-05 are unchanged.
3. **`tests/test_macos_provider.py` (new, 60 tests):** fully mocked `FakeHelper` with an in-memory Keychain dict. Covers the probe matrix, enroll (both `helper_mode` values, cancel, ID validation, environment refusal), request-tap (reason, fallbacks, every error code, timeout, build error, invalid/wrong-length shares never leaking), the session store/load/revoke round trip with an idempotent revoke, the end-to-end Vault v2 split-key flow with Master Password fallback, and registry wiring (Touch ID registered first on Darwin without any helper call; skipped off-Darwin).
4. **`tests/test_providers_base.py` (PA amendment esc_8c45d7865e2c):** the default-discovery test now calls `discover_default_providers(platform_name="linux")` so it is hermetic; its other assertions are unchanged.

### Verification Results
- `.venv/bin/python -m pytest -v`: fully green (see receipt). I also ran the whole suite (minus the WO-06.1 tmp_path smoke tests) with `KEY_MANAGER_DIR` pointed at an empty temp dir: no `bin/` directory was created there, so no other test ensures, compiles or runs the real helper.

### Notes / Deviations
- Before the amendment, one full pytest run executed the PR-05 discovery test against the real provider. That probe compiled the helper into `~/.key-manager/bin` (`km-darwin-auth`, `.sha256` sidecar, `.swift-module-cache`). It was non-interactive (probe only). Per PA direction these artifacts were left in place.
- `enroll` does not send `helper_mode` (the spec payload omits it), so the helper defaults to `la_keychain`; the provider records the `helper_mode` reported by the helper.
- `enroll` checks that any echoed `share_b64` matches the generated share; if the helper does not echo it, the generated share is used.

### Distillation Notes
- **decisions_made:** registering default providers without a probe (checking the `enforces_user_presence` attribute) keeps server startup free of subprocesses and swiftc; live availability is still checked in `get_available` / `probe_all`. `discover_default_providers` takes a `platform_name` kwarg so tests can be hermetic.
- **dead_ends:** an unconditional default registration that probes at registration time would compile swiftc during server import/tests, so it was rejected.

