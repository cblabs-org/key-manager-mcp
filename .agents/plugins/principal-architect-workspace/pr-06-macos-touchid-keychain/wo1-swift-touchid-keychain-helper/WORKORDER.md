---
schema_version: 1
wo_id: WO-06.1
pr_id: PR-06
title: Native Swift Touch ID & Keychain Helper, On-Demand SHA-256 Builder & Darwin
  Probe Smoke Tests
complexity: architect
status: PENDING
allowed_files:
- native/macos/km-darwin-auth.swift
- key_manager/macos_helper.py
- scripts/build_macos_helper.py
- pyproject.toml
- .gitignore
- tests/test_macos_helper_build.py
forbidden_files:
- key_manager/server.py
- key_manager/providers/macos.py
- key_manager/providers/__init__.py
- key_manager/sleep_monitor.py
- key_manager/ui_dist/vault.html
- key_manager/ui_dist/unlock-card.html
required_skills: []
verification_command: /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
  -m pytest -v
max_attempts: 5
max_structural_failures: 2
spec_hash: 537ad81c25132ae4f4c4d8ad09a51a51102d7ea0e1668afbf56840105d947b46
completion: null
---

# WO-06.1 — Native Swift Touch ID & Keychain Helper, On-Demand SHA-256 Builder & Darwin Probe Smoke Tests

## 1. Role & Objective

Implement the self-contained macOS native Swift Touch ID & Keychain CLI helper (`native/macos/km-darwin-auth.swift`), the runtime SHA-256 integrity verifier / on-demand `/usr/bin/swiftc -O` builder and stdin/stdout JSON IPC runner (`key_manager/macos_helper.py`), the standalone build CLI utility (`scripts/build_macos_helper.py`), packaging/gitignore hygiene updates (`pyproject.toml`, `.gitignore`), and comprehensive unit + non-interactive Darwin `swiftc` compile & `probe` smoke tests (`tests/test_macos_helper_build.py`).

## 2. Strict Boundary Box & Constraints

- **Allowed files:**
  - `native/macos/km-darwin-auth.swift`
  - `key_manager/macos_helper.py`
  - `scripts/build_macos_helper.py`
  - `pyproject.toml`
  - `.gitignore`
  - `tests/test_macos_helper_build.py`
- **Forbidden files:** `key_manager/server.py`, `key_manager/providers/macos.py`, `key_manager/providers/__init__.py`, `key_manager/sleep_monitor.py`, `key_manager/ui_dist/**`, and any file outside `allowed_files`.
- **Zero Secrets on `argv` or Environment Variables (`PROGRAM.md` Invariant #1 & `PR-06` §2):**
  - 32-byte key shares (`Share_session`, `Share_tap`, `share_b64`) MUST flow exclusively over `stdin` and `stdout` JSON pipes between Python and `km-darwin-auth` (`0o700` binary). Never pass or accept key shares on CLI arguments (`argv`) or environment variables where `ps` could observe them.
  - Never echo `share_b64` or raw share bytes in error messages, logs, or `stderr`.
- **No Interactive Prompts in Automated Tests (`PR-06` §2):**
  - Automated `pytest` runs MUST NEVER trigger a live macOS Touch ID, Apple Watch, System Password, or Keychain authorization dialog. Live Darwin smoke tests MUST exercise only compilation and the non-interactive `probe` (and invalid-request validation) path.
- **Swift 6 & Apple Silicon (`arm64`) Compatibility:**
  - `native/macos/km-darwin-auth.swift` MUST compile cleanly under `/usr/bin/swiftc -O` on modern Apple Swift 5.x and 6.x toolchains without strict-concurrency errors (avoid mutable top-level global variables; use an `@unchecked Sendable` result box + `DispatchSemaphore` around `LAContext.evaluatePolicy`).
  - When compiling `km-darwin-auth`, always compile into a fresh temporary file in the target `bin_dir` (new inode), `chmod 0o700`, and atomically `os.replace()` onto `km-darwin-auth` so Apple Silicon kernel `amfid` vnode code-signature caching never kills an overwritten Mach-O inode with `SIGKILL`. Always pass `-module-cache-path` pointing to a writable directory so sandboxed environments never fail writing to system Swift module caches.

## 3. Line-Item Instructions

1. **Self-Contained Swift Helper (`native/macos/km-darwin-auth.swift`):**
   - Import only Apple system frameworks: `Foundation`, `LocalAuthentication`, and `Security`.
   - Enforce zero-secret CLI invocation: if `CommandLine.arguments.count > 1`, reject any argument other than an optional read-only `--version` flag with structured JSON `{"ok": false, "error_code": "invalid_request", "error": "Arguments not permitted; pass JSON request on stdin"}`.
   - Read up to `65536` bytes of UTF-8 JSON from `FileHandle.standardInput` and decode a dictionary/struct containing `"action"` (`String`).
   - Implement a memory-zeroing helper in Swift for mutable `Data` / `[UInt8]` buffers (`withUnsafeMutableBytes { ptr in if let base = ptr.baseAddress { _ = memset_s(base, ptr.count, 0, ptr.count) } }`) and zero all decoded/retrieved 32-byte share buffers in `defer` blocks before exiting.
   - Support the following structured JSON subcommands (`"action"`):
     - **`"probe"`** (strictly non-interactive):
       - Create `LAContext()`, call `canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &bioErr)` and `canEvaluatePolicy(.deviceOwnerAuthentication, error: &ownerErr)` (never `evaluatePolicy`!).
       - Map `context.biometryType` to `"touch_id"`, `"optic_id"`, `"face_id"`, or `"none"`.
       - Check non-interactively whether Data Protection Keychain operations are entitled (or report `data_protection_keychain: Bool` and `preferred_helper_mode: "se_data_protection" | "la_keychain"`, defaulting safely to `"la_keychain"` for ad-hoc `swiftc` builds without Apple Developer entitlements).
       - Return:
         ```json
         {
           "ok": true,
           "helper_version": 1,
           "can_evaluate_biometrics": true,
           "can_evaluate_device_owner": true,
           "biometry_type": "touch_id",
           "data_protection_keychain": false,
           "preferred_helper_mode": "la_keychain",
           "detail": "Touch ID ready"
         }
         ```
         (Adjusting `can_evaluate_*`, `biometry_type`, and `detail` accurately based on the machine's `LAContext` result without failing `"ok"` when probing a Mac without Touch ID hardware—only setting `can_evaluate_biometrics: false` and `can_evaluate_device_owner: <bool>` with human-readable `detail`.)
     - **`"enroll"`**:
       - Request fields: `keychain_service` (non-empty `String`, e.g. `"com.antigravity.key-manager.<vault_id>"`), `account` (non-empty `String`, e.g. `"<slot_id>:tap"`), `label` (`String`, default `"Key Manager Touch ID"`), `reason` (non-empty `String`), and optional `share_b64` (`String`; if provided, must decode to exactly 32 bytes; if omitted, generate 32 random bytes via `SecRandomCopyBytes(kSecRandomDefault, 32, ...)`).
       - Evaluate live user presence first via a fresh `LAContext` (`context.touchIDAuthenticationAllowableReuseDuration = 0`, `context.interactionNotAllowed = false`) calling `context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)`. If authentication fails or is cancelled, map the `LAError` and return `{"ok": false, ...}` without writing to Keychain.
       - Store the 32-byte `Share_tap` in macOS Keychain (`kSecClassGenericPassword`, `kSecAttrService: keychain_service`, `kSecAttrAccount: account`, `kSecAttrLabel: label`, `kSecValueData: shareData`):
         - Attempt Data Protection Keychain (`kSecUseDataProtectionKeychain: true` + `SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .userPresence, &acErr)`) first when requested/available; if `SecItemAdd` returns `errSecMissingEntitlement` (`-34018`), fall back cleanly to standard login Keychain with `kSecAttrAccessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (`helper_mode = "la_keychain"`), deleting any pre-existing `(keychain_service, account)` item first (`SecItemDelete`) so re-enrollment succeeds atomically.
       - Return `{"ok": true, "share_b64": "<base64 32B>", "helper_mode": "la_keychain" | "se_data_protection"}`.
     - **`"store-share"`**:
       - Request fields: `keychain_service` (non-empty `String`), `account` (non-empty `String`, e.g. `"<slot_id>:session"`), `label` (`String`, default `"Key Manager Session Share"`), `share_b64` (base64 `String` decoding to exactly 32 bytes).
       - Store the 32-byte `Share_session` in macOS Keychain (`kSecClassGenericPassword`, `kSecAttrService`, `kSecAttrAccount`, `kSecAttrLabel`, `kSecAttrAccessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, `kSecValueData`), replacing any existing item for `(keychain_service, account)`.
       - Return `{"ok": true}`.
     - **`"request-tap"`**:
       - Request fields: `keychain_service` (non-empty `String`), `account` (non-empty `String`), `reason` (non-empty `String`, e.g. `"Unlock 'pi' for 4h in Key Manager"`), optional `helper_mode` (`"la_keychain"` default or `"se_data_protection"`).
       - **Mandatory Per-Unlock Live Presence (`PROGRAM.md` Invariant #4):**
         - Create a fresh `LAContext` with `touchIDAuthenticationAllowableReuseDuration = 0` and `interactionNotAllowed = false`.
         - If `helper_mode == "se_data_protection"`, query `SecItemCopyMatching` with `kSecUseDataProtectionKeychain: true`, `kSecUseAuthenticationContext: context`, and `context.localizedReason = reason` (falling back to `"la_keychain"` evaluation + lookup if `-34018` / `-25300` on standard keychain).
         - In `"la_keychain"` mode, **first** run `context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)` and verify `success == true` **before** calling `SecItemCopyMatching` (`kSecClassGenericPassword`, `kSecAttrService`, `kSecAttrAccount`, `kSecReturnData: true`, `kSecMatchLimit: kSecMatchLimitOne`). Never return `Share_tap` without live presence verification succeeding first.
       - Validate retrieved data is 32 bytes and return `{"ok": true, "share_b64": "<base64 32B>"}`.
     - **`"load-session"`**:
       - Request fields: `keychain_service` (non-empty `String`), `account` (non-empty `String`).
       - Read `(keychain_service, account)` non-interactively (`LAContext` with `interactionNotAllowed = true` passed via `kSecUseAuthenticationContext` so a locked login keychain returns `"interactive_not_allowed"` immediately instead of blocking headless callers), validate 32-byte length, and return `{"ok": true, "share_b64": "<base64 32B>"}`.
     - **`"delete"`**:
       - Request fields: `keychain_service` (non-empty `String`), and either `accounts` (`[String]`) or `account` (`String`).
       - Delete matching items across standard Keychain (and Data Protection Keychain best-effort, ignoring `-34018` and `errSecItemNotFound` `-25300`), returning `{"ok": true, "deleted_count": <int>}`.
   - **Canonical Error Mapping:**
     - Map `LAError` and `OSStatus` errors to structured JSON `{"ok": false, "error_code": "...", "os_status": <int_or_null>, "error": "<sanitized description>"}` using canonical codes:
       - `"user_cancelled"` (`LAError.userCancel`, `LAError.appCancel`, `LAError.systemCancel`, `errSecUserCanceled` `-128`)
       - `"interactive_not_allowed"` (`LAError.interactiveNotAllowed`, `errSecInteractionNotAllowed` `-25308`)
       - `"biometry_lockout"` (`LAError.biometryLockout`)
       - `"biometry_not_available"` (`LAError.biometryNotAvailable`, `LAError.biometryNotEnrolled`, `LAError.passcodeNotSet`)
       - `"auth_failed"` (`LAError.authenticationFailed`, `errSecAuthFailed` `-25293`)
       - `"item_not_found"` (`errSecItemNotFound` `-25300`)
       - `"invalid_request"` (malformed JSON, unknown action, missing required field, invalid base64, or decoded share length `!= 32`)
       - `"keychain_error"` (any other non-zero `OSStatus`)

2. **On-Demand Builder, SHA-256 Verifier & Pipe IPC Runner (`key_manager/macos_helper.py`):**
   - Define `HelperBuildError(RuntimeError)` and `HelperInvocationError(RuntimeError)`.
   - Define constants:
     - `HELPER_BINARY_NAME = "km-darwin-auth"`
     - `HELPER_SHA256_NAME = "km-darwin-auth.sha256"`
     - `DEFAULT_SWIFTC_PATH = Path("/usr/bin/swiftc")`
   - Implement `resolve_swift_source_path(source_path: Path | None = None) -> Path`:
     - Check explicit `source_path`, then `KEY_MANAGER_DARWIN_SWIFT_SRC` env var if set, then `<repo_root>/native/macos/km-darwin-auth.swift` (resolved from `Path(__file__).resolve().parent.parent / "native" / "macos" / "km-darwin-auth.swift"`). Raise `HelperBuildError` with a clear message if not found.
   - Implement `compute_file_sha256(path: Path) -> str`:
     - Stream/read file bytes and return 64-char lowercase hex SHA-256 digest.
   - Implement `verify_helper_integrity(bin_dir: Path, source_path: Path) -> bool`:
     - Inspect `bin_path = bin_dir / HELPER_BINARY_NAME` and `sha_path = bin_dir / HELPER_SHA256_NAME`.
     - Return `False` if either does not exist, if `bin_path.is_symlink()` or `sha_path.is_symlink()`, if `not bin_path.is_file()`, if `(bin_path.stat().st_mode & 0o077) != 0` on POSIX, or if `not os.access(bin_path, os.X_OK)`.
     - Parse `sha_path` JSON (`{"source_sha256": "...", "binary_sha256": "..."}`, also tolerating `"<source_sha256> <binary_sha256>"` whitespace format); return `True` if and only if `source_sha256 == compute_file_sha256(source_path)` AND `binary_sha256 == compute_file_sha256(bin_path)`. (This guarantees both stale Swift source edits AND tampered/corrupted binaries on disk automatically rebuild!)
   - Implement `ensure_macos_helper(bin_dir: Path | None = None, *, source_path: Path | None = None, swiftc_path: Path | None = None, force: bool = False, timeout: float = 90.0) -> Path`:
     - Resolve `bin_dir` defaulting to `Path(os.environ.get("KEY_MANAGER_DIR", str(Path.home() / ".key-manager"))) / "bin"`.
     - Create `bin_dir` (`parents=True, exist_ok=True`) and enforce `0o700` on `bin_dir` (and `bin_dir.parent` if named `.key-manager` or newly created, avoiding `chmod` on shared `/tmp`).
     - Resolve `src = resolve_swift_source_path(source_path)`.
     - If `not force` and `verify_helper_integrity(bin_dir, src)` is `True`, return `bin_dir / HELPER_BINARY_NAME` immediately without invoking `swiftc`.
     - Verify `sys.platform == "darwin"` (raising `HelperBuildError("macOS Touch ID helper requires Darwin")` off-Darwin) and verify `swiftc = swiftc_path or DEFAULT_SWIFTC_PATH` exists and is executable (raising `HelperBuildError` if `swiftc` is unavailable).
     - Create a writable Swift module cache directory (`module_cache = bin_dir / ".swift-module-cache"`, `0o700`) and allocate a fresh temp output path inside `bin_dir` (`fd, tmp_str = tempfile.mkstemp(prefix=".km-darwin-auth-", dir=bin_dir); os.close(fd); Path(tmp_str).unlink(missing_ok=True)` so `swiftc` creates a fresh Mach-O inode).
     - Run `[str(swiftc), "-O", "-module-cache-path", str(module_cache), str(src), "-o", str(tmp_bin)]` with `capture_output=True, text=True, timeout=timeout`. On non-zero return code, timeout, or `OSError`, unlink `tmp_bin` and raise `HelperBuildError` including sanitized `stderr`.
     - `os.chmod(tmp_bin, 0o700)`, compute `source_sha = compute_file_sha256(src)` and `binary_sha = compute_file_sha256(tmp_bin)`, atomically `os.replace(tmp_bin, bin_path)`, `os.chmod(bin_path, 0o700)`, and atomically write `sha_path` (`0o600` temp file + `os.replace`) containing `json.dumps({"source_sha256": source_sha, "binary_sha256": binary_sha})`. Return `bin_path`.
   - Implement `invoke_macos_helper(payload: dict[str, Any], *, helper_path: Path | None = None, bin_dir: Path | None = None, timeout: float = 60.0) -> dict[str, Any]`:
     - Resolve `resolved_helper = helper_path if helper_path is not None else ensure_macos_helper(bin_dir=bin_dir)`.
     - Verify `resolved_helper` is a regular executable file (not a symlink) with `(st_mode & 0o077) == 0` on POSIX.
     - Encode `payload` to UTF-8 JSON inside a mutable `bytearray`, pass `bytes(req_buf)` to `subprocess.run([str(resolved_helper)], input=..., capture_output=True, timeout=timeout)` (strictly zero CLI flags and no secret env vars!), and zero-fill `req_buf` in `finally:`.
     - Parse `result.stdout` as a JSON `dict` (zero-filling any temporary stdout `bytearray` copy if used); if `TimeoutExpired`, invalid JSON, or missing dict output occurs, raise `HelperInvocationError` with a sanitized message that **never** contains `payload.get("share_b64")` or raw stdout secret strings.

3. **Standalone Build CLI Utility (`scripts/build_macos_helper.py`):**
   - Provide `main(argv: list[str] | None = None) -> int` with `argparse` flags:
     - `--bin-dir <path>` (optional override for `~/.key-manager/bin`)
     - `--source <path>` (optional override for `native/macos/km-darwin-auth.swift`)
     - `--swiftc <path>` (optional override for `/usr/bin/swiftc`)
     - `--force` (force recompilation even if SHA-256 matches)
     - `--check-only` (verify current helper integrity without compiling; exit `0` if valid, `1` if stale/missing)
     - `--probe` (after ensuring helper, run non-interactive `{"action": "probe"}` and report status)
     - `--json` (emit machine-readable JSON summary)
   - Off-Darwin (`sys.platform != "darwin"`), report clean skipped/unavailable status (`{"ok": false, "skipped": true, "reason": "non-darwin"}` in `--json` mode, exit `0` unless `--check-only` was requested) without crashing.

4. **Repository Hygiene (`pyproject.toml` & `.gitignore`):**
   - In `.gitignore`, append entries ignoring local Swift scratch/debug outputs (`native/macos/build/`, `native/macos/km-darwin-auth`, `*.dSYM/`, `.swiftpm/`) while keeping all existing `.gitignore` lines (`ui/node_modules/`, `ui/dist-tmp/`, etc.) intact.
   - Inspect `pyproject.toml`: ensure all existing packaging entries (including `ui_dist/*.html` tested by `tests/test_packaging.py` and any `PR-05` dependencies) remain intact; if adding sdist/package metadata comments or helper script references, verify `tests/test_packaging.py` passes completely.

5. **Unit & Live Darwin Non-Interactive Smoke Tests (`tests/test_macos_helper_build.py`):**
   - **Mocked / Cross-Platform Unit Tests:**
     - Test `compute_file_sha256` and `verify_helper_integrity`: returns `True` when `0o700` binary and both `source_sha256` and `binary_sha256` match; returns `False` when `.sha256` sidecar is missing, when Swift source bytes change, when binary bytes are tampered with, when binary permissions are `0o755` (group/world accessible), or when binary is a symlink.
     - Test `ensure_macos_helper` with mocked `subprocess.run`: compiles when missing, skips `swiftc` on cache hit, recompiles automatically when source changes or binary is modified, cleans up temp files and raises `HelperBuildError` when `swiftc` fails or is missing, and raises `HelperBuildError` cleanly when `sys.platform` is monkeypatched to `"linux"`.
     - Test `invoke_macos_helper` with a dummy `0o700` Python/shell script helper in `tmp_path`: confirms `argv` has zero flags (`len(argv) == 1`), JSON request arrives over `stdin`, JSON response is parsed from `stdout`, and timeout / malformed stdout errors never leak `share_b64`.
     - Test `scripts/build_macos_helper.py` `main()` (`--check-only`, `--json`, and non-Darwin graceful skip).
   - **Live Darwin `swiftc` + `probe` Smoke Test** (`@pytest.mark.skipif(sys.platform != "darwin" or not Path("/usr/bin/swiftc").exists(), reason="Requires macOS with /usr/bin/swiftc")`):
     - Compile the real `native/macos/km-darwin-auth.swift` into `tmp_path / ".key-manager" / "bin"` using `ensure_macos_helper`.
     - Assert binary exists with mode `0o700`, sidecar `.sha256` exists with mode `0o600`, and a second `ensure_macos_helper` call hits cache without recompiling (same `st_ino` / `st_mtime_ns`).
     - Run `invoke_macos_helper({"action": "probe"}, helper_path=bin_path)` and assert `resp["ok"] is True`, `resp["helper_version"] == 1`, `resp["biometry_type"] in {"touch_id", "optic_id", "face_id", "none"}`, and `resp["preferred_helper_mode"] in {"la_keychain", "se_data_protection"}` (100% non-interactive, zero GUI prompts!).
     - Run `invoke_macos_helper({"action": "unknown-action"}, helper_path=bin_path)` and assert `resp["ok"] is False` and `resp["error_code"] == "invalid_request"`.
     - Run `subprocess.run([str(bin_path), "--share", "secret"], capture_output=True, text=True)` and assert `argv` secret rejection (`"ok": false`, `"error_code": "invalid_request"`).

## 4. Verification, Cryptographic Receipt & Issue Surfacing

- Run `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v` and confirm the entire test suite (all upstream tests + `tests/test_macos_helper_build.py`) passes with zero interactive prompts.
- Run `pa wo verify WO-06.1` to stamp the cryptographic verification receipt and commit `WO-06.1: Native Swift Touch ID & Keychain Helper, On-Demand SHA-256 Builder & Darwin Probe Smoke Tests`.
- If any blocker requires modifying files outside `allowed_files`, stop and escalate cleanly via `pa escalate --to-pa --wo-id WO-06.1 --summary "..."`.

## Completion Report
<!-- Written by the Tier 3 Worker at task completion -->

_Pending execution._
