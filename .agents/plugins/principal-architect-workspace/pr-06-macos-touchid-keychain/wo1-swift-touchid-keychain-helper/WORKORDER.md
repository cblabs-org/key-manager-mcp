---
schema_version: 1
wo_id: WO-06.1
pr_id: PR-06
title: Native Swift Touch ID & Keychain Helper, On-Demand SHA-256 Builder & Darwin
  Probe Smoke Tests
complexity: architect
status: COMPLETED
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
completion:
  status: COMPLETED
  attempt_num: 3
  receipt_id: rcpt_e70229d6f9fb
  commit_sha: 3bbfc68b3e58658f5e340db1186be594ceb37cdc
  files_modified:
  - .gitignore
  - key_manager/macos_helper.py
  - native/macos/km-darwin-auth.swift
  - pyproject.toml
  - scripts/build_macos_helper.py
  - tests/test_macos_helper_build.py
  verification_summary: '/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
    -m pytest -v: ============================= 473 passed in 29.34s ============================='
  out_of_scope_findings: []
  escalation_request: null
  decisions_made: []
  dead_ends: []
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

### Summary of Changes
1. **Native Swift helper (`native/macos/km-darwin-auth.swift`):** imports only `Foundation`, `LocalAuthentication`, `Security`; rejects every argv argument except `--version` with `invalid_request`; reads ≤ 65536 B JSON from stdin; implements `probe` / `enroll` / `store-share` / `request-tap` / `load-session` / `delete` with canonical `LAError`/`OSStatus` → `error_code` mapping, `memset_s` zeroing of every `Data`/`[UInt8]` share buffer in `defer`, and a Swift-6-safe `@unchecked Sendable` box + `DispatchSemaphore` wrapper around `evaluatePolicy`. No mutable top-level globals (entry is `exit(runHelper())`). Compiles warning-free under `/usr/bin/swiftc -O` (Apple Swift 6.4.2, arm64) and type-checks under `-swift-version 6`.
2. **Builder / verifier / runner (`key_manager/macos_helper.py`):** `HelperBuildError`, `HelperInvocationError`, constants, `resolve_swift_source_path`, `compute_file_sha256`, `verify_helper_integrity` (symlink / mode `& 0o077` / `X_OK` / JSON-or-whitespace sidecar of source + binary digests), `ensure_macos_helper` (0o700 bin dir, writable `-module-cache-path`, fresh-inode temp output, `os.replace`, 0o600 atomic sidecar, temp cleanup on any failure), and `invoke_macos_helper` (argv `[helper]` only, JSON over stdin/stdout, zeroed `bytearray` request/response buffers, sanitized errors that redact `share_b64` and never include raw stdout).
3. **Build CLI (`scripts/build_macos_helper.py`):** `main(argv)` with `--bin-dir/--source/--swiftc/--force/--check-only/--probe/--json`; off-Darwin it emits `{"ok": false, "skipped": true, "reason": "non-darwin"}` and exits 0 (1 with `--check-only`).
4. **Hygiene:** `.gitignore` gets `native/macos/build/`, `native/macos/km-darwin-auth`, `*.dSYM/`, `.swiftpm/` (existing lines kept). `pyproject.toml` only gets a comment; packaging entries are unchanged.
5. **Tests (`tests/test_macos_helper_build.py`, 39 tests):** integrity matrix, mocked-swiftc builder lifecycle, invocation through dummy 0o700 Python helpers (argv length 1, stdin request, share absent from env/argv/error text, timeout, malformed output, insecure-helper rejection), build-script modes, a source contract check (probe body has no `evaluatePolicy` / `SecItemAdd` / `SecItemDelete`), and a live Darwin smoke test (real swiftc compile into `tmp_path`, cache hit with the same inode and mtime, `probe`, unknown action, missing-field / short-share validation, argv secret rejection, `--version`). Pytest never shows a Touch ID or Keychain dialog: keychain actions only run against mocks or dummy helpers, and the invalid requests fail validation before any LA or Keychain call.

### Verification Results
- `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`: **473 passed** (434 upstream + 39 new), 0 failures, no interactive prompts.
- Live probe on this Mac: `biometry_type=touch_id`, `can_evaluate_biometrics=true`, `data_protection_keychain=false`, `preferred_helper_mode=la_keychain`.

### How the ad-hoc signed helper enforces user presence (no `.userPresence` entitlement)
- An ad-hoc `swiftc` binary has no `keychain-access-groups` / `application-identifier` entitlement. That means it cannot use the Data Protection keychain with `SecAccessControl(.userPresence)`: `SecItemAdd` returns `-34018`. So `probe` reports `la_keychain`, and `enroll` falls back to the login keychain.
- In `la_keychain` mode, the **helper enforces presence itself**. `enroll` and `request-tap` create a fresh `LAContext` (`touchIDAuthenticationAllowableReuseDuration = 0`, `interactionNotAllowed = false`) and block on `evaluatePolicy(.deviceOwnerAuthentication)`. This accepts Touch ID, Apple Watch, or the login password. The helper runs `SecItemAdd` / `SecItemCopyMatching` **only after** `success == true`. If authentication fails or is cancelled, it returns `{"ok": false}` and never touches the share.
- The login-keychain item is protected by the legacy keychain ACL. That ACL trusts the creating binary's code identity, which for an ad-hoc build is its cdhash. Other processes trying to read the item get a macOS keychain-access dialog; they cannot read it silently. This is **software-enforced, not Secure Enclave-enforced**. Any code that can run as the helper (same cdhash) and skip its LA gate could read `Share_tap` without a tap. The split-key design still requires `Share_session`, which lives only in RAM/session storage, as well as `Share_tap`.
- `se_data_protection` mode, where the keychain itself enforces `.userPresence`, turns on automatically only when the binary carries those entitlements (e.g. a future Developer-ID-signed build). `request-tap` in that mode falls back to the LA-gate + login-keychain path on `-34018` / `-25300`.

### Deviations from the WO spec
- **Probe detection method:** `probe` detects Data Protection keychain capability by reading its own entitlements (`SecTaskCreateFromSelf` + `SecTaskCopyValueForEntitlement`), not with a dummy `SecItemCopyMatching`. I tried the dummy query on this Mac: it returned `errSecItemNotFound` even for the unentitled ad-hoc build, which would wrongly report `se_data_protection`. Entitlement inspection is still read-only and non-interactive.
- **Darwin check moved earlier:** `ensure_macos_helper` checks `sys.platform == "darwin"` *before* creating directories or checking the cache (the spec ordered it after the cache check). Off-Darwin calls therefore fail cleanly with no filesystem side effects.
- **`enroll` honours an optional `helper_mode`:** it defaults to `la_keychain`; Data Protection is tried only when `se_data_protection` is requested ("when requested/available"). The response's `helper_mode` reports the mode actually used.
- **Accessibility retry:** `storeLegacy` retries `SecItemAdd` without `kSecAttrAccessible` if a file-based keychain returns `errSecParam`.
- **Exit codes:** the helper exits 0 on success, 1 on auth/keychain errors and 2 on `invalid_request`. The Python runner parses stdout whatever the exit code is.
- **Known limitation (shares in Swift `String`):** the base64 share in the JSON *response* passes through a Swift `String` / `NSDictionary`, which cannot be zeroed. Only the raw `Data` buffers and the serialized output `Data` are wiped.
- **Known limitation (rebuild changes the cdhash):** after a rebuild (source change), the login-keychain ACL no longer matches. `load-session` then returns `interactive_not_allowed`, and `request-tap` may show a one-time "allow access" keychain dialog. WO-06.2 / the provider should re-enroll or handle this.

### Distillation Notes
- **decisions_made:**
  - `SecTask` entitlement inspection instead of a dummy DP-keychain query for `probe` (see Deviations).
  - LAError codes mapped via `LAError.Code` cases; `biometryType` mapped via raw values (1 touch, 2 face, 4 optic) so the code builds on any SDK.
  - Mocked tests monkeypatch `macos_helper.sys.platform = "darwin"` plus a fake `swiftc` file, so they run on Linux CI too.
- **dead_ends:**
  - Dummy `SecItemCopyMatching(kSecUseDataProtectionKeychain: true)` as an entitlement probe returns `-25300` for unentitled ad-hoc binaries, so it is not a reliable signal.
