---
schema_version: 1
pr_id: PR-06
github_pr: 6
audit_round: 1
head_sha: 2d108c046c3b984926f53b742bb995678acb82ce
auditor_harness: antigravity
verdict: APPROVED
findings: []
---

<!-- pa:audit pr_id=PR-06 round=1 head_sha=2d108c046c3b984926f53b742bb995678acb82ce verdict=APPROVED blocking=0 major=0 minor=0 -->

**Audit Verdict:** APPROVED (0 blocking, 0 non-blocking)

# Cold-Firewall Audit Report — PR-06 (Round 1)

**PR:** `PR-06` (`pr-06-macos-touchid-keychain`, GitHub PR #6)
**Branch:** `feat/pr-06-macos-touchid-keychain` (base: `feat/pr-05-vault-v2-core-and-hardening`)
**Audited HEAD SHA:** `2d108c046c3b984926f53b742bb995678acb82ce`
**Verdict:** `APPROVED`



## 1. Verification Floor & Runtime Checks

- `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`: **557 passed in 30.67s** (`0` failures, `0` skipped; up from `434` tests in `PR-05`, adding `123` new tests across `tests/test_macos_helper_build.py`, `tests/test_macos_provider.py`, and `tests/test_sleep_monitor.py`).
- Live Darwin smoke test (`test_live_darwin_compile_and_probe`): compiled `native/macos/km-darwin-auth.swift` with `/usr/bin/swiftc -O` into a `tmp_path` directory (`0o700` binary, `0o600` `.sha256` sidecar), verified cache hit (`st_ino`, `st_mtime_ns`), executed non-interactive `probe`, verified `invalid_request` rejections for unknown actions/missing fields/bad share lengths/`argv` secrets, and verified `--version` with zero GUI dialogs.
- Product working tree hygiene: `git status --porcelain` is completely clean after running the full verification floor.



## 2. Five-Axis Evaluation

1. **Spec Alignment (`spec_alignment`):**
   - **Native Swift helper & on-demand builder (`native/macos/km-darwin-auth.swift`, `key_manager/macos_helper.py`, `scripts/build_macos_helper.py`):** Implements all structured stdin/stdout JSON subcommands (`probe`, `enroll`, `store-share`, `request-tap`, `load-session`, `delete`) using only `Foundation`, `LocalAuthentication`, and `Security`; compiles on demand into `~/.key-manager/bin/km-darwin-auth` (`0o700`) with fresh-inode `os.replace()` and `-module-cache-path`, verified against a dual `source_sha256` + `binary_sha256` sidecar (`0o600`); provides standalone `scripts/build_macos_helper.py` CLI (`--bin-dir`, `--source`, `--swiftc`, `--force`, `--check-only`, `--probe`, `--json`) with clean off-Darwin skip behavior.
   - **`MacOSTouchIDProvider` & `ProviderRegistry` (`key_manager/providers/macos.py`, `key_manager/providers/__init__.py`):** Implements `MacOSTouchIDProvider` (`slot_type="macos_touchid"`, `label="Touch ID"`, `enforces_user_presence=True`) conforming to `UnlockProvider` (`PROGRAM.md` §2.B) and `server.py` call sites (`enroll`, `request_tap_share`, `store_session_share`, `load_session_share`, `revoke`, `probe`). Registers `MacOSTouchIDProvider` first as the primary default presence provider on Darwin via `ProviderRegistry.discover_default_providers()` (`probe=False` attribute check so server startup never executes/compiles `swiftc`).
   - **System-sleep vs. screen-lock monitor (`key_manager/sleep_monitor.py`, `key_manager/server.py`):** Implements `SleepMonitor` using `CLOCK_UPTIME_RAW` (fallback `time.monotonic()`) vs. wall-clock drift plus Darwin `/usr/sbin/sysctl -n kern.waketime`, coalescing wake events into `SleepWakeEvent`. Wires `sleep_monitor.start()` / `sleep_monitor.stop()` into `server._startup()` / `server._shutdown()` and implements `_handle_system_sleep_wake()` to selectively unload `lock_on_sleep == True` services (plus `PrivateSshAgent.unload_service` for SSH services) and seal `VaultSessionStore` when `auto_lock_on_system_sleep` is enabled.

2. **System Invariants (`invariants`):**
   - **Zero `argv`/env secrets & one-way secret flow (Invariants 1–2):** `km-darwin-auth` rejects any CLI argument other than `--version` with `invalid_request`. `invoke_macos_helper` executes `[str(resolved)]` with zero flags, encodes payloads and decodes stdout inside mutable `bytearray` buffers wiped in `finally:`, and scrubs `share_b64` from sanitized error messages. In Swift, raw 32-byte `Data`/`[UInt8]` buffers and serialized output `Data` are wiped via `memset_s` in `defer` blocks; in Python, `MacOSTouchIDProvider` zeros temporary decoded `bytearray` shares via `zero_bytes` in `finally:` and clears request/response `share_b64` fields.
   - **Per-unlock User Presence (Invariant 4):** Both `enroll` and `request-tap` in `la_keychain` mode create a fresh `LAContext` with `touchIDAuthenticationAllowableReuseDuration = 0` and `interactionNotAllowed = false` and enforce `evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)` before touching the Keychain (`se_data_protection` uses `SecAccessControl(.userPresence)` when entitled). `load-session` uses `interactionNotAllowed = true` and is never used as a single-factor unlock.
   - **Anti-fatigue sleep vs. display-lock invariant (Invariants 3 & 9):** `CLOCK_UPTIME_RAW` and `kern.waketime` ignore display sleep and macOS screen lock. On genuine system sleep wake, `_handle_system_sleep_wake` leaves `lock_on_sleep == False` services (e.g., `4h` `"pi"` sessions) unlocked in `CredentialStore` and `PrivateSshAgent`, while unloading only `lock_on_sleep == True` services and sealing `VaultSessionStore` when `auto_lock_on_system_sleep` is enabled, emitting sanitized `system_sleep_lock` audit events.
   - **MCP App security invariants (Invariant 10):** No changes to `_require_ui_client`, `structured_output=False`, `ui://` CSP bundles, `UnlockRateLimiter`, SSRF guards, or `scrub_secrets`.

3. **Edge Cases (`edge_cases`):**
   - **Headless / non-Darwin / entitlement degradation:** `MacOSTouchIDProvider.probe()` never raises and degrades cleanly (`available=False`) off-Darwin, under `SSH_CONNECTION`/`SSH_CLIENT`/`SSH_TTY` (unless `KM_ALLOW_TOUCHID_OVER_SSH=1`), or on helper build/invocation failure. `km-darwin-auth` checks entitlements via `SecTaskCopyValueForEntitlement` (avoiding unreliable dummy `SecItemCopyMatching` `-25300` false positives) and falls back cleanly from `-34018` to `la_keychain`.
   - **Rebuild `cdhash` drift & integrity checks:** `verify_helper_integrity` rejects symlinks, group/world-accessible modes (`mode & 0o077 != 0`), missing sidecars, source edits, and tampered binaries; `MacOSTouchIDProvider.load_session_share` maps `interactive_not_allowed` (e.g., post-rebuild login Keychain ACL mismatch) to a clear `ProviderError` directing re-enrollment or Master Password fallback.
   - **Clock & concurrency edge cases:** `SleepMonitor` handles backward NTP wall-clock adjustments without false triggers, coalesces simultaneous `clock_drift` + `kern_waketime` signals into one event, avoids spawning `sysctl` at module import time, and catches probe/callback exceptions so the daemon thread never dies.

4. **Test Quality (`test_quality`):**
   - **Zero interactive dialogs:** All Keychain/Touch ID mutations run against dummy helpers or in-memory `FakeHelper` mocks; live Darwin smoke tests exercise only compilation, cache hit, `probe`, and early `invalid_request` validation.
   - **Coverage & determinism:** `tests/test_macos_helper_build.py` (39 tests), `tests/test_macos_provider.py` (60 tests, including end-to-end Vault v2 split-key unlock + revocation + Master Password fallback and `ProviderRegistry` wiring), and `tests/test_sleep_monitor.py` (24 tests, including simulated 4h display-sleep jitter, backward NTP adjustment, lid-close drift, brief `kern.waketime` sleep, coalescing, `_handle_system_sleep_wake`, and `_startup`/`_shutdown` thread cleanup) are deterministic and subprocess-free where mocked.

5. **Scope Hygiene (`scope_hygiene`):**
   - Cumulative product diff (`git diff --name-only feat/pr-05-vault-v2-core-and-hardening..HEAD`) modifies only `.gitignore`, `pyproject.toml`, `native/macos/km-darwin-auth.swift`, `scripts/build_macos_helper.py`, `key_manager/{macos_helper.py,server.py,sleep_monitor.py}`, `key_manager/providers/{__init__.py,macos.py}`, and `tests/test_{macos_helper_build,macos_provider,providers_base,sleep_monitor}.py` — all strictly inside `PR-06` `charter.allowed_modules` — alongside PA governance artifacts under `.agents/plugins/principal-architect-workspace/pr-06-macos-touchid-keychain/`.
