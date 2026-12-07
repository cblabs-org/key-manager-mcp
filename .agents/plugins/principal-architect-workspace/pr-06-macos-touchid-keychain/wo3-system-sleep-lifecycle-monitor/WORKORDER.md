---
schema_version: 1
wo_id: WO-06.3
pr_id: PR-06
title: System-Sleep vs. Screen-Lock Lifecycle Monitor & Server Wake Auto-Lock Integration
complexity: standard
status: COMPLETED
allowed_files:
- key_manager/sleep_monitor.py
- key_manager/server.py
- tests/test_sleep_monitor.py
forbidden_files:
- native/macos/km-darwin-auth.swift
- key_manager/macos_helper.py
- key_manager/providers/macos.py
- key_manager/providers/__init__.py
- pyproject.toml
- .gitignore
required_skills:
- mcp-app-development
verification_command: /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
  -m pytest -v
max_attempts: 5
max_structural_failures: 2
spec_hash: ca4c3ba209debd06ffb1b4936bff2b8cb6acaef00831d777f24da602e79ede70
completion:
  status: COMPLETED
  attempt_num: 2
  receipt_id: rcpt_3d1f368e14e5
  commit_sha: 5b5d2853f0773ca57f5977b2a29654aaa7ab558f
  files_modified:
  - key_manager/server.py
  - key_manager/sleep_monitor.py
  - tests/test_sleep_monitor.py
  verification_summary: '/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
    -m pytest -v: ============================= 557 passed in 29.72s ============================='
  out_of_scope_findings: []
  escalation_request: null
  decisions_made: []
  dead_ends: []
---

# WO-06.3 — System-Sleep vs. Screen-Lock Lifecycle Monitor & Server Wake Auto-Lock Integration

## 1. Role & Objective

Implement `SleepMonitor` in `key_manager/sleep_monitor.py` to distinguish **full system suspend/sleep** (e.g., laptop lid closed) from **display sleep / screen lock** (so multi-hour background tasks like `4h` Raspberry Pi builds are never interrupted by screen lock!), wire system-sleep wake selective auto-locking (`lock_on_sleep=True` services + SSH key removal from `PrivateSshAgent`, `VaultSessionStore` sealing when `auto_lock_on_system_sleep=True`, and sanitized `AuditLog` events) into `key_manager/server.py` (`_startup()` / `_shutdown()`), and verify all sleep/wake lifecycle invariants in `tests/test_sleep_monitor.py`.

## 2. Strict Boundary Box & Constraints

- **Allowed files:**
  - `key_manager/sleep_monitor.py`
  - `key_manager/server.py`
  - `tests/test_sleep_monitor.py`
- **Forbidden files:** `native/macos/km-darwin-auth.swift`, `key_manager/macos_helper.py`, `key_manager/providers/**`, `key_manager/store.py`, `key_manager/vault.py`, `key_manager/ssh.py`, `pyproject.toml`, `.gitignore`, and any file outside `allowed_files`.
- **Inspect Landed `PR-05` `server.py`, `store.py`, `ssh.py`, & `vault.py` First:**
  - Read `key_manager/server.py`, `key_manager/store.py`, `key_manager/ssh.py`, and `key_manager/vault.py` (as landed by `PR-05`) before editing `server.py` so `SleepMonitor`'s wake callback uses the exact landed `CredentialEntry.pinned_policy`, `PrivateSshAgent`, `VaultSessionStore`, `Vault` v2 metadata (`auto_lock_on_system_sleep`), and `AuditLog.record(...)` APIs.
- **Anti-Fatigue Invariant (`PROGRAM.md` Invariants #3 & #9):**
  - Display sleep, screensaver activation, or macOS screen lock while the CPU remains awake MUST NEVER trigger `SleepMonitor` wake locking.
  - Even on a genuine full system suspend/sleep wake, services with `lock_on_sleep == False` (the default, e.g., a `4h` `"pi"` session) MUST remain unlocked in `CredentialStore` and `PrivateSshAgent` until their normal TTL expires! Only services with `lock_on_sleep == True` are unloaded, and `VaultSessionStore` RAM `Share_session` is sealed when `auto_lock_on_system_sleep == True`.
- **Preserve All MCP App Security Invariants (`PROGRAM.md` Invariant #10):**
  - Do not alter `_require_ui_client`, `structured_output=False`, `ui://` resource registrations, `UnlockRateLimiter`, SSRF guards, or `scrub_secrets` in `key_manager/server.py`.

## 3. Line-Item Instructions

1. **`SleepMonitor` & Darwin Power-Wake Probe (`key_manager/sleep_monitor.py`):**
   - Implement `default_uptime_clock() -> float`:
     - Use `time.clock_gettime(time.CLOCK_UPTIME_RAW)` when `hasattr(time, "CLOCK_UPTIME_RAW")` (guaranteed on Darwin to pause strictly while the kernel is in system sleep while advancing normally during display sleep / screen lock), falling back to `time.monotonic()` on platforms without `CLOCK_UPTIME_RAW`.
   - Implement `default_wall_clock() -> float`:
     - Return `time.time()`.
   - Implement `probe_darwin_kern_waketime() -> str | None`:
     - On `sys.platform == "darwin"`, execute a lightweight, bounded (`timeout=1.5`) `/usr/sbin/sysctl -n kern.waketime` check (or parse `{ sec = <int>, usec = <int> }` token) returning a normalized token string like `"1796506632.707329"` when available, and returning `None` cleanly off-Darwin or on any `OSError`/`SubprocessError` (never raising!).
     - Note: `kern.waketime` updates **only** when the macOS kernel wakes from full system sleep—never on display sleep, screen lock, or NTP adjustments—catching even brief 3-second lid-close sleeps! To avoid spawning `sysctl` unnecessarily on every idle tick if desired, or keeping overhead tiny, `probe_darwin_kern_waketime` can run at startup + on each poll tick (default `poll_interval_seconds = 5.0`), and is fully injectable via `wake_token_probe: Callable[[], str | None]` for zero-subprocess deterministic unit tests.
   - Define frozen dataclass `SleepWakeEvent`:
     ```python
     @dataclass(frozen=True)
     class SleepWakeEvent:
         detected_at: str          # UTC ISO-8601 timestamp
         drift_seconds: float      # max(0.0, wall_delta - uptime_delta)
         reason: str               # "clock_drift" | "kern_waketime" | "clock_drift+kern_waketime"
         wake_token: str | None = None
     ```
   - Implement thread-safe `SleepMonitor`:
     ```python
     class SleepMonitor:
         def __init__(
             self,
             on_wake: Callable[[SleepWakeEvent], None],
             *,
             poll_interval_seconds: float = 5.0,
             drift_threshold_seconds: float = 15.0,
             uptime_clock: Callable[[], float] = default_uptime_clock,
             wall_clock: Callable[[], float] = default_wall_clock,
             wake_token_probe: Callable[[], str | None] | None = probe_darwin_kern_waketime,
         ) -> None:
     ```
     - Validate `poll_interval_seconds > 0` and `drift_threshold_seconds > 0`.
     - Track baseline `_last_uptime: float`, `_last_wall: float`, and `_last_wake_token: str | None` initialized on `reset_baseline()` / `start()`.
     - Implement `check_once(self) -> SleepWakeEvent | None` (public and synchronously callable in unit tests without `time.sleep`!):
       - Read `now_uptime = self._uptime_clock()`, `now_wall = self._wall_clock()`, and `token = self._wake_token_probe() if self._wake_token_probe is not None else None`.
       - Compute `uptime_delta = max(0.0, now_uptime - self._last_uptime)` and `wall_delta = now_wall - self._last_wall`.
       - Compute `drift = wall_delta - uptime_delta`.
       - Determine `drift_triggered = drift >= self.drift_threshold_seconds`.
       - Determine `token_triggered = (self._last_wake_token is not None and token is not None and token != self._last_wake_token)`.
       - Always update `self._last_uptime = now_uptime`, `self._last_wall = now_wall`, and (when `token is not None`) `self._last_wake_token = token` (if `self._last_wake_token is None and token is not None`, initialize `self._last_wake_token = token` without false-triggering on initial baseline).
       - Note on backward NTP clock adjustments (`wall_delta < 0` or `drift < 0`): `drift_triggered` is `False` and baselines cleanly re-anchor to `now_wall` / `now_uptime`.
       - If neither `drift_triggered` nor `token_triggered`: return `None`.
       - Coalesce simultaneous triggers on the same tick into a single `SleepWakeEvent` (`reason = "clock_drift+kern_waketime"` if both, `"kern_waketime"` if token only, `"clock_drift"` if drift only), invoke `self._on_wake(event)` inside a `try/except Exception` guard (logging unexpected callback errors via `logger.exception` so the background monitor thread never dies), and return `event`.
     - Implement `start(self) -> None` and `stop(self) -> None`:
       - `start()` is idempotent: if background thread (`daemon=True`, `name="sleep-monitor"`) is already alive, return; otherwise call `reset_baseline()`, clear `_stop_event`, and start `_run_loop()` (`while not self._stop_event.wait(self.poll_interval_seconds): self.check_once()`).
       - `stop()` sets `_stop_event` and joins the thread (`timeout=5.0`), resetting `_thread = None`.

2. **Server Wake Auto-Lock Callback & Lifecycle Wiring (`key_manager/server.py`):**
   - Implement `_handle_system_sleep_wake(event: SleepWakeEvent) -> dict[str, Any]` in `key_manager/server.py`:
     - Inspect all currently active (non-expired) entries in `store`:
       - For each active service entry, determine `should_lock_on_sleep: bool`:
         1. Prefer `entry.pinned_policy.lock_on_sleep` if `pinned_policy` is present on `CredentialEntry`.
         2. Fallback to `manifest.services[service_name].lock_on_sleep` if `service_name in manifest.services`.
         3. Otherwise `False`.
       - Leave any service with `should_lock_on_sleep is False` completely untouched in `store` and `PrivateSshAgent`!
       - For each service with `should_lock_on_sleep is True`:
         - If the service is an SSH service (`pinned_policy.type == "ssh"` / `ServiceType.SSH` or manifest `svc.type == ServiceType.SSH`), remove/unload its key from `PrivateSshAgent` (using `PR-05`'s landed SSH agent key-unload helper, best-effort).
         - Unload the service from `store` (`store.unload(service_name)`).
         - Record a sanitized audit event:
           `audit_log.record(service=service_name, tool="system_sleep_lock", target="system_wake", ok=True, detail=f"Auto-locked on system sleep wake ({event.reason})")`.
     - Inspect `auto_lock_on_system_sleep`:
       - Read `auto_lock_on_system_sleep` from the v2 `vault` metadata when v2 is initialized (defaulting to `True` when unconfigured or v2 `auto_lock_on_system_sleep` is `True`; `False` only when `vault.meta.json` explicitly sets `"auto_lock_on_system_sleep": false`).
       - If `auto_lock_on_system_sleep` is `True` and `PR-05`'s `VaultSessionStore` is currently unsealed/active:
         - Call `seal()` on the session store to zero-fill cached RAM `Share_session`.
         - Record a sanitized audit event:
           `audit_log.record(service="vault_session", tool="system_sleep_lock", target="system_wake", ok=True, detail=f"Sealed RAM vault session on system sleep wake ({event.reason})")`.
     - Return a non-secret summary dict `{"locked_services": locked_services, "session_sealed": session_sealed, "reason": event.reason}` for clean direct unit testing.
   - Instantiate module-level `sleep_monitor = SleepMonitor(_handle_system_sleep_wake)` in `key_manager/server.py`.
   - Wire `sleep_monitor.start()` into `_startup()` and `sleep_monitor.stop()` into `_shutdown()` (before `store.unload_all()`).

3. **Comprehensive Unit Tests (`tests/test_sleep_monitor.py`):**
   - **Display-Sleep / Screen-Lock Non-Disruption Tests:**
     - Simulate 4 hours of normal background execution / display sleep / screen lock in 5-second ticks where both `uptime_clock` and `wall_clock` advance together (`+5.0s` each tick, plus realistic scheduler jitter up to `+2.0s`) and `wake_token_probe` stays constant: assert `check_once()` returns `None` on every tick and zero services are locked.
     - Simulate backward NTP wall-clock adjustment (`wall_clock` moves `-30.0s` while `uptime_clock` advances `+5.0s`): assert `check_once()` returns `None` and re-anchors cleanly without false-triggering on the following normal tick.
   - **Full System Suspend / Sleep Wake Detection Tests:**
     - Simulate laptop lid-close suspend via clock jump (`uptime_clock` advances `+0.2s` while `wall_clock` jumps `+600.0s`): assert `check_once()` returns `SleepWakeEvent` with `reason == "clock_drift"` and `drift_seconds >= 599.0`, and subsequent normal ticks do NOT re-trigger.
     - Simulate brief 4-second macOS system sleep via `wake_token_probe` changing from `"1796506632.707329"` to `"1796506900.123456"` (even with `drift < 15.0s`): assert `check_once()` returns `SleepWakeEvent` with `reason == "kern_waketime"`.
     - Simulate simultaneous clock drift + `kern.waketime` change on the same tick: assert they coalesce into **one** `SleepWakeEvent` (`reason == "clock_drift+kern_waketime"`), invoking `on_wake` exactly once.
   - **Selective Service Unload, SSH Key Removal, Session Seal & Audit Tests (`_handle_system_sleep_wake`):**
     - Load two services into `server.store`:
       1. `"pi"` (`lock_on_sleep=False`, TTL `4h`) — representing a multi-hour Raspberry Pi job.
       2. `"prod-api"` (`lock_on_sleep=True`, TTL `4h`) and `"prod-ssh"` (`ServiceType.SSH`, `lock_on_sleep=True`, TTL `4h`).
     - Unseal `VaultSessionStore` with a 32-byte `Share_session` and `auto_lock_on_system_sleep=True`.
     - Trigger system sleep wake via `SleepMonitor.check_once()`:
       - Assert `"pi"` (`lock_on_sleep=False`) **remains unlocked** in `server.store`!
       - Assert `"prod-api"` and `"prod-ssh"` (`lock_on_sleep=True`) are **unloaded** from `server.store` and `"prod-ssh"` key removal was invoked on `PrivateSshAgent`.
       - Assert `VaultSessionStore` is **sealed** (and its RAM buffer zeroed).
       - Assert `server.audit_log.recent()` contains sanitized `system_sleep_lock` events for `"prod-api"`, `"prod-ssh"`, and `"vault_session"` with zero secret values.
     - Verify `auto_lock_on_system_sleep=False` in `vault.meta.json` preserves `VaultSessionStore` across wake while still unloading `lock_on_sleep=True` services.
   - **Thread Lifecycle Tests:**
     - Test `SleepMonitor.start()` / `stop()` idempotency and verify `server._startup()` starts `sleep_monitor` and `server._shutdown()` stops `sleep_monitor` cleanly without leaked alive threads.

## 4. Verification, Cryptographic Receipt & Issue Surfacing

- Run `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v` and confirm the full test suite passes.
- Run `pa wo verify WO-06.3` to stamp the cryptographic verification receipt and commit `WO-06.3: System-Sleep vs. Screen-Lock Lifecycle Monitor & Server Wake Auto-Lock Integration`.
- If any blocker requires modifying files outside `allowed_files`, stop and escalate cleanly via `pa escalate --to-pa --wo-id WO-06.3 --summary "..."`.

## Completion Report
<!-- Written by the Tier 3 Worker at task completion -->

### Summary of Changes
1. **`key_manager/sleep_monitor.py` (new):** `default_uptime_clock()` (`CLOCK_UPTIME_RAW`, falling back to `time.monotonic()`), `default_wall_clock()`, and `probe_darwin_kern_waketime()`. The probe runs `/usr/sbin/sysctl -n kern.waketime` with `timeout=1.5` and stdin set to DEVNULL, parses `{ sec = N, usec = M }` into `"N.MMMMMM"`, returns `None` off-Darwin or on any error, and never raises. Also adds the frozen `SleepWakeEvent` dataclass and a thread-safe `SleepMonitor`. `SleepMonitor` validates its arguments, has an injectable `uptime_clock`, `wall_clock` and `wake_token_probe`, and provides `reset_baseline()`, `check_once()`, `start()`, `stop()` and `is_running`. `check_once()` coalesces drift and token triggers into one event, re-anchors its baseline on every tick (so backward NTP adjustments are handled), and guards callback and probe exceptions. The thread is a daemon named `sleep-monitor`. `start()` and `stop()` are idempotent, and `stop()` joins with `timeout=5.0`.
2. **`key_manager/server.py`:** adds `_auto_lock_on_system_sleep_enabled()` (default `True`; `False` only when v2 metadata explicitly disables it) and `_handle_system_sleep_wake(event)`. The handler resolves `lock_on_sleep` by checking the pinned policy first, then the manifest, then defaulting to `False`. For locked SSH services it calls `PrivateSshAgent.unload_service`. It then calls `store.unload` and records `system_sleep_lock`/`system_wake` audit events, seals `VaultSessionStore` (with a `vault_session` audit event), and returns `{locked_services, session_sealed, reason}`. A module-level `sleep_monitor = SleepMonitor(_handle_system_sleep_wake)` is started in `_startup()` and stopped in `_shutdown()` before `store.unload_all()`. The PR-05 `handle_system_sleep()` is unchanged, so its existing tests still pass. No MCP App security code was touched.
3. **`tests/test_sleep_monitor.py` (new, 24 tests):** covers the probe and clocks, a 4-hour display-sleep/screen-lock run with jitter, backward NTP adjustment, lid-close drift, a brief `kern.waketime` sleep, coalesced triggers, callback and probe exception guards, and selective lock, SSH unload, session seal, zeroed RAM buffer and sanitized audit. It also checks the `auto_lock_on_system_sleep=False` case, the unconfigured-vault default, the manifest fallback, the legacy `handle_system_sleep`, start/stop idempotency, and `_startup`/`_shutdown` leaving no live threads. All tests use fake clocks, probes and SSH agents: no subprocess, no Touch ID or Keychain prompts.

### Verification
`.venv/bin/python -m pytest -v`: 557 passed.

### decisions_made
- `SleepMonitor.__init__` reads the clocks only and does not probe the wake token, so importing `server` never spawns `sysctl`. The token baseline is set on `start()`/`reset_baseline()`, or on the first tick without triggering.
- `handle_system_sleep()` (PR-05) is kept unchanged rather than delegating to the new handler, because its return shape `{unloaded, session_sealed}` and audit format are asserted by existing tests.
- Wake SSH removal uses only `PrivateSshAgent.unload_service`, like PR-05 `handle_system_sleep`. It does not fall back to the global `remove_ssh_key` (`ssh-add -d`), which would touch the user's system agent.

### dead_ends
- None.

