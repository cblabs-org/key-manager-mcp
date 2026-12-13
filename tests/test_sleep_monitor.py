"""Tests for key_manager.sleep_monitor and server system-sleep wake auto-lock."""

from __future__ import annotations

import random
import subprocess
import threading
import time
from types import SimpleNamespace

import pytest

from key_manager import server, sleep_monitor as sm
from key_manager.manifest import Manifest, ServiceConfig, ServiceType
from key_manager.providers import VaultSessionStore
from key_manager.sleep_monitor import SleepMonitor, SleepWakeEvent
from key_manager.ssh import PrivateSshAgent
from key_manager.store import AuditLog, CredentialStore
from key_manager.vault import Vault

TOKEN_A = "1796506632.707329"
TOKEN_B = "1796506900.123456"


class FakeClock:
    """Manually advanced clock."""

    def __init__(self, start: float) -> None:
        self.now = float(start)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class FakeProbe:
    """Injectable wake-token probe."""

    def __init__(self, token: str | None = TOKEN_A) -> None:
        self.token = token
        self.calls = 0

    def __call__(self) -> str | None:
        self.calls += 1
        return self.token


def _make_monitor(on_wake=None, token: str | None = TOKEN_A, **kw):
    events: list[SleepWakeEvent] = []
    uptime = FakeClock(1_000.0)
    wall = FakeClock(1_796_500_000.0)
    probe = FakeProbe(token)
    mon = SleepMonitor(
        on_wake or events.append,
        uptime_clock=uptime,
        wall_clock=wall,
        wake_token_probe=probe,
        **kw,
    )
    mon.reset_baseline()
    return mon, uptime, wall, probe, events


# ---------------------------------------------------------------------------
# Defaults & probe
# ---------------------------------------------------------------------------
def test_default_clocks_return_floats():
    assert isinstance(sm.default_uptime_clock(), float)
    assert isinstance(sm.default_wall_clock(), float)


def test_default_uptime_clock_falls_back_to_monotonic(monkeypatch):
    monkeypatch.delattr(sm.time, "CLOCK_UPTIME_RAW", raising=False)
    monkeypatch.setattr(sm.time, "monotonic", lambda: 42.0)
    assert sm.default_uptime_clock() == 42.0


def test_probe_returns_none_off_darwin(monkeypatch):
    monkeypatch.setattr(sm.sys, "platform", "linux")

    def _boom(*_a, **_kw):  # pragma: no cover - must not be called
        raise AssertionError("subprocess must not run off-Darwin")

    monkeypatch.setattr(sm.subprocess, "run", _boom)
    assert sm.probe_darwin_kern_waketime() is None


def test_probe_parses_sysctl_output(monkeypatch):
    monkeypatch.setattr(sm.sys, "platform", "darwin")
    captured: dict = {}

    def _fake_run(cmd, **kw):
        captured["cmd"] = cmd
        captured["kw"] = kw
        return SimpleNamespace(
            returncode=0,
            stdout="{ sec = 1796506632, usec = 707329 } Sat Dec  5 21:37:12 2026\n",
        )

    monkeypatch.setattr(sm.subprocess, "run", _fake_run)
    assert sm.probe_darwin_kern_waketime() == TOKEN_A
    assert captured["cmd"] == ["/usr/sbin/sysctl", "-n", "kern.waketime"]
    assert captured["kw"]["timeout"] == 1.5


@pytest.mark.parametrize(
    "exc", [OSError("nope"), subprocess.TimeoutExpired(cmd="sysctl", timeout=1.5)]
)
def test_probe_never_raises(monkeypatch, exc):
    monkeypatch.setattr(sm.sys, "platform", "darwin")

    def _raise(*_a, **_kw):
        raise exc

    monkeypatch.setattr(sm.subprocess, "run", _raise)
    assert sm.probe_darwin_kern_waketime() is None


def test_probe_handles_bad_output_and_nonzero(monkeypatch):
    monkeypatch.setattr(sm.sys, "platform", "darwin")
    monkeypatch.setattr(
        sm.subprocess, "run", lambda *_a, **_kw: SimpleNamespace(returncode=0, stdout="garbage")
    )
    assert sm.probe_darwin_kern_waketime() is None
    monkeypatch.setattr(
        sm.subprocess, "run", lambda *_a, **_kw: SimpleNamespace(returncode=1, stdout="")
    )
    assert sm.probe_darwin_kern_waketime() is None


def test_constructor_validates_and_does_not_probe():
    probe = FakeProbe()
    SleepMonitor(lambda _e: None, wake_token_probe=probe)
    assert probe.calls == 0
    with pytest.raises(ValueError):
        SleepMonitor(lambda _e: None, poll_interval_seconds=0)
    with pytest.raises(ValueError):
        SleepMonitor(lambda _e: None, drift_threshold_seconds=-1.0)


# ---------------------------------------------------------------------------
# Display sleep / screen lock non-disruption
# ---------------------------------------------------------------------------
def test_four_hours_display_sleep_screen_lock_never_triggers():
    on_wake_calls: list[SleepWakeEvent] = []
    mon, uptime, wall, _probe, _ = _make_monitor(on_wake=on_wake_calls.append)
    rng = random.Random(1234)
    ticks = int(4 * 3600 / 5)
    for _ in range(ticks):
        step = 5.0 + rng.uniform(0.0, 2.0)  # scheduler jitter
        uptime.advance(step)
        wall.advance(step)
        assert mon.check_once() is None
    assert on_wake_calls == []


def test_backward_ntp_adjustment_does_not_trigger_and_reanchors():
    mon, uptime, wall, _probe, events = _make_monitor()
    uptime.advance(5.0)
    wall.advance(-30.0)
    assert mon.check_once() is None
    uptime.advance(5.0)
    wall.advance(5.0)
    assert mon.check_once() is None
    assert events == []


# ---------------------------------------------------------------------------
# Full system sleep wake detection
# ---------------------------------------------------------------------------
def test_lid_close_clock_drift_detected_once():
    mon, uptime, wall, _probe, events = _make_monitor()
    uptime.advance(0.2)
    wall.advance(600.0)
    event = mon.check_once()
    assert isinstance(event, SleepWakeEvent)
    assert event.reason == "clock_drift"
    assert event.drift_seconds >= 599.0
    assert events == [event]
    for _ in range(5):
        uptime.advance(5.0)
        wall.advance(5.0)
        assert mon.check_once() is None
    assert len(events) == 1


def test_brief_sleep_detected_via_kern_waketime():
    mon, uptime, wall, probe, events = _make_monitor()
    probe.token = TOKEN_B
    uptime.advance(5.0)
    wall.advance(9.0)  # 4s drift < threshold
    event = mon.check_once()
    assert event is not None
    assert event.reason == "kern_waketime"
    assert event.wake_token == TOKEN_B
    uptime.advance(5.0)
    wall.advance(5.0)
    assert mon.check_once() is None
    assert len(events) == 1


def test_initial_token_baseline_does_not_trigger():
    mon, uptime, wall, probe, events = _make_monitor(token=None)
    probe.token = TOKEN_A
    uptime.advance(5.0)
    wall.advance(5.0)
    assert mon.check_once() is None
    probe.token = TOKEN_B
    uptime.advance(5.0)
    wall.advance(5.0)
    assert mon.check_once().reason == "kern_waketime"
    assert len(events) == 1


def test_drift_and_token_coalesce_into_single_event():
    calls: list[SleepWakeEvent] = []
    mon, uptime, wall, probe, _ = _make_monitor(on_wake=calls.append)
    probe.token = TOKEN_B
    uptime.advance(0.2)
    wall.advance(600.0)
    event = mon.check_once()
    assert event is not None
    assert event.reason == "clock_drift+kern_waketime"
    assert calls == [event]


def test_callback_exception_is_swallowed():
    def _boom(_e):
        raise RuntimeError("callback failure")

    mon, uptime, wall, _probe, _ = _make_monitor(on_wake=_boom)
    uptime.advance(0.1)
    wall.advance(100.0)
    assert mon.check_once() is not None  # no raise


def test_probe_exception_is_treated_as_none():
    def _bad_probe():
        raise RuntimeError("probe failure")

    mon = SleepMonitor(lambda _e: None, wake_token_probe=_bad_probe)
    mon.reset_baseline()
    assert mon.check_once() is None


# ---------------------------------------------------------------------------
# Server wake handler
# ---------------------------------------------------------------------------
class _RecordingSshAgent:
    def __init__(self) -> None:
        self.unloaded: list[tuple[str, str | None]] = []
        self.stopped = False

    def unload_service(self, service, key_path=None):
        self.unloaded.append((service, key_path))
        return True

    def stop(self):
        self.stopped = True


@pytest.fixture
def wake_server(tmp_path, monkeypatch):
    km_dir = tmp_path / ".key-manager"
    km_dir.mkdir(parents=True)
    vault = Vault(
        vault_dir=km_dir / "vault",
        argon2_memory_kib=8192,
        argon2_iterations=1,
        argon2_lanes=1,
    )
    manifest = Manifest(path=km_dir / "manifest.yaml")
    manifest.add_service(
        ServiceConfig(name="pi", type=ServiceType.SECRET, env_var="PI_TOKEN")
    )
    manifest.add_service(
        ServiceConfig(
            name="prod-api",
            type=ServiceType.SECRET,
            env_var="PROD_API_TOKEN",
            lock_on_sleep=True,
        )
    )
    manifest.add_service(
        ServiceConfig(
            name="prod-ssh",
            type=ServiceType.SSH,
            key_path=str(tmp_path / "id_ed25519"),
            ssh_host="prod-box",
            lock_on_sleep=True,
        )
    )
    manifest.save()

    store = CredentialStore()
    agent = _RecordingSshAgent()
    session = VaultSessionStore()
    audit = AuditLog(maxlen=100)
    monkeypatch.setattr(server, "KEY_MANAGER_DIR", km_dir)
    monkeypatch.setattr(server, "vault", vault)
    monkeypatch.setattr(server, "manifest", manifest)
    monkeypatch.setattr(server, "store", store)
    monkeypatch.setattr(server, "private_ssh_agent", agent)
    monkeypatch.setattr(server, "vault_session_store", session)
    monkeypatch.setattr(server, "audit_log", audit)

    four_h = 4 * 3600
    secrets = {
        "pi": b"pi-secret-value-XYZ",
        "prod-api": b"prod-api-secret-ABC",
        "prod-ssh": b"__ssh_agent__",
    }
    for name, value in secrets.items():
        store.load(
            name,
            bytearray(value),
            four_h,
            pinned_policy=manifest.get_service(name).policy_snapshot(),
        )

    ns = SimpleNamespace(
        vault=vault,
        manifest=manifest,
        store=store,
        agent=agent,
        session=session,
        audit=audit,
        secrets=secrets,
    )
    try:
        yield ns
    finally:
        session.seal()
        store.unload_all()


def _wake_monitor() -> tuple[SleepMonitor, FakeClock, FakeClock, list]:
    results: list = []
    uptime = FakeClock(10.0)
    wall = FakeClock(1_796_500_000.0)
    mon = SleepMonitor(
        lambda e: results.append(server._handle_system_sleep_wake(e)),
        uptime_clock=uptime,
        wall_clock=wall,
        wake_token_probe=None,
    )
    mon.reset_baseline()
    return mon, uptime, wall, results


def test_wake_selectively_locks_services_and_seals_session(wake_server):
    wake_server.vault.init_v2("master-pw", auto_lock_on_system_sleep=True)
    share = b"\x5a" * 32
    wake_server.session.unseal(share, ttl_seconds=4 * 3600)
    raw_buf = wake_server.session._share
    assert raw_buf is not None

    mon, uptime, wall, results = _wake_monitor()
    # Screen lock for a while: nothing happens.
    for _ in range(100):
        uptime.advance(5.0)
        wall.advance(5.0)
        assert mon.check_once() is None
    assert wake_server.store.is_unlocked("prod-api") is True

    uptime.advance(0.2)
    wall.advance(600.0)
    event = mon.check_once()
    assert event is not None and event.reason == "clock_drift"

    assert len(results) == 1
    summary = results[0]
    assert sorted(summary["locked_services"]) == ["prod-api", "prod-ssh"]
    assert summary["session_sealed"] is True
    assert summary["reason"] == "clock_drift"

    assert wake_server.store.is_unlocked("pi") is True
    assert wake_server.store.is_unlocked("prod-api") is False
    assert wake_server.store.is_unlocked("prod-ssh") is False
    assert [s for s, _ in wake_server.agent.unloaded] == ["prod-ssh"]
    assert wake_server.agent.unloaded[0][1].endswith("id_ed25519")

    assert wake_server.session.is_unsealed is False
    assert bytes(raw_buf) == b"\x00" * 32

    events = wake_server.audit.recent()
    sleep_events = [e for e in events if e["tool"] == "system_sleep_lock"]
    assert {e["service"] for e in sleep_events} == {
        "prod-api",
        "prod-ssh",
        "vault_session",
    }
    assert all(e["target"] == "system_wake" and e["ok"] for e in sleep_events)
    blob = repr(events) + repr(summary)
    for secret in (b"pi-secret-value-XYZ", b"prod-api-secret-ABC", share, b"master-pw"):
        assert secret.decode("latin-1") not in blob


def test_wake_preserves_session_when_auto_lock_disabled(wake_server):
    wake_server.vault.init_v2("master-pw", auto_lock_on_system_sleep=False)
    wake_server.session.unseal(b"\x11" * 32, ttl_seconds=600)

    summary = server._handle_system_sleep_wake(
        SleepWakeEvent(detected_at="now", drift_seconds=600.0, reason="clock_drift")
    )
    assert summary["session_sealed"] is False
    assert wake_server.session.is_unsealed is True
    assert sorted(summary["locked_services"]) == ["prod-api", "prod-ssh"]
    assert wake_server.store.is_unlocked("pi") is True
    assert not any(
        e["service"] == "vault_session" for e in wake_server.audit.recent()
    )


def test_wake_seals_session_when_vault_v2_unconfigured(wake_server):
    wake_server.session.unseal(b"\x22" * 32, ttl_seconds=600)
    summary = server._handle_system_sleep_wake(
        SleepWakeEvent(detected_at="now", drift_seconds=0.0, reason="kern_waketime")
    )
    assert summary["session_sealed"] is True
    assert wake_server.session.is_unsealed is False


def test_wake_falls_back_to_manifest_when_no_pinned_policy(wake_server):
    wake_server.store.unload_all()
    wake_server.store.load("prod-api", bytearray(b"v"), 600)
    wake_server.store.load("pi", bytearray(b"v"), 600)
    wake_server.store.load("unknown-svc", bytearray(b"v"), 600)
    summary = server._handle_system_sleep_wake(
        SleepWakeEvent(detected_at="now", drift_seconds=60.0, reason="clock_drift")
    )
    assert summary["locked_services"] == ["prod-api"]
    assert wake_server.store.is_unlocked("pi") is True
    assert wake_server.store.is_unlocked("unknown-svc") is True
    assert summary["session_sealed"] is False


def test_legacy_handle_system_sleep_still_works(wake_server):
    report = server.handle_system_sleep()
    assert sorted(report["unloaded"]) == ["prod-api", "prod-ssh"]
    assert wake_server.store.is_unlocked("pi") is True


# ---------------------------------------------------------------------------
# Thread lifecycle
# ---------------------------------------------------------------------------
def _sleep_threads() -> list[threading.Thread]:
    return [t for t in threading.enumerate() if t.name == "sleep-monitor" and t.is_alive()]


def test_start_stop_idempotent_and_daemon():
    probe = FakeProbe()
    mon = SleepMonitor(lambda _e: None, poll_interval_seconds=0.01, wake_token_probe=probe)
    mon.start()
    first = mon._thread
    mon.start()
    assert mon._thread is first
    assert first is not None and first.daemon and first.name == "sleep-monitor"
    assert mon.is_running
    deadline = time.monotonic() + 2.0
    while probe.calls < 3 and time.monotonic() < deadline:
        time.sleep(0.01)
    assert probe.calls >= 3  # baseline + loop ticks
    t0 = time.monotonic()
    mon.stop()
    assert time.monotonic() - t0 < 1.0
    assert not first.is_alive()
    assert mon._thread is None and not mon.is_running
    mon.stop()  # idempotent
    mon.start()
    assert mon.is_running
    mon.stop()
    assert _sleep_threads() == []


def test_server_startup_and_shutdown_manage_sleep_monitor(wake_server, monkeypatch):
    probe = FakeProbe()
    mon = SleepMonitor(
        server._handle_system_sleep_wake,
        poll_interval_seconds=0.05,
        wake_token_probe=probe,
    )
    monkeypatch.setattr(server, "sleep_monitor", mon)
    monkeypatch.setattr(server, "disable_core_dumps", lambda: True)
    monkeypatch.setattr(
        server,
        "socket_server",
        SimpleNamespace(start=lambda: None, stop=lambda: None),
    )
    monkeypatch.setattr(wake_server.store, "start_reaper", lambda: None)
    monkeypatch.setattr(wake_server.store, "stop_reaper", lambda: None)

    server._startup()
    try:
        assert mon.is_running
        assert len(_sleep_threads()) == 1
    finally:
        server._shutdown()
    assert not mon.is_running
    assert _sleep_threads() == []
    assert wake_server.agent.stopped is True
    assert wake_server.store.status() == []


def test_module_level_sleep_monitor_wired_to_handler():
    assert isinstance(server.sleep_monitor, SleepMonitor)
    assert server.sleep_monitor._on_wake is server._handle_system_sleep_wake
    assert not server.sleep_monitor.is_running
