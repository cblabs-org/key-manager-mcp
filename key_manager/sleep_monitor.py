"""Full system-sleep wake detection that ignores display sleep and screen lock.

``SleepMonitor`` distinguishes a genuine **full system suspend** (e.g. laptop
lid closed, kernel asleep) from **display sleep / screensaver / screen lock**
(CPU still running). Only the former fires ``on_wake``.

Detection signals (coalesced into a single :class:`SleepWakeEvent` per tick):

* ``clock_drift`` — wall-clock time advanced substantially more than a clock
  that pauses during kernel sleep (``CLOCK_UPTIME_RAW`` on Darwin). During
  display sleep / screen lock both clocks advance together, so no drift.
* ``kern_waketime`` — Darwin's ``kern.waketime`` sysctl changed, which only
  happens when the kernel wakes from full system sleep (catches brief sleeps
  under the drift threshold).

All clocks and the wake-token probe are injectable for deterministic,
subprocess-free unit tests.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import logging
import re
import subprocess
import sys
import threading
import time
from typing import Callable

logger = logging.getLogger(__name__)

SYSCTL_PATH = "/usr/sbin/sysctl"
_WAKETIME_RE = re.compile(r"sec\s*=\s*(\d+)\s*,\s*usec\s*=\s*(\d+)")


def default_uptime_clock() -> float:
    """Return a clock that pauses during kernel sleep but not display sleep."""
    if hasattr(time, "CLOCK_UPTIME_RAW"):
        try:
            return time.clock_gettime(time.CLOCK_UPTIME_RAW)  # type: ignore[attr-defined]
        except OSError:  # pragma: no cover - defensive
            pass
    return time.monotonic()


def default_wall_clock() -> float:
    """Return wall-clock seconds since the epoch."""
    return time.time()


def _parse_waketime(raw: str) -> str | None:
    """Normalize ``kern.waketime`` output to ``"<sec>.<usec:06d>"``."""
    match = _WAKETIME_RE.search(raw)
    if match is None:
        return None
    sec, usec = int(match.group(1)), int(match.group(2))
    if sec <= 0:
        return None
    return f"{sec}.{usec:06d}"


def probe_darwin_kern_waketime() -> str | None:
    """Return a normalized ``kern.waketime`` token on Darwin, else ``None``.

    Never raises; bounded by a 1.5s timeout and fully non-interactive.
    """
    if sys.platform != "darwin":
        return None
    try:
        proc = subprocess.run(
            [SYSCTL_PATH, "-n", "kern.waketime"],
            capture_output=True,
            text=True,
            timeout=1.5,
            check=False,
            stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    if proc.returncode != 0:
        return None
    try:
        return _parse_waketime(proc.stdout or "")
    except (ValueError, TypeError):  # pragma: no cover - defensive
        return None


@dataclass(frozen=True)
class SleepWakeEvent:
    """Non-secret description of a detected full system sleep wake."""

    detected_at: str  # UTC ISO-8601 timestamp
    drift_seconds: float  # max(0.0, wall_delta - uptime_delta)
    reason: str  # "clock_drift" | "kern_waketime" | "clock_drift+kern_waketime"
    wake_token: str | None = None


class SleepMonitor:
    """Thread-safe background poller that fires ``on_wake`` on system sleep wake."""

    def __init__(
        self,
        on_wake: Callable[[SleepWakeEvent], object],
        *,
        poll_interval_seconds: float = 5.0,
        drift_threshold_seconds: float = 15.0,
        uptime_clock: Callable[[], float] = default_uptime_clock,
        wall_clock: Callable[[], float] = default_wall_clock,
        wake_token_probe: Callable[[], str | None] | None = probe_darwin_kern_waketime,
    ) -> None:
        if not poll_interval_seconds > 0:
            raise ValueError("poll_interval_seconds must be > 0")
        if not drift_threshold_seconds > 0:
            raise ValueError("drift_threshold_seconds must be > 0")
        self._on_wake = on_wake
        self.poll_interval_seconds = float(poll_interval_seconds)
        self.drift_threshold_seconds = float(drift_threshold_seconds)
        self._uptime_clock = uptime_clock
        self._wall_clock = wall_clock
        self._wake_token_probe = wake_token_probe

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._last_uptime: float = 0.0
        self._last_wall: float = 0.0
        self._last_wake_token: str | None = None
        # Anchor clocks cheaply; the wake token is probed lazily on start()/first
        # tick so constructing a monitor (e.g. at module import) spawns nothing.
        self._last_uptime = self._uptime_clock()
        self._last_wall = self._wall_clock()

    # ------------------------------------------------------------------
    def _probe_token(self) -> str | None:
        if self._wake_token_probe is None:
            return None
        try:
            return self._wake_token_probe()
        except Exception:  # noqa: BLE001 - probe must never kill the monitor
            logger.debug("wake_token_probe failed", exc_info=True)
            return None

    def reset_baseline(self) -> None:
        """Re-anchor clocks and wake token to the current instant."""
        with self._lock:
            self._last_uptime = self._uptime_clock()
            self._last_wall = self._wall_clock()
            self._last_wake_token = self._probe_token()

    @property
    def is_running(self) -> bool:
        """Return ``True`` while the background thread is alive."""
        thread = self._thread
        return thread is not None and thread.is_alive()

    def check_once(self) -> SleepWakeEvent | None:
        """Sample clocks/probe once; fire ``on_wake`` and return an event on wake."""
        with self._lock:
            now_uptime = self._uptime_clock()
            now_wall = self._wall_clock()
            token = self._probe_token()

            uptime_delta = max(0.0, now_uptime - self._last_uptime)
            wall_delta = now_wall - self._last_wall
            drift = wall_delta - uptime_delta

            drift_triggered = drift >= self.drift_threshold_seconds
            token_triggered = (
                self._last_wake_token is not None
                and token is not None
                and token != self._last_wake_token
            )

            # Always re-anchor (also handles backward NTP adjustments cleanly).
            self._last_uptime = now_uptime
            self._last_wall = now_wall
            if token is not None:
                self._last_wake_token = token

            if not drift_triggered and not token_triggered:
                return None

            if drift_triggered and token_triggered:
                reason = "clock_drift+kern_waketime"
            elif token_triggered:
                reason = "kern_waketime"
            else:
                reason = "clock_drift"

            event = SleepWakeEvent(
                detected_at=datetime.now(timezone.utc).isoformat(),
                drift_seconds=max(0.0, drift),
                reason=reason,
                wake_token=token,
            )

        logger.info(
            "System sleep wake detected (reason=%s, drift=%.1fs)",
            event.reason,
            event.drift_seconds,
        )
        try:
            self._on_wake(event)
        except Exception:  # noqa: BLE001 - background thread must survive
            logger.exception("SleepMonitor on_wake callback failed")
        return event

    # ------------------------------------------------------------------
    def _run_loop(self) -> None:
        while not self._stop_event.wait(self.poll_interval_seconds):
            try:
                self.check_once()
            except Exception:  # noqa: BLE001 - pragma: defensive
                logger.exception("SleepMonitor tick failed")

    def start(self) -> None:
        """Start the daemon polling thread (idempotent)."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self.reset_baseline()
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._run_loop, daemon=True, name="sleep-monitor"
            )
            self._thread.start()

    def stop(self) -> None:
        """Signal the polling thread to exit and join it (idempotent)."""
        self._stop_event.set()
        thread = self._thread
        if thread is not None:
            thread.join(timeout=5.0)
        self._thread = None
