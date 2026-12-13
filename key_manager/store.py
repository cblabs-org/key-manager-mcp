"""Key Manager MCP (c) 2026 CB Labs
https://github.com/cblabs-org/key-manager-mcp
SPDX-License-Identifier: Apache-2.0
Module: key_manager/store.py

Thread-safe in-memory credential store with 7-day bounded TTL reaper, authenticated
local socket/TCP IPC (``SocketServer`` / ``SocketClient``), rate limiting, secret output
scrubbing, and ``0o600`` rotated ``audit.jsonl`` logging.

Exported API Summary:
  - CredentialEntry, CredentialStore, SocketServer, SocketClient: Core store and authenticated IPC classes.
  - UnlockRateLimiter, AuditEvent, AuditLog, scrub_secrets: Rate-limiting, auditing, and redaction helpers.
  - parse_duration, format_duration, MAX_TTL_SECONDS: Bounded TTL parsing and formatting.
"""

from __future__ import annotations

import base64
import binascii
from collections import deque
import hmac
import json
import logging
import math
import os
import re
import secrets
import shlex
import socket
import stat
import struct
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from key_manager.manifest import PinnedPolicy
from key_manager.platform_sec import (
    atomic_write_bytes,
    secure_chmod_file,
    secure_mkdir,
    zero_bytes,
)
from key_manager.vault import validate_service_name

logger = logging.getLogger(__name__)

# Default socket path
DEFAULT_SOCKET_PATH = Path.home() / ".key-manager" / "sock"
DEFAULT_SOCKET_TIMEOUT = 5.0
MAX_MESSAGE_BYTES = 1_000_000
MAX_TTL_SECONDS = 7 * 24 * 3600  # 7 days
DURATION_RE = re.compile(r"(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?", re.ASCII)
MUTATING_IPC_ACTIONS: frozenset[str] = frozenset({"load", "unload", "unload_all"})
AUTHENTICATED_IPC_ACTIONS: frozenset[str] = frozenset(
    {"load", "unload", "unload_all", "status", "is_unlocked"}
)


def parse_duration(s: str) -> int:
    """Parse a human-readable duration string into seconds.

    Supports: "4h", "30m", "2h30m", "90s", "3600", or combinations.

    Returns:
        Duration in seconds (strictly positive).

    Raises:
        ValueError: If the duration string can't be parsed or is non-positive.
    """
    if not isinstance(s, str):
        raise ValueError(f"Could not parse duration: {s!r}")

    s = s.strip()
    if not s:
        raise ValueError(f"Could not parse duration: '{s}'")

    # Pure positive integer -> seconds
    if s.isascii() and s.isdigit():
        seconds = int(s)
        if seconds <= 0:
            raise ValueError(f"Could not parse duration: {s!r} (must be > 0)")
        if seconds > MAX_TTL_SECONDS:
            raise ValueError(
                f"Duration exceeds maximum allowed TTL ({MAX_TTL_SECONDS}s / 7 days): {s!r}"
            )
        return seconds

    match = DURATION_RE.fullmatch(s)
    if not match:
        raise ValueError(f"Could not parse duration: '{s}'")

    hours = int(match.group(1) or 0)
    minutes = int(match.group(2) or 0)
    secs = int(match.group(3) or 0)
    seconds = hours * 3600 + minutes * 60 + secs

    if seconds <= 0:
        raise ValueError(f"Could not parse duration: {s!r} (must be > 0)")
    if seconds > MAX_TTL_SECONDS:
        raise ValueError(
            f"Duration exceeds maximum allowed TTL ({MAX_TTL_SECONDS}s / 7 days): {s!r}"
        )

    return seconds


def format_duration(seconds: int) -> str:
    """Format seconds into a human-readable duration string like '3h42m'."""
    if seconds <= 0:
        return "expired"
    h = seconds // 3600
    m = (seconds % 3600) // 60
    s = seconds % 60
    parts = []
    if h:
        parts.append(f"{h}h")
    if m:
        parts.append(f"{m}m")
    if s and not h:  # Only show seconds if less than an hour
        parts.append(f"{s}s")
    return "".join(parts) or "0s"


class CredentialEntry:
    """A single decrypted credential held in a zeroable mutable buffer."""

    def __init__(
        self,
        service: str,
        value: bytes | bytearray,
        loaded_at: datetime,
        expires_at: datetime,
        pinned_policy: PinnedPolicy | None = None,
        pinned_manifest_mac: str | None = None,
    ) -> None:
        self.service = service
        self._secret = bytearray(value)
        self.loaded_at = loaded_at
        self.expires_at = expires_at
        self.pinned_policy = pinned_policy
        self.pinned_manifest_mac = pinned_manifest_mac

    @property
    def value(self) -> bytes:
        """Return an immutable bytes snapshot of the decrypted secret."""
        return bytes(self._secret)

    @property
    def secret_buffer(self) -> bytearray:
        """Return the underlying mutable secret buffer."""
        return self._secret

    def wipe(self) -> None:
        """Zero-fill the mutable secret buffer in place."""
        zero_bytes(self._secret)

    def __repr__(self) -> str:
        return (
            f"CredentialEntry(service={self.service!r}, "
            f"loaded_at={self.loaded_at!r}, expires_at={self.expires_at!r})"
        )

    @property
    def is_expired(self) -> bool:
        return datetime.now(timezone.utc) >= self.expires_at

    @property
    def ttl_remaining(self) -> int:
        """Remaining TTL in seconds. Returns 0 if expired."""
        delta = self.expires_at - datetime.now(timezone.utc)
        return max(0, int(delta.total_seconds()))

    @property
    def ttl_display(self) -> str:
        """Human-readable TTL remaining."""
        return format_duration(self.ttl_remaining)


@dataclass
class CredentialStore:
    """Thread-safe in-memory credential store with TTL enforcement.

    Credentials are held in memory only. A background reaper thread
    periodically clears expired entries.
    """

    _entries: dict[str, CredentialEntry] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _reaper: threading.Thread | None = field(default=None, repr=False)
    _reaper_stop: threading.Event = field(
        default_factory=threading.Event, repr=False
    )
    _reaper_interval: float = 30.0  # seconds between reaper runs

    def start_reaper(self) -> None:
        """Start the background reaper thread that clears expired credentials."""
        if self._reaper is not None and self._reaper.is_alive():
            return
        self._reaper_stop.clear()
        self._reaper = threading.Thread(
            target=self._reaper_loop, daemon=True, name="credential-reaper"
        )
        self._reaper.start()
        logger.debug("Credential reaper started (interval=%ss)", self._reaper_interval)

    def stop_reaper(self) -> None:
        """Stop the background reaper thread."""
        self._reaper_stop.set()
        if self._reaper is not None:
            self._reaper.join(timeout=5)
            self._reaper = None

    def _reaper_loop(self) -> None:
        """Periodically remove expired credentials."""
        while not self._reaper_stop.wait(self._reaper_interval):
            self._sweep_expired()

    def _sweep_expired(self) -> None:
        """Remove and zero all expired entries."""
        with self._lock:
            expired = [
                name
                for name, entry in self._entries.items()
                if entry.is_expired
            ]
            for name in expired:
                entry = self._entries.pop(name)
                entry.wipe()
                logger.info("Credential expired and cleared: %s", name)

    def load(
        self,
        service: str,
        value: bytes | bytearray,
        ttl_seconds: int,
        *,
        pinned_policy: PinnedPolicy | None = None,
        pinned_manifest_mac: str | None = None,
    ) -> CredentialEntry:
        """Load a decrypted credential into the store.

        Args:
            service: Service identifier.
            value: The decrypted secret bytes or mutable buffer.
            ttl_seconds: Time-to-live in seconds.
            pinned_policy: Optional frozen ``PinnedPolicy`` snapshot at unlock time.
            pinned_manifest_mac: Optional HMAC-SHA256 hex digest of manifest at unlock time.

        Returns:
            The created CredentialEntry.
        """
        now = datetime.now(timezone.utc)
        entry = CredentialEntry(
            service=service,
            value=value,
            loaded_at=now,
            expires_at=now + timedelta(seconds=ttl_seconds),
            pinned_policy=pinned_policy,
            pinned_manifest_mac=pinned_manifest_mac,
        )
        with self._lock:
            existing = self._entries.get(service)
            if existing is not None:
                existing.wipe()
            self._entries[service] = entry
        logger.info(
            "Credential loaded: %s (expires in %s)",
            service,
            format_duration(ttl_seconds),
        )
        return entry

    def unload(self, service: str) -> bool:
        """Wipe and remove a credential from the store.

        Returns:
            True if the credential was found and removed.
        """
        with self._lock:
            entry = self._entries.pop(service, None)
            if entry is not None:
                entry.wipe()
                logger.info("Credential unloaded: %s", service)
                return True
        return False

    def unload_all(self) -> int:
        """Wipe and remove all credentials from the store.

        Returns:
            Number of credentials removed.
        """
        with self._lock:
            count = len(self._entries)
            for entry in self._entries.values():
                entry.wipe()
            self._entries.clear()
        logger.info("All credentials unloaded (%d)", count)
        return count

    def unload_sleep_sensitive(self) -> list[str]:
        """Wipe and unload only active entries with ``pinned_policy.lock_on_sleep == True``."""
        with self._lock:
            removed: list[str] = []
            for name, entry in list(self._entries.items()):
                if (
                    entry.pinned_policy is not None
                    and entry.pinned_policy.lock_on_sleep is True
                ):
                    entry.wipe()
                    del self._entries[name]
                    removed.append(name)
                    logger.info("Sleep-sensitive credential unloaded: %s", name)
            return removed

    def clear_pinned_manifest_mac(self) -> None:
        """Clear ``pinned_manifest_mac`` on active entries while keeping ``pinned_policy``."""
        with self._lock:
            for entry in self._entries.values():
                entry.pinned_manifest_mac = None

    def get(self, service: str) -> CredentialEntry | None:
        """Get a credential entry if it exists and hasn't expired.

        Returns None if not found or expired (also wipes and clears expired entry).
        """
        with self._lock:
            entry = self._entries.get(service)
            if entry is None:
                return None
            if entry.is_expired:
                self._entries.pop(service).wipe()
                logger.info("Credential expired on access: %s", service)
                return None
            return entry

    def get_value(self, service: str) -> bytes | None:
        """Get the decrypted credential value, or None if unavailable."""
        entry = self.get(service)
        return entry.value if entry else None

    def is_unlocked(self, service: str) -> bool:
        """Check if a service credential is loaded and not expired."""
        return self.get(service) is not None

    def status(self) -> list[dict[str, Any]]:
        """Return status of all loaded credentials (no secret values)."""
        with self._lock:
            result = []
            expired = []
            for name, entry in self._entries.items():
                if entry.is_expired:
                    expired.append(name)
                    continue
                result.append(
                    {
                        "service": name,
                        "status": "unlocked",
                        "ttl_remaining": entry.ttl_display,
                        "loaded_at": entry.loaded_at.isoformat(),
                        "expires_at": entry.expires_at.isoformat(),
                    }
                )
            # Clean up expired
            for name in expired:
                self._entries.pop(name).wipe()
            return result


class UnlockRateLimiter:
    """Thread-safe per-service rate limiter for unlock attempts."""

    def __init__(
        self,
        max_attempts: int = 5,
        cooldown_seconds: int = 60,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_attempts < 1:
            raise ValueError("max_attempts must be >= 1")
        if cooldown_seconds < 1:
            raise ValueError("cooldown_seconds must be >= 1")
        self.max_attempts = max_attempts
        self.cooldown_seconds = cooldown_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._failures: dict[str, int] = {}
        self._lockout_until: dict[str, float] = {}

    def check(self, service: str) -> int:
        """Return 0 if allowed, or remaining cooldown seconds (>= 1) if locked out."""
        with self._lock:
            until = self._lockout_until.get(service)
            if until is None:
                return 0
            remaining = until - self._clock()
            if remaining <= 0:
                self._lockout_until.pop(service, None)
                self._failures.pop(service, None)
                return 0
            return max(1, math.ceil(remaining))

    def record_failure(self, service: str) -> int:
        """Record a failed unlock attempt; return cooldown seconds if locked out else 0."""
        with self._lock:
            now = self._clock()
            until = self._lockout_until.get(service)
            if until is not None:
                remaining = until - now
                if remaining > 0:
                    return max(1, math.ceil(remaining))
                self._lockout_until.pop(service, None)
                self._failures.pop(service, None)

            count = self._failures.get(service, 0) + 1
            self._failures[service] = count
            if count >= self.max_attempts:
                self._lockout_until[service] = now + self.cooldown_seconds
                return self.cooldown_seconds
            return 0

    def record_success(self, service: str) -> None:
        """Reset failure count and cooldown for a service."""
        with self._lock:
            self._failures.pop(service, None)
            self._lockout_until.pop(service, None)


_ENV_ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


def sanitize_http_target(method: str, url_or_path: str) -> str:
    """Return '<METHOD> <path>' with query, fragment, userinfo, and host stripped."""
    normalized_method = (method or "").strip().upper()
    raw = (url_or_path or "").strip() if isinstance(url_or_path, str) else ""
    parsed = urllib.parse.urlparse(raw)
    path = parsed.path or "/"
    return f"{normalized_method} {path}".strip()


def sanitize_command_target(command: str) -> str:
    """Extract only the executable token from a command string, never arguments or env values."""
    if not isinstance(command, str):
        return ""
    stripped = command.strip()
    if not stripped:
        return ""
    try:
        tokens = shlex.split(stripped)
    except ValueError:
        tokens = stripped.split()
    for token in tokens:
        if _ENV_ASSIGNMENT_RE.match(token):
            continue
        return token
    return ""


@dataclass
class AuditEvent:
    """Single sanitized invocation record in the in-memory AuditLog."""

    timestamp: str
    service: str
    tool: str
    target: str
    ok: bool
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize event to a JSON-safe dictionary."""
        return {
            "timestamp": self.timestamp,
            "service": self.service,
            "tool": self.tool,
            "target": self.target,
            "ok": self.ok,
            "detail": self.detail,
        }


class AuditLog:
    """Thread-safe bounded in-memory ring buffer of sanitized AuditEvents with optional 0o600 disk log."""

    def __init__(
        self,
        maxlen: int = 100,
        *,
        log_path: Path | None = None,
        max_file_bytes: int = 1_048_576,
    ) -> None:
        if maxlen < 1:
            raise ValueError("maxlen must be >= 1")
        self.maxlen = maxlen
        self.log_path = Path(log_path) if log_path is not None else None
        self.max_file_bytes = max(1024, int(max_file_bytes))
        self._events: deque[AuditEvent] = deque(maxlen=maxlen)
        self._lock = threading.Lock()

    def _append_disk(self, event: AuditEvent) -> None:
        if self.log_path is None:
            return
        try:
            parent = self.log_path.parent
            if not parent.exists():
                secure_mkdir(parent, 0o700)
            if self.log_path.exists() and self.log_path.stat().st_size >= self.max_file_bytes:
                rotated = self.log_path.with_name(f"{self.log_path.name}.1")
                os.replace(self.log_path, rotated)
                secure_chmod_file(rotated, 0o600)
            line = (json.dumps(event.to_dict()) + "\n").encode("utf-8")
            open_flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_BINARY", 0)
            fd = os.open(self.log_path, open_flags, 0o600)
            try:
                os.write(fd, line)
            finally:
                os.close(fd)
            secure_chmod_file(self.log_path, 0o600)
        except OSError:
            logger.debug("Unable to persist audit event to %s", self.log_path, exc_info=True)

    def record(
        self,
        service: str,
        tool: str,
        target: str,
        ok: bool,
        detail: str = "",
    ) -> AuditEvent:
        """Append a new AuditEvent and return it."""
        event = AuditEvent(
            timestamp=datetime.now(timezone.utc).isoformat(),
            service=service,
            tool=tool,
            target=target,
            ok=ok,
            detail=detail,
        )
        with self._lock:
            self._events.append(event)
            self._append_disk(event)
        return event

    def recent(self, limit: int = 100) -> list[dict[str, Any]]:
        """Return up to `limit` serialized AuditEvents in newest-first order."""
        if limit <= 0:
            return []
        with self._lock:
            events = list(reversed(self._events))[:limit]
        return [event.to_dict() for event in events]

    def clear(self) -> None:
        """Remove all recorded events."""
        with self._lock:
            self._events.clear()


def _derive_ipc_paths(
    socket_path: Path,
    token_path: Path | None,
    endpoint_path: Path | None,
) -> tuple[Path, Path]:
    """Derive token and endpoint descriptor paths from ``socket_path``."""
    if socket_path.name == "sock":
        default_token = socket_path.parent / "ipc.token"
        default_endpoint = socket_path.parent / "ipc.json"
    else:
        default_token = socket_path.with_name(f"{socket_path.name}.token")
        default_endpoint = socket_path.with_name(f"{socket_path.name}.json")
    return (
        token_path if token_path is not None else default_token,
        endpoint_path if endpoint_path is not None else default_endpoint,
    )


def _recv_exact_from_socket(conn: socket.socket, n: int) -> bytes | None:
    """Receive exactly ``n`` bytes from a stream socket."""
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def _recv_framed_message(conn: socket.socket) -> bytes | None:
    """Receive a 4-byte big-endian length-prefixed payload."""
    header = _recv_exact_from_socket(conn, 4)
    if not header:
        return None
    length = struct.unpack("!I", header)[0]
    if length > MAX_MESSAGE_BYTES:
        raise ValueError(f"Message too large: {length}")
    return _recv_exact_from_socket(conn, length)


def _send_framed_message(conn: socket.socket, data: bytes) -> None:
    """Send a 4-byte big-endian length-prefixed payload."""
    conn.sendall(struct.pack("!I", len(data)) + data)


class SocketServer:
    """Authenticated cross-platform IPC server for CLI ↔ MCP server communication.

    Supports Unix domain sockets (`AF_UNIX`) as well as authenticated `127.0.0.1`
    loopback TCP fallback on platforms without `AF_UNIX`. Mutating actions
    require a per-session bearer token written to ``token_path`` (`0o600`).
    """

    def __init__(
        self,
        store: CredentialStore,
        socket_path: Path = DEFAULT_SOCKET_PATH,
        *,
        token_path: Path | None = None,
        endpoint_path: Path | None = None,
        transport: str = "auto",
        policy_provider: Callable[[str], PinnedPolicy | None] | None = None,
    ) -> None:
        if transport not in ("auto", "unix", "tcp"):
            raise ValueError(
                f"Unsupported IPC transport {transport!r}; expected 'auto', 'unix', or 'tcp'"
            )
        resolved_transport = (
            ("unix" if (os.name != "nt" and hasattr(socket, "AF_UNIX")) else "tcp")
            if transport == "auto"
            else transport
        )
        if resolved_transport == "unix" and not hasattr(socket, "AF_UNIX"):
            raise RuntimeError("AF_UNIX sockets are not supported on this platform")

        self.store = store
        self.socket_path = socket_path
        self.token_path, self.endpoint_path = _derive_ipc_paths(
            socket_path, token_path, endpoint_path
        )
        self.transport = resolved_transport
        self.policy_provider = policy_provider
        self._ipc_token: str = ""
        self.bound_port: int | None = None
        self._server_socket: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._conn_sem = threading.Semaphore(8)

    def _probe_tcp_endpoint(self) -> None:
        """Raise ``RuntimeError`` if ``self.endpoint_path`` points to a live TCP server."""
        if not self.endpoint_path.is_file():
            return
        try:
            info = json.loads(self.endpoint_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self.endpoint_path.unlink(missing_ok=True)
            return

        port = info.get("port") if isinstance(info, dict) else None
        host = info.get("host") if isinstance(info, dict) else None
        if (
            host == "127.0.0.1"
            and isinstance(port, int)
            and not isinstance(port, bool)
            and 1 <= port <= 65535
        ):
            probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                probe.settimeout(0.5)
                probe.connect(("127.0.0.1", port))
                _send_framed_message(probe, json.dumps({"action": "ping"}).encode("utf-8"))
                raw_resp = _recv_framed_message(probe)
                if raw_resp:
                    resp = json.loads(raw_resp)
                    if isinstance(resp, dict) and resp.get("ok") is True:
                        raise RuntimeError(
                            f"IPC endpoint is already served by a live process: 127.0.0.1:{port}"
                        )
            except (ConnectionRefusedError, TimeoutError, socket.timeout, OSError, ValueError):
                pass
            finally:
                probe.close()
        self.endpoint_path.unlink(missing_ok=True)

    def start(self) -> None:
        """Start the socket server in a background thread."""
        parent = self.socket_path.parent
        if parent.name == ".key-manager" or not parent.exists():
            secure_mkdir(parent, 0o700)

        if self.transport == "unix":
            if self.socket_path.exists() or self.socket_path.is_symlink():
                st = self.socket_path.lstat()
                if not stat.S_ISSOCK(st.st_mode):
                    raise RuntimeError(
                        f"Refusing to overwrite non-socket path: {self.socket_path}"
                    )
                probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    probe.settimeout(0.5)
                    probe.connect(str(self.socket_path))
                except (ConnectionRefusedError, FileNotFoundError):
                    self.socket_path.unlink(missing_ok=True)
                else:
                    raise RuntimeError(
                        f"Socket path is already served by a live process: {self.socket_path}"
                    )
                finally:
                    probe.close()

            self._server_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                self._server_socket.bind(str(self.socket_path))
                secure_chmod_file(self.socket_path, 0o600)
                self._server_socket.listen(5)
                self._server_socket.settimeout(1.0)
                endpoint_descriptor: dict[str, Any] = {
                    "transport": "unix",
                    "socket_path": str(self.socket_path),
                    "token_path": str(self.token_path),
                }
            except Exception:
                self._server_socket.close()
                self._server_socket = None
                raise
        else:
            self._probe_tcp_endpoint()
            self._server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                self._server_socket.bind(("127.0.0.1", 0))
                self.bound_port = int(self._server_socket.getsockname()[1])
                self._server_socket.listen(5)
                self._server_socket.settimeout(1.0)
                endpoint_descriptor = {
                    "transport": "tcp",
                    "host": "127.0.0.1",
                    "port": self.bound_port,
                    "token_path": str(self.token_path),
                }
            except Exception:
                self._server_socket.close()
                self._server_socket = None
                self.bound_port = None
                raise

        try:
            self._ipc_token = secrets.token_hex(32)
            atomic_write_bytes(
                self.token_path, self._ipc_token.encode("utf-8"), 0o600
            )
            atomic_write_bytes(
                self.endpoint_path,
                json.dumps(endpoint_descriptor).encode("utf-8"),
                0o600,
            )
        except Exception:
            self._ipc_token = ""
            self.bound_port = None
            self.token_path.unlink(missing_ok=True)
            self.endpoint_path.unlink(missing_ok=True)
            if self._server_socket is not None:
                self._server_socket.close()
                self._server_socket = None
            if self.transport == "unix":
                self.socket_path.unlink(missing_ok=True)
            raise

        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._accept_loop, daemon=True, name="key-manager-socket"
        )
        self._thread.start()
        logger.info(
            "Socket server started (%s): %s",
            self.transport,
            self.socket_path if self.transport == "unix" else f"127.0.0.1:{self.bound_port}",
        )

    def stop(self) -> None:
        """Stop the socket server and remove socket/token/endpoint artifacts."""
        self._stop_event.set()
        if self._server_socket:
            self._server_socket.close()
            self._server_socket = None
        if self._thread:
            self._thread.join(timeout=5)
            self._thread = None
        if self.transport == "unix":
            self.socket_path.unlink(missing_ok=True)
        self.token_path.unlink(missing_ok=True)
        self.endpoint_path.unlink(missing_ok=True)
        self._ipc_token = ""
        self.bound_port = None
        logger.info("Socket server stopped")

    def _serve_connection(self, conn: socket.socket) -> None:
        try:
            self._handle_connection(conn)
        finally:
            try:
                conn.close()
            finally:
                self._conn_sem.release()

    def _accept_loop(self) -> None:
        """Accept connections and handle them concurrently on bounded worker threads."""
        while not self._stop_event.is_set():
            try:
                assert self._server_socket is not None
                conn, _ = self._server_socket.accept()
                if not self._conn_sem.acquire(timeout=1.0):
                    conn.close()
                    continue
                worker = threading.Thread(
                    target=self._serve_connection,
                    args=(conn,),
                    daemon=True,
                    name="key-manager-ipc-worker",
                )
                worker.start()
            except socket.timeout:
                continue
            except OSError:
                if not self._stop_event.is_set():
                    logger.exception("Socket accept error")
                break

    def _handle_connection(self, conn: socket.socket) -> None:
        """Handle a single client connection."""
        try:
            conn.settimeout(DEFAULT_SOCKET_TIMEOUT)
            data = self._recv_message(conn)
            if not data:
                return

            request = json.loads(data)
            response = self._dispatch(request)
            self._send_message(conn, json.dumps(response).encode())
        except Exception as exc:
            logger.exception("Error handling socket connection")
            try:
                error_resp = json.dumps({"ok": False, "error": str(exc)})
                self._send_message(conn, error_resp.encode())
            except Exception:
                pass

    def _recv_message(self, conn: socket.socket) -> bytes | None:
        """Receive a length-prefixed message."""
        return _recv_framed_message(conn)

    def _send_message(self, conn: socket.socket, data: bytes) -> None:
        """Send a length-prefixed message."""
        _send_framed_message(conn, data)

    @staticmethod
    def _recv_exact(conn: socket.socket, n: int) -> bytes | None:
        """Receive exactly n bytes."""
        return _recv_exact_from_socket(conn, n)

    def _dispatch(self, request: dict[str, Any]) -> dict[str, Any]:
        """Dispatch a request to the appropriate handler."""
        if not isinstance(request, dict) or not isinstance(request.get("action"), str):
            return {
                "ok": False,
                "error": "Invalid request: expected dict with string action",
            }

        action = request["action"]

        if action in AUTHENTICATED_IPC_ACTIONS:
            token = request.get("token")
            if (
                not isinstance(token, str)
                or not self._ipc_token
                or not hmac.compare_digest(token, self._ipc_token)
            ):
                return {
                    "ok": False,
                    "error": "Unauthorized: invalid or missing IPC token",
                }

        if action == "load":
            try:
                service = validate_service_name(request.get("service"))
            except ValueError as exc:
                return {"ok": False, "error": str(exc)}

            raw_val = request.get("value")
            if not isinstance(raw_val, str):
                return {"ok": False, "error": "Invalid value: expected base64 string"}

            ttl = request.get("ttl", 14400)
            if isinstance(ttl, bool) or not isinstance(ttl, int) or ttl <= 0 or ttl > MAX_TTL_SECONDS:
                return {
                    "ok": False,
                    "error": f"Invalid ttl: must be an integer between 1 and {MAX_TTL_SECONDS}",
                }

            raw_buf: bytearray | None = None
            try:
                try:
                    raw_buf = bytearray(base64.b64decode(raw_val, validate=True))
                except (binascii.Error, ValueError):
                    return {"ok": False, "error": "Invalid base64 credential value"}

                pinned = (
                    self.policy_provider(service)
                    if self.policy_provider is not None
                    else None
                )
                entry = self.store.load(service, raw_buf, ttl, pinned_policy=pinned)
                return {
                    "ok": True,
                    "service": service,
                    "expires_at": entry.expires_at.isoformat(),
                    "ttl_remaining": entry.ttl_display,
                }
            finally:
                zero_bytes(raw_buf)

        elif action == "unload":
            try:
                service = validate_service_name(request.get("service"))
            except ValueError as exc:
                return {"ok": False, "error": str(exc)}
            removed = self.store.unload(service)
            return {"ok": True, "removed": removed}

        elif action == "unload_all":
            count = self.store.unload_all()
            return {"ok": True, "count": count}

        elif action == "status":
            entries = self.store.status()
            return {"ok": True, "credentials": entries}

        elif action == "is_unlocked":
            try:
                service = validate_service_name(request.get("service"))
            except ValueError as exc:
                return {"ok": False, "error": str(exc)}
            unlocked = self.store.is_unlocked(service)
            entry = self.store.get(service)
            result: dict[str, Any] = {
                "ok": True,
                "service": service,
                "unlocked": unlocked,
            }
            if entry:
                result["ttl_remaining"] = entry.ttl_display
                result["expires_at"] = entry.expires_at.isoformat()
            return result

        elif action == "ping":
            return {"ok": True, "pong": True}

        else:
            return {"ok": False, "error": f"Unknown action: {action}"}


class SocketClient:
    """Client for communicating with the key-manager IPC server."""

    def __init__(
        self,
        socket_path: Path = DEFAULT_SOCKET_PATH,
        timeout: float = DEFAULT_SOCKET_TIMEOUT,
        *,
        token_path: Path | None = None,
        endpoint_path: Path | None = None,
    ) -> None:
        self.socket_path = socket_path
        self.timeout = timeout
        self.token_path, self.endpoint_path = _derive_ipc_paths(
            socket_path, token_path, endpoint_path
        )

    def _connect_socket(self) -> socket.socket:
        """Open a connected AF_UNIX or strictly-127.0.0.1 AF_INET client socket."""
        if self.socket_path.exists() and hasattr(socket, "AF_UNIX"):
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                sock.settimeout(self.timeout)
                sock.connect(str(self.socket_path))
                return sock
            except Exception:
                sock.close()
                raise

        if self.endpoint_path.is_file():
            try:
                info = json.loads(self.endpoint_path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise ConnectionError(
                    f"Invalid IPC endpoint descriptor at {self.endpoint_path}"
                ) from exc
            if not isinstance(info, dict):
                raise ConnectionError(
                    f"Invalid IPC endpoint descriptor at {self.endpoint_path}"
                )

            if info.get("transport") == "unix" and hasattr(socket, "AF_UNIX"):
                raw_unix = info.get("socket_path")
                if not isinstance(raw_unix, str) or not Path(raw_unix).exists():
                    raise ConnectionError(
                        f"Key-manager socket not found at {self.socket_path}. "
                        "Is the MCP server running?"
                    )
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    sock.settimeout(self.timeout)
                    sock.connect(raw_unix)
                    return sock
                except Exception:
                    sock.close()
                    raise

            host = info.get("host")
            if host != "127.0.0.1":
                raise ValueError(f"Refusing non-loopback IPC host: {host!r}")
            port = info.get("port")
            if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
                raise ValueError(f"Invalid IPC port: {port!r}")

            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                sock.settimeout(self.timeout)
                sock.connect(("127.0.0.1", port))
                return sock
            except Exception:
                sock.close()
                raise

        raise ConnectionError(
            f"Key-manager socket not found at {self.socket_path}. "
            "Is the MCP server running?"
        )

    def _send_request(self, request: dict[str, Any]) -> dict[str, Any]:
        """Send a request and receive a response."""
        payload = dict(request)
        if (
            payload.get("action") in AUTHENTICATED_IPC_ACTIONS
            and "token" not in payload
            and self.token_path.is_file()
        ):
            payload["token"] = self.token_path.read_text(encoding="utf-8").strip()

        sock = self._connect_socket()
        try:
            data = json.dumps(payload).encode()
            sock.sendall(struct.pack("!I", len(data)) + data)

            header = self._recv_exact(sock, 4)
            if not header:
                raise ConnectionError("No response from server")
            length = struct.unpack("!I", header)[0]
            if length > MAX_MESSAGE_BYTES:
                raise ValueError(f"Response too large: {length}")
            response_data = self._recv_exact(sock, length)
            if not response_data:
                raise ConnectionError("Incomplete response from server")

            return json.loads(response_data)
        finally:
            sock.close()

    @staticmethod
    def _recv_exact(sock: socket.socket, n: int) -> bytes | None:
        """Receive exactly n bytes."""
        return _recv_exact_from_socket(sock, n)

    def ping(self) -> bool:
        """Check if the server is running."""
        try:
            resp = self._send_request({"action": "ping"})
            return resp.get("pong", False)
        except (ConnectionError, OSError):
            return False

    def load_credential(
        self, service: str, value: bytes | bytearray, ttl_seconds: int
    ) -> dict[str, Any]:
        """Load a credential into the running server's store."""
        return self._send_request(
            {
                "action": "load",
                "service": service,
                "value": base64.b64encode(bytes(value)).decode(),
                "ttl": ttl_seconds,
            }
        )

    def unload_credential(self, service: str) -> dict[str, Any]:
        """Unload a credential from the running server's store."""
        return self._send_request({"action": "unload", "service": service})

    def unload_all(self) -> dict[str, Any]:
        """Unload all credentials."""
        return self._send_request({"action": "unload_all"})

    def status(self) -> dict[str, Any]:
        """Get status of all loaded credentials."""
        return self._send_request({"action": "status"})

    def is_unlocked(self, service: str) -> dict[str, Any]:
        """Check if a specific service is unlocked."""
        return self._send_request(
            {"action": "is_unlocked", "service": service}
        )
