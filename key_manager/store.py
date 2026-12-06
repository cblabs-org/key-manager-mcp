"""In-memory credential store with TTL enforcement and Unix socket IPC.

Decrypted credentials are held in memory only — never written to disk.
A background reaper thread clears expired entries. A Unix domain socket
allows the CLI to communicate with the running MCP server to load/unload
credentials.

Socket protocol: JSON-line messages over a Unix domain socket.
Request:  {"action": "load", "service": "hermes", "value": "<base64>", "ttl": 14400}
Response: {"ok": true} or {"ok": false, "error": "..."}
"""

from __future__ import annotations

import base64
import binascii
from collections import deque
import json
import logging
import math
import os
import re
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

from key_manager.vault import validate_service_name

logger = logging.getLogger(__name__)

# Default socket path
DEFAULT_SOCKET_PATH = Path.home() / ".key-manager" / "sock"
DEFAULT_SOCKET_TIMEOUT = 5.0
MAX_MESSAGE_BYTES = 1_000_000
DURATION_RE = re.compile(r"(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?", re.ASCII)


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
            raise ValueError(f"Could not parse duration: '{s}'")
        return seconds

    match = DURATION_RE.fullmatch(s)
    if not match:
        raise ValueError(f"Could not parse duration: '{s}'")

    hours = int(match.group(1) or 0)
    minutes = int(match.group(2) or 0)
    secs = int(match.group(3) or 0)
    seconds = hours * 3600 + minutes * 60 + secs

    if seconds <= 0:
        raise ValueError(f"Could not parse duration: '{s}'")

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


@dataclass
class CredentialEntry:
    """A single decrypted credential held in memory."""

    service: str
    value: bytes  # The decrypted secret — NEVER leaves this process
    loaded_at: datetime
    expires_at: datetime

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
        """Remove all expired entries."""
        with self._lock:
            expired = [
                name
                for name, entry in self._entries.items()
                if entry.is_expired
            ]
            for name in expired:
                del self._entries[name]
                logger.info("Credential expired and cleared: %s", name)

    def load(self, service: str, value: bytes, ttl_seconds: int) -> CredentialEntry:
        """Load a decrypted credential into the store.

        Args:
            service: Service identifier.
            value: The decrypted secret bytes.
            ttl_seconds: Time-to-live in seconds.

        Returns:
            The created CredentialEntry.
        """
        now = datetime.now(timezone.utc)
        entry = CredentialEntry(
            service=service,
            value=value,
            loaded_at=now,
            expires_at=now + timedelta(seconds=ttl_seconds),
        )
        with self._lock:
            self._entries[service] = entry
        logger.info(
            "Credential loaded: %s (expires in %s)",
            service,
            format_duration(ttl_seconds),
        )
        return entry

    def unload(self, service: str) -> bool:
        """Remove a credential from the store.

        Returns:
            True if the credential was found and removed.
        """
        with self._lock:
            if service in self._entries:
                del self._entries[service]
                logger.info("Credential unloaded: %s", service)
                return True
        return False

    def unload_all(self) -> int:
        """Remove all credentials from the store.

        Returns:
            Number of credentials removed.
        """
        with self._lock:
            count = len(self._entries)
            self._entries.clear()
        logger.info("All credentials unloaded (%d)", count)
        return count

    def get(self, service: str) -> CredentialEntry | None:
        """Get a credential entry if it exists and hasn't expired.

        Returns None if not found or expired (also clears expired entry).
        """
        with self._lock:
            entry = self._entries.get(service)
            if entry is None:
                return None
            if entry.is_expired:
                del self._entries[service]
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
                del self._entries[name]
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
    """Thread-safe bounded in-memory ring buffer of sanitized AuditEvents."""

    def __init__(self, maxlen: int = 100) -> None:
        if maxlen < 1:
            raise ValueError("maxlen must be >= 1")
        self.maxlen = maxlen
        self._events: deque[AuditEvent] = deque(maxlen=maxlen)
        self._lock = threading.Lock()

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


class SocketServer:
    """Unix domain socket server for CLI ↔ MCP server IPC.

    Accepts JSON-line commands from the CLI to load/unload credentials.
    Runs in a background thread.
    """

    def __init__(
        self,
        store: CredentialStore,
        socket_path: Path = DEFAULT_SOCKET_PATH,
    ) -> None:
        self.store = store
        self.socket_path = socket_path
        self._server_socket: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()

    def start(self) -> None:
        """Start the socket server in a background thread."""
        # Ensure parent directory exists with 0o700 when owned/created
        parent = self.socket_path.parent
        parent_existed = parent.exists()
        parent.mkdir(parents=True, exist_ok=True)
        if parent.name == ".key-manager" or not parent_existed:
            os.chmod(parent, 0o700)

        # Inspect any existing socket path before unlinking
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
            os.chmod(self.socket_path, 0o600)
            self._server_socket.listen(5)
            self._server_socket.settimeout(1.0)  # Allow periodic stop checks
        except Exception:
            self._server_socket.close()
            self._server_socket = None
            raise

        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._accept_loop, daemon=True, name="key-manager-socket"
        )
        self._thread.start()
        logger.info("Socket server started: %s", self.socket_path)

    def stop(self) -> None:
        """Stop the socket server."""
        self._stop_event.set()
        if self._server_socket:
            self._server_socket.close()
            self._server_socket = None
        if self._thread:
            self._thread.join(timeout=5)
            self._thread = None
        # Clean up socket file
        if self.socket_path.exists():
            self.socket_path.unlink()
        logger.info("Socket server stopped")

    def _accept_loop(self) -> None:
        """Accept connections and handle them."""
        while not self._stop_event.is_set():
            try:
                assert self._server_socket is not None
                conn, _ = self._server_socket.accept()
                try:
                    self._handle_connection(conn)
                finally:
                    conn.close()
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
            # Read length-prefixed message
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
        header = self._recv_exact(conn, 4)
        if not header:
            return None
        length = struct.unpack("!I", header)[0]
        if length > MAX_MESSAGE_BYTES:  # 1MB sanity limit
            raise ValueError(f"Message too large: {length}")
        return self._recv_exact(conn, length)

    def _send_message(self, conn: socket.socket, data: bytes) -> None:
        """Send a length-prefixed message."""
        conn.sendall(struct.pack("!I", len(data)) + data)

    @staticmethod
    def _recv_exact(conn: socket.socket, n: int) -> bytes | None:
        """Receive exactly n bytes."""
        buf = bytearray()
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)

    def _dispatch(self, request: dict[str, Any]) -> dict[str, Any]:
        """Dispatch a request to the appropriate handler."""
        if not isinstance(request, dict) or not isinstance(request.get("action"), str):
            return {
                "ok": False,
                "error": "Invalid request: expected dict with string action",
            }

        action = request["action"]

        if action == "load":
            try:
                service = validate_service_name(request.get("service"))
            except ValueError as exc:
                return {"ok": False, "error": str(exc)}

            raw_val = request.get("value")
            if not isinstance(raw_val, str):
                return {"ok": False, "error": "Invalid value: expected base64 string"}
            try:
                value = base64.b64decode(raw_val, validate=True)
            except (binascii.Error, ValueError):
                return {"ok": False, "error": "Invalid base64 credential value"}

            ttl = request.get("ttl", 14400)
            if isinstance(ttl, bool) or not isinstance(ttl, int) or ttl <= 0:
                return {"ok": False, "error": "Invalid ttl: must be a positive integer"}

            entry = self.store.load(service, value, ttl)
            return {
                "ok": True,
                "service": service,
                "expires_at": entry.expires_at.isoformat(),
                "ttl_remaining": entry.ttl_display,
            }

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
    """Client for communicating with the key-manager socket server."""

    def __init__(
        self,
        socket_path: Path = DEFAULT_SOCKET_PATH,
        timeout: float = DEFAULT_SOCKET_TIMEOUT,
    ) -> None:
        self.socket_path = socket_path
        self.timeout = timeout

    def _send_request(self, request: dict[str, Any]) -> dict[str, Any]:
        """Send a request and receive a response."""
        if not self.socket_path.exists():
            raise ConnectionError(
                f"Key-manager socket not found at {self.socket_path}. "
                "Is the MCP server running?"
            )

        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            sock.connect(str(self.socket_path))
            # Send length-prefixed request
            data = json.dumps(request).encode()
            sock.sendall(struct.pack("!I", len(data)) + data)

            # Receive length-prefixed response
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
        buf = bytearray()
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)

    def ping(self) -> bool:
        """Check if the server is running."""
        try:
            resp = self._send_request({"action": "ping"})
            return resp.get("pong", False)
        except (ConnectionError, OSError):
            return False

    def load_credential(
        self, service: str, value: bytes, ttl_seconds: int
    ) -> dict[str, Any]:
        """Load a credential into the running server's store."""
        return self._send_request(
            {
                "action": "load",
                "service": service,
                "value": base64.b64encode(value).decode(),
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
