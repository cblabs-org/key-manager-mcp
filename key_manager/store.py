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
import json
import logging
import os
import socket
import struct
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# Default socket path
DEFAULT_SOCKET_PATH = Path.home() / ".key-manager" / "sock"


def parse_duration(s: str) -> int:
    """Parse a human-readable duration string into seconds.

    Supports: "4h", "30m", "2h30m", "90s", "3600", or combinations.

    Returns:
        Duration in seconds.

    Raises:
        ValueError: If the duration string can't be parsed.
    """
    s = s.strip()

    # Pure integer → seconds
    if s.isdigit():
        return int(s)

    import re

    seconds = 0
    match_h = re.search(r"(\d+)h", s)
    match_m = re.search(r"(\d+)m", s)
    match_s = re.search(r"(\d+)s", s)

    if match_h:
        seconds += int(match_h.group(1)) * 3600
    if match_m:
        seconds += int(match_m.group(1)) * 60
    if match_s:
        seconds += int(match_s.group(1))

    if seconds == 0:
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
        # Ensure parent directory exists
        self.socket_path.parent.mkdir(parents=True, exist_ok=True)

        # Remove stale socket file
        if self.socket_path.exists():
            self.socket_path.unlink()

        self._server_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._server_socket.bind(str(self.socket_path))
        self._server_socket.listen(5)
        self._server_socket.settimeout(1.0)  # Allow periodic stop checks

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
        if length > 1_000_000:  # 1MB sanity limit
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
        action = request.get("action", "")

        if action == "load":
            service = request["service"]
            value = base64.b64decode(request["value"])
            ttl = request.get("ttl", 14400)
            entry = self.store.load(service, value, ttl)
            return {
                "ok": True,
                "service": service,
                "expires_at": entry.expires_at.isoformat(),
                "ttl_remaining": entry.ttl_display,
            }

        elif action == "unload":
            service = request["service"]
            removed = self.store.unload(service)
            return {"ok": True, "removed": removed}

        elif action == "unload_all":
            count = self.store.unload_all()
            return {"ok": True, "count": count}

        elif action == "status":
            entries = self.store.status()
            return {"ok": True, "credentials": entries}

        elif action == "is_unlocked":
            service = request["service"]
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

    def __init__(self, socket_path: Path = DEFAULT_SOCKET_PATH) -> None:
        self.socket_path = socket_path

    def _send_request(self, request: dict[str, Any]) -> dict[str, Any]:
        """Send a request and receive a response."""
        if not self.socket_path.exists():
            raise ConnectionError(
                f"Key-manager socket not found at {self.socket_path}. "
                "Is the MCP server running?"
            )

        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.connect(str(self.socket_path))
            # Send length-prefixed request
            data = json.dumps(request).encode()
            sock.sendall(struct.pack("!I", len(data)) + data)

            # Receive length-prefixed response
            header = self._recv_exact(sock, 4)
            if not header:
                raise ConnectionError("No response from server")
            length = struct.unpack("!I", header)[0]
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
