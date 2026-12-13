"""Tests for key_manager.store — in-memory credential store and socket IPC."""

from __future__ import annotations

import base64
import json
import os
import socket
import stat
import struct
import tempfile
import time
import threading
from pathlib import Path

import pytest

from key_manager.manifest import PinnedPolicy
from key_manager.store import (
    AuditEvent,
    AuditLog,
    DEFAULT_SOCKET_TIMEOUT,
    MAX_MESSAGE_BYTES,
    MUTATING_IPC_ACTIONS,
    CredentialStore,
    CredentialEntry,
    SocketServer,
    SocketClient,
    UnlockRateLimiter,
    parse_duration,
    format_duration,
    sanitize_command_target,
    sanitize_http_target,
)


class TestParseDuration:
    """Tests for the duration parser."""

    def test_seconds_integer(self):
        assert parse_duration("3600") == 3600

    def test_hours(self):
        assert parse_duration("4h") == 14400

    def test_minutes(self):
        assert parse_duration("30m") == 1800

    def test_combined(self):
        assert parse_duration("2h30m") == 9000

    def test_seconds_suffix(self):
        assert parse_duration("90s") == 90

    def test_all_combined(self):
        assert parse_duration("1h30m45s") == 5445

    def test_whitespace(self):
        assert parse_duration("  4h  ") == 14400

    def test_invalid_raises(self):
        with pytest.raises(ValueError, match="Could not parse"):
            parse_duration("invalid")

    def test_zero_raises(self):
        with pytest.raises(ValueError, match="Could not parse"):
            parse_duration("abc")

    @pytest.mark.parametrize(
        "bad_duration",
        ["4h foo", "0", "0h", "0m", "0s", "-5", "-4h", "", "   ", "30m1h"],
    )
    def test_strict_invalid_durations_raise(self, bad_duration: str):
        with pytest.raises(ValueError, match="Could not parse"):
            parse_duration(bad_duration)

    def test_duration_exceeding_7_days_raises(self):
        assert parse_duration("7d" if False else "168h") == 7 * 24 * 3600
        with pytest.raises(ValueError, match="exceeds maximum allowed TTL"):
            parse_duration("169h")
        with pytest.raises(ValueError, match="exceeds maximum allowed TTL"):
            parse_duration(str(7 * 24 * 3600 + 1))


class TestFormatDuration:
    """Tests for the duration formatter."""

    def test_hours_and_minutes(self):
        assert format_duration(3 * 3600 + 42 * 60) == "3h42m"

    def test_only_hours(self):
        assert format_duration(7200) == "2h"

    def test_only_minutes(self):
        assert format_duration(300) == "5m"

    def test_minutes_and_seconds(self):
        assert format_duration(65) == "1m5s"

    def test_only_seconds(self):
        assert format_duration(45) == "45s"

    def test_zero(self):
        assert format_duration(0) == "expired"

    def test_negative(self):
        assert format_duration(-10) == "expired"


class TestCredentialStore:
    """Tests for the in-memory credential store."""

    @pytest.fixture
    def store(self):
        return CredentialStore()

    def test_load_and_get(self, store: CredentialStore):
        store.load("svc", b"secret-value", 3600)
        entry = store.get("svc")
        assert entry is not None
        assert entry.service == "svc"
        assert entry.value == b"secret-value"
        assert entry.ttl_remaining > 3500  # should be ~3600

    def test_get_value(self, store: CredentialStore):
        store.load("svc", b"my-key", 3600)
        assert store.get_value("svc") == b"my-key"

    def test_get_nonexistent_returns_none(self, store: CredentialStore):
        assert store.get("nope") is None
        assert store.get_value("nope") is None

    def test_is_unlocked(self, store: CredentialStore):
        assert not store.is_unlocked("svc")
        store.load("svc", b"val", 3600)
        assert store.is_unlocked("svc")

    def test_unload(self, store: CredentialStore):
        store.load("svc", b"val", 3600)
        assert store.unload("svc") is True
        assert not store.is_unlocked("svc")

    def test_unload_nonexistent(self, store: CredentialStore):
        assert store.unload("nope") is False

    def test_unload_all(self, store: CredentialStore):
        store.load("a", b"val-a", 3600)
        store.load("b", b"val-b", 3600)
        assert store.unload_all() == 2
        assert not store.is_unlocked("a")
        assert not store.is_unlocked("b")

    def test_expired_credential_returns_none(self, store: CredentialStore):
        store.load("svc", b"val", 0)  # 0 TTL → immediately expired
        time.sleep(0.05)
        assert store.get("svc") is None
        assert not store.is_unlocked("svc")

    def test_overwrite_credential(self, store: CredentialStore):
        store.load("svc", b"old", 3600)
        store.load("svc", b"new", 7200)
        assert store.get_value("svc") == b"new"

    def test_status_excludes_secrets(self, store: CredentialStore):
        store.load("svc", b"secret-value", 3600)
        statuses = store.status()
        assert len(statuses) == 1
        s = statuses[0]
        assert s["service"] == "svc"
        assert s["status"] == "unlocked"
        assert "ttl_remaining" in s
        # Crucially: no secret value in the status output
        assert "value" not in s
        assert b"secret-value" not in str(s).encode()

    def test_status_clears_expired(self, store: CredentialStore):
        store.load("expired", b"val", 0)
        time.sleep(0.05)
        statuses = store.status()
        assert len(statuses) == 0

    def test_multiple_services(self, store: CredentialStore):
        store.load("a", b"val-a", 3600)
        store.load("b", b"val-b", 7200)
        assert store.get_value("a") == b"val-a"
        assert store.get_value("b") == b"val-b"


class TestCredentialReaper:
    """Tests for the background reaper thread."""

    def test_reaper_clears_expired(self):
        store = CredentialStore(_reaper_interval=0.1)
        store.load("svc", b"val", 0)  # immediately expired
        store.start_reaper()
        try:
            time.sleep(0.3)  # Give reaper time to run
            # Entry should be swept
            with store._lock:
                assert "svc" not in store._entries
        finally:
            store.stop_reaper()

    def test_reaper_preserves_valid(self):
        store = CredentialStore(_reaper_interval=0.1)
        store.load("valid", b"val", 3600)
        store.start_reaper()
        try:
            time.sleep(0.3)
            assert store.is_unlocked("valid")
        finally:
            store.stop_reaper()


class TestSocketIPC:
    """Integration tests for Unix socket IPC between client and server."""

    @pytest.fixture
    def ipc(self, tmp_path):
        """Set up a store, socket server, and client."""
        # Use /tmp for the socket — macOS has a 104-byte AF_UNIX path limit
        # and pytest's tmp_path is often too long.
        import tempfile
        sock_fd, sock_file = tempfile.mkstemp(
            prefix="km_",
            suffix=".sock",
            dir="/tmp" if os.name != "nt" else None,
        )
        os.close(sock_fd)
        os.unlink(sock_file)  # SocketServer will create it
        sock_path = Path(sock_file)
        store = CredentialStore()
        server = SocketServer(store, socket_path=sock_path)
        server.start()
        client = SocketClient(socket_path=sock_path)
        yield store, server, client
        server.stop()

    def test_ping(self, ipc):
        _, _, client = ipc
        assert client.ping() is True

    def test_load_and_status(self, ipc):
        _, _, client = ipc
        resp = client.load_credential("hermes", b"api-key-123", 3600)
        assert resp["ok"] is True
        assert resp["service"] == "hermes"

        status = client.status()
        assert status["ok"] is True
        assert len(status["credentials"]) == 1
        assert status["credentials"][0]["service"] == "hermes"

    def test_is_unlocked(self, ipc):
        store, _, client = ipc
        resp = client.is_unlocked("hermes")
        assert resp["ok"] is True
        assert resp["unlocked"] is False

        client.load_credential("hermes", b"key", 3600)
        resp = client.is_unlocked("hermes")
        assert resp["unlocked"] is True

    def test_unload(self, ipc):
        _, _, client = ipc
        client.load_credential("hermes", b"key", 3600)
        resp = client.unload_credential("hermes")
        assert resp["ok"] is True
        assert resp["removed"] is True

        resp = client.is_unlocked("hermes")
        assert resp["unlocked"] is False

    def test_unload_all(self, ipc):
        _, _, client = ipc
        client.load_credential("a", b"key-a", 3600)
        client.load_credential("b", b"key-b", 3600)
        resp = client.unload_all()
        assert resp["ok"] is True
        assert resp["count"] == 2

    def test_client_no_server_raises(self, tmp_path):
        client = SocketClient(socket_path=tmp_path / "nonexistent.sock")
        assert client.ping() is False

    def test_loaded_value_accessible_in_store(self, ipc):
        store, _, client = ipc
        client.load_credential("svc", b"the-secret", 3600)
        # The store should have the value
        assert store.get_value("svc") == b"the-secret"


@pytest.mark.skipif(
    os.name == "nt",
    reason="AF_UNIX socket hardening tests are POSIX-only; Windows uses loopback TCP IPC",
)
class TestSocketHardening:
    """Tests for socket permissions, timeouts, validation, and stale/live checks."""

    def test_socket_and_parent_permissions(self):
        with tempfile.TemporaryDirectory(prefix="km_", dir="/tmp") as tmpdir:
            km_dir = Path(tmpdir) / ".key-manager"
            sock_path = km_dir / "sock"
            store = CredentialStore()
            server = SocketServer(store, socket_path=sock_path)
            server.start()
            try:
                assert stat.S_IMODE(km_dir.stat().st_mode) == 0o700
                assert stat.S_IMODE(sock_path.stat().st_mode) == 0o600
            finally:
                server.stop()

    def test_refuses_live_socket_and_cleans_stale_socket(self):
        with tempfile.TemporaryDirectory(prefix="km_", dir="/tmp") as tmpdir:
            sock_path = Path(tmpdir) / "test.sock"
            store = CredentialStore()
            server1 = SocketServer(store, socket_path=sock_path)
            server1.start()
            try:
                server2 = SocketServer(store, socket_path=sock_path)
                with pytest.raises(RuntimeError, match="live process"):
                    server2.start()
            finally:
                server1.stop()

            # Create a stale Unix socket file (closed listener)
            stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            stale.bind(str(sock_path))
            stale.close()
            assert sock_path.exists()

            server3 = SocketServer(store, socket_path=sock_path)
            server3.start()
            try:
                assert SocketClient(socket_path=sock_path).ping() is True
            finally:
                server3.stop()

    def test_refuses_non_socket_file(self):
        with tempfile.TemporaryDirectory(prefix="km_", dir="/tmp") as tmpdir:
            bad_path = Path(tmpdir) / "not-a-sock"
            bad_path.write_text("do not overwrite")
            server = SocketServer(CredentialStore(), socket_path=bad_path)
            with pytest.raises(RuntimeError, match="non-socket"):
                server.start()
            assert bad_path.read_text() == "do not overwrite"

    def test_ipc_payload_validation(self):
        with tempfile.TemporaryDirectory(prefix="km_", dir="/tmp") as tmpdir:
            sock_path = Path(tmpdir) / "val.sock"
            store = CredentialStore()
            server = SocketServer(store, socket_path=sock_path)
            server.start()
            client = SocketClient(socket_path=sock_path)
            try:
                assert client.timeout == DEFAULT_SOCKET_TIMEOUT

                # Invalid service slug
                resp = client._send_request(
                    {
                        "action": "load",
                        "service": "../evil",
                        "value": base64.b64encode(b"secret").decode(),
                        "ttl": 60,
                    }
                )
                assert resp["ok"] is False

                # Non-positive TTL and bool TTL
                for bad_ttl in (0, -10, "60", True):
                    resp = client._send_request(
                        {
                            "action": "load",
                            "service": "svc",
                            "value": base64.b64encode(b"secret").decode(),
                            "ttl": bad_ttl,
                        }
                    )
                    assert resp["ok"] is False

                # Invalid base64
                resp = client._send_request(
                    {
                        "action": "load",
                        "service": "svc",
                        "value": "not-valid-b64!!!",
                        "ttl": 60,
                    }
                )
                assert resp["ok"] is False
                assert "not-valid-b64" not in resp["error"]

                # Invalid service on unload / is_unlocked
                assert client.unload_credential("../bad")["ok"] is False
                assert client.is_unlocked("/etc/passwd")["ok"] is False
            finally:
                server.stop()

    def test_server_and_client_timeouts_and_response_cap(self):
        with tempfile.TemporaryDirectory(prefix="km_", dir="/tmp") as tmpdir:
            sock_path = Path(tmpdir) / "cap.sock"
            # Mock a slow/oversized server directly
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock_path))
            srv.listen(2)

            def handle_oversized():
                conn, _ = srv.accept()
                # Read client request header+body briefly then send oversized length
                conn.recv(4096)
                conn.sendall(struct.pack("!I", MAX_MESSAGE_BYTES + 1))
                conn.close()

            t = threading.Thread(target=handle_oversized, daemon=True)
            t.start()
            client = SocketClient(socket_path=sock_path, timeout=0.5)
            with pytest.raises(ValueError, match="Response too large"):
                client.ping()
            t.join(timeout=2)

            # Test client timeout when server accepts and stalls
            def handle_stall():
                conn, _ = srv.accept()
                time.sleep(0.5)
                conn.close()

            t2 = threading.Thread(target=handle_stall, daemon=True)
            t2.start()
            fast_client = SocketClient(socket_path=sock_path, timeout=0.05)
            with pytest.raises(socket.timeout):
                fast_client._send_request({"action": "ping"})
            t2.join(timeout=2)
            srv.close()

    def test_server_enforces_connection_timeout(self, monkeypatch: pytest.MonkeyPatch):
        import key_manager.store as store_mod

        assert store_mod.DEFAULT_SOCKET_TIMEOUT == 5.0
        monkeypatch.setattr(store_mod, "DEFAULT_SOCKET_TIMEOUT", 0.05)

        with tempfile.TemporaryDirectory(prefix="km_", dir="/tmp") as tmpdir:
            sock_path = Path(tmpdir) / "srv_timeout.sock"
            server = SocketServer(CredentialStore(), socket_path=sock_path)
            server.start()
            try:
                client_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                client_sock.settimeout(1.0)
                client_sock.connect(str(sock_path))
                try:
                    # Send partial header and stall; server should time out after 0.05s
                    client_sock.sendall(b"\x00\x00")
                    header = client_sock.recv(4)
                    if header:
                        length = struct.unpack("!I", header)[0]
                        payload = client_sock.recv(length)
                        resp = json.loads(payload)
                        assert resp["ok"] is False
                finally:
                    client_sock.close()
            finally:
                server.stop()


class TestUnlockRateLimiter:
    """Tests for per-service UnlockRateLimiter."""

    def test_lockout_and_cooldown_and_reset(self):
        now = 100.0

        def fake_clock() -> float:
            return now

        limiter = UnlockRateLimiter(
            max_attempts=5, cooldown_seconds=60, clock=fake_clock
        )

        # First 4 failures allowed without lockout
        for _ in range(4):
            assert limiter.check("svc") == 0
            assert limiter.record_failure("svc") == 0
            assert limiter.check("svc") == 0

        # 5th failure triggers 60s lockout
        assert limiter.record_failure("svc") == 60
        assert limiter.check("svc") == 60

        # Other services remain unaffected
        assert limiter.check("other") == 0

        # Advance time partially through cooldown
        now += 15.2
        assert limiter.check("svc") == 45

        # Advance past cooldown -> unlocked & cleared
        now += 45.0
        assert limiter.check("svc") == 0

        # Failure count was cleared, so 4 failures are allowed again
        for _ in range(4):
            assert limiter.record_failure("svc") == 0

        # record_success resets counter
        limiter.record_success("svc")
        for _ in range(4):
            assert limiter.record_failure("svc") == 0
        assert limiter.record_failure("svc") == 60
        limiter.record_success("svc")
        assert limiter.check("svc") == 0


class TestAuditLogAndSanitizers:
    """Tests for AuditLog ring buffer and target-sanitization helpers."""

    def test_sanitize_http_target_strips_secrets_host_and_query(self):
        assert (
            sanitize_http_target(
                "get",
                "https://user:supersecret@api.example.com:8443/v1/items?token=abc123#frag",
            )
            == "GET /v1/items"
        )
        assert sanitize_http_target("post", "/api/states?api_key=secret") == "POST /api/states"
        assert sanitize_http_target("delete", "https://example.com") == "DELETE /"
        assert sanitize_http_target("GET", "") == "GET /"

    def test_sanitize_command_target_extracts_executable_only(self):
        assert (
            sanitize_command_target("curl -H 'Authorization: Bearer secret' https://api.test/x")
            == "curl"
        )
        assert sanitize_command_target("/usr/local/bin/deploy --token=secret123 prod") == "/usr/local/bin/deploy"
        assert sanitize_command_target("API_KEY=secret_val python app.py --arg") == "python"
        assert sanitize_command_target('python "unclosed quote --secret') == "python"
        assert sanitize_command_target("ONLY_ENV=secret_val") == ""
        assert sanitize_command_target("   ") == ""

    def test_audit_log_caps_at_100_and_returns_newest_first(self):
        log = AuditLog()
        assert log.maxlen == 100

        for i in range(125):
            ev = log.record(
                service=f"svc-{i}",
                tool="authenticated_request",
                target=f"GET /item/{i}",
                ok=(i % 2 == 0),
                detail=f"HTTP {200 if i % 2 == 0 else 500}",
            )
            assert isinstance(ev, AuditEvent)

        recent_all = log.recent()
        assert len(recent_all) == 100
        # Newest-first: index 0 is 124, index 99 is 25
        assert recent_all[0]["service"] == "svc-124"
        assert recent_all[0]["target"] == "GET /item/124"
        assert recent_all[-1]["service"] == "svc-25"
        assert set(recent_all[0].keys()) == {
            "timestamp",
            "service",
            "tool",
            "target",
            "ok",
            "detail",
        }

        recent_five = log.recent(limit=5)
        assert [e["service"] for e in recent_five] == [
            "svc-124",
            "svc-123",
            "svc-122",
            "svc-121",
            "svc-120",
        ]
        assert log.recent(limit=0) == []

        log.clear()
        assert log.recent() == []

    def test_audit_log_thread_safe(self):
        log = AuditLog(maxlen=100)

        def worker(offset: int) -> None:
            for i in range(30):
                log.record("svc", "ssh_command", "uname", True, f"w{offset}-{i}")

        threads = [threading.Thread(target=worker, args=(t,)) for t in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert len(log.recent(limit=200)) == 100


class TestZeroableMemoryAndPolicyStore:
    """Tests for zeroable bytearray buffers, PinnedPolicy retention, and sleep unloading."""

    def test_secret_buffer_zeroed_on_unload_unload_all_and_overwrite(self):
        store = CredentialStore()
        e1 = store.load("svc1", b"super-secret-1", 3600)
        buf1 = e1.secret_buffer
        assert isinstance(buf1, bytearray)
        assert e1.value == b"super-secret-1"
        assert "super-secret-1" not in repr(e1)

        # Overwrite wipes old buffer
        e2 = store.load("svc1", b"super-secret-2", 3600)
        buf2 = e2.secret_buffer
        assert bytes(buf1) == b"\x00" * len(b"super-secret-1")
        assert e2.value == b"super-secret-2"

        # Unload wipes buffer
        assert store.unload("svc1") is True
        assert bytes(buf2) == b"\x00" * len(b"super-secret-2")

        # unload_all wipes all buffers
        ea = store.load("a", b"secret-a", 3600)
        eb = store.load("b", b"secret-b", 3600)
        buf_a, buf_b = ea.secret_buffer, eb.secret_buffer
        assert store.unload_all() == 2
        assert bytes(buf_a) == b"\x00" * len(b"secret-a")
        assert bytes(buf_b) == b"\x00" * len(b"secret-b")

    def test_secret_buffer_zeroed_on_expiry_and_reaper(self):
        store = CredentialStore(_reaper_interval=0.05)
        e_get = store.load("exp-get", b"secret-get", 0)
        buf_get = e_get.secret_buffer
        time.sleep(0.02)
        assert store.get("exp-get") is None
        assert bytes(buf_get) == b"\x00" * len(b"secret-get")

        e_status = store.load("exp-status", b"secret-status", 0)
        buf_status = e_status.secret_buffer
        time.sleep(0.02)
        assert store.status() == []
        assert bytes(buf_status) == b"\x00" * len(b"secret-status")

        e_reap = store.load("exp-reap", b"secret-reap", 0)
        buf_reap = e_reap.secret_buffer
        store.start_reaper()
        try:
            time.sleep(0.2)
            assert bytes(buf_reap) == b"\x00" * len(b"secret-reap")
        finally:
            store.stop_reaper()

    def test_pinned_policy_sleep_selective_unload_and_mac_clear(self):
        store = CredentialStore()
        sleep_policy = PinnedPolicy(type="secret", env_var="SLEEP_KEY", lock_on_sleep=True)
        keep_policy = PinnedPolicy(type="secret", env_var="KEEP_KEY", lock_on_sleep=False)

        e_sleep = store.load(
            "sleep-svc",
            b"sleep-secret",
            3600,
            pinned_policy=sleep_policy,
            pinned_manifest_mac="abc123",
        )
        e_keep = store.load(
            "keep-svc",
            b"keep-secret",
            3600,
            pinned_policy=keep_policy,
            pinned_manifest_mac="abc123",
        )
        e_plain = store.load("plain-svc", b"plain-secret", 3600)

        sleep_buf = e_sleep.secret_buffer
        removed = store.unload_sleep_sensitive()
        assert removed == ["sleep-svc"]
        assert bytes(sleep_buf) == b"\x00" * len(b"sleep-secret")
        assert not store.is_unlocked("sleep-svc")
        assert store.is_unlocked("keep-svc")
        assert store.is_unlocked("plain-svc")

        store.clear_pinned_manifest_mac()
        keep_entry = store.get("keep-svc")
        assert keep_entry is not None
        assert keep_entry.pinned_manifest_mac is None
        assert keep_entry.pinned_policy == keep_policy


class TestAuthenticatedCrossPlatformIPC:
    """Tests for IPC bearer token auth, canonical filenames, and 127.0.0.1 TCP fallback."""

    def _raw_unix_request(self, sock_path: Path, payload: dict) -> dict:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(2.0)
            sock.connect(str(sock_path))
            data = json.dumps(payload).encode("utf-8")
            sock.sendall(struct.pack("!I", len(data)) + data)
            header = SocketClient._recv_exact(sock, 4)
            assert header is not None
            length = struct.unpack("!I", header)[0]
            body = SocketClient._recv_exact(sock, length)
            assert body is not None
            return json.loads(body)
        finally:
            sock.close()

    @pytest.mark.skipif(
        os.name == "nt",
        reason="AF_UNIX descriptor test is POSIX-only; TCP descriptor tested separately",
    )
    def test_canonical_sock_path_creates_ipc_token_and_json_and_cleans_up(self):
        with tempfile.TemporaryDirectory(prefix="km_", dir="/tmp") as tmpdir:
            km_dir = Path(tmpdir) / ".key-manager"
            sock_path = km_dir / "sock"
            store = CredentialStore()
            server = SocketServer(store, socket_path=sock_path)
            server.start()
            try:
                token_path = km_dir / "ipc.token"
                endpoint_path = km_dir / "ipc.json"
                assert server.token_path == token_path
                assert server.endpoint_path == endpoint_path
                assert token_path.is_file()
                assert endpoint_path.is_file()
                assert stat.S_IMODE(token_path.stat().st_mode) == 0o600
                assert stat.S_IMODE(endpoint_path.stat().st_mode) == 0o600
                descriptor = json.loads(endpoint_path.read_text(encoding="utf-8"))
                assert descriptor["transport"] == "unix"
                assert descriptor["socket_path"] == str(sock_path)
                assert descriptor["token_path"] == str(token_path)
            finally:
                server.stop()

            assert not sock_path.exists()
            assert not (km_dir / "ipc.token").exists()
            assert not (km_dir / "ipc.json").exists()

    @pytest.mark.skipif(
        os.name == "nt",
        reason="Uses raw AF_UNIX frames; TCP auth tested separately",
    )
    def test_mutating_actions_reject_missing_or_wrong_token(self):
        assert MUTATING_IPC_ACTIONS == frozenset({"load", "unload", "unload_all"})
        with tempfile.TemporaryDirectory(prefix="km_", dir="/tmp") as tmpdir:
            sock_path = Path(tmpdir) / "auth.sock"
            store = CredentialStore()
            server = SocketServer(store, socket_path=sock_path)
            server.start()
            client = SocketClient(socket_path=sock_path)
            try:
                # Health check ping succeeds without token, but status/is_unlocked require token
                assert self._raw_unix_request(sock_path, {"action": "ping"})["ok"] is True
                for unauth_action in ("status", "is_unlocked"):
                    req = {"action": unauth_action}
                    if unauth_action == "is_unlocked":
                        req["service"] = "svc"
                    resp = self._raw_unix_request(sock_path, req)
                    assert resp["ok"] is False
                    assert "Unauthorized" in resp["error"]

                # Load/unload/unload_all without token or with wrong token are rejected
                for bad_token in (None, "", "wrong-token", 123):
                    load_req = {
                        "action": "load",
                        "service": "svc",
                        "value": base64.b64encode(b"secret").decode(),
                        "ttl": 60,
                    }
                    if bad_token is not None:
                        load_req["token"] = bad_token
                    resp = self._raw_unix_request(sock_path, load_req)
                    assert resp["ok"] is False
                    assert "Unauthorized" in resp["error"]
                    assert not store.is_unlocked("svc")

                # Load via authenticated SocketClient succeeds
                assert client.load_credential("svc", b"real-secret", 60)["ok"] is True
                assert store.is_unlocked("svc")
                assert client.status()["ok"] is True
                assert client.is_unlocked("svc")["unlocked"] is True

                # TTL > MAX_TTL_SECONDS via raw IPC is rejected
                over_ttl_req = {
                    "action": "load",
                    "service": "svc2",
                    "value": base64.b64encode(b"secret").decode(),
                    "ttl": 7 * 24 * 3600 + 10,
                    "token": server.token_path.read_text(encoding="utf-8").strip(),
                }
                over_resp = self._raw_unix_request(sock_path, over_ttl_req)
                assert over_resp["ok"] is False
                assert "604800" in over_resp["error"]

                # Unauthenticated unload and unload_all are rejected without mutating store
                for action in ("unload", "unload_all"):
                    req = {"action": action, "service": "svc"} if action == "unload" else {"action": action}
                    resp = self._raw_unix_request(sock_path, req)
                    assert resp["ok"] is False
                    assert "Unauthorized" in resp["error"]
                    assert store.is_unlocked("svc")
            finally:
                server.stop()

    def test_tcp_loopback_round_trip_collision_and_policy_provider(self, tmp_path: Path):
        sock_path = tmp_path / "sock"
        pinned = PinnedPolicy(type="secret", env_var="TCP_KEY", lock_on_sleep=True)
        store = CredentialStore()
        server = SocketServer(
            store,
            socket_path=sock_path,
            transport="tcp",
            policy_provider=lambda svc: pinned if svc == "tcp-svc" else None,
        )
        server.start()
        try:
            assert server.transport == "tcp"
            assert isinstance(server.bound_port, int) and server.bound_port > 0
            assert not sock_path.exists()
            assert server.token_path == tmp_path / "ipc.token"
            assert server.endpoint_path == tmp_path / "ipc.json"
            descriptor = json.loads(server.endpoint_path.read_text(encoding="utf-8"))
            assert descriptor == {
                "transport": "tcp",
                "host": "127.0.0.1",
                "port": server.bound_port,
                "token_path": str(server.token_path),
            }

            # Live TCP collision detection
            colliding = SocketServer(store, socket_path=sock_path, transport="tcp")
            with pytest.raises(RuntimeError, match="live process"):
                colliding.start()

            client = SocketClient(socket_path=sock_path)
            assert client.ping() is True
            load_resp = client.load_credential("tcp-svc", b"tcp-secret", 300)
            assert load_resp["ok"] is True

            entry = store.get("tcp-svc")
            assert entry is not None
            assert entry.value == b"tcp-secret"
            assert entry.pinned_policy == pinned

            assert client.is_unlocked("tcp-svc")["unlocked"] is True
            assert len(client.status()["credentials"]) == 1
            assert client.unload_credential("tcp-svc")["removed"] is True
            assert not store.is_unlocked("tcp-svc")

            client.load_credential("a", b"1", 60)
            client.load_credential("b", b"2", 60)
            assert client.unload_all()["count"] == 2
        finally:
            server.stop()

        # Stale endpoint file is cleaned up cleanly on next start
        stale_endpoint = tmp_path / "ipc.json"
        stale_endpoint.write_text(
            json.dumps({"transport": "tcp", "host": "127.0.0.1", "port": 65432}),
            encoding="utf-8",
        )
        server2 = SocketServer(store, socket_path=sock_path, transport="tcp")
        server2.start()
        try:
            assert SocketClient(socket_path=sock_path).ping() is True
        finally:
            server2.stop()

    def test_tcp_client_refuses_non_loopback_host(self, tmp_path: Path):
        sock_path = tmp_path / "sock"
        endpoint_path = tmp_path / "ipc.json"
        endpoint_path.write_text(
            json.dumps({"transport": "tcp", "host": "192.168.1.50", "port": 9999}),
            encoding="utf-8",
        )
        client = SocketClient(socket_path=sock_path)
        with pytest.raises(ValueError, match="non-loopback"):
            client.ping()

    def test_persisted_audit_log_writes_and_rotates(self, tmp_path: Path):
        from key_manager.store import AuditLog

        log_file = tmp_path / "audit.jsonl"
        audit = AuditLog(maxlen=50, log_path=log_file, max_file_bytes=1024)
        for idx in range(25):
            audit.record(
                f"svc-{idx}",
                "authenticated_request",
                "GET /v1/items",
                ok=True,
                detail="200 OK",
            )
        assert log_file.is_file()
        if os.name != "nt":
            assert stat.S_IMODE(log_file.stat().st_mode) == 0o600
        backup = tmp_path / "audit.jsonl.1"
        assert backup.is_file()
        if os.name != "nt":
            assert stat.S_IMODE(backup.stat().st_mode) == 0o600
        lines = log_file.read_text(encoding="utf-8").strip().splitlines()
        assert all("service" in json.loads(line) for line in lines)
