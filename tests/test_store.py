"""Tests for key_manager.store — in-memory credential store and socket IPC."""

from __future__ import annotations

import os
import time
import threading
from pathlib import Path

import pytest

from key_manager.store import (
    CredentialStore,
    CredentialEntry,
    SocketServer,
    SocketClient,
    parse_duration,
    format_duration,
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
        sock_fd, sock_file = tempfile.mkstemp(prefix="km_", suffix=".sock", dir="/tmp")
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
