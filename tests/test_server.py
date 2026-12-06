"""Tests for key_manager.server MCP instructions and tool responses."""

from __future__ import annotations

import asyncio
import json

import pytest

from key_manager import server
from key_manager.manifest import Manifest, ServiceConfig, ServiceType
from key_manager.store import CredentialStore


@pytest.fixture
def isolated_server(tmp_path, monkeypatch):
    """Patch server manifest and store to use isolated temporary state."""
    manifest = Manifest(path=tmp_path / "manifest.yaml")
    manifest.add_service(
        ServiceConfig(
            name="demo-api",
            type=ServiceType.SECRET,
            description="Demo API token",
            env_var="DEMO_API_TOKEN",
            vault_file="demo-api.enc",
        )
    )
    manifest.save()

    store = CredentialStore()
    monkeypatch.setattr(server, "manifest", manifest)
    monkeypatch.setattr(server, "store", store)
    return manifest, store


def test_server_instructions_present():
    """MCPServer exposes CLI usage instructions for agents."""
    instructions = server.mcp.instructions
    assert instructions is not None
    for expected in (
        "key-manager add",
        "key-manager import",
        "key-manager unlock",
        "--type secret",
        "--env-var",
        "getpass",
    ):
        assert expected in instructions


def test_request_unlock_unknown_service_includes_cli_hint(isolated_server):
    """Unknown service response keeps error/available fields and adds CLI hint."""
    raw = asyncio.run(server.request_unlock("ota-signing-passphrase", "4h"))
    data = json.loads(raw)

    assert data["error"] == "Unknown service: 'ota-signing-passphrase'"
    assert data["available"] == ["demo-api"]
    assert "key-manager add ota-signing-passphrase" in data["hint"]
    assert "key-manager import ota-signing-passphrase" in data["hint"]
    assert "key-manager unlock ota-signing-passphrase 4h" in data["hint"]


def test_request_unlock_known_locked_service(isolated_server):
    """Known locked service returns unlock command."""
    raw = asyncio.run(server.request_unlock("demo-api", "2h"))
    data = json.loads(raw)

    assert data["status"] == "locked"
    assert data["service"] == "demo-api"
    assert data["command"] == "key-manager unlock demo-api 2h"


def test_list_credentials_returns_manifest_entries(isolated_server):
    """list_credentials returns service metadata without secrets."""
    raw = asyncio.run(server.list_credentials())
    data = json.loads(raw)

    assert data == {
        "credentials": [
            {
                "service": "demo-api",
                "type": "secret",
                "description": "Demo API token",
                "status": "locked",
                "env_var": "DEMO_API_TOKEN",
            }
        ]
    }
