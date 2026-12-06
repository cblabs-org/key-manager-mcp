"""Tests for key_manager.cli — slug and TTL validation."""

from __future__ import annotations

import argparse
from pathlib import Path

import pytest

from key_manager import cli
from key_manager.manifest import Manifest, ServiceConfig, ServiceType


@pytest.fixture
def isolated_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Redirect CLI paths to an isolated temporary directory."""
    km_dir = tmp_path / ".key-manager"
    monkeypatch.setattr(cli, "KEY_MANAGER_DIR", km_dir)
    monkeypatch.setattr(cli, "MANIFEST_PATH", km_dir / "manifest.yaml")
    monkeypatch.setattr(cli, "VAULT_DIR", km_dir / "vault")
    monkeypatch.setattr(cli, "SOCKET_PATH", km_dir / "sock")
    return km_dir


class TestCLISlugAndTTLValidation:
    """Ensure CLI rejects invalid service slugs and durations before touching files."""

    @pytest.mark.parametrize("bad_service", ["../evil", "/etc/passwd", ".hidden", "-bad"])
    def test_add_rejects_invalid_slug_without_creating_manifest(
        self, isolated_cli: Path, bad_service: str
    ):
        args = argparse.Namespace(
            service=bad_service,
            type="secret",
            description=None,
            ttl=None,
            env_var=None,
            base_url=None,
            auth_header=None,
            auth_prefix=None,
            link=None,
            ssh_host=None,
            unlock_command=None,
        )
        with pytest.raises(SystemExit) as exc:
            cli.cmd_add(args)
        assert exc.value.code == 1
        assert not (isolated_cli / "manifest.yaml").exists()

    @pytest.mark.parametrize("bad_ttl", ["4h foo", "0", "0h", "-5"])
    def test_add_rejects_invalid_ttl_without_creating_manifest(
        self, isolated_cli: Path, bad_ttl: str
    ):
        args = argparse.Namespace(
            service="good-svc",
            type="secret",
            description=None,
            ttl=bad_ttl,
            env_var=None,
            base_url=None,
            auth_header=None,
            auth_prefix=None,
            link=None,
            ssh_host=None,
            unlock_command=None,
        )
        with pytest.raises(SystemExit) as exc:
            cli.cmd_add(args)
        assert exc.value.code == 1
        assert not (isolated_cli / "manifest.yaml").exists()

    @pytest.mark.parametrize("bad_service", ["../evil", "/etc/passwd"])
    def test_unlock_rejects_invalid_slug(self, isolated_cli: Path, bad_service: str):
        args = argparse.Namespace(service=bad_service, ttl="4h")
        with pytest.raises(SystemExit) as exc:
            cli.cmd_unlock(args)
        assert exc.value.code == 1
        assert not (isolated_cli / "manifest.yaml").exists()

    @pytest.mark.parametrize("bad_ttl", ["4h foo", "0", "0s", "-1h"])
    def test_unlock_rejects_invalid_ttl(self, isolated_cli: Path, bad_ttl: str):
        args = argparse.Namespace(service="good-svc", ttl=bad_ttl)
        with pytest.raises(SystemExit) as exc:
            cli.cmd_unlock(args)
        assert exc.value.code == 1
        assert not (isolated_cli / "manifest.yaml").exists()

    @pytest.mark.parametrize("bad_service", ["../evil", "/etc/passwd"])
    def test_import_rejects_invalid_slug(self, isolated_cli: Path, bad_service: str):
        args = argparse.Namespace(service=bad_service)
        with pytest.raises(SystemExit) as exc:
            cli.cmd_import(args)
        assert exc.value.code == 1
        assert not isolated_cli.exists()

    @pytest.mark.parametrize("bad_service", ["../evil", "/etc/passwd"])
    def test_remove_rejects_invalid_slug(self, isolated_cli: Path, bad_service: str):
        args = argparse.Namespace(service=bad_service)
        with pytest.raises(SystemExit) as exc:
            cli.cmd_remove(args)
        assert exc.value.code == 1
        assert not isolated_cli.exists()

    @pytest.mark.parametrize("bad_service", ["../evil", "/etc/passwd"])
    def test_lock_rejects_invalid_slug(self, isolated_cli: Path, bad_service: str):
        args = argparse.Namespace(service=bad_service, all=False)
        with pytest.raises(SystemExit) as exc:
            cli.cmd_lock(args)
        assert exc.value.code == 1

    @pytest.mark.parametrize("bad_service", ["../evil", "/etc/passwd"])
    def test_encrypt_rejects_invalid_slug(self, isolated_cli: Path, bad_service: str):
        args = argparse.Namespace(service=bad_service)
        with pytest.raises(SystemExit) as exc:
            cli.cmd_encrypt(args)
        assert exc.value.code == 1

    def test_generate_rejects_invalid_slug_and_ttl(self, isolated_cli: Path):
        args_slug = argparse.Namespace(
            service="../evil",
            algorithm="ed25519",
            path=None,
            ssh_host=None,
            description=None,
            ttl=None,
        )
        with pytest.raises(SystemExit) as exc:
            cli.cmd_generate(args_slug)
        assert exc.value.code == 1

        args_ttl = argparse.Namespace(
            service="good-svc",
            algorithm="ed25519",
            path=None,
            ssh_host=None,
            description=None,
            ttl="4h foo",
        )
        with pytest.raises(SystemExit) as exc2:
            cli.cmd_generate(args_ttl)
        assert exc2.value.code == 1


class TestCLILockSshHygiene:
    """Ensure cmd_lock removes SSH keys from ssh-agent on lock and lock --all."""

    def test_lock_single_ssh_service_calls_remove_ssh_key(
        self, isolated_cli: Path, monkeypatch: pytest.MonkeyPatch
    ):
        key_path = isolated_cli.parent / "id_ed25519"
        manifest = Manifest(path=isolated_cli / "manifest.yaml")
        manifest.add_service(
            ServiceConfig(
                name="prod-ssh",
                type=ServiceType.SSH,
                key_path=str(key_path),
            )
        )
        manifest.add_service(
            ServiceConfig(
                name="api-token",
                type=ServiceType.SECRET,
                vault_file="api-token.enc",
            )
        )
        manifest.save()

        class FakeClient:
            def ping(self) -> bool:
                return True

            def unload_credential(self, service: str) -> dict:
                return {"ok": True, "removed": True}

        removed_keys: list[str | Path] = []
        monkeypatch.setattr(cli, "_client", lambda: FakeClient())
        monkeypatch.setattr(cli, "remove_ssh_key", lambda p: removed_keys.append(p) or True)

        cli.cmd_lock(argparse.Namespace(service="prod-ssh", all=False))
        assert removed_keys == [str(key_path)]

        # Locking a non-SSH service does not call remove_ssh_key
        cli.cmd_lock(argparse.Namespace(service="api-token", all=False))
        assert removed_keys == [str(key_path)]

    def test_lock_all_calls_remove_ssh_key_for_every_ssh_service(
        self, isolated_cli: Path, monkeypatch: pytest.MonkeyPatch
    ):
        key1 = isolated_cli.parent / "k1_ed25519"
        key2 = isolated_cli.parent / "k2_ed25519"
        manifest = Manifest(path=isolated_cli / "manifest.yaml")
        manifest.add_service(
            ServiceConfig(name="ssh-one", type=ServiceType.SSH, key_path=str(key1))
        )
        manifest.add_service(
            ServiceConfig(name="api-one", type=ServiceType.SECRET, vault_file="api-one.enc")
        )
        manifest.add_service(
            ServiceConfig(name="ssh-two", type=ServiceType.SSH, key_path=str(key2))
        )
        manifest.save()

        class FakeClient:
            def ping(self) -> bool:
                return True

            def unload_all(self) -> dict:
                return {"ok": True, "count": 3}

        removed_keys: list[str | Path] = []
        monkeypatch.setattr(cli, "_client", lambda: FakeClient())
        monkeypatch.setattr(cli, "remove_ssh_key", lambda p: removed_keys.append(p) or True)

        cli.cmd_lock(argparse.Namespace(service=None, all=True))
        assert removed_keys == [str(key1), str(key2)]
