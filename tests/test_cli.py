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


# ---------------------------------------------------------------------------
# Vault v2 CLI Tests (init, migrate, slot, passwd, add flags, v2 import/unlock)
# ---------------------------------------------------------------------------


class _FakeCliProvider:
    """In-memory fake tap provider for isolated CLI unit tests."""

    enforces_user_presence = True

    def __init__(self, slot_type: str = "fido2_hmac", *, available: bool = True) -> None:
        self.slot_type = slot_type
        self.available = available
        self.tap_shares: dict[str, bytes] = {}
        self.session_shares: dict[str, bytes] = {}
        self.revoked: list[str] = []
        self.enroll_calls = 0

    def probe(self):
        from key_manager.providers import ProviderStatus

        return ProviderStatus(
            slot_type=self.slot_type,
            available=self.available,
            label="FIDO2 Security Key" if self.slot_type == "fido2_hmac" else "Mac Touch ID",
            enforces_user_presence=True,
            detail="Fake provider ready" if self.available else "Unavailable",
        )

    def enroll(self, vault_id: str, slot_id: str, label: str, reason: str):
        self.enroll_calls += 1
        share = bytes([0x30 + self.enroll_calls]) * 32
        self.tap_shares[slot_id] = share
        return share, {
            "device_label": f"Titan Key #{self.enroll_calls}",
            "user_verification": "discouraged",
        }

    def store_session_share(
        self, vault_id: str, slot_id: str, share_session: bytes, provider_params: dict
    ) -> None:
        self.session_shares[slot_id] = bytes(share_session)

    def load_session_share(
        self, vault_id: str, slot_id: str, provider_params: dict
    ) -> bytes:
        return self.session_shares[slot_id]

    def request_tap_share(
        self, vault_id: str, slot_id: str, provider_params: dict, reason: str
    ) -> bytes:
        return self.tap_shares[slot_id]

    def revoke(self, vault_id: str, slot_id: str, provider_params: dict) -> None:
        self.revoked.append(slot_id)
        self.tap_shares.pop(slot_id, None)
        self.session_shares.pop(slot_id, None)


class TestCLIVaultV2:
    """Test Vault v2 CLI commands strictly inside tmp_path with mocked getpass/providers/IPC."""

    def test_init_and_slot_lifecycle_and_last_password_guard(
        self, isolated_cli: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ):
        from key_manager.providers import ProviderRegistry

        fido = _FakeCliProvider("fido2_hmac", available=True)
        registry = ProviderRegistry([fido])
        monkeypatch.setattr(cli, "_provider_registry", lambda: registry)

        # init with Master Password + confirm + immediate FIDO2 enrollment
        pw_iter = iter(["master-123", "master-123"])
        monkeypatch.setattr(cli.getpass, "getpass", lambda _prompt="": next(pw_iter))

        parser = cli.build_parser()
        args = parser.parse_args(
            ["init", "--session-mode", "keychain_plus_tap", "--enroll", "fido2_hmac", "--slot-label", "Primary Titan"]
        )
        cli.cmd_init(args)

        vault = cli._vault()
        assert vault.is_v2_initialized()
        meta = vault.load_metadata()
        assert len(meta.slots) == 2
        assert meta.slots[1].slot_id == "fido2-hmac"
        assert meta.slots[1].label == "Primary Titan"

        # slot add second FIDO2 key generates unique fido2-hmac-2 & uses device_label fallback
        monkeypatch.setattr(cli.getpass, "getpass", lambda _prompt="": "master-123")
        cli.cmd_slot(parser.parse_args(["slot", "add", "fido2_hmac"]))
        meta = vault.load_metadata()
        assert [s.slot_id for s in meta.slots] == ["master-password", "fido2-hmac", "fido2-hmac-2"]
        assert meta.slots[2].label == "Titan Key #2"

        # slot list prints v2 status, slots, and providers
        capsys.readouterr()
        cli.cmd_slot(parser.parse_args(["slot", "list"]))
        out = capsys.readouterr().out
        assert "Vault: v2" in out
        assert "fido2-hmac-2" in out
        assert "FIDO2 Security Key" in out

        # slot remove mechanically refuses removing the last password slot without prompting
        with pytest.raises(SystemExit) as exc:
            cli.cmd_slot(parser.parse_args(["slot", "remove", "master-password"]))
        assert exc.value.code == 1

        # slot remove succeeds for a tap slot and invokes provider.revoke
        monkeypatch.setattr(cli.getpass, "getpass", lambda _prompt="": "master-123")
        cli.cmd_slot(parser.parse_args(["slot", "remove", "fido2-hmac-2"]))
        assert "fido2-hmac-2" in fido.revoked
        assert [s.slot_id for s in vault.load_metadata().slots] == ["master-password", "fido2-hmac"]

    def test_migrate_shared_password_with_per_service_fallback(
        self, isolated_cli: Path, monkeypatch: pytest.MonkeyPatch
    ):
        from key_manager.providers import ProviderRegistry

        vault = cli._vault()
        vault.store("svc-a", b"secret-a", "shared-v1")
        vault.store("svc-b", b"secret-b", "unique-v1")
        assert vault.detect_version("svc-a") == "v1"
        assert vault.detect_version("svc-b") == "v1"

        fido = _FakeCliProvider("fido2_hmac", available=True)
        monkeypatch.setattr(cli, "_provider_registry", lambda: ProviderRegistry([fido]))

        # Prompts: new Master PW, confirm Master PW, shared v1 PW, per-service v1 PW for svc-b
        responses = iter(["new-master", "new-master", "shared-v1", "unique-v1"])
        monkeypatch.setattr(cli.getpass, "getpass", lambda _prompt="": next(responses))

        parser = cli.build_parser()
        cli.cmd_migrate(parser.parse_args(["migrate", "--enroll", "fido2_hmac"]))

        assert vault.is_v2_initialized()
        assert vault.detect_version("svc-a") == "v2"
        assert vault.detect_version("svc-b") == "v2"
        assert vault.load("svc-a", "new-master") == b"secret-a"
        assert vault.load("svc-b", "new-master") == b"secret-b"

    def test_passwd_rotates_master_password_without_reencrypting_secrets(
        self, isolated_cli: Path, monkeypatch: pytest.MonkeyPatch
    ):
        vault = cli._vault()
        vault.init_v2("old-master")
        vault.store("api-svc", b"keep-me", "old-master")
        raw_before = (isolated_cli / "vault" / "api-svc.enc").read_bytes()

        responses = iter(["old-master", "new-master", "new-master"])
        monkeypatch.setattr(cli.getpass, "getpass", lambda _prompt="": next(responses))

        cli.cmd_passwd(cli.build_parser().parse_args(["passwd"]))
        assert (isolated_cli / "vault" / "api-svc.enc").read_bytes() == raw_before
        assert vault.load("api-svc", "new-master") == b"keep-me"
        with pytest.raises(ValueError):
            vault.load("api-svc", "old-master")

    def test_add_policy_flags_and_status_summary(
        self, isolated_cli: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ):
        parser = cli.build_parser()
        args = parser.parse_args(
            [
                "add",
                "prod-api",
                "--type",
                "secret",
                "--env-var",
                "PROD_TOKEN",
                "--lock-on-sleep",
                "--confirm-each-use",
                "--allow-cmd",
                "curl",
                "--allow-cmd",
                "jq",
            ]
        )
        cli.cmd_add(args)

        manifest = cli._manifest()
        svc = manifest.get_service("prod-api")
        assert svc.lock_on_sleep is True
        assert svc.confirm_each_use is True
        assert svc.allowed_commands == ["curl", "jq"]
        assert svc.allow_shell is False

        class OfflineClient:
            def ping(self) -> bool:
                return False

        monkeypatch.setattr(cli, "_client", lambda: OfflineClient())
        capsys.readouterr()
        cli.cmd_status(parser.parse_args(["status"]))
        out = capsys.readouterr().out
        assert "Uninitialized" in out
        assert "MCP server: stopped" in out
        assert "prod-api" in out

    def test_v2_import_tap_and_password_modes(
        self, isolated_cli: Path, monkeypatch: pytest.MonkeyPatch
    ):
        from key_manager.providers import ProviderRegistry

        vault = cli._vault()
        vault.init_v2("master-pw")
        fido = _FakeCliProvider("fido2_hmac", available=True)
        registry = ProviderRegistry([fido])
        monkeypatch.setattr(cli, "_provider_registry", lambda: registry)
        monkeypatch.delenv("SSH_CONNECTION", raising=False)
        monkeypatch.delenv("SSH_CLIENT", raising=False)
        monkeypatch.delenv("SSH_TTY", raising=False)

        cli._enroll_tap_slot(vault, registry, "master-pw", "fido2_hmac", "Titan")

        manifest = cli._manifest()
        manifest.add_service(ServiceConfig(name="tap-svc", type=ServiceType.SECRET))
        manifest.add_service(ServiceConfig(name="pw-svc", type=ServiceType.SECRET))
        manifest.save()

        parser = cli.build_parser()

        # 1. Tap import: only prompts once for the secret value (no password prompt!)
        prompts_seen: list[str] = []

        def fake_getpass_tap(prompt: str = "") -> str:
            prompts_seen.append(prompt)
            return "secret-via-tap"

        monkeypatch.setattr(cli.getpass, "getpass", fake_getpass_tap)
        cli.cmd_import(parser.parse_args(["import", "tap-svc"]))
        assert len(prompts_seen) == 1
        assert vault.detect_version("tap-svc") == "v2"
        assert vault.load("tap-svc", "master-pw") == b"secret-via-tap"

        # 2. --password import: prompts for secret + Master Password once (no confirm)
        pw_responses = iter(["secret-via-pw", "master-pw"])
        monkeypatch.setattr(cli.getpass, "getpass", lambda _p="": next(pw_responses))
        cli.cmd_import(parser.parse_args(["import", "pw-svc", "--password"]))
        assert vault.detect_version("pw-svc") == "v2"
        assert vault.load("pw-svc", "master-pw") == b"secret-via-pw"

    def test_v2_unlock_tap_ipc_and_cancelled_fallback_and_headless(
        self, isolated_cli: Path, monkeypatch: pytest.MonkeyPatch
    ):
        from key_manager.providers import ProviderRegistry

        vault = cli._vault()
        vault.init_v2("master-pw")
        fido = _FakeCliProvider("fido2_hmac", available=True)
        registry = ProviderRegistry([fido])
        cli._enroll_tap_slot(vault, registry, "master-pw", "fido2_hmac", "Titan")
        vault.store("api-v2", b"v2-secret", "master-pw")

        manifest = cli._manifest()
        manifest.add_service(ServiceConfig(name="api-v2", type=ServiceType.SECRET, vault_file="api-v2.enc"))
        manifest.save()

        calls: list[dict] = []

        class FakeIpcClient:
            timeout = 5.0
            token_path = isolated_cli / "ipc.token"

            def __init__(self, responses: list[dict]) -> None:
                self._responses = list(responses)

            def ping(self) -> bool:
                return True

            def _send_request(self, payload: dict) -> dict:
                calls.append(payload)
                return self._responses.pop(0)

        parser = cli.build_parser()
        monkeypatch.delenv("SSH_CONNECTION", raising=False)
        monkeypatch.delenv("SSH_CLIENT", raising=False)
        monkeypatch.delenv("SSH_TTY", raising=False)

        # 1. Direct 1-tap IPC unlock succeeds with 65s timeout
        fake_client = FakeIpcClient([{"ok": True}])
        monkeypatch.setattr(cli, "_client", lambda: fake_client)
        cli.cmd_unlock(parser.parse_args(["unlock", "api-v2", "2h"]))
        assert fake_client.timeout == cli.IPC_UNLOCK_TIMEOUT
        assert calls[-1]["action"] == "unlock"
        assert calls[-1]["auth_method"] == "tap"

        # 2. Cancelled tap falls back to getpass Master Password automatically
        calls.clear()
        fake_client2 = FakeIpcClient([{"ok": False, "cancelled": True, "error": "cancelled"}, {"ok": True}])
        monkeypatch.setattr(cli, "_client", lambda: fake_client2)
        monkeypatch.setattr(cli.getpass, "getpass", lambda _p="": "master-pw")
        cli.cmd_unlock(parser.parse_args(["unlock", "api-v2", "1h"]))
        assert [c["auth_method"] for c in calls] == ["tap", "password"]
        assert calls[1]["password"] == "master-pw"

        # 3. Headless SSH skips tap and prompts Master Password directly
        calls.clear()
        monkeypatch.setenv("SSH_CONNECTION", "1.2.3.4 1234 5.6.7.8 22")
        fake_client3 = FakeIpcClient([{"ok": True}])
        monkeypatch.setattr(cli, "_client", lambda: fake_client3)
        monkeypatch.setattr(cli.getpass, "getpass", lambda _p="": "master-pw")
        cli.cmd_unlock(parser.parse_args(["unlock", "api-v2", "30m"]))
        assert [c["auth_method"] for c in calls] == ["password"]

    def test_cli_manifest_mutations_require_auth_and_resign_v2_mac(
        self, isolated_cli: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """Regression test: CLI add, generate, and remove authorize & re-sign manifest_mac in v2."""
        from types import SimpleNamespace

        from key_manager.platform_sec import zero_bytes

        parser = cli.build_parser()

        # 1. Initialize Vault v2 via CLI — signs manifest.yaml and persists manifest_mac
        pw_iter = iter(["master-pw", "master-pw"])
        monkeypatch.setattr(cli.getpass, "getpass", lambda _p="": next(pw_iter))
        cli.cmd_init(parser.parse_args(["init"]))

        vault = cli._vault()
        initial_mac = vault.load_metadata().manifest_mac
        assert initial_mac is not None

        # 2. `key-manager add` requires v2 auth, re-signs manifest_mac, and defaults allow_shell=False
        monkeypatch.setattr(cli.getpass, "getpass", lambda _p="": "master-pw")
        cli.cmd_add(
            parser.parse_args(
                ["add", "api-svc", "--type", "secret", "--env-var", "API_TOKEN"]
            )
        )
        added_mac = vault.load_metadata().manifest_mac
        assert added_mac is not None and added_mac != initial_mac
        assert cli._manifest().get_service("api-svc").allow_shell is False

        # Overwrite without --force fails; --force succeeds
        with pytest.raises(SystemExit):
            cli.cmd_add(
                parser.parse_args(
                    ["add", "api-svc", "--type", "secret", "--env-var", "API_TOKEN"]
                )
            )
        cli.cmd_add(
            parser.parse_args(
                [
                    "add",
                    "api-svc",
                    "--type",
                    "secret",
                    "--env-var",
                    "API_TOKEN",
                    "--allow-shell",
                    "--force",
                ]
            )
        )
        assert cli._manifest().get_service("api-svc").allow_shell is True

        # 3. `key-manager generate` re-signs manifest_mac
        key_path = isolated_cli.parent / "gen_ed25519"
        monkeypatch.setattr(
            cli.subprocess,
            "run",
            lambda cmd, **kwargs: SimpleNamespace(returncode=0),
        )
        cli.cmd_generate(
            parser.parse_args(["generate", "ssh-gen", "--path", str(key_path)])
        )
        gen_mac = vault.load_metadata().manifest_mac
        assert gen_mac is not None and gen_mac != added_mac

        # 4. `key-manager remove` re-signs manifest_mac
        cli.cmd_remove(parser.parse_args(["remove", "ssh-gen"]))
        rem_mac = vault.load_metadata().manifest_mac
        assert rem_mac is not None and rem_mac != gen_mac

        # Verify manifest_mac is valid under VMK
        vmk = vault.unlock_vmk_with_password("master-pw")
        try:
            canonical = cli._manifest().canonical_bytes()
            assert vault.verify_manifest_bytes(canonical, vmk) is True
        finally:
            zero_bytes(vmk)

        # 5. Simulate missing/stale manifest_mac -> `key-manager resign-manifest` repairs it
        meta = vault.load_metadata()
        meta.manifest_mac = None
        vault.save_metadata(meta)
        cli.cmd_resign_manifest(parser.parse_args(["resign-manifest"]))
        assert vault.load_metadata().manifest_mac == rem_mac
