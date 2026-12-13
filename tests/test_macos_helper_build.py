"""Tests for the native macOS Touch ID helper builder / runner (WO-06.1).

Safety contract: these tests NEVER trigger an interactive Touch ID, password or
Keychain dialog. Keychain-touching actions (enroll / store-share / request-tap /
load-session / delete) are only exercised against dummy helpers or subprocess
mocks. The live Darwin smoke test compiles the real Swift source into a tmp dir
and only runs the non-interactive ``probe`` action plus invalid-request paths.
"""

from __future__ import annotations

import importlib.util
import json
import os
import stat
import subprocess
import sys
import textwrap
from pathlib import Path
from types import ModuleType

import pytest

pytestmark = pytest.mark.skipif(
    sys.platform == "win32",
    reason="macOS helper build/exec tests require POSIX executable scripts and permissions",
)

from key_manager import macos_helper
from key_manager.macos_helper import (
    HELPER_BINARY_NAME,
    HELPER_SHA256_NAME,
    HelperBuildError,
    HelperInvocationError,
    compute_file_sha256,
    ensure_macos_helper,
    invoke_macos_helper,
    resolve_swift_source_path,
    verify_helper_integrity,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SWIFT_SRC = REPO_ROOT / "native" / "macos" / "km-darwin-auth.swift"
BUILD_SCRIPT = REPO_ROOT / "scripts" / "build_macos_helper.py"
FAKE_SHARE = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWY="  # 32 bytes, test-only


def _load_build_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("build_macos_helper", BUILD_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


build_script = _load_build_script()


# ---------------------------------------------------------------------------
# Fixtures / helpers
# ---------------------------------------------------------------------------


@pytest.fixture
def src(tmp_path: Path) -> Path:
    path = tmp_path / "src" / "km-darwin-auth.swift"
    path.parent.mkdir()
    path.write_text("print(\"hello\")\n", encoding="utf-8")
    return path


@pytest.fixture
def fake_swiftc(tmp_path: Path) -> Path:
    path = tmp_path / "toolchain" / "swiftc"
    path.parent.mkdir()
    path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    path.chmod(0o755)
    return path


def _install(bin_dir: Path, src: Path, content: bytes = b"\xcf\xfa\xed\xfe binary") -> Path:
    bin_dir.mkdir(parents=True, exist_ok=True)
    bin_path = bin_dir / HELPER_BINARY_NAME
    bin_path.write_bytes(content)
    bin_path.chmod(0o700)
    sha = bin_dir / HELPER_SHA256_NAME
    sha.write_text(
        json.dumps({"source_sha256": compute_file_sha256(src), "binary_sha256": compute_file_sha256(bin_path)}),
        encoding="utf-8",
    )
    sha.chmod(0o600)
    return bin_path


class FakeSwiftc:
    """subprocess.run replacement that emulates a successful/failed swiftc compile."""

    def __init__(self, returncode: int = 0, stderr: str = "", produce: bool = True, content: bytes = b"compiled"):
        self.calls: list[list[str]] = []
        self.returncode = returncode
        self.stderr = stderr
        self.produce = produce
        self.content = content

    def __call__(self, cmd, **kwargs):
        self.calls.append(list(cmd))
        out = Path(cmd[cmd.index("-o") + 1])
        if self.produce and self.returncode == 0:
            out.write_bytes(self.content + str(len(self.calls)).encode())
        return subprocess.CompletedProcess(cmd, self.returncode, stdout="", stderr=self.stderr)


@pytest.fixture
def darwin(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(macos_helper.sys, "platform", "darwin")


def _write_dummy_helper(path: Path, body: str) -> Path:
    path.write_text(f"#!{sys.executable}\n" + textwrap.dedent(body), encoding="utf-8")
    path.chmod(0o700)
    return path


# ---------------------------------------------------------------------------
# Hashing & integrity
# ---------------------------------------------------------------------------


def test_compute_file_sha256(tmp_path: Path) -> None:
    import hashlib

    p = tmp_path / "f"
    p.write_bytes(b"abc" * 1000)
    digest = compute_file_sha256(p)
    assert digest == hashlib.sha256(b"abc" * 1000).hexdigest()
    assert len(digest) == 64 and digest == digest.lower()


def test_verify_integrity_valid(tmp_path: Path, src: Path) -> None:
    bin_dir = tmp_path / "bin"
    _install(bin_dir, src)
    assert verify_helper_integrity(bin_dir, src) is True


def test_verify_integrity_whitespace_sidecar(tmp_path: Path, src: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_path = _install(bin_dir, src)
    (bin_dir / HELPER_SHA256_NAME).write_text(
        f"{compute_file_sha256(src)} {compute_file_sha256(bin_path)}\n", encoding="utf-8"
    )
    assert verify_helper_integrity(bin_dir, src) is True


def test_verify_integrity_missing_sidecar(tmp_path: Path, src: Path) -> None:
    bin_dir = tmp_path / "bin"
    _install(bin_dir, src)
    (bin_dir / HELPER_SHA256_NAME).unlink()
    assert verify_helper_integrity(bin_dir, src) is False


def test_verify_integrity_missing_binary(tmp_path: Path, src: Path) -> None:
    bin_dir = tmp_path / "bin"
    _install(bin_dir, src)
    (bin_dir / HELPER_BINARY_NAME).unlink()
    assert verify_helper_integrity(bin_dir, src) is False


def test_verify_integrity_source_changed(tmp_path: Path, src: Path) -> None:
    bin_dir = tmp_path / "bin"
    _install(bin_dir, src)
    src.write_text("print(\"changed\")\n", encoding="utf-8")
    assert verify_helper_integrity(bin_dir, src) is False


def test_verify_integrity_binary_tampered(tmp_path: Path, src: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_path = _install(bin_dir, src)
    bin_path.write_bytes(b"tampered")
    bin_path.chmod(0o700)
    assert verify_helper_integrity(bin_dir, src) is False


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_verify_integrity_group_world_mode(tmp_path: Path, src: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_path = _install(bin_dir, src)
    bin_path.chmod(0o755)
    assert verify_helper_integrity(bin_dir, src) is False


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_verify_integrity_not_executable(tmp_path: Path, src: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_path = _install(bin_dir, src)
    bin_path.chmod(0o600)
    assert verify_helper_integrity(bin_dir, src) is False


def test_verify_integrity_symlink(tmp_path: Path, src: Path) -> None:
    real_dir = tmp_path / "real"
    real = _install(real_dir, src)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / HELPER_BINARY_NAME).symlink_to(real)
    (bin_dir / HELPER_SHA256_NAME).write_text((real_dir / HELPER_SHA256_NAME).read_text(), encoding="utf-8")
    assert verify_helper_integrity(bin_dir, src) is False


def test_verify_integrity_garbage_sidecar(tmp_path: Path, src: Path) -> None:
    bin_dir = tmp_path / "bin"
    _install(bin_dir, src)
    (bin_dir / HELPER_SHA256_NAME).write_text("not a digest", encoding="utf-8")
    assert verify_helper_integrity(bin_dir, src) is False


# ---------------------------------------------------------------------------
# Source resolution
# ---------------------------------------------------------------------------


def test_resolve_source_default_repo_path(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("KEY_MANAGER_DARWIN_SWIFT_SRC", raising=False)
    assert resolve_swift_source_path() == SWIFT_SRC
    assert SWIFT_SRC.is_file()


def test_resolve_source_env_and_explicit(monkeypatch: pytest.MonkeyPatch, src: Path, tmp_path: Path) -> None:
    monkeypatch.setenv("KEY_MANAGER_DARWIN_SWIFT_SRC", str(src))
    assert resolve_swift_source_path() == src
    assert resolve_swift_source_path(SWIFT_SRC) == SWIFT_SRC
    with pytest.raises(HelperBuildError):
        resolve_swift_source_path(tmp_path / "missing.swift")
    monkeypatch.setenv("KEY_MANAGER_DARWIN_SWIFT_SRC", str(tmp_path / "nope.swift"))
    with pytest.raises(HelperBuildError):
        resolve_swift_source_path()


# ---------------------------------------------------------------------------
# ensure_macos_helper (mocked swiftc)
# ---------------------------------------------------------------------------


def test_ensure_compiles_when_missing(
    darwin, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, src: Path, fake_swiftc: Path
) -> None:
    fake = FakeSwiftc()
    monkeypatch.setattr(macos_helper.subprocess, "run", fake)
    bin_dir = tmp_path / ".key-manager" / "bin"
    path = ensure_macos_helper(bin_dir, source_path=src, swiftc_path=fake_swiftc)

    assert path == bin_dir / HELPER_BINARY_NAME
    assert len(fake.calls) == 1
    cmd = fake.calls[0]
    assert cmd[0] == str(fake_swiftc) and cmd[1] == "-O"
    assert cmd[cmd.index("-module-cache-path") + 1] == str(bin_dir / ".swift-module-cache")
    tmp_out = Path(cmd[cmd.index("-o") + 1])
    assert tmp_out.parent == bin_dir and tmp_out.name.startswith(".km-darwin-auth-")
    assert not tmp_out.exists()  # atomically replaced
    assert stat.S_IMODE(path.stat().st_mode) == 0o700
    assert stat.S_IMODE((bin_dir / HELPER_SHA256_NAME).stat().st_mode) == 0o600
    assert stat.S_IMODE(bin_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(bin_dir.parent.stat().st_mode) == 0o700
    sidecar = json.loads((bin_dir / HELPER_SHA256_NAME).read_text())
    assert sidecar == {"source_sha256": compute_file_sha256(src), "binary_sha256": compute_file_sha256(path)}
    assert verify_helper_integrity(bin_dir, src)


def test_ensure_cache_hit_skips_swiftc(
    darwin, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, src: Path, fake_swiftc: Path
) -> None:
    bin_dir = tmp_path / "bin"
    _install(bin_dir, src)

    def boom(*a, **k):
        raise AssertionError("swiftc must not run on cache hit")

    monkeypatch.setattr(macos_helper.subprocess, "run", boom)
    assert ensure_macos_helper(bin_dir, source_path=src, swiftc_path=fake_swiftc) == bin_dir / HELPER_BINARY_NAME


def test_ensure_force_recompiles(
    darwin, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, src: Path, fake_swiftc: Path
) -> None:
    bin_dir = tmp_path / "bin"
    _install(bin_dir, src)
    fake = FakeSwiftc()
    monkeypatch.setattr(macos_helper.subprocess, "run", fake)
    ensure_macos_helper(bin_dir, source_path=src, swiftc_path=fake_swiftc, force=True)
    assert len(fake.calls) == 1


def test_ensure_recompiles_on_source_change(
    darwin, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, src: Path, fake_swiftc: Path
) -> None:
    fake = FakeSwiftc()
    monkeypatch.setattr(macos_helper.subprocess, "run", fake)
    bin_dir = tmp_path / "bin"
    ensure_macos_helper(bin_dir, source_path=src, swiftc_path=fake_swiftc)
    ensure_macos_helper(bin_dir, source_path=src, swiftc_path=fake_swiftc)
    assert len(fake.calls) == 1
    src.write_text("print(\"v2\")\n", encoding="utf-8")
    ensure_macos_helper(bin_dir, source_path=src, swiftc_path=fake_swiftc)
    assert len(fake.calls) == 2
    assert verify_helper_integrity(bin_dir, src)


def test_ensure_recompiles_on_binary_tamper(
    darwin, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, src: Path, fake_swiftc: Path
) -> None:
    fake = FakeSwiftc()
    monkeypatch.setattr(macos_helper.subprocess, "run", fake)
    bin_dir = tmp_path / "bin"
    path = ensure_macos_helper(bin_dir, source_path=src, swiftc_path=fake_swiftc)
    path.write_bytes(b"evil")
    ensure_macos_helper(bin_dir, source_path=src, swiftc_path=fake_swiftc)
    assert len(fake.calls) == 2
    assert path.read_bytes() != b"evil"


def test_ensure_swiftc_failure_cleans_up(
    darwin, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, src: Path, fake_swiftc: Path
) -> None:
    fake = FakeSwiftc(returncode=1, stderr="error: boom")
    monkeypatch.setattr(macos_helper.subprocess, "run", fake)
    bin_dir = tmp_path / "bin"
    with pytest.raises(HelperBuildError, match="boom"):
        ensure_macos_helper(bin_dir, source_path=src, swiftc_path=fake_swiftc)
    leftovers = [p.name for p in bin_dir.iterdir() if p.name.startswith(".km-darwin-auth-")]
    assert leftovers == []
    assert not (bin_dir / HELPER_BINARY_NAME).exists()


def test_ensure_swiftc_partial_output_cleaned(
    darwin, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, src: Path, fake_swiftc: Path
) -> None:
    def partial(cmd, **kwargs):
        Path(cmd[cmd.index("-o") + 1]).write_bytes(b"partial")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="link error")

    monkeypatch.setattr(macos_helper.subprocess, "run", partial)
    bin_dir = tmp_path / "bin"
    with pytest.raises(HelperBuildError):
        ensure_macos_helper(bin_dir, source_path=src, swiftc_path=fake_swiftc)
    assert [p for p in bin_dir.iterdir() if p.name.startswith(".km-darwin-auth-")] == []


def test_ensure_swiftc_timeout_and_oserror(
    darwin, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, src: Path, fake_swiftc: Path
) -> None:
    def timeout(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout", 1))

    monkeypatch.setattr(macos_helper.subprocess, "run", timeout)
    with pytest.raises(HelperBuildError, match="timed out"):
        ensure_macos_helper(tmp_path / "bin", source_path=src, swiftc_path=fake_swiftc)

    def oserr(cmd, **kwargs):
        raise OSError("exec format error")

    monkeypatch.setattr(macos_helper.subprocess, "run", oserr)
    with pytest.raises(HelperBuildError, match="Failed to execute swiftc"):
        ensure_macos_helper(tmp_path / "bin", source_path=src, swiftc_path=fake_swiftc)


def test_ensure_missing_swiftc(darwin, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, src: Path) -> None:
    monkeypatch.setattr(macos_helper.subprocess, "run", FakeSwiftc())
    with pytest.raises(HelperBuildError, match="Swift compiler not available"):
        ensure_macos_helper(tmp_path / "bin", source_path=src, swiftc_path=tmp_path / "no-swiftc")


def test_ensure_non_darwin(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, src: Path, fake_swiftc: Path) -> None:
    monkeypatch.setattr(macos_helper.sys, "platform", "linux")
    monkeypatch.setattr(macos_helper.subprocess, "run", FakeSwiftc())
    with pytest.raises(HelperBuildError, match="requires Darwin"):
        ensure_macos_helper(tmp_path / "bin", source_path=src, swiftc_path=fake_swiftc)


def test_ensure_default_bin_dir_respects_key_manager_dir(
    darwin, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, src: Path, fake_swiftc: Path
) -> None:
    monkeypatch.setenv("KEY_MANAGER_DIR", str(tmp_path / "kmdir"))
    monkeypatch.setattr(macos_helper.subprocess, "run", FakeSwiftc())
    path = ensure_macos_helper(source_path=src, swiftc_path=fake_swiftc)
    assert path == tmp_path / "kmdir" / "bin" / HELPER_BINARY_NAME


# ---------------------------------------------------------------------------
# invoke_macos_helper (dummy helper scripts — no Keychain / Touch ID)
# ---------------------------------------------------------------------------


def test_invoke_uses_stdin_and_zero_argv(tmp_path: Path) -> None:
    record = tmp_path / "record.json"
    helper = _write_dummy_helper(
        tmp_path / "helper",
        f"""
        import json, os, sys
        req = json.loads(sys.stdin.read())
        with open({str(record)!r}, "w") as fh:
            json.dump({{"argv": sys.argv, "req": req,
                        "env_has_share": any({FAKE_SHARE!r} in v for v in os.environ.values())}}, fh)
        print(json.dumps({{"ok": True, "share_b64": req.get("share_b64"), "echo": req["action"]}}))
        """,
    )
    payload = {"action": "store-share", "keychain_service": "svc", "account": "a:session", "share_b64": FAKE_SHARE}
    resp = invoke_macos_helper(payload, helper_path=helper)
    assert resp == {"ok": True, "share_b64": FAKE_SHARE, "echo": "store-share"}
    seen = json.loads(record.read_text())
    assert len(seen["argv"]) == 1
    assert seen["req"] == payload
    assert seen["env_has_share"] is False


def test_invoke_returns_structured_failure(tmp_path: Path) -> None:
    helper = _write_dummy_helper(
        tmp_path / "helper",
        """
        import json, sys
        sys.stdin.read()
        print(json.dumps({"ok": False, "error_code": "user_cancelled", "os_status": None, "error": "cancel"}))
        sys.exit(1)
        """,
    )
    resp = invoke_macos_helper({"action": "request-tap"}, helper_path=helper)
    assert resp["ok"] is False and resp["error_code"] == "user_cancelled"


def test_invoke_malformed_output_never_leaks_share(tmp_path: Path) -> None:
    helper = _write_dummy_helper(
        tmp_path / "helper",
        f"""
        import sys
        sys.stdin.read()
        sys.stdout.write("garbage {FAKE_SHARE}")
        sys.stderr.write("debug {FAKE_SHARE}")
        """,
    )
    with pytest.raises(HelperInvocationError) as excinfo:
        invoke_macos_helper({"action": "enroll", "share_b64": FAKE_SHARE}, helper_path=helper)
    assert FAKE_SHARE not in str(excinfo.value)
    assert "malformed" in str(excinfo.value)


def test_invoke_non_dict_output(tmp_path: Path) -> None:
    helper = _write_dummy_helper(tmp_path / "helper", "import sys\nsys.stdin.read()\nprint('[1, 2]')\n")
    with pytest.raises(HelperInvocationError, match="non-object"):
        invoke_macos_helper({"action": "probe"}, helper_path=helper)


def test_invoke_timeout_never_leaks_share(tmp_path: Path) -> None:
    helper = _write_dummy_helper(tmp_path / "helper", "import time\ntime.sleep(10)\n")
    with pytest.raises(HelperInvocationError) as excinfo:
        invoke_macos_helper({"action": "store-share", "share_b64": FAKE_SHARE}, helper_path=helper, timeout=0.5)
    assert "timed out" in str(excinfo.value)
    assert FAKE_SHARE not in str(excinfo.value)
    assert excinfo.value.__cause__ is None


def test_invoke_rejects_insecure_helper(tmp_path: Path) -> None:
    helper = _write_dummy_helper(tmp_path / "helper", "print('{}')\n")
    helper.chmod(0o755)
    with pytest.raises(HelperInvocationError, match="0o700"):
        invoke_macos_helper({"action": "probe"}, helper_path=helper)
    helper.chmod(0o700)
    link = tmp_path / "link"
    link.symlink_to(helper)
    with pytest.raises(HelperInvocationError):
        invoke_macos_helper({"action": "probe"}, helper_path=link)
    with pytest.raises(HelperInvocationError):
        invoke_macos_helper({"action": "probe"}, helper_path=tmp_path / "missing")


def test_invoke_mocked_subprocess_keychain_actions(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    helper = _write_dummy_helper(tmp_path / "helper", "print('{}')\n")
    calls: list[tuple[list[str], dict]] = []

    def fake_run(cmd, **kwargs):
        calls.append((list(cmd), json.loads(kwargs["input"])))
        return subprocess.CompletedProcess(cmd, 0, stdout=b'{"ok": true, "deleted_count": 0}', stderr=b"")

    monkeypatch.setattr(macos_helper.subprocess, "run", fake_run)
    for action in ("enroll", "store-share", "request-tap", "load-session", "delete"):
        resp = invoke_macos_helper(
            {"action": action, "keychain_service": "svc", "account": "acct", "share_b64": FAKE_SHARE},
            helper_path=helper,
        )
        assert resp["ok"] is True
    assert all(cmd == [str(helper)] for cmd, _ in calls)
    assert all(FAKE_SHARE not in " ".join(cmd) for cmd, _ in calls)
    assert [req["action"] for _, req in calls] == ["enroll", "store-share", "request-tap", "load-session", "delete"]


def test_invoke_resolves_via_ensure(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    helper = _write_dummy_helper(tmp_path / "helper", "import sys\nsys.stdin.read()\nprint('{\"ok\": true}')\n")
    seen = {}

    def fake_ensure(bin_dir=None, **kwargs):
        seen["bin_dir"] = bin_dir
        return helper

    monkeypatch.setattr(macos_helper, "ensure_macos_helper", fake_ensure)
    assert invoke_macos_helper({"action": "probe"}, bin_dir=tmp_path) == {"ok": True}
    assert seen["bin_dir"] == tmp_path


# ---------------------------------------------------------------------------
# scripts/build_macos_helper.py
# ---------------------------------------------------------------------------


def test_build_script_non_darwin_skip(monkeypatch: pytest.MonkeyPatch, capsys, tmp_path: Path) -> None:
    monkeypatch.setattr(build_script.sys, "platform", "linux")
    assert build_script.main(["--json", "--bin-dir", str(tmp_path)]) == 0
    assert json.loads(capsys.readouterr().out) == {"ok": False, "skipped": True, "reason": "non-darwin"}
    assert build_script.main(["--check-only", "--json", "--bin-dir", str(tmp_path)]) == 1
    assert build_script.main(["--bin-dir", str(tmp_path)]) == 0
    assert "skipped" in capsys.readouterr().out


def test_build_script_check_only(monkeypatch: pytest.MonkeyPatch, capsys, tmp_path: Path, src: Path) -> None:
    monkeypatch.setattr(build_script.sys, "platform", "darwin")
    bin_dir = tmp_path / "bin"
    assert build_script.main(["--check-only", "--json", "--bin-dir", str(bin_dir), "--source", str(src)]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True and out["valid"] is False
    _install(bin_dir, src)
    assert build_script.main(["--check-only", "--json", "--bin-dir", str(bin_dir), "--source", str(src)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["valid"] is True and out["helper_path"] == str(bin_dir / HELPER_BINARY_NAME)
    assert build_script.main(["--check-only", "--bin-dir", str(bin_dir), "--source", str(src)]) == 0
    assert "valid" in capsys.readouterr().out


def test_build_script_build_and_probe_mocked(
    monkeypatch: pytest.MonkeyPatch, capsys, tmp_path: Path, src: Path, fake_swiftc: Path
) -> None:
    monkeypatch.setattr(build_script.sys, "platform", "darwin")
    monkeypatch.setattr(macos_helper.sys, "platform", "darwin")
    monkeypatch.setattr(macos_helper.subprocess, "run", FakeSwiftc())
    probe = {
        "ok": True,
        "helper_version": 1,
        "biometry_type": "touch_id",
        "can_evaluate_biometrics": True,
        "can_evaluate_device_owner": True,
        "preferred_helper_mode": "la_keychain",
        "detail": "Touch ID ready",
    }
    monkeypatch.setattr(macos_helper, "invoke_macos_helper", lambda payload, **kw: dict(probe))
    bin_dir = tmp_path / "bin"
    args = ["--bin-dir", str(bin_dir), "--source", str(src), "--swiftc", str(fake_swiftc)]
    assert build_script.main(args + ["--probe", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True and out["probe"]["biometry_type"] == "touch_id"
    assert build_script.main(args + ["--probe"]) == 0
    assert "probe: biometry=touch_id" in capsys.readouterr().out


def test_build_script_build_failure(monkeypatch: pytest.MonkeyPatch, capsys, tmp_path: Path, src: Path) -> None:
    monkeypatch.setattr(build_script.sys, "platform", "darwin")
    monkeypatch.setattr(macos_helper.sys, "platform", "darwin")
    rc = build_script.main(
        ["--json", "--bin-dir", str(tmp_path / "bin"), "--source", str(src), "--swiftc", str(tmp_path / "none")]
    )
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is False and "Swift compiler not available" in out["error"]


# ---------------------------------------------------------------------------
# Repository hygiene
# ---------------------------------------------------------------------------


def test_gitignore_swift_entries() -> None:
    lines = [line.strip() for line in (REPO_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()]
    for entry in ("native/macos/build/", "native/macos/km-darwin-auth", "*.dSYM/", ".swiftpm/", "ui/node_modules/"):
        assert entry in lines


def test_swift_source_contract() -> None:
    text = SWIFT_SRC.read_text(encoding="utf-8")
    imports = {line.split()[1] for line in text.splitlines() if line.startswith("import ")}
    assert imports == {"Foundation", "LocalAuthentication", "Security"}
    assert "memset_s" in text
    assert "@unchecked Sendable" in text and "DispatchSemaphore" in text
    assert "touchIDAuthenticationAllowableReuseDuration = 0" in text
    # probe must stay non-interactive: evaluatePolicy only inside evaluateDeviceOwner
    probe_body = text.split("func actionProbe()")[1].split("\nfunc ")[0]
    assert "evaluatePolicy" not in probe_body
    assert "SecItemAdd" not in probe_body and "SecItemDelete" not in probe_body
    assert "canEvaluatePolicy" in probe_body


# ---------------------------------------------------------------------------
# Live Darwin smoke test (compile + non-interactive probe only)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    sys.platform != "darwin" or not Path("/usr/bin/swiftc").exists(),
    reason="Requires macOS with /usr/bin/swiftc",
)
def test_live_darwin_compile_and_probe(tmp_path: Path) -> None:
    bin_dir = tmp_path / ".key-manager" / "bin"
    try:
        bin_path = ensure_macos_helper(bin_dir, source_path=SWIFT_SRC, timeout=300.0)
    except HelperBuildError as exc:  # pragma: no cover - toolchain specific
        if "xcrun" in str(exc) or "license" in str(exc).lower():
            pytest.skip(f"Swift toolchain unusable: {exc}")
        raise

    st = bin_path.stat()
    assert stat.S_IMODE(st.st_mode) == 0o700
    sha = bin_dir / HELPER_SHA256_NAME
    assert sha.exists() and stat.S_IMODE(sha.stat().st_mode) == 0o600

    again = ensure_macos_helper(bin_dir, source_path=SWIFT_SRC)
    st2 = again.stat()
    assert (st2.st_ino, st2.st_mtime_ns) == (st.st_ino, st.st_mtime_ns)

    resp = invoke_macos_helper({"action": "probe"}, helper_path=bin_path)
    assert resp["ok"] is True
    assert resp["helper_version"] == 1
    assert resp["biometry_type"] in {"touch_id", "optic_id", "face_id", "none"}
    assert resp["preferred_helper_mode"] in {"la_keychain", "se_data_protection"}
    assert isinstance(resp["can_evaluate_biometrics"], bool)
    assert isinstance(resp["can_evaluate_device_owner"], bool)
    assert isinstance(resp["data_protection_keychain"], bool)

    bad = invoke_macos_helper({"action": "unknown-action"}, helper_path=bin_path)
    assert bad["ok"] is False and bad["error_code"] == "invalid_request"

    # Missing required fields are rejected BEFORE any Touch ID / Keychain access.
    missing = invoke_macos_helper({"action": "enroll"}, helper_path=bin_path)
    assert missing["ok"] is False and missing["error_code"] == "invalid_request"
    bad_share = invoke_macos_helper(
        {"action": "store-share", "keychain_service": "svc", "account": "a", "share_b64": "c2hvcnQ="},
        helper_path=bin_path,
    )
    assert bad_share["ok"] is False and bad_share["error_code"] == "invalid_request"

    proc = subprocess.run([str(bin_path), "--share", "secret"], capture_output=True, text=True, timeout=30)
    rejected = json.loads(proc.stdout)
    assert rejected["ok"] is False and rejected["error_code"] == "invalid_request"
    assert "secret" not in proc.stdout + proc.stderr

    version = subprocess.run([str(bin_path), "--version"], capture_output=True, text=True, timeout=30)
    assert json.loads(version.stdout) == {"ok": True, "helper_version": 1}
