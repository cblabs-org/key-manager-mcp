#!/usr/bin/env python3
"""Key Manager MCP (c) 2026 CB Labs
https://github.com/matthewmcneill/key-manager-mcp
SPDX-License-Identifier: Apache-2.0
Module: plugin/scripts/launch_vault.py

Stdlib-only cross-platform stdio launcher for ``key_manager.server``. Discovers
verified Key Manager ``.venv`` or installed CLI environments across macOS, Linux,
and Windows without emitting non-protocol output to ``stdout``.

Exported API Summary:
  - resolve_launch_command, venv_python_candidates, python_has_key_manager, main: Launcher helpers and CLI entrypoint.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
import os
from pathlib import Path
import shutil
import subprocess
import sys


def venv_python_candidates(
    repo_root: Path, *, platform_name: str | None = None
) -> list[Path]:
    """Return candidate ``.venv`` Python paths ordered for the active platform."""
    plat = platform_name if platform_name is not None else sys.platform
    win_candidates = [
        repo_root / ".venv" / "Scripts" / "python.exe",
        repo_root / ".venv" / "Scripts" / "python",
    ]
    posix_candidates = [
        repo_root / ".venv" / "bin" / "python",
        repo_root / ".venv" / "bin" / "python3",
    ]
    if plat == "win32":
        return win_candidates + posix_candidates
    return posix_candidates + win_candidates


def python_has_key_manager(python_bin: Path) -> bool:
    """Return True if ``python_bin`` exists and can ``import key_manager``."""
    if not python_bin.is_file():
        return False
    try:
        proc = subprocess.run(
            [str(python_bin), "-c", "import key_manager"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        return proc.returncode == 0
    except OSError:
        return False


def _sibling_pythons(bin_dir: Path, *, platform_name: str) -> list[Path]:
    if platform_name == "win32":
        return [
            bin_dir / "python.exe",
            bin_dir / "python",
            bin_dir / "python3",
        ]
    return [
        bin_dir / "python",
        bin_dir / "python3",
        bin_dir / "python.exe",
    ]


def _is_key_manager_repo(candidate_root: Path) -> bool:
    """Return True iff `candidate_root/pyproject.toml` identifies `key-manager-mcp`."""
    pyproject = candidate_root / "pyproject.toml"
    if not pyproject.is_file():
        return False
    try:
        text = pyproject.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False
    return 'name = "key-manager-mcp"' in text or "name = 'key-manager-mcp'" in text


def resolve_launch_command(
    *,
    env: Mapping[str, str] | None = None,
    script_path: Path | None = None,
    home_dir: Path | None = None,
    platform_name: str | None = None,
    check_python: Callable[[Path], bool] | None = None,
    which: Callable[[str], str | None] | None = None,
    current_python: Path | None = None,
) -> list[str]:
    """Resolve the command vector to launch ``key_manager.server``."""
    active_env = env if env is not None else os.environ
    plat = platform_name if platform_name is not None else sys.platform
    home = home_dir if home_dir is not None else Path.home()
    has_km = check_python if check_python is not None else python_has_key_manager
    which_fn = which if which is not None else shutil.which
    this_script = (script_path if script_path is not None else Path(__file__)).resolve()

    repo_dir: Path | None = None

    # 1. Explicit KEY_MANAGER_REPO_ROOT override
    env_repo = active_env.get("KEY_MANAGER_REPO_ROOT", "").strip()
    if env_repo:
        repo_dir = Path(env_repo).expanduser()
        for candidate in venv_python_candidates(repo_dir, platform_name=plat):
            if has_km(candidate):
                return [str(candidate), "-m", "key_manager.server"]

    # 2. Sibling .venv relative to resolved PLUGIN_ROOT or this script
    plugin_root_env = active_env.get("PLUGIN_ROOT", "").strip()
    if plugin_root_env and Path(plugin_root_env).is_dir():
        candidate_root = Path(plugin_root_env).resolve().parent
    else:
        candidate_root = this_script.parent.parent.parent

    if candidate_root.is_dir() and _is_key_manager_repo(candidate_root):
        for candidate in venv_python_candidates(candidate_root, platform_name=plat):
            if has_km(candidate):
                return [str(candidate), "-m", "key_manager.server"]
        if repo_dir is None:
            repo_dir = candidate_root

    # 3. Resolve ~/.local/bin/key-manager or PATH key-manager symlink
    km_candidates: list[Path] = [
        home / ".local" / "bin" / ("key-manager.exe" if plat == "win32" else "key-manager"),
        home / ".local" / "bin" / "key-manager",
    ]
    from_path = which_fn("key-manager")
    if from_path:
        km_candidates.append(Path(from_path))

    seen_km: set[Path] = set()
    for km_bin in km_candidates:
        if km_bin in seen_km or not km_bin.exists():
            continue
        seen_km.add(km_bin)
        km_real = km_bin.resolve()
        km_bindir = km_real.parent
        for candidate in _sibling_pythons(km_bindir, platform_name=plat):
            if has_km(candidate):
                return [str(candidate), "-m", "key_manager.server"]
        if repo_dir is None:
            maybe_repo = km_bindir.parent.parent
            if (maybe_repo / "pyproject.toml").is_file():
                repo_dir = maybe_repo

    # 4. Fallback to uv (when repo_dir with pyproject.toml is known)
    uv_bin = which_fn("uv")
    if not uv_bin:
        for fallback_uv in (
            home / ".local" / "bin" / ("uv.exe" if plat == "win32" else "uv"),
            Path("/opt/homebrew/bin/uv"),
        ):
            if fallback_uv.is_file():
                uv_bin = str(fallback_uv)
                break

    if uv_bin and repo_dir is not None and (repo_dir / "pyproject.toml").is_file():
        return [
            uv_bin,
            "run",
            "--directory",
            str(repo_dir),
            "python",
            "-m",
            "key_manager.server",
        ]

    # 5. Fallback to current Python interpreter (sys.executable)
    cur_py = current_python if current_python is not None else Path(sys.executable)
    if has_km(cur_py):
        return [str(cur_py), "-m", "key_manager.server"]

    raise FileNotFoundError(
        "key-manager launch_vault.py: unable to locate Python environment for "
        "key_manager.server. Set KEY_MANAGER_REPO_ROOT or run 'uv sync' in key-manager-mcp."
    )


def main() -> int:
    try:
        cmd = resolve_launch_command()
    except FileNotFoundError as exc:
        print(str(exc), file=sys.stderr, flush=True)
        return 1

    if sys.platform == "win32":
        proc = subprocess.run(cmd, check=False)
        return proc.returncode

    os.execv(cmd[0], cmd)
    return 0  # pragma: no cover - unreachable after execv


if __name__ == "__main__":
    raise SystemExit(main())
