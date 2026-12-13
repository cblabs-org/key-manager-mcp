#!/usr/bin/env python3
"""Build / verify the native macOS Touch ID & Keychain helper (``km-darwin-auth``).

Examples::

    python scripts/build_macos_helper.py                 # build if stale
    python scripts/build_macos_helper.py --force --probe # rebuild + non-interactive probe
    python scripts/build_macos_helper.py --check-only --json

``--probe`` only runs the non-interactive ``{"action": "probe"}`` request
(``LAContext.canEvaluatePolicy``); it never shows a Touch ID or Keychain prompt.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from key_manager import macos_helper  # noqa: E402


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Build or verify the km-darwin-auth macOS helper.")
    parser.add_argument("--bin-dir", type=Path, default=None, help="Override ~/.key-manager/bin")
    parser.add_argument("--source", type=Path, default=None, help="Override native/macos/km-darwin-auth.swift")
    parser.add_argument("--swiftc", type=Path, default=None, help="Override /usr/bin/swiftc")
    parser.add_argument("--force", action="store_true", help="Recompile even if SHA-256 matches")
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="Verify helper integrity without compiling (exit 0 valid, 1 stale/missing)",
    )
    parser.add_argument("--probe", action="store_true", help="Run the non-interactive probe action")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    return parser.parse_args(argv)


def _emit(summary: dict[str, Any], as_json: bool) -> None:
    if as_json:
        print(json.dumps(summary, sort_keys=True))
        return
    if summary.get("skipped"):
        print(f"macOS helper skipped: {summary.get('reason')}")
        return
    if not summary.get("ok"):
        print(f"macOS helper error: {summary.get('error', 'unknown error')}", file=sys.stderr)
        return
    if "valid" in summary:
        state = "valid" if summary["valid"] else "stale or missing"
        print(f"macOS helper at {summary.get('helper_path')} is {state}")
    else:
        print(f"macOS helper ready: {summary.get('helper_path')}")
    probe = summary.get("probe")
    if isinstance(probe, dict):
        print(
            "probe: biometry={biometry_type} biometrics={can_evaluate_biometrics} "
            "device_owner={can_evaluate_device_owner} mode={preferred_helper_mode} ({detail})".format(
                **{k: probe.get(k) for k in (
                    "biometry_type",
                    "can_evaluate_biometrics",
                    "can_evaluate_device_owner",
                    "preferred_helper_mode",
                    "detail",
                )}
            )
        )


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    bin_dir = args.bin_dir if args.bin_dir is not None else macos_helper.default_bin_dir()
    helper_path = bin_dir / macos_helper.HELPER_BINARY_NAME

    if sys.platform != "darwin":
        _emit({"ok": False, "skipped": True, "reason": "non-darwin"}, args.json)
        return 1 if args.check_only else 0

    if args.check_only:
        try:
            src = macos_helper.resolve_swift_source_path(args.source)
        except macos_helper.HelperBuildError as exc:
            _emit({"ok": False, "valid": False, "error": str(exc), "helper_path": str(helper_path)}, args.json)
            return 1
        valid = macos_helper.verify_helper_integrity(bin_dir, src)
        _emit({"ok": True, "valid": valid, "helper_path": str(helper_path)}, args.json)
        return 0 if valid else 1

    try:
        built = macos_helper.ensure_macos_helper(
            bin_dir, source_path=args.source, swiftc_path=args.swiftc, force=args.force
        )
    except macos_helper.HelperBuildError as exc:
        _emit({"ok": False, "error": str(exc), "helper_path": str(helper_path)}, args.json)
        return 1

    summary: dict[str, Any] = {"ok": True, "helper_path": str(built)}
    if args.probe:
        try:
            probe = macos_helper.invoke_macos_helper({"action": "probe"}, helper_path=built)
        except macos_helper.HelperInvocationError as exc:
            summary.update(ok=False, error=str(exc))
            _emit(summary, args.json)
            return 1
        summary["probe"] = probe
        if not probe.get("ok"):
            summary.update(ok=False, error=str(probe.get("error", "probe failed")))
            _emit(summary, args.json)
            return 1
    _emit(summary, args.json)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
