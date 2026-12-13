# Changelog

All notable changes to `key-manager-mcp` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-13

First stable public release under the Apache License 2.0 (CB Labs).

### Added
- **Vault v2 Envelope Encryption:** Random 256-bit `VMK` wrapped under `Argon2id` Master Password plus Split-Key 2FA (`Share_session XOR Share_tap`) slots, per-service `HKDF-SHA256` + `AES-256-GCM` `.enc` blobs (`KMV2\x02`), fail-closed `HMAC-SHA256` `manifest_mac` signing, and atomic `v1 -> v2` migration.
- **Biometric & Hardware Presence Providers:**
  - Native macOS Touch ID & separated Keychain helper (`native/macos/km-darwin-auth.swift`) compiled on demand with `codesign --options runtime` and SHA-256 verification.
  - Cross-platform FIDO2 CTAP2 `hmac-secret` provider for Google Titan and YubiKey (`fido2_hmac`, using native `webauthn.dll` on non-Admin Windows and USB/NFC HID on macOS/Linux).
  - Native Windows Hello + Win32 DPAPI provider (`windows_hello`) with SID-based `icacls` ACLs.
- **Interactive MCP App UI (`ui://key-manager/vault.html` & `unlock-card.html`):**
  - 1-click Tap-to-Unlock & Extend cards with Master Password fallback, TTL presets + 7-day cap, Setup & Migration wizards, Slot Manager, read-only `manifest.yaml` modal with **Re-sign manifest.yaml** recovery, and live Activity Log.
  - Explicit **Execution & Security Policy** controls (`Direct exec (no shell)` default, opt-in `Allow unrestricted shell (shell=True)`, `allowed_commands` interpreter warnings, `lock_on_sleep`, `confirm_each_use`, and agent long-TTL warnings).
- **Antigravity Plugin (`plugin/`):**
  - Self-contained Antigravity plugin (`key-manager` v1.0.0) with `PreToolUse` security gate (`plugin/hooks.json` + `plugin/scripts/pre_tool_gate.py`), cross-platform stdio launchers, operating rules (`AGENTS.md`), workflow skill (`SKILL.md`), and `scripts/install_plugin.py`.
- **Execution Proxy & Sleep Hardening:**
  - `run_with_credential` direct-exec (`shell=False`) default with resolved `allowed_commands` and temp/cwd executable blocking.
  - `authenticated_request` normalized URL path-prefix pinning, streaming 512 KiB response limit, and multi-encoding secret scrubbing.
  - `ssh_command` isolated `PrivateSshAgent`, `ForwardAgent=no`, `ClearAllForwardings=yes`, and ephemeral `0o600` `.pub` `IdentitiesOnly=yes` key pinning.
  - Synchronous pre-execution system sleep check, cross-service v2 Master Password rate limiting, authenticated local IPC across read & mutating actions, 7-day TTL bounds, and `0o600` rotated `audit.jsonl`.
