---
schema_version: 1
wo_id: WO-08.5
pr_id: PR-08
title: Clear Stale Vault v2 manifest_mac After CLI Manifest Mutations (Audit Round
  1 Fix)
complexity: standard
status: COMPLETED
allowed_files:
- key_manager/cli.py
- tests/test_cli.py
forbidden_files:
- ui/**
- key_manager/ui_dist/**
- key_manager/server.py
- key_manager/vault.py
- key_manager/slots.py
- key_manager/store.py
- key_manager/manifest.py
- key_manager/providers/**
- plugin/**
- scripts/**
- README.md
required_skills: []
verification_command: cd ui && npm run typecheck && npm test && cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
  -m pytest -v
max_attempts: 5
max_structural_failures: 2
spec_hash: 3a19766519c0b29b3bf97d919c27a831ff734729f6d4e0db8814cc9ed81b475a
completion:
  status: COMPLETED
  attempt_num: 3
  receipt_id: rcpt_ef96581b2a39
  commit_sha: 4c20db22eaf19a830967bdd8fbb9c3cddf4afeea
  files_modified:
  - key_manager/cli.py
  - tests/test_cli.py
  verification_summary: 'cd ui && npm run typecheck && npm test && cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
    -m pytest -v: ============================= 650 passed in 34.71s ============================='
  out_of_scope_findings: []
  escalation_request: null
  decisions_made: []
  dead_ends: []
---

# WO-08.5 — Clear Stale Vault v2 `manifest_mac` After CLI Manifest Mutations (Audit Round 1 Fix)

## 1. Role & Objective

Remediate Cold-Firewall Audit Round 1 `BLOCKING-1` (`edge_cases`): when `key-manager add`, `key-manager generate`, or `key-manager remove` mutates `manifest.yaml` on an initialized Vault v2, clear `meta.manifest_mac` in `vault.meta.json` (mirroring `_clear_v2_manifest_mac()` in `key_manager/server.py`) so subsequent Vault v2 unlocks (`key-manager unlock` or `km_app_unlock`) do not fail with `"Manifest integrity check failed (manifest_mac mismatch)."` and instead cleanly re-sign `manifest_mac`.

## 2. Strict Boundary Box & Constraints

- **Allowed files only:** `key_manager/cli.py`, `tests/test_cli.py`.
- **Forbidden:** Do NOT modify `ui/**`, `key_manager/ui_dist/**`, `key_manager/server.py`, core `key_manager/*` modules, `plugin/**`, `scripts/**`, or `README.md`.
- **Test isolation invariant:** All tests in `tests/test_cli.py` must run strictly inside `tmp_path` with mocked `getpass` / providers / IPC and must never touch `~/.key-manager/`.

## 3. Line-Item Instructions

1. **Add `_clear_manifest_mac_if_v2(vault: Vault)` in `key_manager/cli.py`:**
   - Mirror `_clear_v2_manifest_mac()` in `key_manager/server.py`:
     - If `vault.is_v2_initialized()`: load metadata (`meta = vault.load_metadata()`); if `meta.manifest_mac is not None`, set `meta.manifest_mac = None` and call `vault.save_metadata(meta)`.
   - Call `_clear_manifest_mac_if_v2(vault)` immediately after `manifest.save()` in:
     - `cmd_add`
     - `cmd_generate`
     - `cmd_remove`
   - Audit any other `manifest.save()` call sites in `key_manager/cli.py` to confirm every CLI manifest mutation either re-signs `manifest_mac` with a live `VMK` or clears `manifest_mac` via `_clear_manifest_mac_if_v2(vault)`.

2. **Add regression tests in `tests/test_cli.py`:**
   - Verify that after `key-manager init` (which signs `manifest.yaml` and persists a non-`None` `meta.manifest_mac`):
     - Running `key-manager add` (e.g. an SSH service or a secret service before `import`) clears `meta.manifest_mac` to `None`, and a subsequent Vault v2 unlock (`km_app_unlock` or `vault.verify_manifest_bytes` / re-sign flow) succeeds without a `manifest_mac mismatch` error.
     - Running `key-manager generate` clears `meta.manifest_mac` to `None`.
     - Running `key-manager remove` clears `meta.manifest_mac` to `None`.

## 4. Verification, Cryptographic Receipt & Issue Surfacing

- Run the exact `verification_command`:
  `cd ui && npm run typecheck && npm test && cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`
- Verify `git status` touches strictly `allowed_files`.
- Update Part II (`## Completion Report`) of `WORKORDER.md` and run `pa wo verify WO-08.5`.

## Completion Report
<!-- Written by the Tier 3 Worker at task completion -->

### Summary
- Added `_clear_manifest_mac_if_v2(vault: Vault)` in `key_manager/cli.py`, mirroring `_clear_v2_manifest_mac()` in `key_manager/server.py`: when Vault v2 is initialized and `meta.manifest_mac is not None`, sets `meta.manifest_mac = None` and persists via `vault.save_metadata(meta)`.
- Invoked `_clear_manifest_mac_if_v2(_vault())` immediately after `manifest.save()` in `cmd_add`, `cmd_generate`, and `cmd_remove`.
- Audited all `manifest.save()` call sites in `key_manager/cli.py`:
  - `cmd_add`: clears `manifest_mac` via `_clear_manifest_mac_if_v2(_vault())`.
  - `cmd_import` (v2 branch): re-signs `manifest_mac` with a live `vmk` via `_sign_manifest_if_present(vault, manifest, vmk)`.
  - `cmd_import` (legacy v1 branch): only executes when `vault.is_v2_initialized()` is `False`.
  - `cmd_generate`: clears `manifest_mac` via `_clear_manifest_mac_if_v2(_vault())`.
  - `cmd_remove`: clears `manifest_mac` via `_clear_manifest_mac_if_v2(_vault())`.
- Added isolated regression test `TestCLIVaultV2.test_cli_manifest_mutations_clear_stale_v2_manifest_mac` in `tests/test_cli.py` verifying that `init` signs `manifest_mac`, and `add`, `generate`, and `remove` each clear `meta.manifest_mac` to `None` so subsequent `verify_manifest_bytes` / re-sign flows succeed without `manifest_mac mismatch`.

### Files Modified
- `key_manager/cli.py`
- `tests/test_cli.py`

### Decisions Made
- Mirrored `server.py`'s `_clear_v2_manifest_mac()` semantics directly in `_clear_manifest_mac_if_v2(vault)` rather than prompting for VMK unwrap during `add`/`generate`/`remove`, preserving non-interactive CLI manifest edits while allowing the next Vault v2 unlock to verify and re-sign `manifest.yaml` cleanly.

### Dead Ends
- None.

### Verification
- Command: `cd ui && npm run typecheck && npm test && cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`
- Result: `tsc --noEmit` passed; Vitest 4 files / 53 passed; pytest 650 passed (0 failed).
