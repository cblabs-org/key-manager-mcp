---
schema_version: 1
wo_id: WO-11.1
pr_id: PR-11
title: Rename Vault Console Audit Log Labels to Activity Log
complexity: mechanical
status: COMPLETED
allowed_files:
- ui/src/vault/main.ts
- ui/src/vault/audit-table.ts
- key_manager/ui_dist/vault.html
forbidden_files:
- key_manager/server.py
- key_manager/cli.py
- key_manager/vault.py
- key_manager/providers/**
- key_manager/ui_dist/unlock-card.html
- ui/src/shared/**
- ui/src/styles/**
- ui/src/unlock-card/**
- ui/src/vault/cards.ts
- ui/src/vault/dialogs.ts
- ui/src/vault/state.ts
- tests/**
- plugin/**
- scripts/**
- README.md
required_skills: []
verification_command: cd ui && npm run typecheck && npm test && npm run build && cd
  .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest
  -v
max_attempts: 5
max_structural_failures: 2
spec_hash: 55bdc645ad57cad8373b6d12b82169816149b4ce93e4b5541937efc91cbca633
completion:
  status: COMPLETED
  attempt_num: 1
  receipt_id: rcpt_e8413d09eb56
  commit_sha: f5f9bfe7b906180c35787046f8829dba5cd1c3a8
  files_modified:
  - key_manager/ui_dist/vault.html
  - ui/src/vault/audit-table.ts
  - ui/src/vault/main.ts
  verification_summary: 'cd ui && npm run typecheck && npm test && npm run build &&
    cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m
    pytest -v: ============================= 651 passed in 35.13s ============================='
  out_of_scope_findings: []
  escalation_request: null
  decisions_made: []
  dead_ends: []
---

# WO-11.1 — Rename Vault Console Audit Log Labels to Activity Log

## 1. Role & Objective

Update the user-facing `"Audit Log"` tab and panel copy in the Vault Console UI to **`"Activity Log"`** and clearly communicate that entries are session-scoped (in-memory only; cleared on server restart), while keeping internal wire keys (`audit_log`, `AuditEvent`) and DOM IDs/CSS classes unchanged. Rebuild `key_manager/ui_dist/vault.html`.

## 2. Strict Boundary Box & Constraints

- **Allowed files only:** `ui/src/vault/main.ts`, `ui/src/vault/audit-table.ts`, `key_manager/ui_dist/vault.html`.
- **Forbidden:** Do NOT modify Python backend files, tests, stylesheets, shared schemas, `unlock-card.html`, or other UI source files.
- **Backward Compatibility:** Keep internal wire schemas (`audit_log`, `AuditEvent`), DOM IDs (`#tab-audit`, `#panel-audit`, `#audit-service-filter`, `#audit-text-filter`, `#audit-table-caption`), and CSS classes (`audit-*`, `vault-*`) completely unchanged.
- **Strict Zero-Network Single-File Bundle:** Rebuilt `key_manager/ui_dist/vault.html` must pass `tests/test_ui_assets.py`.

## 3. Line-Item Instructions

### 3.1 `ui/src/vault/main.ts`
- Update `tabAuditBtn` label from `"Audit Log"` to `"Activity Log"` (keep `id: "tab-audit"` and all attributes/classes unchanged).

### 3.2 `ui/src/vault/audit-table.ts`
- Update user-facing strings to:
  - Toolbar `ariaLabel`: `"Filter activity log"` (was `"Filter audit log"`)
  - Search label text: `"Search activity events"` (was `"Search audit events"`)
  - Table `<caption>` text: `"Session credential activity log"` (was `"Credential access and command execution audit log"`)
  - Empty state heading (`<h2>`): `"No activity yet"` (was `"No audit events"`)
  - Empty state body (`emptyBox` initial `<p>` and `update()` when `state.auditLog.length === 0`): `"Session activity appears here when credentials are unlocked or used (in-memory only; clears on server restart)."`
  - Filtered-empty body (`update()` when `state.auditLog.length > 0` and `filtered.length === 0`): `"No activity entries match the current service or text filter."`
- Keep all DOM IDs, CSS class names, `name` attributes, and TypeScript/wire types (`AuditEvent`, `state.auditLog`) unchanged.

### 3.3 Rebuild & Verify
- Run the full verification command:
  `cd ui && npm run typecheck && npm test && npm run build && cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`
- Verify `git status` shows only `ui/src/vault/main.ts`, `ui/src/vault/audit-table.ts`, and `key_manager/ui_dist/vault.html` modified.
- Finish with `pa wo verify WO-11.1`.

## 4. Verification Checklist

- [ ] `tabAuditBtn` displays `"Activity Log"` in `ui/src/vault/main.ts`
- [ ] All 6 user-facing strings updated in `ui/src/vault/audit-table.ts` (including both initial `emptyBox` and `update()` empty-state branches)
- [ ] Internal wire schemas (`audit_log`, `AuditEvent`) and DOM IDs/CSS classes unchanged
- [ ] `key_manager/ui_dist/vault.html` rebuilt cleanly
- [ ] `cd ui && npm run typecheck && npm test && npm run build` passes cleanly
- [ ] `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v` passes all tests
- [ ] `pa wo verify WO-11.1` succeeds cleanly

## Completion Report

- **Summary:** Updated user-facing `"Audit Log"` labels to `"Activity Log"` across the Vault Console UI (`ui/src/vault/main.ts` and `ui/src/vault/audit-table.ts`) to communicate that entries are session-scoped (in-memory only; clears on server restart), preserved internal wire schemas (`audit_log`, `AuditEvent`) and DOM IDs/CSS classes, and rebuilt `key_manager/ui_dist/vault.html`.
- **Decisions made:**
  - Updated both the initial `emptyBox` `<p>` copy and the `state.auditLog.length === 0` branch in `update()` inside `ui/src/vault/audit-table.ts` so the initial render and subsequent state transitions display identical session-scoped messaging.
  - Preserved all DOM IDs (`#tab-audit`, `#audit-service-filter`, `#audit-text-filter`, `#audit-table-caption`), CSS classes, and wire types (`AuditEvent`, `state.auditLog`) for backward compatibility.
- **Dead ends:** None encountered.
- **Verification:** `cd ui && npm run typecheck && npm test && npm run build` (57/57 Vitest tests passed, `key_manager/ui_dist/vault.html` rebuilt) and `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v` (651/651 Pytest tests passed).
