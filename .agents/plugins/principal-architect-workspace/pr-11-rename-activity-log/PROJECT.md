---
schema_version: 1
charter:
  pr_id: PR-11
  programme_id: prog-vault-v2-system-auth
  slug: pr-11-rename-activity-log
  title: Rename UI Audit Log Tab to Activity Log (Session-Scoped)
  branch: feat/pr-11-rename-activity-log
  base_branch: feat/pr-10-compact-unlock-cards-and-ui-polish
  depends_on:
  - PR-10
  allowed_modules:
  - ui/src/vault/main.ts
  - ui/src/vault/audit-table.ts
  - key_manager/ui_dist/vault.html
  required_skills: []
  verification_floor:
  - cd ui && npm run typecheck && npm test && npm run build && cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
    -m pytest -v
  charter_locked: true
  charter_hash: e10ed06897ade5a63853a0afb86e15ba2f2ef3ceff2471f27e1a51c9c136f952
status: GRADUATED
approved_at: '2026-12-12T22:48:19.732077Z'
github_pr: 10
work_orders:
- id: WO-11.1
  slug: wo1-rename-activity-log
  title: Rename Vault Console Audit Log Labels to Activity Log
  complexity: mechanical
  status: COMPLETED
  attempts: 1
  commit_sha: f5f9bfe7b906180c35787046f8829dba5cd1c3a8
---

# PR-11 — Rename UI Audit Log Tab to Activity Log (Session-Scoped)

## 1. PR Charter: Scope, Goals, & Non-Goals

### Goals
1. Rename user-facing `"Audit Log"` labels in the Vault Console UI to **`"Activity Log"`** and clearly communicate that the log is ephemeral/session-scoped rather than a persistent audit trail:
   - `ui/src/vault/main.ts`: `"Audit Log"` tab label -> `"Activity Log"`.
   - `ui/src/vault/audit-table.ts`:
     - `ariaLabel: "Filter activity log"`
     - `"Search activity events"`
     - table caption: `"Session credential activity log"`
     - empty heading: `"No activity yet"`
     - empty body: `"Session activity appears here when credentials are unlocked or used (in-memory only; clears on server restart)."`
     - filtered-empty body: `"No activity entries match the current service or text filter."`
2. Keep internal wire schemas (`audit_log`, `AuditEvent`) and DOM IDs/CSS classes unchanged for full backward compatibility.
3. Rebuild `key_manager/ui_dist/vault.html` via `cd ui && npm run build`.

### Non-Goals
- Persisting `AuditLog` to disk or modifying Python server/store code.
- Renaming internal TypeScript/Python wire keys (`audit_log`, `AuditEvent`).

## 2. Architectural Requirements, Cross-PR Interfaces, & Required Skills/Tools

- **Strict Zero-Network Single-File Bundles:** Rebuilt `key_manager/ui_dist/vault.html` MUST pass `tests/test_ui_assets.py`.
- **Verification Floor:** `cd ui && npm run typecheck && npm test && npm run build && cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`.
- **Subagent Dispatch Workaround:** Dispatch Engineers and the Cold-Firewall Auditor using `TypeName: "self"` with leading newline + canonical spawn headers (`PA_ROLE: engineer` / `PA_ROLE: auditor`, `WO_ID`, `PR_ID: PR-11`, `PROGRAMME_ID: prog-vault-v2-system-auth`).

## 3. Implementation Plan & Work Order Breakdown

PR-11 is scoped to a single mechanical Work Order (`WO-11.1`) touching `ui/src/vault/main.ts`, `ui/src/vault/audit-table.ts`, and the rebuilt `key_manager/ui_dist/vault.html`:

| Work Order | Slug | Complexity | Scope & Key Deliverables |
|---|---|---|---|
| `WO-11.1` | `wo1-rename-activity-log` | `mechanical` | Rename `"Audit Log"` tab label to `"Activity Log"` in `ui/src/vault/main.ts`; update toolbar `ariaLabel`, search label, table `<caption>`, and empty/filtered-empty state copy in `ui/src/vault/audit-table.ts` to reflect session-scoped activity; preserve internal wire keys (`audit_log`, `AuditEvent`) and DOM IDs/CSS classes; rebuild `key_manager/ui_dist/vault.html` and pass TypeScript, Vitest, and Pytest verification. |

### Execution Order & Verification
1. Lock `WO-11.1` via `pa pr approve-plan PR-11` and branch `pr-11-rename-activity-log/wo1-rename-activity-log`.
2. Execute `WO-11.1` via Tier 3 Engineer (`Model: "inherit"`), verifying with `cd ui && npm run typecheck && npm test && npm run build && cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v` and stamping receipt via `pa wo verify WO-11.1`.
3. Fast-forward `feat/pr-11-rename-activity-log`, open/sync GitHub PR, run Step 6A Cold-Firewall Audit (`Model: "inherit"`), and graduate via `pa pr graduate PR-11`.

## 4. Outcome & Session Log

<!-- pa:graduation-summary start -->
### Graduation Summary (`PR-11` / `pr-11-rename-activity-log` — `GRADUATED`)

- **Completed Date:** 2026-12-12
- **Graduation Mode:** `builtin`
- **Latest Audit:** Round 1 — `APPROVED` (`1ca13acee11b`)

| WO-ID | Status | Attempts | Commit SHA |
|---|---|---|---|
| WO-11.1 | COMPLETED | 1 | `f5f9bfe7b906` |
<!-- pa:graduation-summary end -->
