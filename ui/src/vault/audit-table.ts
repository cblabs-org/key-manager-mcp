/*
 * Key Manager MCP (c) 2026 CB Labs
 * https://github.com/matthewmcneill/key-manager-mcp
 * SPDX-License-Identifier: Apache-2.0
 * Module: ui/src/vault/audit-table.ts
 * Description: Accessible sanitized Activity Log table and filter toolbar for
 *              the Key Manager Vault Console.
 * Exported API: renderAuditTableView, AuditViewCallbacks
 */

import { clearElement, el } from "../shared/dom";
import type { AuditEvent } from "../shared/types";
import {
  collectAuditServiceOptions,
  filterAuditEvents,
  type VaultState,
} from "./state";

export interface AuditViewCallbacks {
  onServiceFilterChange: (service: string) => void;
  onSearchChange: (query: string) => void;
}

export interface AuditViewHandle {
  element: HTMLElement;
  update: (state: VaultState) => void;
}

function formatAuditTimestamp(iso: string): string {
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) {
    return iso;
  }
  const d = new Date(ms);
  const yyyy = d.getFullYear();
  const mm = String(d.getMonth() + 1).padStart(2, "0");
  const dd = String(d.getDate()).padStart(2, "0");
  const hh = String(d.getHours()).padStart(2, "0");
  const min = String(d.getMinutes()).padStart(2, "0");
  const sec = String(d.getSeconds()).padStart(2, "0");
  return `${yyyy}-${mm}-${dd} ${hh}:${min}:${sec}`;
}

export function createAuditLogView(
  callbacks: AuditViewCallbacks,
): AuditViewHandle {
  const serviceSelect = el("select", {
    id: "audit-service-filter",
    name: "audit_service",
    className: "km-select",
  });

  const searchInput = el("input", {
    id: "audit-text-filter",
    name: "audit_search",
    type: "search",
    className: "km-input",
    placeholder: "Filter by tool, target, detail, or status...",
    autocorrect: "off",
    autocapitalize: "none",
    spellcheck: "false",
  });

  const countLabel = el("span", { className: "audit-count" }, "0 events");

  const toolbar = el(
    "search",
    { className: "audit-toolbar", ariaLabel: "Filter activity log" },
    el(
      "div",
      { className: "km-field audit-filter-select" },
      el(
        "label",
        { className: "km-label", htmlFor: "audit-service-filter" },
        "Service",
      ),
      serviceSelect,
    ),
    el(
      "div",
      { className: "km-field audit-filter-search" },
      el(
        "label",
        { className: "km-label", htmlFor: "audit-text-filter" },
        "Search activity events",
      ),
      searchInput,
    ),
    countLabel,
  );

  const tbody = el("tbody", null);
  const table = el(
    "table",
    { className: "audit-table" },
    el(
      "caption",
      { id: "audit-table-caption", className: "visually-hidden" },
      "Session credential activity log",
    ),
    el(
      "thead",
      null,
      el(
        "tr",
        null,
        el("th", { scope: "col" }, "Timestamp"),
        el("th", { scope: "col" }, "Service"),
        el("th", { scope: "col" }, "Tool"),
        el("th", { scope: "col" }, "Target"),
        el("th", { scope: "col" }, "Status"),
        el("th", { scope: "col" }, "Detail"),
      ),
    ),
    tbody,
  );

  const tableRegion = el(
    "div",
    {
      className: "audit-table-wrapper",
      tabIndex: 0,
      role: "region",
      ariaLabelledby: "audit-table-caption",
    },
    table,
  );

  const emptyBox = el(
    "div",
    { className: "vault-empty", hidden: true },
    el("h2", { className: "vault-empty-title" }, "No activity yet"),
    el(
      "p",
      { className: "vault-empty-desc" },
      "Session activity appears here when credentials are unlocked or used (in-memory only; clears on server restart).",
    ),
  );

  const container = el(
    "div",
    { className: "vault-panel" },
    toolbar,
    tableRegion,
    emptyBox,
  );

  serviceSelect.addEventListener("change", () => {
    callbacks.onServiceFilterChange(serviceSelect.value);
  });

  searchInput.addEventListener("input", () => {
    callbacks.onSearchChange(searchInput.value);
  });

  let prevOptionsKey = "";
  let prevRowsKey = "";

  const renderRows = (events: readonly AuditEvent[]): void => {
    clearElement(tbody);
    for (const ev of events) {
      const statusBadge = ev.ok
        ? el("span", { className: "badge badge-success" }, "OK")
        : el("span", { className: "badge badge-danger" }, "Failed");

      tbody.appendChild(
        el(
          "tr",
          null,
          el(
            "th",
            { scope: "row", className: "km-mono" },
            el(
              "time",
              { dateTime: ev.timestamp },
              formatAuditTimestamp(ev.timestamp),
            ),
          ),
          el("td", { dataset: { label: "Service" } }, ev.service),
          el(
            "td",
            { dataset: { label: "Tool" } },
            el("code", { className: "vault-code" }, ev.tool),
          ),
          el(
            "td",
            { className: "audit-target-cell", dataset: { label: "Target" } },
            ev.target || "-",
          ),
          el("td", { dataset: { label: "Status" } }, statusBadge),
          el(
            "td",
            { className: "audit-detail-cell", dataset: { label: "Detail" } },
            ev.detail || "-",
          ),
        ),
      );
    }
  };

  return {
    element: container,
    update: (state: VaultState) => {
      const options = collectAuditServiceOptions(state.services, state.auditLog);
      const nextOptionsKey = JSON.stringify(options);
      if (nextOptionsKey !== prevOptionsKey) {
        prevOptionsKey = nextOptionsKey;
        clearElement(serviceSelect);
        serviceSelect.appendChild(
          el("option", { value: "" }, "All services"),
        );
        for (const name of options) {
          serviceSelect.appendChild(el("option", { value: name }, name));
        }
      }
      if (serviceSelect.value !== state.auditServiceFilter) {
        serviceSelect.value = state.auditServiceFilter;
      }
      if (searchInput.value !== state.auditSearchQuery && document.activeElement !== searchInput) {
        searchInput.value = state.auditSearchQuery;
      }

      const filtered = filterAuditEvents(
        state.auditLog,
        state.auditServiceFilter,
        state.auditSearchQuery,
      );

      countLabel.textContent =
        filtered.length === state.auditLog.length
          ? `${filtered.length} ${filtered.length === 1 ? "event" : "events"}`
          : `${filtered.length} of ${state.auditLog.length} events`;

      const nextRowsKey = JSON.stringify(filtered);
      if (nextRowsKey !== prevRowsKey) {
        prevRowsKey = nextRowsKey;
        if (filtered.length === 0) {
          tableRegion.hidden = true;
          emptyBox.hidden = false;
          const desc = emptyBox.querySelector(".vault-empty-desc");
          if (desc) {
            desc.textContent =
              state.auditLog.length === 0
                ? "Session activity appears here when credentials are unlocked or used (in-memory only; clears on server restart)."
                : "No activity entries match the current service or text filter.";
          }
          clearElement(tbody);
        } else {
          tableRegion.hidden = false;
          emptyBox.hidden = true;
          renderRows(filtered);
        }
      }
    },
  };
}
