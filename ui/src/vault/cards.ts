/*
 * Key Manager MCP (c) 2026 CB Labs
 * https://github.com/matthewmcneill/key-manager-mcp
 * SPDX-License-Identifier: Apache-2.0
 * Module: ui/src/vault/cards.ts
 * Description: Vault Console service card renderer, signature-diff DOM updater,
 *              live TTL ticker, and 1-click tap / drawer unlock controls.
 * Exported API: renderServiceCardsGrid, tickServiceCardCountdowns, ServiceCardsCallbacks
 */

import { clearElement, el } from "../shared/dom";
import {
  computeProgressRatio,
  computeRemainingSeconds,
  formatCountdown,
  getTtlUrgency,
} from "../shared/ttl";
import {
  formatTapUnlockCta,
  formatTapWaitingLabel,
  getEnrolledAvailableTapSlots,
  type ServiceSummary,
  type VaultSecuritySummary,
} from "../shared/types";
import {
  buildCliUnlockCommand,
  getCooldownRemainingSeconds,
  isServiceTapEligible,
  resolveCardActionPlan,
  resolveEffectiveTtl,
  type CardActionPlan,
  type DrawerKind,
  type ServiceCardUiState,
  type VaultState,
} from "./state";
import {
  createPasswordInput,
  createTtlPicker,
  type TtlPickerHandle,
} from "./ttl-picker";

export interface VaultCapabilities {
  canUpdateModelContext: boolean;
  canSendMessage: boolean;
}

export interface ServiceCardsCallbacks {
  onToggleDetails: (service: string) => void;
  onToggleDrawer: (service: string, kind: DrawerKind) => void;
  getLiveCardTtl: (service: string) => string;
  onTtlSelectionChanged: (
    service: string,
    ttlPreset: string,
    customTtl: string,
  ) => void;
  onSubmitUnlock: (
    service: string,
    password: string,
    ttl: string,
    mode: "unlock" | "extend",
  ) => Promise<void>;
  onSubmitTapUnlock: (
    service: string,
    ttl: string,
    slotId: string | null,
    mode: "unlock" | "extend",
  ) => Promise<void>;
  onLockService: (service: string) => Promise<void>;
  onOpenImportDialog: (service: ServiceSummary) => void;
  onOpenDeleteDialog: (service: ServiceSummary) => void;
  onOpenMigrateDialog: () => void;
  onCopyCommand: (service: string, command: string, label: string) => Promise<void>;
  onPinToPrompt: (service: ServiceSummary) => Promise<void>;
  onNotifyAgent: (service: ServiceSummary) => Promise<void>;
  onClearFilters: () => void;
  onOpenAddDialog: () => void;
}

function buildCardSignature(
  svc: ServiceSummary,
  ui: ServiceCardUiState,
  vaultSecurity: VaultSecuritySummary | null,
  isFocused: boolean,
  caps: VaultCapabilities,
  nowMs: number,
): string {
  const hasCooldown = getCooldownRemainingSeconds(ui.cooldownUntilMs, nowMs) > 0;
  const tapEligible = isServiceTapEligible(svc, vaultSecurity);
  const tapSlotSig = tapEligible
    ? getEnrolledAvailableTapSlots(vaultSecurity).map((s) => `${s.slot_id}:${s.label}`)
    : [];
  return JSON.stringify([
    svc.type,
    svc.status,
    svc.description,
    svc.default_ttl,
    svc.env_var,
    svc.base_url,
    svc.auth_header,
    svc.ssh_host,
    svc.key_path,
    svc.unlock_command,
    svc.has_vault_file,
    svc.cli_unlock_command,
    svc.vault_format ?? null,
    svc.lock_on_sleep ?? null,
    svc.confirm_each_use ?? null,
    svc.allowed_commands ?? null,
    svc.allow_shell ?? null,
    svc.ssh_managed_in_vault ?? null,
    ui.detailsOpen,
    ui.openDrawer,
    ui.authMode,
    ui.selectedSlotId,
    ui.inlineError,
    ui.busy,
    ui.busyAction ?? null,
    hasCooldown,
    tapEligible,
    tapSlotSig,
    vaultSecurity?.vault_version ?? null,
    isFocused,
    caps.canUpdateModelContext,
    caps.canSendMessage,
  ]);
}

function renderStatusBadge(svc: ServiceSummary): HTMLElement {
  if (svc.status === "unlocked") {
    return el("span", { className: "badge badge-unlocked" }, "Unlocked");
  }
  if (svc.type === "secret" && !svc.has_vault_file) {
    return el("span", { className: "badge badge-not-imported" }, "Not imported");
  }
  return el("span", { className: "badge badge-locked" }, "Locked");
}

function renderTypeBadge(svc: ServiceSummary): HTMLElement {
  return el(
    "span",
    { className: `badge badge-${svc.type}` },
    svc.type === "ssh" ? "SSH" : svc.type === "oauth" ? "OAuth" : "Secret",
  );
}

function renderMetadataList(svc: ServiceSummary): HTMLElement | null {
  const rows: Array<[string, string]> = [];
  if (svc.env_var) rows.push(["Env Var", svc.env_var]);
  if (svc.base_url) rows.push(["Base URL", svc.base_url]);
  if (svc.auth_header && (svc.base_url || svc.auth_header !== "Authorization")) {
    rows.push(["Auth Header", svc.auth_header]);
  }
  if (svc.ssh_host) rows.push(["SSH Host", svc.ssh_host]);
  if (svc.key_path) rows.push(["Key Path", svc.key_path]);
  if (svc.default_ttl) rows.push(["Default TTL", svc.default_ttl]);

  if (rows.length === 0) {
    return null;
  }

  return el(
    "dl",
    { className: "vault-meta" },
    rows.flatMap(([label, value]) => [
      el("dt", null, label),
      el("dd", null, el("code", { className: "vault-code" }, value)),
    ]),
  );
}

function renderPolicyBadges(svc: ServiceSummary): HTMLElement | null {
  const pills: HTMLElement[] = [];

  if (svc.vault_format === "v1") {
    pills.push(el("span", { className: "badge badge-warning" }, "v1 legacy"));
  }
  if (svc.type === "ssh" && svc.ssh_managed_in_vault) {
    pills.push(el("span", { className: "badge badge-info" }, "Vault SSH"));
  }
  if (svc.lock_on_sleep) {
    pills.push(el("span", { className: "badge" }, "Lock on sleep"));
  }
  if (svc.confirm_each_use) {
    pills.push(el("span", { className: "badge badge-info" }, "Confirm each use"));
  }
  if (svc.allowed_commands && svc.allowed_commands.length > 0) {
    const joined = svc.allowed_commands.join(", ");
    const preview =
      joined.length > 40 ? `${joined.slice(0, 37)}...` : joined;
    pills.push(
      el(
        "span",
        { className: "badge km-mono", title: `Allowed commands: ${joined}` },
        `Allowed cmds: ${preview}`,
      ),
    );
  } else if (svc.type === "secret" && svc.env_var) {
    if (svc.allow_shell === true) {
      pills.push(
        el(
          "span",
          {
            className: "badge badge-warning",
            title:
              "run_with_credential executes through a host shell (shell=True).",
          },
          "Unrestricted shell",
        ),
      );
    } else {
      pills.push(
        el(
          "span",
          {
            className: "badge badge-info",
            title:
              "run_with_credential executes directly with shell=False (no shell metacharacters).",
          },
          "Direct exec (no shell)",
        ),
      );
    }
  }

  if (pills.length === 0) {
    return null;
  }
  return el("div", { className: "vault-policy-badges" }, ...pills);
}

function renderOtherUnlockMethods(
  svc: ServiceSummary,
  ui: ServiceCardUiState,
  plan: CardActionPlan,
  vaultSecurity: VaultSecuritySummary | null,
  mode: "unlock" | "extend",
  inlineTtlPicker: TtlPickerHandle | null,
  callbacks: ServiceCardsCallbacks,
  nowMs: number,
): HTMLElement {
  const safeId = svc.service.replace(/[^a-zA-Z0-9_-]/g, "_");
  const cooldownSec = getCooldownRemainingSeconds(ui.cooldownUntilMs, nowMs);

  const errorTextSpan = el("span", null, ui.inlineError ?? "");
  const cooldownSpan = el(
    "span",
    {
      className: "km-mono",
      dataset: { cooldownService: svc.service },
      hidden: cooldownSec <= 0,
    },
    cooldownSec > 0 ? `Retry in ${cooldownSec}s` : "",
  );

  const hasBanner = Boolean(ui.inlineError) || cooldownSec > 0;
  const errorBanner = el(
    "div",
    {
      className: "km-banner km-banner--danger",
      role: "alert",
      hidden: !hasBanner,
    },
    errorTextSpan,
    cooldownSpan,
  );

  const isV2MasterPw =
    vaultSecurity?.vault_version === "v2" &&
    svc.vault_format !== "v1" &&
    !(svc.type === "ssh" && !svc.ssh_managed_in_vault);
  const pwLabel = isV2MasterPw
    ? "Master Password"
    : svc.type === "ssh"
      ? "SSH Passphrase"
      : "Vault Password";

  const pwField = createPasswordInput({
    id: `pw-${mode}-${safeId}`,
    name: `${mode}_password`,
    label: pwLabel,
    autocomplete: "current-password",
    required: true,
    autofocus: false,
    placeholder: isV2MasterPw
      ? "Enter Vault v2 Master Password"
      : svc.type === "ssh"
        ? "Enter SSH key passphrase"
        : "Enter vault password",
  });

  const resolveCardTtlForSubmit = (): string | null => {
    if (inlineTtlPicker) {
      const sel = inlineTtlPicker.getSelection();
      const ttlRes = resolveEffectiveTtl(sel.ttlPreset, sel.customTtl);
      if (!ttlRes.valid) {
        inlineTtlPicker.setInvalid(ttlRes.error);
        (sel.ttlPreset === "custom"
          ? inlineTtlPicker.customInput
          : inlineTtlPicker.select
        ).focus();
        return null;
      }
      return ttlRes.ttl;
    }
    return callbacks.getLiveCardTtl(svc.service);
  };

  const runTapWithCardTtl = (slotId: string): void => {
    const ttl = resolveCardTtlForSubmit();
    if (!ttl) {
      return;
    }
    pwField.clear();
    void callbacks.onSubmitTapUnlock(svc.service, ttl, slotId, mode);
  };

  let altTapSection: HTMLElement | null = null;
  if (plan.tapEligible && plan.alternativeTapSlots.length > 0) {
    const altButtons = plan.alternativeTapSlots.map((slot) => {
      const btn = el(
        "button",
        {
          type: "button",
          className: "btn btn-sm",
          disabled: ui.busy || cooldownSec > 0,
          dataset: { cardTapSubmit: svc.service },
        },
        formatTapUnlockCta(slot, mode),
      );
      btn.addEventListener("click", () => {
        runTapWithCardTtl(slot.slot_id);
      });
      return btn;
    });

    altTapSection = el(
      "div",
      { className: "vault-alt-tap-section" },
      el("span", { className: "km-label" }, "Alternate security keys"),
      el("div", { className: "vault-alt-tap-buttons" }, ...altButtons),
    );
  }

  const submitBtn = el(
    "button",
    {
      type: "submit",
      className: "btn btn-sm btn-primary",
      disabled: ui.busy || cooldownSec > 0,
      dataset: { drawerSubmit: svc.service },
    },
    ui.busy && ui.busyAction === "password"
      ? mode === "extend"
        ? "Applying..."
        : "Unlocking..."
      : mode === "extend"
        ? "Apply TTL"
        : "Unlock",
  );

  let drawerTapBtn: HTMLElement | null = null;
  if (plan.drawerTapButton && (ui.inlineError || ui.openDrawer !== null)) {
    const tapConfig = plan.drawerTapButton;
    const btn = el(
      "button",
      {
        type: "button",
        className: "btn btn-sm btn-ghost",
        disabled: ui.busy || cooldownSec > 0,
        dataset: { cardTapSubmit: svc.service },
      },
      ui.busy && ui.busyAction === "tap"
        ? formatTapWaitingLabel(tapConfig.slot)
        : tapConfig.label,
    );
    btn.addEventListener("click", () => {
      runTapWithCardTtl(tapConfig.slot.slot_id);
    });
    drawerTapBtn = btn;
  }

  const cancelBtn = el(
    "button",
    {
      type: "button",
      className: "btn btn-sm",
      disabled: ui.busy,
    },
    "Cancel",
  );
  cancelBtn.addEventListener("click", () => {
    pwField.clear();
    callbacks.onToggleDrawer(svc.service, null);
  });

  const form = el(
    "form",
    {
      className: "vault-drawer",
      noValidate: true,
      dataset: { drawerKind: mode, authMode: "password" },
    },
    el("h3", { className: "vault-drawer-title" }, "Other Unlock Methods"),
    errorBanner,
    altTapSection,
    pwField.container,
    el(
      "div",
      { className: "vault-drawer-actions" },
      submitBtn,
      drawerTapBtn,
      cancelBtn,
    ),
  );

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const password = pwField.input.value;
    // Clear password DOM field immediately upon submission.
    pwField.clear();

    if (!password) {
      pwField.setInvalid(`${pwLabel} is required.`);
      pwField.input.focus();
      return;
    }

    const ttl = resolveCardTtlForSubmit();
    if (!ttl) {
      return;
    }

    await callbacks.onSubmitUnlock(svc.service, password, ttl, mode);
  });

  return form;
}

function buildServiceCard(
  svc: ServiceSummary,
  ui: ServiceCardUiState,
  vaultSecurity: VaultSecuritySummary | null,
  isFocused: boolean,
  caps: VaultCapabilities,
  callbacks: ServiceCardsCallbacks,
  nowMs: number,
): HTMLElement {
  const remaining = computeRemainingSeconds(svc.expires_at, nowMs);
  const urgency = getTtlUrgency(remaining);
  const ratio = computeProgressRatio(svc.loaded_at, svc.expires_at, nowMs);
  const pct = Math.round(ratio * 100);

  const plan = resolveCardActionPlan(svc, ui, vaultSecurity);
  const safeId = svc.service.replace(/[^a-zA-Z0-9_-]/g, "_");
  const detailsId = `details-${safeId}`;
  const drawerMode: "unlock" | "extend" | null =
    ui.openDrawer === "unlock" && svc.status === "locked"
      ? "unlock"
      : ui.openDrawer === "extend" && svc.status === "unlocked"
        ? "extend"
        : null;
  const isExpanded = ui.detailsOpen || drawerMode !== null;
  const cooldownSec = getCooldownRemainingSeconds(ui.cooldownUntilMs, nowMs);

  const detailsBtn = el(
    "button",
    {
      type: "button",
      className: "btn btn-sm btn-ghost vault-details-toggle",
      ariaExpanded: isExpanded ? "true" : "false",
      ariaControls: detailsId,
      dataset: { detailsToggle: svc.service },
    },
    "Details",
    el(
      "span",
      { className: "vault-details-chevron", ariaHidden: "true" },
      "▾",
    ),
  );
  detailsBtn.addEventListener("click", (event) => {
    const cardEl = (event.currentTarget as HTMLElement).closest(".vault-card");
    if (cardEl && isExpanded) {
      for (const pw of cardEl.querySelectorAll<HTMLInputElement>(
        'input[type="password"]',
      )) {
        pw.value = "";
      }
    }
    callbacks.onToggleDetails(svc.service);
  });

  const header = el(
    "header",
    { className: "vault-card-header" },
    el(
      "div",
      { className: "vault-card-header-main" },
      el("h2", { className: "vault-card-title" }, svc.service),
      el(
        "div",
        { className: "vault-card-badges" },
        renderTypeBadge(svc),
        renderStatusBadge(svc),
      ),
    ),
    detailsBtn,
  );

  const descEl = svc.description
    ? el(
        "p",
        {
          className: isExpanded
            ? "vault-card-desc"
            : "vault-card-desc vault-card-desc--truncated",
        },
        svc.description,
      )
    : null;

  let statusSection: HTMLElement | null = null;
  if (svc.status === "unlocked") {
    statusSection = el(
      "div",
      { className: "vault-ttl-box" },
      el(
        "div",
        { className: "vault-ttl-row" },
        el("span", { className: "vault-ttl-label" }, "Time remaining"),
        el(
          "span",
          {
            className: "vault-ttl-value km-mono",
            dataset: {
              ttlService: svc.service,
              urgency,
            },
          },
          formatCountdown(remaining),
        ),
      ),
      el(
        "div",
        {
          className: "ttl-bar",
          role: "progressbar",
          ariaLabel: `${svc.service} remaining TTL`,
          ariaValuemin: "0",
          ariaValuemax: "100",
          ariaValuenow: String(pct),
          ariaValuetext: formatCountdown(remaining),
          dataset: { ttlProgressbar: svc.service },
        },
        el("div", {
          className: "ttl-bar-fill",
          style: { width: `${Math.round(ratio * 1000) / 10}%` },
          dataset: {
            ttlBarService: svc.service,
            urgency,
          },
        }),
      ),
    );
  } else if (svc.type === "oauth") {
    statusSection = el(
      "div",
      { className: "vault-oauth-box" },
      el("span", { className: "km-label" }, "External auth command"),
      el(
        "p",
        { className: "vault-oauth-cmd" },
        svc.unlock_command || "No unlock command configured.",
      ),
    );
  }

  const showInlineTtl =
    plan.primaryAction.kind === "tap_unlock" ||
    plan.primaryAction.kind === "drawer_unlock" ||
    (svc.status === "unlocked" && svc.type !== "oauth");

  const inlineTtlPicker = showInlineTtl
    ? createTtlPicker({
        idPrefix: `card-${safeId}`,
        label: `${svc.service} TTL`,
        ttlPreset: ui.ttlPreset,
        customTtl: ui.customTtl,
        inline: true,
        onChange: (preset, custom) => {
          callbacks.onTtlSelectionChanged(svc.service, preset, custom);
        },
      })
    : null;

  const validateAndGetInlineTtl = (): string | null => {
    if (!inlineTtlPicker) {
      return callbacks.getLiveCardTtl(svc.service);
    }
    const sel = inlineTtlPicker.getSelection();
    const ttlRes = resolveEffectiveTtl(sel.ttlPreset, sel.customTtl);
    if (!ttlRes.valid) {
      inlineTtlPicker.setInvalid(ttlRes.error);
      (sel.ttlPreset === "custom"
        ? inlineTtlPicker.customInput
        : inlineTtlPicker.select
      ).focus();
      return null;
    }
    return ttlRes.ttl;
  };

  // Compact Unlock-Ready action bar
  const actionItems: HTMLElement[] = [];

  if (plan.primaryAction.kind === "tap_unlock") {
    const primary = plan.primaryAction;
    const tapBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-sm btn-primary",
        disabled: ui.busy || cooldownSec > 0,
        dataset: { cardTapSubmit: svc.service },
      },
      ui.busy && ui.busyAction === "tap" ? primary.waitingLabel : primary.label,
    );
    tapBtn.addEventListener("click", () => {
      const ttl = validateAndGetInlineTtl();
      if (!ttl) return;
      void callbacks.onSubmitTapUnlock(
        svc.service,
        ttl,
        primary.slot.slot_id,
        "unlock",
      );
    });
    actionItems.push(tapBtn);
    if (inlineTtlPicker) {
      actionItems.push(inlineTtlPicker.container);
    }
  } else if (plan.primaryAction.kind === "tap_extend") {
    const primary = plan.primaryAction;
    const lockBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-sm",
        disabled: ui.busy,
      },
      ui.busy && ui.busyAction === "lock" ? "Locking..." : "Lock",
    );
    lockBtn.addEventListener("click", () => {
      void callbacks.onLockService(svc.service);
    });
    actionItems.push(lockBtn);

    const tapExtendBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-sm btn-primary",
        disabled: ui.busy || cooldownSec > 0,
        dataset: { cardTapSubmit: svc.service },
      },
      ui.busy && ui.busyAction === "tap" ? primary.waitingLabel : primary.label,
    );
    tapExtendBtn.addEventListener("click", () => {
      const ttl = validateAndGetInlineTtl();
      if (!ttl) return;
      void callbacks.onSubmitTapUnlock(
        svc.service,
        ttl,
        primary.slot.slot_id,
        "extend",
      );
    });
    actionItems.push(tapExtendBtn);
    if (inlineTtlPicker) {
      actionItems.push(inlineTtlPicker.container);
    }
  } else if (plan.primaryAction.kind === "lock") {
    const lockBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-sm",
        disabled: ui.busy,
      },
      ui.busy && ui.busyAction === "lock" ? "Locking..." : "Lock",
    );
    lockBtn.addEventListener("click", () => {
      void callbacks.onLockService(svc.service);
    });
    actionItems.push(lockBtn);

    if (plan.secondaryDrawerToggle) {
      const isOpen = drawerMode === "extend";
      const extendBtn = el(
        "button",
        {
          type: "button",
          className: "btn btn-sm btn-primary",
          disabled: ui.busy,
          ariaExpanded: isOpen ? "true" : "false",
          ariaControls: detailsId,
        },
        plan.secondaryDrawerToggle.label,
      );
      extendBtn.addEventListener("click", () => {
        callbacks.onToggleDrawer(svc.service, isOpen ? null : "extend");
      });
      actionItems.push(extendBtn);
      if (inlineTtlPicker) {
        actionItems.push(inlineTtlPicker.container);
      }
    }
  } else if (plan.primaryAction.kind === "copy_oauth") {
    const oauthCmd = svc.unlock_command || buildCliUnlockCommand(svc);
    const copyOauthBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-sm btn-primary",
      },
      plan.primaryAction.label,
    );
    copyOauthBtn.addEventListener("click", () => {
      void callbacks.onCopyCommand(
        svc.service,
        oauthCmd,
        "Copied unlock command",
      );
    });
    actionItems.push(copyOauthBtn);
  } else if (plan.primaryAction.kind === "import_secret") {
    const importBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-sm btn-primary",
        disabled: ui.busy,
      },
      plan.primaryAction.label,
    );
    importBtn.addEventListener("click", () => {
      callbacks.onOpenImportDialog(svc);
    });
    actionItems.push(importBtn);
  } else {
    const isOpen = drawerMode === "unlock";
    const unlockBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-sm btn-primary",
        disabled: ui.busy,
        ariaExpanded: isOpen ? "true" : "false",
        ariaControls: detailsId,
      },
      plan.primaryAction.label,
    );
    unlockBtn.addEventListener("click", () => {
      callbacks.onToggleDrawer(svc.service, isOpen ? null : "unlock");
    });
    actionItems.push(unlockBtn);
    if (inlineTtlPicker) {
      actionItems.push(inlineTtlPicker.container);
    }
  }

  const actionsRow = el("div", { className: "vault-card-actions" }, ...actionItems);

  // Transient non-destructive feedback line (always mounted so updates never rebuild drawers)
  const feedbackEl = el(
    "p",
    {
      className: "km-hint",
      role: "status",
      hidden: !ui.feedbackText,
      dataset: { cardFeedback: svc.service },
    },
    ui.feedbackText ?? "",
  );

  // Expanded Details Panel (metadata, policy badges, Other Unlock Methods, Utilities & Danger)
  let detailsPanelEl: HTMLElement | null = null;
  if (isExpanded) {
    const policyBadgesEl = renderPolicyBadges(svc);
    const metaEl = renderMetadataList(svc);

    const canShowOtherMethods =
      (svc.status === "locked" &&
        svc.type !== "oauth" &&
        (svc.type !== "secret" || svc.has_vault_file)) ||
      (svc.status === "unlocked" && svc.type !== "oauth");

    const otherMethodsEl = canShowOtherMethods
      ? renderOtherUnlockMethods(
          svc,
          ui,
          plan,
          vaultSecurity,
          svc.status === "unlocked" ? "extend" : "unlock",
          inlineTtlPicker,
          callbacks,
          nowMs,
        )
      : null;

    const utilityButtons: HTMLElement[] = [];
    if (plan.showCopyCli) {
      const copyCliBtn = el(
        "button",
        { type: "button", className: "btn btn-sm" },
        "Copy CLI",
      );
      copyCliBtn.addEventListener("click", () => {
        const cli = buildCliUnlockCommand(
          svc,
          callbacks.getLiveCardTtl(svc.service),
        );
        void callbacks.onCopyCommand(svc.service, cli, "Copied CLI command");
      });
      utilityButtons.push(copyCliBtn);
    }

    if (plan.showMigrateToV2) {
      const migrateBtn = el(
        "button",
        {
          type: "button",
          className: "btn btn-sm",
          disabled: ui.busy,
        },
        "Migrate to v2",
      );
      migrateBtn.addEventListener("click", () => {
        callbacks.onOpenMigrateDialog();
      });
      utilityButtons.push(migrateBtn);
    }

    if (caps.canUpdateModelContext) {
      const pinBtn = el(
        "button",
        { type: "button", className: "btn btn-sm btn-ghost" },
        "Pin to prompt",
      );
      pinBtn.addEventListener("click", () => {
        void callbacks.onPinToPrompt(svc);
      });
      utilityButtons.push(pinBtn);
    }

    if (caps.canSendMessage) {
      const notifyBtn = el(
        "button",
        { type: "button", className: "btn btn-sm btn-ghost" },
        "Notify agent",
      );
      notifyBtn.addEventListener("click", () => {
        void callbacks.onNotifyAgent(svc);
      });
      utilityButtons.push(notifyBtn);
    }

    const deleteBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-sm btn-danger vault-delete-btn",
        disabled: ui.busy,
      },
      "Delete",
    );
    deleteBtn.addEventListener("click", () => {
      callbacks.onOpenDeleteDialog(svc);
    });
    utilityButtons.push(deleteBtn);

    const utilitiesRow = el(
      "div",
      { className: "vault-utilities-row" },
      ...utilityButtons,
    );

    detailsPanelEl = el(
      "div",
      { id: detailsId, className: "vault-details-panel" },
      policyBadgesEl,
      metaEl,
      otherMethodsEl,
      utilitiesRow,
    );
  }

  const card = el(
    "article",
    {
      className: "km-card vault-card",
      dataset: {
        service: svc.service,
        focused: isFocused ? "true" : "false",
        detailsOpen: isExpanded ? "true" : "false",
        drawerOpen: drawerMode !== null ? "true" : "false",
        cardSignature: buildCardSignature(
          svc,
          ui,
          vaultSecurity,
          isFocused,
          caps,
          nowMs,
        ),
      },
    },
    header,
    descEl,
    statusSection,
    actionsRow,
    feedbackEl,
    detailsPanelEl,
  );

  return card;
}

export function renderServiceCardsGrid(
  gridContainer: HTMLElement,
  filteredServices: readonly ServiceSummary[],
  state: VaultState,
  caps: VaultCapabilities,
  callbacks: ServiceCardsCallbacks,
  nowMs: number = Date.now(),
): void {
  if (filteredServices.length === 0) {
    clearElement(gridContainer);
    gridContainer.classList.remove("vault-grid");

    if (state.totalCount === 0) {
      const addBtn = el(
        "button",
        { type: "button", className: "btn btn-primary" },
        "+ Add Service",
      );
      addBtn.addEventListener("click", callbacks.onOpenAddDialog);
      gridContainer.appendChild(
        el(
          "div",
          { className: "vault-empty" },
          el("h2", { className: "vault-empty-title" }, "No credential services configured"),
          el(
            "p",
            { className: "vault-empty-desc" },
            "Add your first API key, SSH key, or OAuth service to manage time-bounded unlocks.",
          ),
          addBtn,
        ),
      );
    } else {
      const resetBtn = el(
        "button",
        { type: "button", className: "btn" },
        "Clear filters",
      );
      resetBtn.addEventListener("click", callbacks.onClearFilters);
      gridContainer.appendChild(
        el(
          "div",
          { className: "vault-empty" },
          el("h2", { className: "vault-empty-title" }, "No matching services"),
          el(
            "p",
            { className: "vault-empty-desc" },
            "Try a different search query or filter pill.",
          ),
          resetBtn,
        ),
      );
    }
    return;
  }

  gridContainer.classList.add("vault-grid");

  const existingByName = new Map<string, HTMLElement>();
  const existingOrder: string[] = [];
  for (const child of Array.from(gridContainer.children)) {
    if (child instanceof HTMLElement && child.dataset.service) {
      existingByName.set(child.dataset.service, child);
      existingOrder.push(child.dataset.service);
    }
  }

  const nextOrder = filteredServices.map((s) => s.service);
  const sameOrder =
    existingOrder.length === nextOrder.length &&
    existingOrder.every((name, idx) => name === nextOrder[idx]);

  const focusDrawerPasswordIfNewlyOpened = (
    prevCard: HTMLElement | undefined,
    nextCard: HTMLElement,
    hadFocusInPrevCard: boolean,
  ): void => {
    if (
      prevCard?.dataset.drawerOpen !== "true" &&
      nextCard.dataset.drawerOpen === "true"
    ) {
      const pwInput = nextCard.querySelector<HTMLInputElement>(
        '.vault-drawer input[type="password"]',
      );
      if (pwInput) {
        window.requestAnimationFrame(() => {
          if (pwInput.isConnected && !document.querySelector("dialog[open]")) {
            pwInput.focus();
          }
        });
        return;
      }
    }
    if (hadFocusInPrevCard) {
      const toggleBtn = nextCard.querySelector<HTMLButtonElement>(
        ".vault-details-toggle",
      );
      if (toggleBtn && !document.querySelector("dialog[open]")) {
        toggleBtn.focus();
      }
    }
  };

  if (sameOrder) {
    const activeEl = document.activeElement;
    for (const svc of filteredServices) {
      const ui = state.cardStates[svc.service];
      const existing = existingByName.get(svc.service);
      if (!ui || !existing) continue;
      const isFocused = state.focusService === svc.service;
      const nextSig = buildCardSignature(
        svc,
        ui,
        state.vaultSecurity,
        isFocused,
        caps,
        nowMs,
      );
      if (existing.dataset.cardSignature !== nextSig) {
        const hadFocus = activeEl instanceof Node && existing.contains(activeEl);
        const nextCard = buildServiceCard(
          svc,
          ui,
          state.vaultSecurity,
          isFocused,
          caps,
          callbacks,
          nowMs,
        );
        gridContainer.replaceChild(nextCard, existing);
        focusDrawerPasswordIfNewlyOpened(existing, nextCard, hadFocus);
      }
    }
    tickServiceCards(gridContainer, state, nowMs);
    return;
  }

  // Order or membership changed: reuse unchanged nodes where possible without losing focus.
  const activeEl = document.activeElement;
  const activeFocusedCard =
    activeEl instanceof HTMLElement
      ? activeEl.closest<HTMLElement>("[data-service]")
      : null;

  const nodes: HTMLElement[] = [];
  const newlyUpdatedCards: Array<{
    prevCard: HTMLElement | undefined;
    nextCard: HTMLElement;
    hadFocus: boolean;
  }> = [];
  for (const svc of filteredServices) {
    const ui = state.cardStates[svc.service];
    if (!ui) continue;
    const isFocused = state.focusService === svc.service;
    const existing = existingByName.get(svc.service);
    const nextSig = buildCardSignature(
      svc,
      ui,
      state.vaultSecurity,
      isFocused,
      caps,
      nowMs,
    );
    if (existing && existing.dataset.cardSignature === nextSig) {
      nodes.push(existing);
    } else {
      const hadFocus =
        Boolean(existing) &&
        activeEl instanceof Node &&
        Boolean(existing?.contains(activeEl));
      const nextCard = buildServiceCard(
        svc,
        ui,
        state.vaultSecurity,
        isFocused,
        caps,
        callbacks,
        nowMs,
      );
      nodes.push(nextCard);
      if (existing) {
        newlyUpdatedCards.push({ prevCard: existing, nextCard, hadFocus });
      }
    }
  }

  // Remove empty state or dropped cards first.
  const keepSet = new Set(nodes);
  for (const child of Array.from(gridContainer.children)) {
    if (!(child instanceof HTMLElement) || !keepSet.has(child)) {
      gridContainer.removeChild(child);
    }
  }

  // Reconcile positions cleanly without ever moving the currently focused card.
  if (activeFocusedCard && keepSet.has(activeFocusedCard)) {
    const focusedIdx = nodes.indexOf(activeFocusedCard);
    for (let i = 0; i < focusedIdx; i++) {
      gridContainer.insertBefore(nodes[i], activeFocusedCard);
    }
    for (let i = focusedIdx + 1; i < nodes.length; i++) {
      gridContainer.appendChild(nodes[i]);
    }
  } else {
    gridContainer.replaceChildren(...nodes);
  }

  for (const { prevCard, nextCard, hadFocus } of newlyUpdatedCards) {
    focusDrawerPasswordIfNewlyOpened(prevCard, nextCard, hadFocus);
  }

  tickServiceCards(gridContainer, state, nowMs);
}

/**
 * Update live 1-second TTL countdowns, progress bars, urgency colors,
 * and rate-limit cooldown countdowns in place without disturbing inputs or focus.
 * Returns service names whose TTL newly crossed zero.
 */
export function tickServiceCards(
  gridContainer: HTMLElement,
  state: VaultState,
  nowMs: number = Date.now(),
): string[] {
  const servicesByName = new Map<string, ServiceSummary>();
  for (const svc of state.services) {
    servicesByName.set(svc.service, svc);
  }

  const crossedZero: string[] = [];

  for (const ttlEl of gridContainer.querySelectorAll<HTMLElement>("[data-ttl-service]")) {
    const serviceName = ttlEl.dataset.ttlService;
    if (!serviceName) continue;
    const svc = servicesByName.get(serviceName);
    if (!svc || svc.status !== "unlocked") continue;

    const remaining = computeRemainingSeconds(svc.expires_at, nowMs);
    const urgency = getTtlUrgency(remaining);
    const ratio = computeProgressRatio(svc.loaded_at, svc.expires_at, nowMs);
    const formatted = formatCountdown(remaining);

    ttlEl.textContent = formatted;
    ttlEl.dataset.urgency = urgency;

    const barEl = gridContainer.querySelector<HTMLElement>(
      `[data-ttl-bar-service="${CSS.escape(serviceName)}"]`,
    );
    if (barEl) {
      barEl.style.width = `${Math.round(ratio * 1000) / 10}%`;
      barEl.dataset.urgency = urgency;
    }

    const progressEl = gridContainer.querySelector<HTMLElement>(
      `[data-ttl-progressbar="${CSS.escape(serviceName)}"]`,
    );
    if (progressEl) {
      progressEl.setAttribute("aria-valuenow", String(Math.round(ratio * 100)));
      progressEl.setAttribute("aria-valuetext", formatted);
    }

    if (
      remaining <= 0 &&
      svc.expires_at &&
      state.zeroCrossRefreshed[serviceName] !== svc.expires_at
    ) {
      crossedZero.push(serviceName);
    }
  }

  for (const cdEl of gridContainer.querySelectorAll<HTMLElement>("[data-cooldown-service]")) {
    const serviceName = cdEl.dataset.cooldownService;
    if (!serviceName) continue;
    const ui = state.cardStates[serviceName];
    const cooldownSec = getCooldownRemainingSeconds(
      ui?.cooldownUntilMs ?? null,
      nowMs,
    );

    if (cooldownSec > 0) {
      cdEl.textContent = `Retry in ${cooldownSec}s`;
      cdEl.hidden = false;
    } else {
      cdEl.textContent = "";
      cdEl.hidden = true;
    }

    const submitBtn = gridContainer.querySelector<HTMLButtonElement>(
      `[data-drawer-submit="${CSS.escape(serviceName)}"]`,
    );
    if (submitBtn) {
      submitBtn.disabled = Boolean(ui?.busy) || cooldownSec > 0;
    }
  }

  for (const tapBtn of gridContainer.querySelectorAll<HTMLButtonElement>("[data-card-tap-submit]")) {
    const serviceName = tapBtn.dataset.cardTapSubmit;
    if (!serviceName) continue;
    const ui = state.cardStates[serviceName];
    const cooldownSec = getCooldownRemainingSeconds(
      ui?.cooldownUntilMs ?? null,
      nowMs,
    );
    tapBtn.disabled = Boolean(ui?.busy) || cooldownSec > 0;
  }

  for (const fbEl of gridContainer.querySelectorAll<HTMLElement>("[data-card-feedback]")) {
    const serviceName = fbEl.dataset.cardFeedback;
    if (!serviceName) continue;
    const msg = state.cardStates[serviceName]?.feedbackText ?? null;
    if (msg) {
      fbEl.textContent = msg;
      fbEl.hidden = false;
    } else {
      fbEl.textContent = "";
      fbEl.hidden = true;
    }
  }

  return crossedZero;
}
