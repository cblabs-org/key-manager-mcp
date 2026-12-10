import { clearElement, el } from "../shared/dom";
import {
  computeProgressRatio,
  computeRemainingSeconds,
  formatCountdown,
  getTtlUrgency,
} from "../shared/ttl";
import {
  formatTapUnlockCta,
  getEnrolledAvailableTapSlots,
  resolvePrimaryTapSlot,
  type ServiceSummary,
  type VaultSecuritySummary,
} from "../shared/types";
import {
  buildCliUnlockCommand,
  getCooldownRemainingSeconds,
  isServiceTapEligible,
  resolveEffectiveTtl,
  type CardAuthMode,
  type DrawerKind,
  type ServiceCardUiState,
  type VaultState,
} from "./state";
import { createPasswordInput, createTtlPicker } from "./ttl-picker";

export interface VaultCapabilities {
  canUpdateModelContext: boolean;
  canSendMessage: boolean;
}

export interface ServiceCardsCallbacks {
  onToggleDrawer: (service: string, kind: DrawerKind) => void;
  onTtlSelectionChanged: (
    service: string,
    ttlPreset: string,
    customTtl: string,
  ) => void;
  onAuthModeChanged: (service: string, authMode: CardAuthMode) => void;
  onSlotSelectionChanged: (service: string, slotId: string) => void;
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
    svc.ssh_managed_in_vault ?? null,
    ui.openDrawer,
    ui.authMode,
    ui.selectedSlotId,
    ui.inlineError,
    ui.busy,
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
  }

  if (pills.length === 0) {
    return null;
  }
  return el("div", { className: "vault-policy-badges" }, ...pills);
}

function renderInlineDrawer(
  svc: ServiceSummary,
  ui: ServiceCardUiState,
  vaultSecurity: VaultSecuritySummary | null,
  mode: "unlock" | "extend",
  callbacks: ServiceCardsCallbacks,
  nowMs: number,
): HTMLElement {
  const safeId = svc.service.replace(/[^a-zA-Z0-9_-]/g, "_");
  const cooldownSec = getCooldownRemainingSeconds(ui.cooldownUntilMs, nowMs);
  const tapEligible = isServiceTapEligible(svc, vaultSecurity);
  const availableTapSlots = tapEligible
    ? getEnrolledAvailableTapSlots(vaultSecurity)
    : [];
  const activeSlot = tapEligible
    ? resolvePrimaryTapSlot(vaultSecurity, ui.selectedSlotId)
    : null;
  const useTap = Boolean(tapEligible && activeSlot && ui.authMode === "tap");

  const ttlPicker = createTtlPicker({
    idPrefix: `${mode}-${safeId}`,
    label: mode === "extend" ? "New TTL (re-authenticates)" : "Unlock TTL",
    ttlPreset: ui.ttlPreset,
    customTtl: ui.customTtl,
    onChange: (preset, custom) => {
      callbacks.onTtlSelectionChanged(svc.service, preset, custom);
    },
  });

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

  const cancelBtn = el(
    "button",
    {
      type: "button",
      className: "btn btn-sm",
      disabled: ui.busy,
    },
    "Cancel",
  );

  if (useTap && activeSlot) {
    let slotSelectorEl: HTMLElement | null = null;
    if (availableTapSlots.length >= 2) {
      const slotSelectId = `slot-${mode}-${safeId}`;
      const slotSelect = el(
        "select",
        {
          id: slotSelectId,
          name: `${mode}_slot_id`,
          className: "km-select",
          disabled: ui.busy,
        },
        ...availableTapSlots.map((slot) =>
          el(
            "option",
            {
              value: slot.slot_id,
              selected: slot.slot_id === activeSlot.slot_id,
            },
            slot.label || slot.slot_id,
          ),
        ),
      );
      slotSelect.value = activeSlot.slot_id;
      slotSelect.addEventListener("change", () => {
        callbacks.onSlotSelectionChanged(svc.service, slotSelect.value);
      });
      slotSelectorEl = el(
        "div",
        { className: "km-field" },
        el("label", { className: "km-label", htmlFor: slotSelectId }, "Unlock method"),
        slotSelect,
      );
    }

    const tapSubmitBtn = el(
      "button",
      {
        type: "submit",
        className: "btn btn-sm btn-primary",
        disabled: ui.busy || cooldownSec > 0,
        autofocus: true,
        dataset: { drawerSubmit: svc.service },
      },
      ui.busy
        ? "Waiting for tap..."
        : formatTapUnlockCta(activeSlot, mode),
    );

    const switchToPasswordBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-sm btn-ghost",
        disabled: ui.busy,
      },
      "Use Master Password",
    );
    switchToPasswordBtn.addEventListener("click", () => {
      callbacks.onAuthModeChanged(svc.service, "password");
    });

    cancelBtn.addEventListener("click", () => {
      callbacks.onToggleDrawer(svc.service, null);
    });

    const form = el(
      "form",
      {
        className: "vault-drawer",
        noValidate: true,
        dataset: { drawerKind: mode, authMode: "tap" },
      },
      el(
        "h3",
        { className: "vault-drawer-title" },
        mode === "extend" ? `Extend ${svc.service} TTL` : `Unlock ${svc.service}`,
      ),
      errorBanner,
      slotSelectorEl,
      ttlPicker.container,
      el(
        "div",
        { className: "vault-drawer-actions" },
        tapSubmitBtn,
        switchToPasswordBtn,
        cancelBtn,
      ),
    );

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const sel = ttlPicker.getSelection();
      const ttlRes = resolveEffectiveTtl(sel.ttlPreset, sel.customTtl);
      if (!ttlRes.valid) {
        ttlPicker.setInvalid(ttlRes.error);
        (sel.ttlPreset === "custom"
          ? ttlPicker.customInput
          : ttlPicker.select
        ).focus();
        return;
      }
      await callbacks.onSubmitTapUnlock(
        svc.service,
        ttlRes.ttl,
        activeSlot.slot_id,
        mode,
      );
    });

    return form;
  }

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
    autofocus: true,
    placeholder: isV2MasterPw
      ? "Enter Vault v2 Master Password"
      : svc.type === "ssh"
        ? "Enter SSH key passphrase"
        : "Enter vault password",
  });

  const submitBtn = el(
    "button",
    {
      type: "submit",
      className: "btn btn-sm btn-primary",
      disabled: ui.busy || cooldownSec > 0,
      dataset: { drawerSubmit: svc.service },
    },
    ui.busy
      ? mode === "extend"
        ? "Applying..."
        : "Unlocking..."
      : mode === "extend"
        ? "Apply TTL"
        : "Unlock",
  );

  let switchToTapBtn: HTMLElement | null = null;
  if (tapEligible && activeSlot) {
    const btn = el(
      "button",
      {
        type: "button",
        className: "btn btn-sm btn-ghost",
        disabled: ui.busy,
      },
      "Use Tap Unlock",
    );
    btn.addEventListener("click", () => {
      pwField.clear();
      callbacks.onAuthModeChanged(svc.service, "tap");
    });
    switchToTapBtn = btn;
  }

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
    el(
      "h3",
      { className: "vault-drawer-title" },
      mode === "extend"
        ? "Extend TTL (Requires Password)"
        : `Unlock ${svc.service}`,
    ),
    errorBanner,
    pwField.container,
    ttlPicker.container,
    el(
      "div",
      { className: "vault-drawer-actions" },
      submitBtn,
      switchToTapBtn,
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

    const sel = ttlPicker.getSelection();
    const ttlRes = resolveEffectiveTtl(sel.ttlPreset, sel.customTtl);
    if (!ttlRes.valid) {
      ttlPicker.setInvalid(ttlRes.error);
      (sel.ttlPreset === "custom" ? ttlPicker.customInput : ttlPicker.select).focus();
      return;
    }

    await callbacks.onSubmitUnlock(svc.service, password, ttlRes.ttl, mode);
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

  const header = el(
    "header",
    { className: "vault-card-header" },
    el("h2", { className: "vault-card-title" }, svc.service),
    el(
      "div",
      { className: "vault-card-badges" },
      renderTypeBadge(svc),
      renderStatusBadge(svc),
    ),
  );

  const descEl = svc.description
    ? el("p", { className: "vault-card-desc" }, svc.description)
    : null;

  const policyBadgesEl = renderPolicyBadges(svc);
  const metaEl = renderMetadataList(svc);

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

  // Primary card action buttons
  const actionButtons: HTMLElement[] = [];

  if (svc.status === "unlocked") {
    const lockBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-sm",
        disabled: ui.busy,
      },
      "Lock",
    );
    lockBtn.addEventListener("click", () => {
      void callbacks.onLockService(svc.service);
    });
    actionButtons.push(lockBtn);

    if (svc.type !== "oauth") {
      const isOpen = ui.openDrawer === "extend";
      const extendBtn = el(
        "button",
        {
          type: "button",
          className: "btn btn-sm",
          disabled: ui.busy,
          ariaExpanded: isOpen ? "true" : "false",
        },
        "Extend TTL",
      );
      extendBtn.addEventListener("click", () => {
        callbacks.onToggleDrawer(svc.service, isOpen ? null : "extend");
      });
      actionButtons.push(extendBtn);
    }
  } else if (svc.type === "oauth") {
    const oauthCmd = svc.unlock_command || buildCliUnlockCommand(svc);
    const copyOauthBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-sm btn-primary",
      },
      "Copy Unlock Command",
    );
    copyOauthBtn.addEventListener("click", () => {
      void callbacks.onCopyCommand(svc.service, oauthCmd, "Copied unlock command");
    });
    actionButtons.push(copyOauthBtn);
  } else if (svc.type === "secret" && !svc.has_vault_file) {
    const importBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-sm btn-primary",
        disabled: ui.busy,
      },
      "Import Secret",
    );
    importBtn.addEventListener("click", () => {
      callbacks.onOpenImportDialog(svc);
    });
    actionButtons.push(importBtn);
  } else {
    const isOpen = ui.openDrawer === "unlock";
    const unlockBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-sm btn-primary",
        disabled: ui.busy,
        ariaExpanded: isOpen ? "true" : "false",
      },
      "Unlock",
    );
    unlockBtn.addEventListener("click", () => {
      callbacks.onToggleDrawer(svc.service, isOpen ? null : "unlock");
    });
    actionButtons.push(unlockBtn);

    const copyCliBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-sm",
      },
      "Copy CLI",
    );
    copyCliBtn.addEventListener("click", () => {
      const ttlRes = resolveEffectiveTtl(ui.ttlPreset, ui.customTtl);
      const cli = buildCliUnlockCommand(
        svc,
        ttlRes.valid ? ttlRes.ttl : svc.default_ttl,
      );
      void callbacks.onCopyCommand(svc.service, cli, "Copied CLI command");
    });
    actionButtons.push(copyCliBtn);
  }

  if (
    svc.vault_format === "v1" &&
    vaultSecurity?.vault_version === "v2"
  ) {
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
    actionButtons.push(migrateBtn);
  }

  const deleteBtn = el(
    "button",
    {
      type: "button",
      className: "btn btn-sm btn-danger",
      disabled: ui.busy,
    },
    "Delete",
  );
  deleteBtn.addEventListener("click", () => {
    callbacks.onOpenDeleteDialog(svc);
  });
  actionButtons.push(deleteBtn);

  const actionsRow = el("div", { className: "vault-card-actions" }, ...actionButtons);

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

  // Drawer when expanded
  let drawerEl: HTMLElement | null = null;
  if (ui.openDrawer === "unlock" && svc.status === "locked") {
    drawerEl = renderInlineDrawer(
      svc,
      ui,
      vaultSecurity,
      "unlock",
      callbacks,
      nowMs,
    );
  } else if (ui.openDrawer === "extend" && svc.status === "unlocked") {
    drawerEl = renderInlineDrawer(
      svc,
      ui,
      vaultSecurity,
      "extend",
      callbacks,
      nowMs,
    );
  }

  // Capability-gated aux_pane actions
  let auxActionsRow: HTMLElement | null = null;
  if (caps.canUpdateModelContext || caps.canSendMessage) {
    const auxButtons: HTMLElement[] = [];
    if (caps.canUpdateModelContext) {
      const pinBtn = el(
        "button",
        { type: "button", className: "btn btn-sm btn-ghost" },
        "Pin to prompt",
      );
      pinBtn.addEventListener("click", () => {
        void callbacks.onPinToPrompt(svc);
      });
      auxButtons.push(pinBtn);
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
      auxButtons.push(notifyBtn);
    }
    auxActionsRow = el("div", { className: "vault-card-aux-actions" }, ...auxButtons);
  }

  const card = el(
    "article",
    {
      className: "km-card vault-card",
      dataset: {
        service: svc.service,
        focused: isFocused ? "true" : "false",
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
    policyBadgesEl,
    metaEl,
    statusSection,
    actionsRow,
    feedbackEl,
    drawerEl,
    auxActionsRow,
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

  if (sameOrder) {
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
      nodes.push(
        buildServiceCard(
          svc,
          ui,
          state.vaultSecurity,
          isFocused,
          caps,
          callbacks,
          nowMs,
        ),
      );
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
