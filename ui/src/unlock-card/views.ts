/*
 * Key Manager MCP (c) 2026 CB Labs
 * https://github.com/matthewmcneill/key-manager-mcp
 * SPDX-License-Identifier: Apache-2.0
 * Module: ui/src/unlock-card/views.ts
 * Description: Zero-innerHTML state views (`loading`, `locked`, `unlocked`, `unknown`,
 *              `cancelled`, `error`) and 1s countdown DOM updater for Unlock Card.
 * Exported API: renderUnlockCard, tickUnlockCardDom, UnlockCardCallbacks
 */

import { clearElement, el } from "../shared/dom";
import {
  computeProgressRatio,
  computeRemainingSeconds,
  formatCountdown,
  getTtlUrgency,
  parseDurationSeconds,
} from "../shared/ttl";
import {
  findRiskyInterpreterCommands,
  formatTapWaitingLabel,
  formatUseTapInsteadLabel,
  isValidServiceName,
  parseAllowedCommandsInput,
  resolvePrimaryTapSlot,
  type AddServiceInput,
  type ImportSecretInput,
  type KeySlotSummary,
  type ServiceSummary,
  type ServiceType,
} from "../shared/types";
import {
  createMetadataList,
  createPasswordField,
  createPolicyBadges,
  createServiceHeader,
  createSlotSelectField,
  createStatusFeedback,
  createTapStatusPill,
  createTextField,
  createTtlField,
  createV2UpgradeTip,
  performCopyWithFeedback,
} from "./controls";
import {
  buildLockedCliCommand,
  buildUnknownCliHint,
  getCooldownRemainingSeconds,
  resolveEffectiveTtl,
  resolveTapEligibility,
  validateImportAndUnlockForm,
  validateUnknownRegisterForm,
  validateUnlockCredentialsForm,
  type TapEligibility,
  type UnknownServiceDraft,
  type UnlockAuthMode,
  type UnlockCardState,
} from "./state";

function createTapSwitchBackButtons(
  eligibility: TapEligibility,
  activeSlot: KeySlotSummary | null,
  busy: boolean,
  onSelectTap: (slotId: string | null) => void,
): HTMLElement[] {
  if (!eligibility.canTap) {
    return [];
  }
  const orderedSlots = activeSlot
    ? [
        activeSlot,
        ...eligibility.availableSlots.filter(
          (s) => s.slot_id !== activeSlot.slot_id,
        ),
      ]
    : eligibility.availableSlots;
  if (orderedSlots.length === 0) {
    const fallbackBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-ghost btn-sm uc-auth-toggle",
        disabled: busy,
      },
      formatUseTapInsteadLabel(null),
    );
    fallbackBtn.addEventListener("click", () => onSelectTap(null));
    return [fallbackBtn];
  }
  return orderedSlots.map((slot) => {
    const btn = el(
      "button",
      {
        type: "button",
        className: "btn btn-ghost btn-sm uc-auth-toggle",
        disabled: busy,
      },
      formatUseTapInsteadLabel(slot),
    );
    btn.addEventListener("click", () => onSelectTap(slot.slot_id));
    return btn;
  });
}

export interface UnlockCardCallbacks {
  onTtlChange: (ttlPreset: string, customTtl: string) => void;
  onAuthModeChange: (authMode: UnlockAuthMode) => void;
  onSlotChange: (slotId: string) => void;
  onUnlock: (password: string, ttl: string) => Promise<void>;
  onUnlockTap: (ttl: string, slotId: string | null) => Promise<void>;
  onImportAndUnlock: (input: ImportSecretInput) => Promise<void>;
  onRefreshStatus: () => Promise<void>;
  onContinueInChat: () => Promise<void>;
  onToggleExtend: () => void;
  onExtendTtlChange: (ttlPreset: string, customTtl: string) => void;
  onExtendTtl: (password: string, ttl: string) => Promise<void>;
  onExtendTtlTap: (ttl: string, slotId: string | null) => Promise<void>;
  onDraftChange: (patch: Partial<UnknownServiceDraft>) => void;
  onRegisterService: (input: AddServiceInput) => Promise<void>;
}

function getPasswordFieldMeta(
  entry: ServiceSummary,
  eligibility: TapEligibility,
  mode: "unlock" | "extend",
): { label: string; placeholder: string } {
  if (
    eligibility.isExternalUnvaultedSsh ||
    (entry.type === "ssh" && !eligibility.isV2)
  ) {
    return {
      label: "SSH Passphrase",
      placeholder:
        mode === "extend"
          ? "Re-enter SSH passphrase"
          : "Enter SSH key passphrase",
    };
  }
  if (eligibility.isV2 && !eligibility.isLegacyV1Entry) {
    return {
      label: "Master Password",
      placeholder:
        mode === "extend"
          ? "Re-enter Master Password"
          : "Enter Master Password",
    };
  }
  return {
    label: "Vault Password",
    placeholder:
      mode === "extend" ? "Re-enter vault password" : "Enter vault password",
  };
}

function renderCooldownErrorBanner(
  errorText: string | null,
  cooldownSec: number,
): HTMLElement | null {
  if (!errorText && cooldownSec <= 0) {
    return null;
  }
  return el(
    "div",
    {
      className: "km-banner km-banner--danger",
      role: "alert",
    },
    el("span", null, errorText ?? "Too many failed attempts."),
    el(
      "span",
      {
        className: "km-mono uc-cooldown-pill",
        dataset: { ucCooldown: "true" },
        hidden: cooldownSec <= 0,
      },
      cooldownSec > 0 ? `Retry in ${cooldownSec}s` : "",
    ),
  );
}

function renderLoadingView(
  root: HTMLElement,
  state: Extract<UnlockCardState, { kind: "loading" }>,
): void {
  const heading = state.serviceHint
    ? `Preparing ${state.serviceHint}`
    : "Key Manager Unlock";
  const detail = state.serviceHint
    ? `Checking credential '${state.serviceHint}'...`
    : "Waiting for unlock request...";

  root.appendChild(
    el(
      "section",
      { className: "km-card uc-card uc-loading", ariaBusy: "true" },
      el(
        "header",
        { className: "uc-header" },
        el("h1", { className: "uc-title" }, heading),
        el("span", { className: "badge" }, "Loading"),
      ),
      el("p", { className: "km-hint uc-loading-text" }, detail),
      el("progress", {
        className: "uc-progress",
        ariaLabel: detail,
      }),
      el(
        "div",
        { className: "uc-skeleton-group", ariaHidden: "true" },
        el("div", { className: "uc-skeleton-line uc-skeleton-line--wide" }),
        el("div", { className: "uc-skeleton-line uc-skeleton-line--short" }),
      ),
    ),
  );
}

function renderCancelledView(
  root: HTMLElement,
  state: Extract<UnlockCardState, { kind: "cancelled" }>,
): void {
  const message = state.reason
    ? `Unlock request cancelled: ${state.reason}`
    : "Unlock request cancelled.";

  root.appendChild(
    el(
      "section",
      { className: "km-card uc-card" },
      el(
        "header",
        { className: "uc-header" },
        el("h1", { className: "uc-title" }, "Key Manager Unlock"),
        el("span", { className: "badge badge-warning" }, "Cancelled"),
      ),
      el(
        "div",
        { className: "km-banner km-banner--warning", role: "status" },
        el("span", null, message),
      ),
    ),
  );
}

function renderErrorView(
  root: HTMLElement,
  state: Extract<UnlockCardState, { kind: "error" }>,
): void {
  root.appendChild(
    el(
      "section",
      { className: "km-card uc-card" },
      el(
        "header",
        { className: "uc-header" },
        el("h1", { className: "uc-title" }, "Unlock Error"),
        el("span", { className: "badge badge-danger" }, "Error"),
      ),
      el(
        "div",
        { className: "km-banner km-banner--danger", role: "alert" },
        el("span", null, state.error),
      ),
    ),
  );
}

function renderLockedOAuthBody(
  state: Extract<UnlockCardState, { kind: "locked" }>,
  callbacks: UnlockCardCallbacks,
): HTMLElement[] {
  const { entry } = state;
  const feedback = createStatusFeedback();
  const unlockCmd =
    entry.unlock_command || buildLockedCliCommand(entry, state.requestedTtl);

  const cmdBox = el(
    "div",
    { className: "uc-oauth-box" },
    el("span", { className: "km-label" }, "Run external auth command"),
    el("code", { className: "uc-oauth-cmd" }, unlockCmd),
  );

  const copyBtn = el(
    "button",
    { type: "button", className: "btn btn-primary" },
    "Copy Unlock Command",
  );
  copyBtn.addEventListener("click", () => {
    void performCopyWithFeedback(unlockCmd, feedback, "Copied unlock command");
  });

  const refreshBtn = el(
    "button",
    {
      type: "button",
      className: "btn",
      disabled: state.busy,
    },
    state.busy ? "Refreshing..." : "Refresh Status",
  );
  refreshBtn.addEventListener("click", () => {
    void callbacks.onRefreshStatus();
  });

  return [
    cmdBox,
    el("div", { className: "uc-actions" }, copyBtn, refreshBtn),
    feedback.element,
  ];
}

function renderLockedImportBody(
  state: Extract<UnlockCardState, { kind: "locked" }>,
  callbacks: UnlockCardCallbacks,
): HTMLElement {
  const { entry, vaultSecurity } = state;
  const feedback = createStatusFeedback();
  const eligibility = resolveTapEligibility(entry, vaultSecurity);
  const activeSlot = resolvePrimaryTapSlot(vaultSecurity, state.selectedSlotId);
  const useV2Tap =
    eligibility.isV2 &&
    eligibility.canTap &&
    state.authMode === "tap" &&
    activeSlot !== null;

  const secretField = createPasswordField({
    id: "uc-import-secret",
    name: "secret_value",
    label: "Secret Value",
    autocomplete: "off",
    required: true,
    autofocus: true,
    placeholder: "Paste API key or token",
  });

  const pwField = useV2Tap
    ? null
    : createPasswordField({
        id: "uc-import-password",
        name: "vault_password",
        label: eligibility.isV2 ? "Master Password" : "Vault Password",
        autocomplete: eligibility.isV2 ? "current-password" : "new-password",
        required: true,
        placeholder: eligibility.isV2
          ? "Enter Master Password"
          : "Encryption password",
      });

  const ttlField = createTtlField({
    idPrefix: "uc-import",
    label: "TTL",
    ttlPreset: state.ttlPreset,
    customTtl: state.customTtl,
    onChange: callbacks.onTtlChange,
  });

  let currentSlot = activeSlot;
  const slotField =
    useV2Tap && eligibility.availableSlots.length > 1
      ? createSlotSelectField({
          id: "uc-import-slot",
          slots: eligibility.availableSlots,
          selectedSlotId: state.selectedSlotId,
          disabled: state.busy,
          onChange: (slotId) => {
            currentSlot =
              eligibility.availableSlots.find((s) => s.slot_id === slotId) ??
              currentSlot;
            callbacks.onSlotChange(slotId);
          },
        })
      : null;

  const submitBtn = el(
    "button",
    {
      type: "submit",
      className: "btn btn-primary",
      disabled: state.busy,
    },
    state.busy
      ? useV2Tap
        ? formatTapWaitingLabel(currentSlot)
        : "Importing..."
      : "Import & Unlock",
  );

  const authToggleBtn =
    eligibility.isV2 && eligibility.canTap
      ? el(
          "button",
          {
            type: "button",
            className: "btn btn-ghost btn-sm uc-auth-toggle",
            disabled: state.busy,
          },
          useV2Tap ? "Try another way" : formatUseTapInsteadLabel(activeSlot),
        )
      : null;

  if (authToggleBtn) {
    authToggleBtn.addEventListener("click", () => {
      pwField?.clear();
      callbacks.onAuthModeChange(useV2Tap ? "password" : "tap");
    });
  }

  const copyCliBtn = el(
    "button",
    { type: "button", className: "btn" },
    "Copy CLI",
  );
  copyCliBtn.addEventListener("click", () => {
    const sel = ttlField.getSelection();
    const eff = resolveEffectiveTtl(sel.ttlPreset, sel.customTtl);
    const cmd = buildLockedCliCommand(
      entry,
      eff.valid ? eff.ttl : state.requestedTtl,
    );
    void performCopyWithFeedback(cmd, feedback, "Copied CLI command");
  });

  const v2HeaderRow = eligibility.isV2
    ? el(
        "div",
        { className: "uc-v2-banner" },
        el("span", { className: "badge badge-info" }, "Encrypted with Vault v2"),
        el(
          "span",
          { className: "km-hint" },
          useV2Tap
            ? "No per-service password needed — confirm with 1 tap."
            : eligibility.fallbackReason ??
                "Protected by your Vault v2 Master Password.",
        ),
      )
    : el(
        "p",
        { className: "km-hint uc-inline-hint" },
        "No encrypted vault file found yet. Save and unlock inline:",
      );

  const controlsRow = useV2Tap
    ? el(
        "div",
        {
          className: slotField ? "uc-tap-row uc-tap-row--multi" : "uc-tap-row",
        },
        ttlField.container,
        slotField?.container ?? null,
      )
    : el(
        "div",
        { className: "uc-unlock-row" },
        pwField?.container ?? null,
        ttlField.container,
      );

  const tapStatusEl =
    useV2Tap && state.busy
      ? createTapStatusPill(formatTapWaitingLabel(currentSlot))
      : null;

  const form = el(
    "form",
    {
      className: "uc-form",
      noValidate: true,
      ariaLabel: `Import and unlock ${entry.service}`,
    },
    v2HeaderRow,
    secretField.container,
    controlsRow,
    tapStatusEl,
    el(
      "div",
      { className: "uc-actions" },
      submitBtn,
      authToggleBtn,
      copyCliBtn,
    ),
    !eligibility.isV2 ? createV2UpgradeTip(vaultSecurity) : null,
    feedback.element,
  );

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const secretValue = secretField.readAndClear();
    const vaultPassword = pwField ? pwField.readAndClear() : "";
    const sel = ttlField.getSelection();
    const slotId = slotField?.getSelectedSlotId() ?? currentSlot?.slot_id ?? null;

    const validation = validateImportAndUnlockForm(
      {
        service: entry.service,
        secretValue,
        vaultPassword,
        ttlPreset: sel.ttlPreset,
        customTtl: sel.customTtl,
      },
      eligibility.isV2
        ? {
            isV2: true,
            authMode: useV2Tap ? "tap" : "password",
            slotId,
          }
        : undefined,
    );

    if (!validation.ok) {
      secretField.setInvalid(validation.fieldErrors.secretValue ?? null);
      pwField?.setInvalid(validation.fieldErrors.vaultPassword ?? null);
      ttlField.setInvalid(validation.fieldErrors.ttl ?? null);

      if (validation.fieldErrors.secretValue) {
        secretField.input.focus();
      } else if (validation.fieldErrors.vaultPassword && pwField) {
        pwField.input.focus();
      } else if (validation.fieldErrors.ttl) {
        (sel.ttlPreset === "custom"
          ? ttlField.customInput
          : ttlField.select
        ).focus();
      }
      return;
    }

    void callbacks.onImportAndUnlock(validation.payload);
  });

  return form;
}

function renderLockedUnlockForm(
  state: Extract<UnlockCardState, { kind: "locked" }>,
  callbacks: UnlockCardCallbacks,
  cooldownSec: number,
): HTMLElement {
  const { entry, vaultSecurity } = state;
  const feedback = createStatusFeedback();
  const eligibility = resolveTapEligibility(entry, vaultSecurity);
  const activeSlot = resolvePrimaryTapSlot(vaultSecurity, state.selectedSlotId);
  const useTap =
    eligibility.canTap && state.authMode === "tap" && activeSlot !== null;

  const ttlField = createTtlField({
    idPrefix: "uc-unlock",
    label: "TTL",
    ttlPreset: state.ttlPreset,
    customTtl: state.customTtl,
    onChange: callbacks.onTtlChange,
  });

  const copyCliBtn = el(
    "button",
    { type: "button", className: "btn btn-ghost btn-sm" },
    "Copy CLI",
  );
  copyCliBtn.addEventListener("click", () => {
    const sel = ttlField.getSelection();
    const eff = resolveEffectiveTtl(sel.ttlPreset, sel.customTtl);
    const cmd = buildLockedCliCommand(
      entry,
      eff.valid ? eff.ttl : state.requestedTtl,
    );
    void performCopyWithFeedback(cmd, feedback, "Copied CLI command");
  });

  if (useTap && activeSlot) {
    let currentSlot = activeSlot;

    const submitBtn = el(
      "button",
      {
        type: "submit",
        className: "btn btn-primary uc-tap-primary-btn",
        disabled: state.busy || cooldownSec > 0,
        dataset: { ucSubmitUnlock: "true" },
      },
      state.busy ? formatTapWaitingLabel(currentSlot) : "Unlock",
    );

    const slotField =
      eligibility.availableSlots.length > 1
        ? createSlotSelectField({
            id: "uc-unlock-slot",
            slots: eligibility.availableSlots,
            selectedSlotId: state.selectedSlotId,
            disabled: state.busy,
            onChange: (slotId) => {
              const next =
                eligibility.availableSlots.find((s) => s.slot_id === slotId) ??
                currentSlot;
              currentSlot = next;
              callbacks.onSlotChange(slotId);
            },
          })
        : null;

    const usePwBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-ghost btn-sm uc-auth-toggle",
        disabled: state.busy,
      },
      "Try another way",
    );
    usePwBtn.addEventListener("click", () => {
      callbacks.onAuthModeChange("password");
    });

    const tapStatusEl = state.busy
      ? createTapStatusPill(formatTapWaitingLabel(currentSlot))
      : null;

    const form = el(
      "form",
      {
        className: "uc-form",
        noValidate: true,
        ariaLabel: `Unlock ${entry.service}`,
      },
      el(
        "div",
        { className: "uc-tap-inline-row" },
        submitBtn,
        ttlField.container,
      ),
      slotField?.container ?? null,
      tapStatusEl,
      el(
        "div",
        { className: "uc-secondary-actions" },
        usePwBtn,
        copyCliBtn,
      ),
      feedback.element,
    );

    form.addEventListener("submit", (event) => {
      event.preventDefault();
      const sel = ttlField.getSelection();
      const eff = resolveEffectiveTtl(sel.ttlPreset, sel.customTtl);
      if (!eff.valid) {
        ttlField.setInvalid(eff.error);
        (sel.ttlPreset === "custom"
          ? ttlField.customInput
          : ttlField.select
        ).focus();
        return;
      }
      const slotId =
        slotField?.getSelectedSlotId() ?? currentSlot.slot_id ?? null;
      void callbacks.onUnlockTap(eff.ttl, slotId);
    });

    return form;
  }

  const pwMeta = getPasswordFieldMeta(entry, eligibility, "unlock");
  const pwField = createPasswordField({
    id: "uc-unlock-password",
    name: "password",
    label: pwMeta.label,
    autocomplete: "current-password",
    required: true,
    autofocus: true,
    placeholder: pwMeta.placeholder,
  });

  const submitBtn = el(
    "button",
    {
      type: "submit",
      className: "btn btn-primary",
      disabled: state.busy || cooldownSec > 0,
      dataset: { ucSubmitUnlock: "true" },
    },
    state.busy ? "Unlocking..." : "Unlock",
  );

  const switchTapBtns = createTapSwitchBackButtons(
    eligibility,
    activeSlot,
    state.busy,
    (slotId) => {
      pwField.clear();
      if (slotId) {
        callbacks.onSlotChange(slotId);
      }
      callbacks.onAuthModeChange("tap");
    },
  );

  const fallbackHint = eligibility.fallbackReason
    ? el("p", { className: "km-hint uc-inline-hint" }, eligibility.fallbackReason)
    : null;

  const form = el(
    "form",
    {
      className: "uc-form",
      noValidate: true,
      ariaLabel: `Unlock ${entry.service}`,
    },
    fallbackHint,
    el("div", { className: "uc-unlock-row" }, pwField.container, ttlField.container),
    el("div", { className: "uc-actions" }, submitBtn, ...switchTapBtns, copyCliBtn),
    !eligibility.isV2 ? createV2UpgradeTip(vaultSecurity) : null,
    feedback.element,
  );

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const password = pwField.readAndClear();
    const sel = ttlField.getSelection();

    const validation = validateUnlockCredentialsForm({
      password,
      ttlPreset: sel.ttlPreset,
      customTtl: sel.customTtl,
      passwordLabel: pwMeta.label,
    });

    if (!validation.ok) {
      pwField.setInvalid(validation.fieldErrors.password ?? null);
      ttlField.setInvalid(validation.fieldErrors.ttl ?? null);

      if (validation.fieldErrors.password) {
        pwField.input.focus();
      } else if (validation.fieldErrors.ttl) {
        (sel.ttlPreset === "custom"
          ? ttlField.customInput
          : ttlField.select
        ).focus();
      }
      return;
    }

    void callbacks.onUnlock(validation.payload.password, validation.payload.ttl);
  });

  return form;
}

function renderLockedView(
  root: HTMLElement,
  state: Extract<UnlockCardState, { kind: "locked" }>,
  callbacks: UnlockCardCallbacks,
  nowMs: number,
): void {
  const { entry } = state;
  const cooldownSec = getCooldownRemainingSeconds(state.cooldownUntilMs, nowMs);

  const noticeBanner = state.statusNotice
    ? el(
        "div",
        { className: "km-banner km-banner--info", role: "status" },
        el("span", null, state.statusNotice),
      )
    : null;

  const errorBanner = renderCooldownErrorBanner(state.inlineError, cooldownSec);

  const requestedSecs = parseDurationSeconds(state.requestedTtl);
  const defaultSecs = parseDurationSeconds(entry.default_ttl || "4h");
  const isUnusuallyLongTtl = Boolean(
    requestedSecs !== null &&
      (requestedSecs > 8 * 3600 ||
        (defaultSecs !== null && requestedSecs > defaultSecs * 2)),
  );
  const ttlWarningBanner = isUnusuallyLongTtl
    ? el(
        "div",
        { className: "km-banner km-banner--warning", role: "status" },
        el(
          "span",
          null,
          `Agent requested TTL '${state.requestedTtl}' (service default: '${entry.default_ttl || "4h"}'). Review before unlocking.`,
        ),
      )
    : null;

  const bodyNodes: Array<HTMLElement | null> = [
    createServiceHeader(entry),
    createMetadataList(entry),
    createPolicyBadges(entry),
    ttlWarningBanner,
    noticeBanner,
    errorBanner,
  ];

  if (entry.type === "oauth") {
    bodyNodes.push(...renderLockedOAuthBody(state, callbacks));
  } else if (entry.type === "secret" && !entry.has_vault_file) {
    bodyNodes.push(renderLockedImportBody(state, callbacks));
  } else {
    bodyNodes.push(renderLockedUnlockForm(state, callbacks, cooldownSec));
  }

  root.appendChild(
    el("section", { className: "km-card uc-card" }, ...bodyNodes),
  );
}

function renderUnlockedView(
  root: HTMLElement,
  state: Extract<UnlockCardState, { kind: "unlocked" }>,
  canSendMessage: boolean,
  callbacks: UnlockCardCallbacks,
  nowMs: number,
): void {
  const { entry } = state;
  const remaining = computeRemainingSeconds(entry.expires_at, nowMs);
  const urgency = getTtlUrgency(remaining);
  const ratio = computeProgressRatio(entry.loaded_at, entry.expires_at, nowMs);
  const pct = Math.round(ratio * 100);
  const cooldownSec = getCooldownRemainingSeconds(state.cooldownUntilMs, nowMs);

  const confirmText = state.alreadyUnlocked
    ? `Credential '${entry.service}' is already unlocked.`
    : `Credential '${entry.service}' is unlocked.`;

  const confirmBanner = el(
    "div",
    { className: "km-banner km-banner--success", role: "status" },
    el("span", null, confirmText),
  );

  const ttlBox = el(
    "div",
    { className: "uc-ttl-box" },
    el(
      "div",
      { className: "uc-ttl-header" },
      el("span", { className: "uc-ttl-label" }, "Time remaining"),
      el(
        "span",
        {
          className: "uc-ttl-value km-mono",
          dataset: { ucTtlValue: "true", urgency },
        },
        formatCountdown(remaining),
      ),
    ),
    el(
      "div",
      {
        className: "ttl-bar",
        role: "progressbar",
        ariaLabel: `${entry.service} remaining TTL`,
        ariaValuemin: "0",
        ariaValuemax: "100",
        ariaValuenow: String(pct),
        ariaValuetext: formatCountdown(remaining),
        dataset: { ucTtlProgressbar: "true" },
      },
      el("div", {
        className: "ttl-bar-fill",
        style: { width: `${Math.round(ratio * 1000) / 10}%` },
        dataset: { ucTtlBar: "true", urgency },
      }),
    ),
  );

  const actionButtons: HTMLElement[] = [];
  if (canSendMessage) {
    const continueBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-primary",
        disabled: state.sendBusy,
      },
      state.sendBusy ? "Sending..." : "Continue in chat",
    );
    continueBtn.addEventListener("click", () => {
      void callbacks.onContinueInChat();
    });
    actionButtons.push(continueBtn);
  }

  const errorBanner = renderCooldownErrorBanner(
    state.inlineError,
    state.extendOpen ? cooldownSec : 0,
  );

  const eligibility = resolveTapEligibility(entry, state.vaultSecurity);
  const activeSlot = resolvePrimaryTapSlot(
    state.vaultSecurity,
    state.selectedSlotId,
  );
  const useExtendTap =
    eligibility.canTap && state.authMode === "tap" && activeSlot !== null;

  let extendDrawer: HTMLElement | null = null;
  if (entry.type !== "oauth") {
    const extendToggleBtn = el(
      "button",
      {
        type: "button",
        className: canSendMessage ? "btn" : "btn btn-primary",
        ariaExpanded: state.extendOpen ? "true" : "false",
        ariaControls: "uc-extend-drawer",
      },
      eligibility.canTap ? "Extend TTL" : "Extend TTL (Requires Password)",
    );
    extendToggleBtn.addEventListener("click", () => {
      callbacks.onToggleExtend();
    });
    actionButtons.push(extendToggleBtn);

    if (state.extendOpen) {
      const ttlField = createTtlField({
        idPrefix: "uc-extend",
        label: "New TTL",
        ttlPreset: state.extendTtlPreset,
        customTtl: state.extendCustomTtl,
        onChange: callbacks.onExtendTtlChange,
      });

      const cancelBtn = el(
        "button",
        {
          type: "button",
          className: "btn btn-sm",
          disabled: state.busy,
        },
        "Cancel",
      );

      if (useExtendTap && activeSlot) {
        let currentSlot = activeSlot;

        const applyTapBtn = el(
          "button",
          {
            type: "submit",
            className: "btn btn-primary uc-tap-primary-btn",
            disabled: state.busy || cooldownSec > 0,
            dataset: { ucSubmitUnlock: "true" },
          },
          state.busy ? formatTapWaitingLabel(currentSlot) : "Extend",
        );

        const slotField =
          eligibility.availableSlots.length > 1
            ? createSlotSelectField({
                id: "uc-extend-slot",
                slots: eligibility.availableSlots,
                selectedSlotId: state.selectedSlotId,
                disabled: state.busy,
                onChange: (slotId) => {
                  const next =
                    eligibility.availableSlots.find(
                      (s) => s.slot_id === slotId,
                    ) ?? currentSlot;
                  currentSlot = next;
                  callbacks.onSlotChange(slotId);
                },
              })
            : null;

        const usePwBtn = el(
          "button",
          {
            type: "button",
            className: "btn btn-ghost btn-sm uc-auth-toggle",
            disabled: state.busy,
          },
          "Try another way",
        );
        usePwBtn.addEventListener("click", () => {
          callbacks.onAuthModeChange("password");
        });

        cancelBtn.addEventListener("click", () => {
          callbacks.onToggleExtend();
        });

        const tapStatusEl = state.busy
          ? createTapStatusPill(formatTapWaitingLabel(currentSlot))
          : null;

        const form = el(
          "form",
          {
            id: "uc-extend-drawer",
            className: "uc-extend-drawer",
            noValidate: true,
            ariaLabel: `Extend TTL for ${entry.service}`,
          },
          errorBanner,
          el(
            "div",
            { className: "uc-tap-inline-row" },
            applyTapBtn,
            ttlField.container,
          ),
          slotField?.container ?? null,
          tapStatusEl,
          el(
            "div",
            { className: "uc-secondary-actions" },
            usePwBtn,
            cancelBtn,
          ),
        );

        form.addEventListener("submit", (event) => {
          event.preventDefault();
          const sel = ttlField.getSelection();
          const eff = resolveEffectiveTtl(sel.ttlPreset, sel.customTtl);
          if (!eff.valid) {
            ttlField.setInvalid(eff.error);
            (sel.ttlPreset === "custom"
              ? ttlField.customInput
              : ttlField.select
            ).focus();
            return;
          }
          const slotId =
            slotField?.getSelectedSlotId() ?? currentSlot.slot_id ?? null;
          void callbacks.onExtendTtlTap(eff.ttl, slotId);
        });

        extendDrawer = form;
      } else {
        const pwMeta = getPasswordFieldMeta(entry, eligibility, "extend");
        const pwField = createPasswordField({
          id: "uc-extend-password",
          name: "extend_password",
          label: pwMeta.label,
          autocomplete: "current-password",
          required: true,
          autofocus: true,
          placeholder: pwMeta.placeholder,
        });

        const applyBtn = el(
          "button",
          {
            type: "submit",
            className: "btn btn-sm btn-primary",
            disabled: state.busy || cooldownSec > 0,
            dataset: { ucSubmitUnlock: "true" },
          },
          state.busy ? "Applying..." : "Apply TTL",
        );

        const switchTapBtns = createTapSwitchBackButtons(
          eligibility,
          activeSlot,
          state.busy,
          (slotId) => {
            pwField.clear();
            if (slotId) {
              callbacks.onSlotChange(slotId);
            }
            callbacks.onAuthModeChange("tap");
          },
        );

        cancelBtn.addEventListener("click", () => {
          pwField.clear();
          callbacks.onToggleExtend();
        });

        const fallbackHint = eligibility.fallbackReason
          ? el(
              "p",
              { className: "km-hint uc-inline-hint" },
              eligibility.fallbackReason,
            )
          : null;

        const form = el(
          "form",
          {
            id: "uc-extend-drawer",
            className: "uc-extend-drawer",
            noValidate: true,
            ariaLabel: `Extend TTL for ${entry.service}`,
          },
          errorBanner,
          fallbackHint,
          el(
            "div",
            { className: "uc-unlock-row" },
            pwField.container,
            ttlField.container,
          ),
          el("div", { className: "uc-actions" }, applyBtn, ...switchTapBtns, cancelBtn),
        );

        form.addEventListener("submit", (event) => {
          event.preventDefault();
          const password = pwField.readAndClear();
          const sel = ttlField.getSelection();

          const validation = validateUnlockCredentialsForm({
            password,
            ttlPreset: sel.ttlPreset,
            customTtl: sel.customTtl,
            passwordLabel: pwMeta.label,
          });

          if (!validation.ok) {
            pwField.setInvalid(validation.fieldErrors.password ?? null);
            ttlField.setInvalid(validation.fieldErrors.ttl ?? null);

            if (validation.fieldErrors.password) {
              pwField.input.focus();
            } else if (validation.fieldErrors.ttl) {
              (sel.ttlPreset === "custom"
                ? ttlField.customInput
                : ttlField.select
              ).focus();
            }
            return;
          }

          void callbacks.onExtendTtl(
            validation.payload.password,
            validation.payload.ttl,
          );
        });

        extendDrawer = form;
      }
    }
  }

  const noticeEl = state.statusNotice
    ? el(
        "p",
        { className: "uc-status-feedback", role: "status" },
        state.statusNotice,
      )
    : null;

  root.appendChild(
    el(
      "section",
      { className: "km-card uc-card" },
      createServiceHeader(
        entry,
        el("span", { className: "badge badge-unlocked" }, "Unlocked"),
      ),
      confirmBanner,
      ttlBox,
      createMetadataList(entry),
      actionButtons.length > 0
        ? el("div", { className: "uc-actions" }, ...actionButtons)
        : null,
      !state.extendOpen ? errorBanner : null,
      noticeEl,
      extendDrawer,
    ),
  );
}

function renderUnknownView(
  root: HTMLElement,
  state: Extract<UnlockCardState, { kind: "unknown" }>,
  callbacks: UnlockCardCallbacks,
): void {
  const { draft, vaultSecurity } = state;
  const feedback = createStatusFeedback();
  const eligibility = resolveTapEligibility(null, vaultSecurity);
  const activeSlot = resolvePrimaryTapSlot(vaultSecurity, state.selectedSlotId);
  const useV2Tap =
    eligibility.isV2 &&
    eligibility.canTap &&
    state.authMode === "tap" &&
    activeSlot !== null;

  const headingEl = el(
    "h1",
    { id: "uc-unknown-title", className: "uc-title" },
    `Register & Unlock ${draft.service.trim() || state.service}`,
  );

  const errorBanner = state.inlineError
    ? el(
        "div",
        { className: "km-banner km-banner--danger", role: "alert" },
        el("span", null, state.inlineError),
      )
    : null;

  const serviceField = createTextField({
    id: "uc-unknown-service",
    name: "service",
    label: "Service Name",
    value: draft.service,
    required: true,
    pattern: "[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}",
    mono: true,
    identifier: true,
    placeholder: "e.g. openai",
    onInput: (val) => {
      headingEl.textContent = `Register & Unlock ${val.trim() || state.service}`;
      callbacks.onDraftChange({ service: val });
    },
    onBlurValidate: (val) => {
      const trimmed = val.trim();
      if (!trimmed) return "Service name is required.";
      if (!isValidServiceName(trimmed)) {
        return "Use 1-64 letters, digits, '.', '_', or '-', starting with a letter or digit.";
      }
      return null;
    },
  });

  const ttlField = createTtlField({
    idPrefix: "uc-unknown",
    label: "TTL",
    ttlPreset: draft.ttlPreset,
    customTtl: draft.customTtl,
    onChange: (ttlPreset, customTtl) => {
      callbacks.onDraftChange({ ttlPreset, customTtl });
    },
  });

  const descField = createTextField({
    id: "uc-unknown-description",
    name: "description",
    label: "Description",
    value: draft.description,
    placeholder: "Short non-secret description",
    onInput: (val) => callbacks.onDraftChange({ description: val }),
  });

  const envVarField = createTextField({
    id: "uc-unknown-env-var",
    name: "env_var",
    label: "Env Var",
    value: draft.envVar,
    mono: true,
    identifier: true,
    placeholder: "e.g. OPENAI_API_KEY",
    onInput: (val) => callbacks.onDraftChange({ envVar: val }),
  });

  const baseUrlField = createTextField({
    id: "uc-unknown-base-url",
    name: "base_url",
    label: "Base URL",
    value: draft.baseUrl,
    mono: true,
    identifier: true,
    placeholder: "https://api.example.com",
    onInput: (val) => callbacks.onDraftChange({ baseUrl: val }),
  });

  const authHeaderField = createTextField({
    id: "uc-unknown-auth-header",
    name: "auth_header",
    label: "Auth Header",
    value: draft.authHeader,
    mono: true,
    identifier: true,
    placeholder: "Authorization",
    onInput: (val) => callbacks.onDraftChange({ authHeader: val }),
  });

  const authPrefixField = createTextField({
    id: "uc-unknown-auth-prefix",
    name: "auth_prefix",
    label: "Auth Prefix",
    value: draft.authPrefix,
    mono: true,
    identifier: true,
    placeholder: "Bearer ",
    onInput: (val) => callbacks.onDraftChange({ authPrefix: val }),
  });

  const secretField = createPasswordField({
    id: "uc-unknown-secret-value",
    name: "secret_value",
    label: "Secret Value",
    autocomplete: "off",
    required: draft.unlockImmediately,
    placeholder: "Paste API key or secret",
  });

  const vaultPwField = useV2Tap
    ? null
    : createPasswordField({
        id: "uc-unknown-vault-password",
        name: "vault_password",
        label: eligibility.isV2 ? "Master Password" : "Vault Password",
        autocomplete: eligibility.isV2 ? "current-password" : "new-password",
        required: draft.unlockImmediately,
        placeholder: eligibility.isV2
          ? "Enter Master Password"
          : "Password to encrypt vault",
      });

  let currentSlot = activeSlot;
  const slotField =
    useV2Tap && eligibility.availableSlots.length > 1
      ? createSlotSelectField({
          id: "uc-unknown-slot",
          slots: eligibility.availableSlots,
          selectedSlotId: state.selectedSlotId,
          disabled: state.busy,
          onChange: (slotId) => {
            currentSlot =
              eligibility.availableSlots.find((s) => s.slot_id === slotId) ??
              currentSlot;
            callbacks.onSlotChange(slotId);
          },
        })
      : null;

  const unlockNowCheckbox = el("input", {
    id: "uc-unknown-unlock-now",
    name: "unlock_immediately",
    type: "checkbox",
    checked: draft.unlockImmediately,
  });

  const keyPathField = createTextField({
    id: "uc-unknown-key-path",
    name: "key_path",
    label: "SSH Key Path",
    value: draft.keyPath,
    mono: true,
    identifier: true,
    placeholder: "~/.ssh/id_ed25519",
    onInput: (val) => callbacks.onDraftChange({ keyPath: val }),
  });

  const sshHostField = createTextField({
    id: "uc-unknown-ssh-host",
    name: "ssh_host",
    label: "SSH Host",
    value: draft.sshHost,
    mono: true,
    identifier: true,
    placeholder: "prod-box",
    onInput: (val) => callbacks.onDraftChange({ sshHost: val }),
  });

  const unlockCmdField = createTextField({
    id: "uc-unknown-unlock-cmd",
    name: "unlock_command",
    label: "Unlock Command",
    value: draft.unlockCommand,
    mono: true,
    identifier: true,
    placeholder: "gcloud auth application-default login",
    onInput: (val) => callbacks.onDraftChange({ unlockCommand: val }),
  });

  const httpDetails = el(
    "details",
    { className: "uc-details", open: Boolean(draft.baseUrl) },
    el("summary", null, "HTTP API options (optional)"),
    el(
      "div",
      { className: "uc-details-body" },
      baseUrlField.container,
      el(
        "div",
        { className: "uc-field-pair" },
        authHeaderField.container,
        authPrefixField.container,
      ),
    ),
  );

  const v2SecretBanner = eligibility.isV2
    ? el(
        "div",
        { className: "uc-v2-banner" },
        el("span", { className: "badge badge-info" }, "Vault v2 Protected"),
        el(
          "span",
          { className: "km-hint" },
          useV2Tap
            ? "No per-service password needed — confirm with 1 tap."
            : eligibility.fallbackReason ??
                "Protected by your Vault v2 Master Password.",
        ),
      )
    : null;

  const secretGroup = el(
    "div",
    {
      className: "uc-type-section",
      hidden: draft.type !== "secret",
    },
    envVarField.container,
    secretField.container,
    el(
      "label",
      { className: "km-checkbox-row", htmlFor: "uc-unknown-unlock-now" },
      unlockNowCheckbox,
      "Unlock immediately",
    ),
    httpDetails,
  );

  const sshGroup = el(
    "div",
    {
      className: "uc-type-section",
      hidden: draft.type !== "ssh",
    },
    el(
      "div",
      { className: "uc-field-pair" },
      keyPathField.container,
      sshHostField.container,
    ),
  );

  const oauthGroup = el(
    "div",
    {
      className: "uc-type-section",
      hidden: draft.type !== "oauth",
    },
    unlockCmdField.container,
  );

  const allowedCommandsField = createTextField({
    id: "uc-unknown-allowed-commands",
    name: "allowed_commands",
    label: "Allowed Commands (optional)",
    value: draft.allowedCommandsRaw ?? "",
    mono: true,
    identifier: true,
    placeholder: "e.g. gh, stripe, kubectl",
  });
  const allowedCommandsRiskWarn = el("p", {
    className: "km-banner km-banner--warning",
    role: "status",
    hidden: true,
  });
  const allowShellCheckbox = el("input", {
    id: "uc-unknown-allow-shell",
    name: "allow_shell",
    type: "checkbox",
    checked: Boolean(draft.allowShell),
  });
  const allowShellRow = el(
    "div",
    { className: "km-field" },
    el(
      "label",
      { className: "km-checkbox-row", htmlFor: "uc-unknown-allow-shell" },
      allowShellCheckbox,
      "Allow unrestricted shell (shell=True)",
    ),
    el(
      "span",
      { className: "km-hint" },
      "Off by default (direct exec, no shell metacharacters). Disabled when Allowed Commands is set.",
    ),
  );
  const lockOnSleepCheckbox = el("input", {
    id: "uc-unknown-lock-on-sleep",
    name: "lock_on_sleep",
    type: "checkbox",
    checked: Boolean(draft.lockOnSleep),
  });
  const confirmEachUseCheckbox = el("input", {
    id: "uc-unknown-confirm-each-use",
    name: "confirm_each_use",
    type: "checkbox",
    checked: Boolean(draft.confirmEachUse),
  });

  const syncPolicyPreviewUi = (): void => {
    const raw = allowedCommandsField.input.value;
    const parsed = parseAllowedCommandsInput(raw);
    if (parsed.length > 0) {
      allowShellCheckbox.checked = false;
      allowShellCheckbox.disabled = true;
    } else {
      allowShellCheckbox.disabled = false;
    }
    const risky = findRiskyInterpreterCommands(parsed);
    if (risky.length > 0) {
      allowedCommandsRiskWarn.textContent =
        `Caution: ${risky.join(", ")} is a shell/interpreter that can execute arbitrary code and read injected secrets.`;
      allowedCommandsRiskWarn.hidden = false;
    } else {
      allowedCommandsRiskWarn.textContent = "";
      allowedCommandsRiskWarn.hidden = true;
    }
  };

  allowedCommandsField.input.addEventListener("input", () => {
    callbacks.onDraftChange({ allowedCommandsRaw: allowedCommandsField.input.value });
    syncPolicyPreviewUi();
  });
  allowShellCheckbox.addEventListener("change", () => {
    callbacks.onDraftChange({ allowShell: allowShellCheckbox.checked });
  });
  lockOnSleepCheckbox.addEventListener("change", () => {
    callbacks.onDraftChange({ lockOnSleep: lockOnSleepCheckbox.checked });
  });
  confirmEachUseCheckbox.addEventListener("change", () => {
    callbacks.onDraftChange({ confirmEachUse: confirmEachUseCheckbox.checked });
  });
  syncPolicyPreviewUi();

  const policyDetails = el(
    "details",
    {
      className: "uc-details",
      open: Boolean(
        draft.allowedCommandsRaw ||
          draft.allowShell ||
          draft.lockOnSleep ||
          draft.confirmEachUse,
      ),
    },
    el("summary", null, "Execution & Security Policy (optional)"),
    el(
      "div",
      { className: "uc-details-body" },
      el(
        "div",
        { className: "km-field", hidden: draft.type !== "secret" },
        allowedCommandsField.container,
        allowedCommandsRiskWarn,
      ),
      el("div", { hidden: draft.type !== "secret" }, allowShellRow),
      el(
        "label",
        { className: "km-checkbox-row", htmlFor: "uc-unknown-lock-on-sleep" },
        lockOnSleepCheckbox,
        "Lock on system sleep",
      ),
      el(
        "label",
        { className: "km-checkbox-row", htmlFor: "uc-unknown-confirm-each-use" },
        confirmEachUseCheckbox,
        "Confirm each use",
      ),
    ),
  );

  const v2AuthSection = el(
    "div",
    {
      className: "uc-type-section",
      hidden: !(eligibility.isV2 || draft.type === "secret"),
    },
    v2SecretBanner,
    useV2Tap ? slotField?.container ?? null : vaultPwField?.container ?? null,
  );

  const submitBtn = el(
    "button",
    {
      type: "submit",
      className: "btn btn-primary",
      disabled: state.busy,
    },
    state.busy
      ? useV2Tap
        ? formatTapWaitingLabel(currentSlot)
        : "Saving..."
      : draft.type === "secret" && draft.unlockImmediately
        ? "Register & Unlock"
        : "Register Service",
  );

  const authToggleBtn =
    eligibility.isV2 && eligibility.canTap
      ? el(
          "button",
          {
            type: "button",
            className: "btn btn-ghost btn-sm uc-auth-toggle",
            disabled: state.busy,
          },
          useV2Tap ? "Try another way" : formatUseTapInsteadLabel(activeSlot),
        )
      : null;

  if (authToggleBtn) {
    authToggleBtn.addEventListener("click", () => {
      vaultPwField?.clear();
      callbacks.onAuthModeChange(useV2Tap ? "password" : "tap");
    });
  }

  const syncUnknownTypeUI = (selectedType: ServiceType, unlockNow: boolean): void => {
    secretGroup.hidden = selectedType !== "secret";
    sshGroup.hidden = selectedType !== "ssh";
    oauthGroup.hidden = selectedType !== "oauth";
    v2AuthSection.hidden = !(eligibility.isV2 || selectedType === "secret");
    const cmdParent = allowedCommandsField.container.parentElement;
    if (cmdParent) cmdParent.hidden = selectedType !== "secret";
    if (allowShellRow.parentElement) {
      allowShellRow.parentElement.hidden = selectedType !== "secret";
    }
    if (authToggleBtn) {
      authToggleBtn.hidden = false;
    }
    secretField.input.required = selectedType === "secret" && unlockNow;
    if (vaultPwField) {
      vaultPwField.input.required = eligibility.isV2
        ? true
        : selectedType === "secret" && unlockNow;
    }
    if (!state.busy) {
      submitBtn.textContent =
        selectedType === "secret" && unlockNow
          ? "Register & Unlock"
          : "Register Service";
    }
  };
  syncUnknownTypeUI(draft.type, draft.unlockImmediately);

  let currentType: ServiceType = draft.type;
  const typeOptions: ReadonlyArray<{ value: ServiceType; label: string }> = [
    { value: "secret", label: "Secret" },
    { value: "ssh", label: "SSH" },
    { value: "oauth", label: "OAuth" },
  ];

  const typeFieldset = el(
    "fieldset",
    { className: "uc-type-fieldset" },
    el("legend", null, "Type"),
    el(
      "div",
      { className: "uc-type-options" },
      ...typeOptions.map((opt) => {
        const radio = el("input", {
          type: "radio",
          name: "service_type",
          value: opt.value,
          checked: currentType === opt.value,
        });
        radio.addEventListener("change", () => {
          if (!radio.checked) return;
          currentType = opt.value;
          callbacks.onDraftChange({ type: currentType });
          syncUnknownTypeUI(currentType, unlockNowCheckbox.checked);
        });
        return el("label", { className: "uc-type-card" }, radio, opt.label);
      }),
    ),
  );

  unlockNowCheckbox.addEventListener("change", () => {
    const checked = unlockNowCheckbox.checked;
    callbacks.onDraftChange({ unlockImmediately: checked });
    syncUnknownTypeUI(currentType, checked);
  });

  const copyCliBtn = el(
    "button",
    { type: "button", className: "btn" },
    "Copy CLI",
  );
  copyCliBtn.addEventListener("click", () => {
    const sel = ttlField.getSelection();
    const cmd = buildUnknownCliHint(state.service, state.cliHint, {
      ...draft,
      service: serviceField.input.value,
      type: currentType,
      envVar: envVarField.input.value,
      description: descField.input.value,
      ttlPreset: sel.ttlPreset,
      customTtl: sel.customTtl,
    });
    void performCopyWithFeedback(cmd, feedback, "Copied CLI hint");
  });

  const tapStatusEl =
    useV2Tap && state.busy
      ? createTapStatusPill(formatTapWaitingLabel(currentSlot))
      : null;

  const form = el(
    "form",
    {
      className: "uc-form",
      noValidate: true,
      ariaLabelledby: "uc-unknown-title",
    },
    el(
      "div",
      { className: "uc-field-pair" },
      serviceField.container,
      ttlField.container,
    ),
    typeFieldset,
    descField.container,
    secretGroup,
    sshGroup,
    oauthGroup,
    policyDetails,
    v2AuthSection,
    tapStatusEl,
    el(
      "div",
      { className: "uc-actions" },
      submitBtn,
      authToggleBtn,
      copyCliBtn,
    ),
    !eligibility.isV2 ? createV2UpgradeTip(vaultSecurity) : null,
    feedback.element,
  );

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const secretValue = secretField.readAndClear();
    const vaultPassword = vaultPwField ? vaultPwField.readAndClear() : "";
    const sel = ttlField.getSelection();
    const slotId = slotField?.getSelectedSlotId() ?? currentSlot?.slot_id ?? null;

    const nextDraft: UnknownServiceDraft = {
      service: serviceField.input.value,
      type: currentType,
      envVar: envVarField.input.value,
      description: descField.input.value,
      ttlPreset: sel.ttlPreset,
      customTtl: sel.customTtl,
      baseUrl: baseUrlField.input.value,
      authHeader: authHeaderField.input.value,
      authPrefix: authPrefixField.input.value,
      keyPath: keyPathField.input.value,
      sshHost: sshHostField.input.value,
      unlockCommand: unlockCmdField.input.value,
      unlockImmediately: unlockNowCheckbox.checked,
      allowedCommandsRaw: allowedCommandsField.input.value,
      allowShell: allowShellCheckbox.checked,
      lockOnSleep: lockOnSleepCheckbox.checked,
      confirmEachUse: confirmEachUseCheckbox.checked,
    };

    const validation = validateUnknownRegisterForm(
      nextDraft,
      {
        secretValue,
        vaultPassword,
      },
      eligibility.isV2
        ? {
            isV2: true,
            authMode: useV2Tap ? "tap" : "password",
            slotId,
          }
        : undefined,
    );

    if (!validation.ok) {
      serviceField.setInvalid(validation.fieldErrors.service ?? null);
      ttlField.setInvalid(validation.fieldErrors.ttl ?? null);
      baseUrlField.setInvalid(validation.fieldErrors.baseUrl ?? null);
      secretField.setInvalid(validation.fieldErrors.secretValue ?? null);
      vaultPwField?.setInvalid(validation.fieldErrors.vaultPassword ?? null);

      if (validation.fieldErrors.service) {
        serviceField.input.focus();
      } else if (validation.fieldErrors.ttl) {
        (sel.ttlPreset === "custom"
          ? ttlField.customInput
          : ttlField.select
        ).focus();
      } else if (validation.fieldErrors.secretValue) {
        secretField.input.focus();
      } else if (validation.fieldErrors.vaultPassword && vaultPwField) {
        vaultPwField.input.focus();
      } else if (validation.fieldErrors.baseUrl) {
        httpDetails.open = true;
        baseUrlField.input.focus();
      }
      return;
    }

    void callbacks.onRegisterService(validation.payload);
  });

  const availableDetails =
    state.available.length > 0
      ? el(
          "details",
          { className: "uc-details" },
          el(
            "summary",
            null,
            `Available services (${state.available.length})`,
          ),
          el(
            "ul",
            { className: "uc-available-list", role: "list" },
            ...state.available.map((name) =>
              el("li", null, el("code", { className: "uc-code" }, name)),
            ),
          ),
        )
      : null;

  root.appendChild(
    el(
      "section",
      { className: "km-card uc-card" },
      el(
        "header",
        { className: "uc-header" },
        headingEl,
        el("span", { className: "badge badge-warning" }, "Unknown"),
      ),
      errorBanner,
      form,
      availableDetails,
    ),
  );
}

/** Render the Unlock Card for the current state. */
export function renderUnlockCard(
  root: HTMLElement,
  state: UnlockCardState,
  canSendMessage: boolean,
  callbacks: UnlockCardCallbacks,
  nowMs: number = Date.now(),
): void {
  clearElement(root);

  switch (state.kind) {
    case "loading":
      renderLoadingView(root, state);
      break;
    case "cancelled":
      renderCancelledView(root, state);
      break;
    case "error":
      renderErrorView(root, state);
      break;
    case "locked":
      renderLockedView(root, state, callbacks, nowMs);
      break;
    case "unlocked":
      renderUnlockedView(root, state, canSendMessage, callbacks, nowMs);
      break;
    case "unknown":
      renderUnknownView(root, state, callbacks);
      break;
  }
}

/**
 * Tick 1-second TTL countdowns, progress bars, and cooldown countdowns in place
 * without re-rendering DOM nodes or interrupting active form inputs.
 * Returns `true` when an unlocked TTL newly crossed zero and should resync once.
 */
export function tickUnlockCardDom(
  root: HTMLElement,
  state: UnlockCardState,
  nowMs: number = Date.now(),
): boolean {
  let crossedZero = false;

  if (state.kind === "unlocked") {
    const remaining = computeRemainingSeconds(state.entry.expires_at, nowMs);
    const urgency = getTtlUrgency(remaining);
    const ratio = computeProgressRatio(
      state.entry.loaded_at,
      state.entry.expires_at,
      nowMs,
    );
    const formatted = formatCountdown(remaining);

    const ttlEl = root.querySelector<HTMLElement>("[data-uc-ttl-value]");
    if (ttlEl) {
      ttlEl.textContent = formatted;
      ttlEl.dataset.urgency = urgency;
    }

    const barEl = root.querySelector<HTMLElement>("[data-uc-ttl-bar]");
    if (barEl) {
      barEl.style.width = `${Math.round(ratio * 1000) / 10}%`;
      barEl.dataset.urgency = urgency;
    }

    const progressEl = root.querySelector<HTMLElement>(
      "[data-uc-ttl-progressbar]",
    );
    if (progressEl) {
      progressEl.setAttribute("aria-valuenow", String(Math.round(ratio * 100)));
      progressEl.setAttribute("aria-valuetext", formatted);
    }

    if (remaining <= 0 && state.entry.expires_at && !state.zeroCrossChecked) {
      crossedZero = true;
    }
  }

  if (state.kind === "locked" || state.kind === "unlocked") {
    const cooldownSec = getCooldownRemainingSeconds(
      state.cooldownUntilMs,
      nowMs,
    );
    const cdEl = root.querySelector<HTMLElement>("[data-uc-cooldown]");
    if (cdEl) {
      if (cooldownSec > 0) {
        cdEl.textContent = `Retry in ${cooldownSec}s`;
        cdEl.hidden = false;
      } else {
        cdEl.textContent = "";
        cdEl.hidden = true;
      }
    }

    const submitBtn = root.querySelector<HTMLButtonElement>(
      "[data-uc-submit-unlock]",
    );
    if (submitBtn) {
      submitBtn.disabled = state.busy || cooldownSec > 0;
    }
  }

  return crossedZero;
}
