/*
 * Key Manager MCP (c) 2026 CB Labs
 * https://github.com/matthewmcneill/key-manager-mcp
 * SPDX-License-Identifier: Apache-2.0
 * Module: ui/src/unlock-card/controls.ts
 * Description: Accessible form, password, TTL, slot-selector, and policy badge
 *              primitives for the inline Unlock Card MCP App.
 * Exported API: createTextField, createPasswordField, createTtlField, createSlotSelectField, createServiceHeader, createMetadataList, createPolicyBadges, createStatusFeedback
 */

import { copyToClipboard, el } from "../shared/dom";
import { TTL_PRESETS } from "../shared/ttl";
import type {
  KeySlotSummary,
  ServiceSummary,
  VaultSecuritySummary,
} from "../shared/types";

export interface FieldValidationHandle {
  setInvalid: (message: string | null) => void;
}

/**
 * Bind accessible error state (`aria-invalid="false"` until invalid,
 * adding `errorId` to `aria-describedby` only while shown) to a control.
 */
export function bindFieldValidation(
  control: HTMLInputElement | HTMLSelectElement,
  errorEl: HTMLElement,
  baseDescribedBy?: string | null,
): FieldValidationHandle {
  const errorId = errorEl.id;
  control.setAttribute("aria-invalid", "false");
  if (baseDescribedBy) {
    control.setAttribute("aria-describedby", baseDescribedBy);
  }

  const setInvalid = (message: string | null): void => {
    const ids = baseDescribedBy ? [baseDescribedBy] : [];
    if (message) {
      errorEl.textContent = message;
      errorEl.hidden = false;
      control.setAttribute("aria-invalid", "true");
      if (errorId) {
        ids.push(errorId);
      }
    } else {
      errorEl.textContent = "";
      errorEl.hidden = true;
      control.setAttribute("aria-invalid", "false");
    }

    if (ids.length > 0) {
      control.setAttribute("aria-describedby", ids.join(" "));
    } else {
      control.removeAttribute("aria-describedby");
    }
  };

  return { setInvalid };
}

export interface TextFieldHandle {
  container: HTMLElement;
  input: HTMLInputElement;
  setInvalid: (message: string | null) => void;
}

/** Create a compact labeled text input with accessible validation wiring. */
export function createTextField(options: {
  id: string;
  name: string;
  label: string;
  value?: string;
  placeholder?: string;
  hint?: string;
  required?: boolean;
  pattern?: string;
  mono?: boolean;
  identifier?: boolean;
  onInput?: (value: string) => void;
  onBlurValidate?: (value: string) => string | null;
}): TextFieldHandle {
  const hintId = options.hint ? `${options.id}-hint` : null;
  const errId = `${options.id}-error`;

  const input = el("input", {
    id: options.id,
    name: options.name,
    type: "text",
    className: options.mono ? "km-input km-mono" : "km-input",
    value: options.value ?? "",
    placeholder: options.placeholder,
    required: Boolean(options.required),
    pattern: options.pattern,
    autocorrect: options.identifier ? "off" : undefined,
    autocapitalize: options.identifier ? "none" : undefined,
    spellcheck: options.identifier ? "false" : undefined,
    dataset: { error: errId },
  });

  const errorEl = el("div", {
    id: errId,
    className: "uc-error-msg",
    hidden: true,
  });

  const { setInvalid } = bindFieldValidation(input, errorEl, hintId);

  let edited = false;
  input.addEventListener("input", () => {
    edited = true;
    setInvalid(null);
    options.onInput?.(input.value);
  });

  if (options.onBlurValidate) {
    const validate = options.onBlurValidate;
    input.addEventListener("blur", () => {
      if (!edited && !input.value) {
        return;
      }
      setInvalid(validate(input.value));
    });
  }

  const labelEl = el(
    "label",
    { className: "km-label", htmlFor: options.id },
    options.label,
    options.required ? el("span", { ariaHidden: "true" }, " *") : null,
  );

  const hintEl =
    hintId && options.hint
      ? el("span", { id: hintId, className: "km-hint" }, options.hint)
      : null;

  const container = el(
    "div",
    { className: "km-field uc-field" },
    labelEl,
    hintEl,
    input,
    errorEl,
  );

  return { container, input, setInvalid };
}

export interface PasswordFieldHandle {
  container: HTMLElement;
  input: HTMLInputElement;
  readAndClear: () => string;
  clear: () => void;
  setInvalid: (message: string | null) => void;
}

/**
 * Create a compact password input with an accessible Show/Hide toggle (`aria-pressed`)
 * and one-way `readAndClear()` helper.
 */
export function createPasswordField(options: {
  id: string;
  name: string;
  label: string;
  autocomplete: "current-password" | "new-password" | "off";
  required?: boolean;
  autofocus?: boolean;
  placeholder?: string;
  hint?: string;
  onInput?: () => void;
}): PasswordFieldHandle {
  const hintId = options.hint ? `${options.id}-hint` : null;
  const errId = `${options.id}-error`;
  const warnId = `${options.id}-reveal-warn`;

  const input = el("input", {
    id: options.id,
    name: options.name,
    type: "password",
    className: "km-input",
    autocomplete: options.autocomplete,
    required: Boolean(options.required),
    autofocus: Boolean(options.autofocus),
    placeholder: options.placeholder,
    autocorrect: "off",
    autocapitalize: "none",
    spellcheck: "false",
    dataset: { error: errId },
  });

  const toggleBtn = el(
    "button",
    {
      type: "button",
      className: "btn btn-sm uc-pw-toggle",
      ariaPressed: "false",
      ariaLabel: `Show ${options.label}`,
      ariaDescribedby: warnId,
    },
    "Show",
  );

  const srWarning = el(
    "span",
    { id: warnId, className: "visually-hidden" },
    "Warning: this displays the sensitive input on screen.",
  );

  const errorEl = el("div", {
    id: errId,
    className: "uc-error-msg",
    hidden: true,
  });

  const { setInvalid } = bindFieldValidation(input, errorEl, hintId);

  const resetVisibility = (): void => {
    input.type = "password";
    toggleBtn.setAttribute("aria-pressed", "false");
    toggleBtn.setAttribute("aria-label", `Show ${options.label}`);
    toggleBtn.textContent = "Show";
  };

  toggleBtn.addEventListener("click", () => {
    if (input.type === "text") {
      resetVisibility();
    } else {
      input.type = "text";
      toggleBtn.setAttribute("aria-pressed", "true");
      toggleBtn.setAttribute("aria-label", `Hide ${options.label}`);
      toggleBtn.textContent = "Hide";
    }
  });

  input.addEventListener("input", () => {
    setInvalid(null);
    options.onInput?.();
  });

  const clear = (): void => {
    input.value = "";
    resetVisibility();
  };

  const readAndClear = (): string => {
    const val = input.value;
    clear();
    return val;
  };

  const labelEl = el(
    "label",
    { className: "km-label", htmlFor: options.id },
    options.label,
    options.required ? el("span", { ariaHidden: "true" }, " *") : null,
  );

  const hintEl =
    hintId && options.hint
      ? el("span", { id: hintId, className: "km-hint" }, options.hint)
      : null;

  const container = el(
    "div",
    { className: "km-field uc-field" },
    labelEl,
    hintEl,
    el("div", { className: "uc-password-row" }, input, toggleBtn, srWarning),
    errorEl,
  );

  return { container, input, readAndClear, clear, setInvalid };
}

export interface TtlFieldHandle {
  container: HTMLElement;
  select: HTMLSelectElement;
  customInput: HTMLInputElement;
  getSelection: () => { ttlPreset: string; customTtl: string };
  setInvalid: (message: string | null) => void;
}

/** Create a compact TTL selector (`30m`, `1h`, `4h`, `8h`, `Custom...`). */
export function createTtlField(options: {
  idPrefix: string;
  label?: string;
  ttlPreset: string;
  customTtl: string;
  onChange?: (ttlPreset: string, customTtl: string) => void;
}): TtlFieldHandle {
  const selectId = `${options.idPrefix}-ttl`;
  const customId = `${options.idPrefix}-ttl-custom`;
  const errId = `${options.idPrefix}-ttl-error`;

  let currentPreset = options.ttlPreset;
  let currentCustom = options.customTtl;

  const errorEl = el("div", {
    id: errId,
    className: "uc-error-msg",
    hidden: true,
  });

  const select = el(
    "select",
    {
      id: selectId,
      name: `${options.idPrefix}_ttl_preset`,
      className: "km-select",
    },
    ...TTL_PRESETS.map((preset) =>
      el("option", { value: preset, selected: currentPreset === preset }, preset),
    ),
    el(
      "option",
      { value: "custom", selected: currentPreset === "custom" },
      "Custom...",
    ),
  );
  select.value = currentPreset;
  select.setAttribute("aria-invalid", "false");

  const customInput = el("input", {
    id: customId,
    name: `${options.idPrefix}_ttl_custom`,
    type: "text",
    className: "km-input km-mono",
    value: currentCustom,
    placeholder: "e.g. 2h30m",
    ariaLabel: "Custom TTL duration",
    autocorrect: "off",
    autocapitalize: "none",
    spellcheck: "false",
    hidden: currentPreset !== "custom",
  });
  customInput.setAttribute("aria-invalid", "false");

  const setInvalid = (message: string | null): void => {
    if (message) {
      errorEl.textContent = message;
      errorEl.hidden = false;
      const target = currentPreset === "custom" ? customInput : select;
      target.setAttribute("aria-invalid", "true");
      target.setAttribute("aria-describedby", errId);
    } else {
      errorEl.textContent = "";
      errorEl.hidden = true;
      select.setAttribute("aria-invalid", "false");
      select.removeAttribute("aria-describedby");
      customInput.setAttribute("aria-invalid", "false");
      customInput.removeAttribute("aria-describedby");
    }
  };

  select.addEventListener("change", () => {
    currentPreset = select.value;
    customInput.hidden = currentPreset !== "custom";
    setInvalid(null);
    if (currentPreset === "custom") {
      customInput.focus();
    }
    options.onChange?.(currentPreset, currentCustom);
  });

  customInput.addEventListener("input", () => {
    currentCustom = customInput.value;
    setInvalid(null);
    options.onChange?.(currentPreset, currentCustom);
  });

  const container = el(
    "div",
    { className: "km-field uc-field uc-ttl-field" },
    el(
      "label",
      { className: "km-label", htmlFor: selectId },
      options.label ?? "TTL",
    ),
    el("div", { className: "uc-ttl-row" }, select, customInput),
    errorEl,
  );

  return {
    container,
    select,
    customInput,
    getSelection: () => ({
      ttlPreset: currentPreset,
      customTtl: currentCustom,
    }),
    setInvalid,
  };
}

export interface SlotSelectHandle {
  container: HTMLElement;
  select: HTMLSelectElement;
  getSelectedSlotId: () => string;
}

function formatSlotOptionLabel(slot: KeySlotSummary): string {
  const trimmed = slot.label.trim();
  if (trimmed) {
    return trimmed;
  }
  if (slot.slot_type === "macos_touchid") {
    return "Mac Touch ID";
  }
  if (slot.slot_type === "windows_hello") {
    return "Windows Hello";
  }
  if (slot.slot_type === "fido2_hmac") {
    return "FIDO2 Security Key";
  }
  return slot.slot_id;
}

/**
 * Create a compact Unlock Method `<select>` for choosing among 2+ available
 * biometric / FIDO2 tap slots.
 */
export function createSlotSelectField(options: {
  id: string;
  slots: KeySlotSummary[];
  selectedSlotId: string | null;
  disabled?: boolean;
  onChange?: (slotId: string) => void;
}): SlotSelectHandle {
  const activeId =
    options.slots.find((s) => s.slot_id === options.selectedSlotId)?.slot_id ??
    options.slots[0]?.slot_id ??
    "";

  const select = el(
    "select",
    {
      id: options.id,
      name: "slot_id",
      className: "km-select uc-slot-select",
      ariaLabel: "Unlock method",
      disabled: Boolean(options.disabled),
    },
    ...options.slots.map((slot) =>
      el(
        "option",
        { value: slot.slot_id, selected: slot.slot_id === activeId },
        formatSlotOptionLabel(slot),
      ),
    ),
  );
  select.value = activeId;

  select.addEventListener("change", () => {
    options.onChange?.(select.value);
  });

  const container = el(
    "div",
    { className: "km-field uc-field uc-slot-field" },
    el("label", { className: "km-label", htmlFor: options.id }, "Unlock Method"),
    select,
  );

  return {
    container,
    select,
    getSelectedSlotId: () => select.value,
  };
}

/**
 * Render a live status pill while waiting for Touch ID / FIDO2 / Windows Hello presence.
 */
export function createTapStatusPill(message: string): HTMLElement {
  return el(
    "div",
    { className: "uc-tap-status", role: "status", ariaLive: "polite" },
    el("span", { className: "uc-tap-dot", ariaHidden: "true" }),
    el("span", null, message),
  );
}

/**
 * Render a compact non-blocking tip when the vault is uninitialized or legacy v1.
 */
export function createV2UpgradeTip(
  vaultSecurity: VaultSecuritySummary | null,
): HTMLElement | null {
  if (
    !vaultSecurity ||
    (vaultSecurity.vault_version !== "uninitialized" &&
      vaultSecurity.vault_version !== "v1_legacy")
  ) {
    return null;
  }
  return el(
    "p",
    { className: "km-hint uc-v2-tip" },
    "Tip: 1-tap Touch ID / FIDO2 Vault v2 setup is available in ",
    el("strong", null, "Key Manager Vault"),
    " (",
    el("code", { className: "uc-code" }, "open_vault"),
    ") or ",
    el("code", { className: "uc-code" }, "key-manager init"),
    ".",
  );
}

/** Render compact header with `<h1>`, type badge, status badge, and optional description. */
export function createServiceHeader(
  entry: ServiceSummary,
  statusBadge?: HTMLElement,
): HTMLElement {
  const typeLabel =
    entry.type === "ssh" ? "SSH" : entry.type === "oauth" ? "OAuth" : "Secret";
  const badge =
    statusBadge ??
    (entry.status === "unlocked"
      ? el("span", { className: "badge badge-unlocked" }, "Unlocked")
      : entry.type === "secret" && !entry.has_vault_file
        ? el("span", { className: "badge badge-not-imported" }, "Not imported")
        : el("span", { className: "badge badge-locked" }, "Locked"));

  return el(
    "div",
    { className: "uc-header-block" },
    el(
      "header",
      { className: "uc-header" },
      el("h1", { className: "uc-title" }, entry.service),
      el(
        "div",
        { className: "uc-badges" },
        el("span", { className: `badge badge-${entry.type}` }, typeLabel),
        badge,
      ),
    ),
    entry.description
      ? el("p", { className: "uc-desc" }, entry.description)
      : null,
  );
}

/** Render non-secret metadata (`env_var`, `base_url`, `ssh_host`) concisely. */
export function createMetadataList(entry: ServiceSummary): HTMLElement | null {
  const items: Array<[string, string]> = [];
  if (entry.env_var) {
    items.push(["Env", entry.env_var]);
  }
  if (entry.base_url) {
    items.push(["URL", entry.base_url]);
  }
  if (entry.ssh_host) {
    items.push(["Host", entry.ssh_host]);
  }
  if (items.length === 0 && entry.key_path) {
    items.push(["Key", entry.key_path]);
  }
  if (items.length === 0) {
    return null;
  }

  return el(
    "dl",
    { className: "uc-meta" },
    items.flatMap(([label, val]) => [
      el("dt", null, label),
      el("dd", null, el("code", { className: "uc-code" }, val)),
    ]),
  );
}

/** Render non-secret execution and security policy badges on locked unlock cards. */
export function createPolicyBadges(entry: ServiceSummary): HTMLElement | null {
  const pills: HTMLElement[] = [];

  if (entry.lock_on_sleep) {
    pills.push(el("span", { className: "badge" }, "Lock on sleep"));
  }
  if (entry.confirm_each_use) {
    pills.push(el("span", { className: "badge badge-info" }, "Confirm each use"));
  }
  if (entry.allowed_commands && entry.allowed_commands.length > 0) {
    const joined = entry.allowed_commands.join(", ");
    const preview =
      joined.length > 36 ? `${joined.slice(0, 33)}...` : joined;
    pills.push(
      el(
        "span",
        { className: "badge km-mono", title: `Allowed commands: ${joined}` },
        `Allowed: ${preview}`,
      ),
    );
  } else if (entry.type === "secret" && entry.env_var) {
    pills.push(
      entry.allow_shell === true
        ? el(
            "span",
            {
              className: "badge badge-warning",
              title: "Runs via host shell (shell=True).",
            },
            "Unrestricted shell",
          )
        : el(
            "span",
            {
              className: "badge badge-info",
              title: "Direct execution with shell=False.",
            },
            "Direct exec (no shell)",
          ),
    );
  }

  if (pills.length === 0) {
    return null;
  }
  return el("div", { className: "uc-badges" }, ...pills);
}

export interface StatusFeedbackController {
  element: HTMLElement;
  announce: (message: string, autoClearMs?: number) => void;
  clear: () => void;
}

/**
 * Accessible `role="status"` feedback line placed outside interactive buttons.
 * Appends `\u00A0` when repeating identical text so VoiceOver announces repeat clicks.
 */
export function createStatusFeedback(): StatusFeedbackController {
  const element = el("p", {
    className: "uc-status-feedback",
    role: "status",
    hidden: true,
  });

  let lastMessage = "";
  let timerId: number | undefined;

  const clear = (): void => {
    if (timerId !== undefined) {
      window.clearTimeout(timerId);
      timerId = undefined;
    }
    element.textContent = "";
    element.hidden = true;
  };

  const announce = (message: string, autoClearMs = 2500): void => {
    if (timerId !== undefined) {
      window.clearTimeout(timerId);
      timerId = undefined;
    }
    let nextMsg = message;
    if (nextMsg === lastMessage) {
      nextMsg += "\u00A0";
    }
    lastMessage = nextMsg;

    element.textContent = "";
    element.hidden = false;
    requestAnimationFrame(() => {
      element.textContent = nextMsg;
    });

    if (autoClearMs > 0) {
      timerId = window.setTimeout(() => {
        element.textContent = "";
        element.hidden = true;
        timerId = undefined;
      }, autoClearMs);
    }
  };

  return { element, announce, clear };
}

/**
 * Copy text to clipboard and report short status feedback without disabling the button.
 */
export async function performCopyWithFeedback(
  text: string,
  feedback: StatusFeedbackController,
  successLabel = "Copied",
): Promise<void> {
  const ok = await copyToClipboard(text);
  feedback.announce(ok ? successLabel : "Copy failed");
}
