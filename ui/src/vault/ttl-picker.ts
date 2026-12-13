/*
 * Key Manager MCP (c) 2026 CB Labs
 * https://github.com/matthewmcneill/key-manager-mcp
 * SPDX-License-Identifier: Apache-2.0
 * Module: ui/src/vault/ttl-picker.ts
 * Description: Accessible TTL preset/custom selector and Show/Hide password field
 *              components shared across Vault Console modals.
 * Exported API: createTtlPicker, createPasswordInput, TtlPickerHandle, PasswordInputHandle
 */

import { el } from "../shared/dom";
import { TTL_PRESETS } from "../shared/ttl";

export interface TtlPickerHandle {
  container: HTMLElement;
  select: HTMLSelectElement;
  customInput: HTMLInputElement;
  getSelection: () => { ttlPreset: string; customTtl: string };
  setSelection: (ttlPreset: string, customTtl: string) => void;
  setInvalid: (message: string | null) => void;
}

export function createTtlPicker(options: {
  idPrefix: string;
  label?: string;
  ttlPreset: string;
  customTtl: string;
  inline?: boolean;
  onChange?: (ttlPreset: string, customTtl: string) => void;
}): TtlPickerHandle {
  const selectId = `${options.idPrefix}-ttl-preset`;
  const customId = `${options.idPrefix}-ttl-custom`;
  const errId = `${options.idPrefix}-ttl-error`;

  let currentPreset = options.ttlPreset;
  let currentCustom = options.customTtl;

  const errorEl = el("span", {
    id: errId,
    className: "km-error-text",
    hidden: true,
  });

  const presetOptions = [
    ...TTL_PRESETS.map((preset) =>
      el("option", { value: preset, selected: currentPreset === preset }, preset),
    ),
    el(
      "option",
      { value: "custom", selected: currentPreset === "custom" },
      "Custom...",
    ),
  ];

  const select = el(
    "select",
    {
      id: selectId,
      name: `${options.idPrefix}_ttl_preset`,
      className: options.inline ? "km-select km-select--compact" : "km-select",
    },
    ...presetOptions,
  );
  select.value = currentPreset;

  const customInput = el("input", {
    id: customId,
    name: `${options.idPrefix}_ttl_custom`,
    type: "text",
    className: options.inline
      ? "km-input km-input--compact km-mono"
      : "km-input km-mono",
    value: currentCustom,
    placeholder: "e.g. 2h30m",
    ariaLabel: "Custom TTL duration",
    autocorrect: "off",
    autocapitalize: "none",
    spellcheck: "false",
    hidden: currentPreset !== "custom",
  });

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
      select.removeAttribute("aria-invalid");
      select.removeAttribute("aria-describedby");
      customInput.removeAttribute("aria-invalid");
      customInput.removeAttribute("aria-describedby");
    }
  };

  const syncVisibility = (): void => {
    const isCustom = currentPreset === "custom";
    customInput.hidden = !isCustom;
  };

  select.addEventListener("change", () => {
    currentPreset = select.value;
    syncVisibility();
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
    {
      className: options.inline
        ? "km-field vault-ttl-picker vault-ttl-picker--inline"
        : "km-field vault-ttl-picker",
    },
    el(
      "label",
      {
        className: options.inline ? "visually-hidden" : "km-label",
        htmlFor: selectId,
      },
      options.label ?? "TTL",
    ),
    el("div", { className: "vault-ttl-picker-row" }, select, customInput),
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
    setSelection: (ttlPreset: string, customTtl: string) => {
      currentPreset = ttlPreset;
      currentCustom = customTtl;
      select.value = ttlPreset;
      customInput.value = customTtl;
      syncVisibility();
      setInvalid(null);
    },
    setInvalid,
  };
}

export interface PasswordInputHandle {
  container: HTMLElement;
  input: HTMLInputElement;
  clear: () => void;
  resetVisibility: () => void;
  setInvalid: (message: string | null) => void;
}

export function createPasswordInput(options: {
  id: string;
  name: string;
  label: string;
  autocomplete: "current-password" | "new-password";
  required?: boolean;
  autofocus?: boolean;
  hint?: string;
  placeholder?: string;
  onInput?: () => void;
}): PasswordInputHandle {
  const hintId = options.hint ? `${options.id}-hint` : null;
  const errId = `${options.id}-error`;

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
  });

  const toggleBtn = el(
    "button",
    {
      type: "button",
      className: "btn btn-sm",
      ariaPressed: "false",
      ariaLabel: `Show ${options.label}`,
    },
    "Show",
  );

  const errorEl = el("span", {
    id: errId,
    className: "km-error-text",
    hidden: true,
  });

  const updateDescribedBy = (hasError: boolean): void => {
    const ids: string[] = [];
    if (hintId) ids.push(hintId);
    if (hasError) ids.push(errId);
    if (ids.length > 0) {
      input.setAttribute("aria-describedby", ids.join(" "));
    } else {
      input.removeAttribute("aria-describedby");
    }
  };
  updateDescribedBy(false);

  const resetVisibility = (): void => {
    input.type = "password";
    toggleBtn.setAttribute("aria-pressed", "false");
    toggleBtn.setAttribute("aria-label", `Show ${options.label}`);
    toggleBtn.textContent = "Show";
  };

  toggleBtn.addEventListener("click", () => {
    const revealed = input.type === "text";
    if (revealed) {
      resetVisibility();
    } else {
      input.type = "text";
      toggleBtn.setAttribute("aria-pressed", "true");
      toggleBtn.setAttribute("aria-label", `Hide ${options.label}`);
      toggleBtn.textContent = "Hide";
    }
  });

  const setInvalid = (message: string | null): void => {
    if (message) {
      errorEl.textContent = message;
      errorEl.hidden = false;
      input.setAttribute("aria-invalid", "true");
      updateDescribedBy(true);
    } else {
      errorEl.textContent = "";
      errorEl.hidden = true;
      input.removeAttribute("aria-invalid");
      updateDescribedBy(false);
    }
  };

  input.addEventListener("input", () => {
    setInvalid(null);
    options.onInput?.();
  });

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
    { className: "km-field" },
    labelEl,
    hintEl,
    el("div", { className: "vault-password-row" }, input, toggleBtn),
    errorEl,
  );

  return {
    container,
    input,
    clear: () => {
      input.value = "";
      resetVisibility();
    },
    resetVisibility,
    setInvalid,
  };
}
