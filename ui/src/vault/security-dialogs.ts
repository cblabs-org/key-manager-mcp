/*
 * Key Manager MCP (c) 2026 CB Labs
 * https://github.com/matthewmcneill/key-manager-mcp
 * SPDX-License-Identifier: Apache-2.0
 * Module: ui/src/vault/security-dialogs.ts
 * Description: Modal wizards for Vault v2 initialization, legacy v1 migration,
 *              slot enrollment/revocation, session mode switching, and password rotation.
 * Exported API: createVaultSecurityDialogs, VaultSecurityDialogsCallbacks, VaultSecurityDialogsController
 */

import { clearElement, el } from "../shared/dom";
import type {
  ChangeMasterPasswordInput,
  KeySlotSummary,
  KmAppPasswordChangePayload,
  KmAppSlotMutatePayload,
  KmAppVaultInitPayload,
  KmAppVaultMigratePayload,
  KmAppVaultSessionPayload,
  ProviderStatus,
  SessionMode,
  SlotEnrollInput,
  SlotRevokeInput,
  SlotType,
  TapSlotType,
  VaultInitInput,
  VaultMigrateInput,
  VaultSecuritySummary,
  VaultSessionInput,
} from "../shared/types";
import {
  resolveEffectiveTtl,
  validateChangeMasterPasswordForm,
  validateVaultInitForm,
  validateVaultMigrateForm,
} from "./state";
import {
  createPasswordInput,
  createTtlPicker,
  type PasswordInputHandle,
} from "./ttl-picker";

export interface VaultSecurityDialogsCallbacks {
  onInitVault: (payload: VaultInitInput) => Promise<KmAppVaultInitPayload>;
  onMigrateVault: (
    payload: VaultMigrateInput,
  ) => Promise<KmAppVaultMigratePayload>;
  onEnrollSlot: (payload: SlotEnrollInput) => Promise<KmAppSlotMutatePayload>;
  onRevokeSlot: (payload: SlotRevokeInput) => Promise<KmAppSlotMutatePayload>;
  onManageSession: (
    payload: VaultSessionInput,
  ) => Promise<KmAppVaultSessionPayload>;
  onChangeMasterPassword: (
    payload: ChangeMasterPasswordInput,
  ) => Promise<KmAppPasswordChangePayload>;
}

export interface VaultSecurityDialogsController {
  openSetupWizard: (
    security: VaultSecuritySummary | null,
    mode?: "init" | "migrate",
  ) => void;
  openSecuritySlotsDialog: (security: VaultSecuritySummary | null) => void;
  syncSecurity: (security: VaultSecuritySummary | null) => void;
}

const TAP_SLOT_TYPES = new Set<string>([
  "macos_touchid",
  "fido2_hmac",
  "windows_hello",
]);

function isTapSlotType(value: string): value is TapSlotType {
  return TAP_SLOT_TYPES.has(value);
}

function formatSlotTypeBadge(slotType: SlotType): string {
  switch (slotType) {
    case "password":
      return "Master Password";
    case "macos_touchid":
      return "Touch ID";
    case "fido2_hmac":
      return "FIDO2 Key";
    case "windows_hello":
      return "Windows Hello";
  }
}

function formatSlotPlaceholder(slotType: string): string {
  switch (slotType) {
    case "macos_touchid":
      return "e.g. MacBook Touch ID";
    case "fido2_hmac":
      return "e.g. Titan USB-C Primary";
    case "windows_hello":
      return "e.g. Windows Hello";
    default:
      return "Custom slot label (optional)";
  }
}

function formatCreatedAt(iso: string): string {
  if (!iso) return "";
  const parsed = Date.parse(iso);
  if (Number.isNaN(parsed)) {
    return iso;
  }
  try {
    return new Date(parsed).toLocaleString();
  } catch {
    return iso;
  }
}

function getPresenceProviders(
  security: VaultSecuritySummary | null,
): { available: ProviderStatus[]; unavailable: ProviderStatus[] } {
  const providers = (security?.providers ?? []).filter((p) =>
    isTapSlotType(p.slot_type),
  );
  return {
    available: providers.filter((p) => p.available && p.enforces_user_presence),
    unavailable: providers.filter(
      (p) => !p.available || !p.enforces_user_presence,
    ),
  };
}

function buildSessionModeRadios(
  radioName: string,
  initialMode: SessionMode,
): {
  fieldset: HTMLElement;
  keychainRadio: HTMLInputElement;
  workdayRadio: HTMLInputElement;
  getSelected: () => SessionMode;
  setSelected: (mode: SessionMode) => void;
} {
  const keychainRadio = el("input", {
    type: "radio",
    name: radioName,
    value: "keychain_plus_tap",
    checked: initialMode === "keychain_plus_tap",
  });
  const workdayRadio = el("input", {
    type: "radio",
    name: radioName,
    value: "password_session_plus_tap",
    checked: initialMode === "password_session_plus_tap",
  });

  const fieldset = el(
    "fieldset",
    { className: "vault-fieldset" },
    el("legend", null, "Session unlock mode"),
    el(
      "div",
      { className: "vault-radio-cards" },
      el(
        "label",
        { className: "vault-radio-card" },
        keychainRadio,
        el(
          "span",
          { className: "vault-radio-card-body" },
          el(
            "span",
            { className: "vault-radio-card-title" },
            "OS Keychain + Tap",
          ),
          el(
            "span",
            { className: "km-hint" },
            "1-tap Touch ID / FIDO2 / Windows Hello across restarts. Note: on Windows, DPAPI ties the OS session share to your Windows logon session; Workday Password Session adds cryptographic isolation.",
          ),
        ),
      ),
      el(
        "label",
        { className: "vault-radio-card" },
        workdayRadio,
        el(
          "span",
          { className: "vault-radio-card-body" },
          el(
            "span",
            { className: "vault-radio-card-title" },
            "Workday Password Session + Tap",
          ),
          el(
            "span",
            { className: "km-hint" },
            "Enter Master Password once per workday to unseal, then 1-tap unlocks.",
          ),
        ),
      ),
    ),
  );

  return {
    fieldset,
    keychainRadio,
    workdayRadio,
    getSelected: () =>
      workdayRadio.checked ? "password_session_plus_tap" : "keychain_plus_tap",
    setSelected: (mode: SessionMode) => {
      keychainRadio.checked = mode === "keychain_plus_tap";
      workdayRadio.checked = mode === "password_session_plus_tap";
    },
  };
}

export function createVaultSecurityDialogs(
  hostContainer: HTMLElement,
  callbacks: VaultSecurityDialogsCallbacks,
): VaultSecurityDialogsController {
  let latestSecurity: VaultSecuritySummary | null = null;

  // =========================================================================
  // 1. Guided Setup & Legacy Migration <dialog>
  // =========================================================================
  const setupDialog = el("dialog", {
    id: "dialog-vault-setup",
    className: "km-dialog km-dialog--wide",
    ariaLabelledby: "setup-dialog-title",
  });

  let setupMode: "init" | "migrate" = "init";
  const setupTitle = el(
    "h1",
    { id: "setup-dialog-title", className: "km-dialog-title" },
    "Set Up Vault v2",
  );
  const setupCloseBtn = el(
    "button",
    {
      type: "button",
      className: "btn btn-ghost btn-sm",
      ariaLabel: "Close Vault Setup dialog",
    },
    "Close",
  );
  const setupIntro = el("p", { className: "vault-card-desc" }, "");
  const setupErrorBanner = el("div", {
    className: "km-banner km-banner--danger",
    role: "alert",
    hidden: true,
  });
  const setupProgressBanner = el("div", {
    className: "km-banner km-banner--info",
    role: "status",
    hidden: true,
  });

  // Migrate-only legacy services + v1 passwords section
  const legacyServicesBadges = el("div", { className: "vault-policy-badges" });
  const sharedV1PwField = createPasswordInput({
    id: "setup-default-v1-password",
    name: "default_v1_password",
    label: "Shared legacy v1 vault password",
    autocomplete: "current-password",
    placeholder: "Password used across legacy .enc files",
    hint: "Leave blank only if you provide per-service overrides below.",
  });

  const overrideInputs = new Map<string, PasswordInputHandle>();
  const overrideListEl = el("div", { className: "vault-form-stack" });
  const overrideDetails = el(
    "details",
    { className: "vault-disclosure" },
    el("summary", null, "Override password per service"),
    el(
      "div",
      { className: "vault-disclosure-body vault-form-stack" },
      el(
        "span",
        { className: "km-hint" },
        "Provide individual passwords for any legacy service that used a different v1 password.",
      ),
      overrideListEl,
    ),
  );

  const migrateLegacySection = el(
    "div",
    { className: "vault-section-group", hidden: true },
    el(
      "div",
      { className: "km-field" },
      el("span", { className: "km-label" }, "Legacy v1 secrets to migrate"),
      legacyServicesBadges,
    ),
    sharedV1PwField.container,
    overrideDetails,
  );

  // Master password + confirmation
  const setupMasterPwField = createPasswordInput({
    id: "setup-master-password",
    name: "master_password",
    label: "Master Password",
    autocomplete: "new-password",
    required: true,
    autofocus: true,
    placeholder: "Strong Master Password for Vault v2",
  });
  const setupConfirmPwField = createPasswordInput({
    id: "setup-confirm-master-password",
    name: "confirm_master_password",
    label: "Confirm Master Password",
    autocomplete: "new-password",
    required: true,
    placeholder: "Re-enter Master Password",
  });

  const setupSessionRadios = buildSessionModeRadios(
    "setup_session_mode",
    "keychain_plus_tap",
  );

  // Optional immediate tap slot enrollment
  const setupEnrollSelect = el("select", {
    id: "setup-enroll-slot-type",
    name: "enroll_slot_type",
    className: "km-select",
  });
  const setupSlotLabelInput = el("input", {
    id: "setup-slot-label",
    name: "slot_label",
    type: "text",
    className: "km-input",
    placeholder: "Custom slot label (optional)",
    autocorrect: "off",
    spellcheck: "false",
  });
  const setupSlotLabelField = el(
    "div",
    { className: "km-field", hidden: true },
    el(
      "label",
      { className: "km-label", htmlFor: "setup-slot-label" },
      "Slot label (optional)",
    ),
    setupSlotLabelInput,
  );
  const setupUnavailableNote = el("p", {
    className: "km-hint",
    hidden: true,
  });

  setupEnrollSelect.addEventListener("change", () => {
    const val = setupEnrollSelect.value;
    setupSlotLabelField.hidden = !val;
    setupSlotLabelInput.placeholder = formatSlotPlaceholder(val);
  });

  const setupEnrollFieldset = el(
    "fieldset",
    { className: "vault-fieldset" },
    el("legend", null, "Optional immediate tap unlock enrollment"),
    el(
      "div",
      { className: "km-field" },
      el(
        "label",
        { className: "km-label", htmlFor: "setup-enroll-slot-type" },
        "Biometric or hardware key",
      ),
      setupEnrollSelect,
    ),
    setupSlotLabelField,
    setupUnavailableNote,
  );

  const setupCancelBtn = el(
    "button",
    { type: "button", className: "btn" },
    "Cancel",
  );
  const setupSubmitBtn = el(
    "button",
    { type: "submit", className: "btn btn-primary" },
    "Initialize Vault v2",
  );

  function clearSetupSensitiveInputs(): void {
    setupMasterPwField.clear();
    setupConfirmPwField.clear();
    sharedV1PwField.clear();
    for (const handle of overrideInputs.values()) {
      handle.clear();
    }
  }

  function clearSetupValidation(): void {
    setupErrorBanner.textContent = "";
    setupErrorBanner.hidden = true;
    setupProgressBanner.textContent = "";
    setupProgressBanner.hidden = true;
    setupMasterPwField.setInvalid(null);
    setupConfirmPwField.setInvalid(null);
    sharedV1PwField.setInvalid(null);
    for (const handle of overrideInputs.values()) {
      handle.setInvalid(null);
    }
  }

  function populateSetupEnrollProviders(
    security: VaultSecuritySummary | null,
  ): void {
    const { available, unavailable } = getPresenceProviders(security);
    const options: HTMLOptionElement[] = [
      el("option", { value: "" }, "None (Master Password only)"),
      ...available.map((p) =>
        el("option", { value: p.slot_type }, `${p.label}`),
      ),
    ];
    setupEnrollSelect.replaceChildren(...options);
    if (available.length > 0) {
      setupEnrollSelect.value = available[0].slot_type;
      setupSlotLabelField.hidden = false;
      setupSlotLabelInput.placeholder = formatSlotPlaceholder(
        available[0].slot_type,
      );
    } else {
      setupEnrollSelect.value = "";
      setupSlotLabelField.hidden = true;
    }

    if (unavailable.length > 0) {
      const notes = unavailable
        .map((p) => `${p.label}${p.detail ? ` (${p.detail})` : ""}`)
        .join("; ");
      setupUnavailableNote.textContent = `Unavailable on this host: ${notes}`;
      setupUnavailableNote.hidden = false;
    } else {
      setupUnavailableNote.textContent = "";
      setupUnavailableNote.hidden = true;
    }
  }

  function rebuildLegacyOverrides(services: readonly string[]): void {
    overrideInputs.clear();
    clearElement(overrideListEl);
    clearElement(legacyServicesBadges);

    for (const svc of services) {
      legacyServicesBadges.appendChild(
        el("span", { className: "badge badge-warning km-mono" }, svc),
      );
      const safeId = svc.replace(/[^a-zA-Z0-9_-]/g, "_");
      const pwHandle = createPasswordInput({
        id: `setup-v1-override-${safeId}`,
        name: `v1_override_${safeId}`,
        label: `v1 password for ${svc}`,
        autocomplete: "current-password",
        placeholder: `Optional override for ${svc}`,
      });
      overrideInputs.set(svc, pwHandle);
      overrideListEl.appendChild(pwHandle.container);
    }
  }

  const setupForm = el(
    "form",
    { className: "vault-form-stack", noValidate: true },
    el(
      "div",
      { className: "km-dialog-body vault-form-stack" },
      setupIntro,
      setupErrorBanner,
      setupProgressBanner,
      migrateLegacySection,
      setupMasterPwField.container,
      setupConfirmPwField.container,
      setupSessionRadios.fieldset,
      setupEnrollFieldset,
    ),
    el("div", { className: "km-dialog-footer" }, setupCancelBtn, setupSubmitBtn),
  );

  setupForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    clearSetupValidation();

    // Capture sensitive values and wipe all password fields immediately.
    const masterPassword = setupMasterPwField.input.value;
    const confirmMasterPassword = setupConfirmPwField.input.value;
    const defaultV1Password = sharedV1PwField.input.value;
    const perServicePasswords: Record<string, string> = {};
    for (const [svc, handle] of overrideInputs.entries()) {
      if (handle.input.value) {
        perServicePasswords[svc] = handle.input.value;
      }
    }
    clearSetupSensitiveInputs();

    const selectedEnrollRaw = setupEnrollSelect.value;
    const enrollSlotType: TapSlotType | null = isTapSlotType(selectedEnrollRaw)
      ? selectedEnrollRaw
      : null;
    const slotLabel = setupSlotLabelInput.value;
    const sessionMode = setupSessionRadios.getSelected();

    if (setupMode === "init") {
      const validation = validateVaultInitForm({
        masterPassword,
        confirmMasterPassword,
        sessionMode,
        enrollSlotType,
        slotLabel,
      });

      if (!validation.ok) {
        setupErrorBanner.textContent = validation.summary;
        setupErrorBanner.hidden = false;
        let firstInvalid: HTMLElement | null = null;
        if (validation.fieldErrors.masterPassword) {
          setupMasterPwField.setInvalid(validation.fieldErrors.masterPassword);
          firstInvalid ??= setupMasterPwField.input;
        }
        if (validation.fieldErrors.confirmMasterPassword) {
          setupConfirmPwField.setInvalid(
            validation.fieldErrors.confirmMasterPassword,
          );
          firstInvalid ??= setupConfirmPwField.input;
        }
        firstInvalid?.focus();
        return;
      }

      setupSubmitBtn.disabled = true;
      setupSubmitBtn.textContent = enrollSlotType
        ? "Waiting for tap..."
        : "Initializing...";
      if (enrollSlotType) {
        setupProgressBanner.textContent =
          "Touch sensor / Tap security key to complete enrollment...";
        setupProgressBanner.hidden = false;
      }

      try {
        const res = await callbacks.onInitVault(validation.payload);
        setupProgressBanner.hidden = true;
        if (!res.ok) {
          setupErrorBanner.textContent = res.error;
          setupErrorBanner.hidden = false;
          setupSubmitBtn.disabled = false;
          setupSubmitBtn.textContent = "Initialize Vault v2";
          return;
        }
        setupDialog.close("submitted");
      } catch (err) {
        setupProgressBanner.hidden = true;
        setupErrorBanner.textContent =
          err instanceof Error ? err.message : String(err);
        setupErrorBanner.hidden = false;
        setupSubmitBtn.disabled = false;
        setupSubmitBtn.textContent = "Initialize Vault v2";
      }
      return;
    }

    // Migrate mode
    const vaultVersion = latestSecurity?.vault_version ?? "v1_legacy";
    const legacyList = latestSecurity?.legacy_v1_services ?? [];
    const validation = validateVaultMigrateForm({
      masterPassword,
      confirmMasterPassword,
      vaultVersion,
      defaultV1Password,
      perServicePasswords,
      legacyV1Services: legacyList,
      enrollSlotType,
      slotLabel,
      sessionMode,
    });

    if (!validation.ok) {
      setupErrorBanner.textContent = validation.summary;
      setupErrorBanner.hidden = false;
      let firstInvalid: HTMLElement | null = null;
      if (validation.fieldErrors.defaultV1Password) {
        sharedV1PwField.setInvalid(validation.fieldErrors.defaultV1Password);
        firstInvalid ??= sharedV1PwField.input;
      }
      if (validation.fieldErrors.masterPassword) {
        setupMasterPwField.setInvalid(validation.fieldErrors.masterPassword);
        firstInvalid ??= setupMasterPwField.input;
      }
      if (validation.fieldErrors.confirmMasterPassword) {
        setupConfirmPwField.setInvalid(
          validation.fieldErrors.confirmMasterPassword,
        );
        firstInvalid ??= setupConfirmPwField.input;
      }
      firstInvalid?.focus();
      return;
    }

    setupSubmitBtn.disabled = true;
    setupSubmitBtn.textContent = enrollSlotType
      ? "Migrating & waiting for tap..."
      : "Migrating...";
    if (enrollSlotType) {
      setupProgressBanner.textContent =
        "Touch sensor / Tap security key to complete enrollment...";
      setupProgressBanner.hidden = false;
    }

    try {
      const res = await callbacks.onMigrateVault(validation.payload);
      setupProgressBanner.hidden = true;
      if (!res.ok) {
        setupErrorBanner.textContent = res.error;
        setupErrorBanner.hidden = false;

        if (res.failed_services && Object.keys(res.failed_services).length > 0) {
          overrideDetails.open = true;
          let firstFailed: HTMLElement | null = null;
          for (const [svc, reason] of Object.entries(res.failed_services)) {
            const handle = overrideInputs.get(svc);
            if (handle) {
              handle.setInvalid(reason);
              firstFailed ??= handle.input;
            }
          }
          firstFailed?.focus();
        }

        setupSubmitBtn.disabled = false;
        setupSubmitBtn.textContent = "Migrate Legacy Secrets";
        return;
      }
      setupDialog.close("submitted");
    } catch (err) {
      setupProgressBanner.hidden = true;
      setupErrorBanner.textContent =
        err instanceof Error ? err.message : String(err);
      setupErrorBanner.hidden = false;
      setupSubmitBtn.disabled = false;
      setupSubmitBtn.textContent = "Migrate Legacy Secrets";
    }
  });

  const closeSetup = (): void => {
    clearSetupSensitiveInputs();
    setupDialog.close("cancel");
  };
  setupCancelBtn.addEventListener("click", closeSetup);
  setupCloseBtn.addEventListener("click", closeSetup);
  setupDialog.addEventListener("close", () => {
    clearSetupSensitiveInputs();
    setupDialog.returnValue = "";
  });

  setupDialog.appendChild(
    el("div", { className: "km-dialog-header" }, setupTitle, setupCloseBtn),
  );
  setupDialog.appendChild(setupForm);

  // =========================================================================
  // 2. Security & Key Slots <dialog>
  // =========================================================================
  const securityDialog = el("dialog", {
    id: "dialog-security-slots",
    className: "km-dialog km-dialog--wide",
    ariaLabelledby: "security-dialog-title",
  });

  const securityTitle = el(
    "h1",
    { id: "security-dialog-title", className: "km-dialog-title" },
    "Security & Key Slots",
  );
  const securityCloseBtn = el(
    "button",
    {
      type: "button",
      className: "btn btn-ghost btn-sm",
      ariaLabel: "Close Security and Key Slots dialog",
    },
    "Close",
  );

  const securityStatusBanner = el("div", {
    className: "km-banner km-banner--info",
    role: "status",
    hidden: true,
  });

  // Track which slot currently has its inline revoke confirmation expanded
  let revokingSlotId: string | null = null;
  let revokeBusy = false;
  const activeRevokeInputs = new Set<PasswordInputHandle>();

  const slotsListContainer = el("div", { className: "vault-slot-list" });
  const slotsSection = el(
    "section",
    { className: "vault-security-section", ariaLabelledby: "sec-slots-heading" },
    el("h2", { id: "sec-slots-heading", className: "vault-section-heading" }, "Enrolled Key Slots"),
    slotsListContainer,
  );

  // Enroll new unlock method
  const enrollErrorBanner = el("div", {
    className: "km-banner km-banner--danger",
    role: "alert",
    hidden: true,
  });
  const enrollProgressBanner = el("div", {
    className: "km-banner km-banner--info",
    role: "status",
    hidden: true,
  });
  const enrollProviderSelect = el("select", {
    id: "enroll-provider-select",
    name: "enroll_slot_type",
    className: "km-select",
  });
  const enrollLabelInput = el("input", {
    id: "enroll-slot-label",
    name: "enroll_slot_label",
    type: "text",
    className: "km-input",
    placeholder: "e.g. Titan USB-C Primary",
    autocorrect: "off",
    spellcheck: "false",
  });
  const enrollMasterPwField = createPasswordInput({
    id: "enroll-master-password",
    name: "enroll_master_password",
    label: "Master Password",
    autocomplete: "current-password",
    required: true,
    placeholder: "Confirm Master Password to enroll slot",
  });
  const enrollUnavailableList = el("ul", {
    className: "vault-provider-unavailable-list",
    hidden: true,
  });
  const enrollSubmitBtn = el(
    "button",
    { type: "submit", className: "btn btn-primary btn-sm" },
    "Enroll Unlock Method",
  );

  enrollProviderSelect.addEventListener("change", () => {
    enrollLabelInput.placeholder = formatSlotPlaceholder(
      enrollProviderSelect.value,
    );
  });

  const enrollForm = el(
    "form",
    { className: "vault-form-stack", noValidate: true },
    enrollErrorBanner,
    enrollProgressBanner,
    el(
      "div",
      { className: "vault-form-row" },
      el(
        "div",
        { className: "km-field" },
        el(
          "label",
          { className: "km-label", htmlFor: "enroll-provider-select" },
          "Unlock method",
        ),
        enrollProviderSelect,
      ),
      el(
        "div",
        { className: "km-field" },
        el(
          "label",
          { className: "km-label", htmlFor: "enroll-slot-label" },
          "Label (optional)",
        ),
        enrollLabelInput,
      ),
    ),
    enrollMasterPwField.container,
    el("div", { className: "vault-drawer-actions" }, enrollSubmitBtn),
  );

  const enrollNoProvidersHint = el(
    "p",
    { className: "km-hint", hidden: true },
    "No hardware or biometric presence providers are currently available on this host.",
  );

  const enrollSection = el(
    "section",
    { className: "vault-security-section", ariaLabelledby: "sec-enroll-heading" },
    el(
      "h2",
      { id: "sec-enroll-heading", className: "vault-section-heading" },
      "Enroll New Unlock Method",
    ),
    el(
      "p",
      { className: "km-hint" },
      "Enroll Touch ID, Windows Hello, or multiple FIDO2 security keys (e.g. primary & backup Titan keys).",
    ),
    enrollNoProvidersHint,
    enrollForm,
    enrollUnavailableList,
  );

  enrollForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    enrollErrorBanner.textContent = "";
    enrollErrorBanner.hidden = true;
    enrollMasterPwField.setInvalid(null);

    const masterPassword = enrollMasterPwField.input.value;
    enrollMasterPwField.clear();

    const slotTypeRaw = enrollProviderSelect.value;
    if (!isTapSlotType(slotTypeRaw)) {
      enrollErrorBanner.textContent = "Select an available unlock method.";
      enrollErrorBanner.hidden = false;
      return;
    }
    if (!masterPassword) {
      enrollMasterPwField.setInvalid("Master Password is required to enroll.");
      enrollMasterPwField.input.focus();
      return;
    }

    const label = enrollLabelInput.value.trim();
    enrollSubmitBtn.disabled = true;
    enrollSubmitBtn.textContent = "Waiting for tap...";
    enrollProgressBanner.textContent = "Touch sensor / Tap security key...";
    enrollProgressBanner.hidden = false;

    try {
      const res = await callbacks.onEnrollSlot({
        slot_type: slotTypeRaw,
        master_password: masterPassword,
        label: label || undefined,
      });
      enrollProgressBanner.hidden = true;
      enrollSubmitBtn.disabled = false;
      enrollSubmitBtn.textContent = "Enroll Unlock Method";

      if (!res.ok) {
        enrollErrorBanner.textContent = res.error;
        enrollErrorBanner.hidden = false;
        return;
      }

      enrollLabelInput.value = "";
      if (res.vault_security) {
        latestSecurity = res.vault_security;
      }
      renderSecuritySlotsContent(latestSecurity);
      showSecurityBanner(
        "success",
        `Enrolled ${res.slot?.label || formatSlotTypeBadge(slotTypeRaw)}.`,
      );
    } catch (err) {
      enrollProgressBanner.hidden = true;
      enrollSubmitBtn.disabled = false;
      enrollSubmitBtn.textContent = "Enroll Unlock Method";
      enrollErrorBanner.textContent =
        err instanceof Error ? err.message : String(err);
      enrollErrorBanner.hidden = false;
    }
  });

  // Session Mode & Workday Session section
  const sessionErrorBanner = el("div", {
    className: "km-banner km-banner--danger",
    role: "alert",
    hidden: true,
  });
  const sessionStatusRow = el("div", { className: "vault-session-status-row" });
  const sessionModeRadios = buildSessionModeRadios(
    "security_session_mode",
    "keychain_plus_tap",
  );
  const saveSessionModeBtn = el(
    "button",
    { type: "button", className: "btn btn-sm" },
    "Save Session Mode",
  );
  const sealSessionBtn = el(
    "button",
    { type: "button", className: "btn btn-sm btn-danger", hidden: true },
    "Seal Workday Session",
  );

  const unsealMasterPwField = createPasswordInput({
    id: "session-unseal-password",
    name: "unseal_master_password",
    label: "Master Password",
    autocomplete: "current-password",
    required: true,
    placeholder: "Enter Master Password to unseal workday session",
  });
  const unsealTtlPicker = createTtlPicker({
    idPrefix: "session-unseal",
    label: "Workday session TTL",
    ttlPreset: "8h",
    customTtl: "",
  });
  const unsealSubmitBtn = el(
    "button",
    { type: "submit", className: "btn btn-sm btn-primary" },
    "Unseal Workday Session",
  );
  const unsealForm = el(
    "form",
    {
      className: "vault-drawer",
      noValidate: true,
      hidden: true,
    },
    el("h3", { className: "vault-drawer-title" }, "Unseal Workday Session"),
    unsealMasterPwField.container,
    unsealTtlPicker.container,
    el("div", { className: "vault-drawer-actions" }, unsealSubmitBtn),
  );

  saveSessionModeBtn.addEventListener("click", async () => {
    sessionErrorBanner.textContent = "";
    sessionErrorBanner.hidden = true;
    const desired = sessionModeRadios.getSelected();
    saveSessionModeBtn.disabled = true;
    saveSessionModeBtn.textContent = "Saving...";
    try {
      const res = await callbacks.onManageSession({
        action: "set_mode",
        session_mode: desired,
      });
      saveSessionModeBtn.disabled = false;
      saveSessionModeBtn.textContent = "Save Session Mode";
      if (!res.ok) {
        sessionErrorBanner.textContent = res.error;
        sessionErrorBanner.hidden = false;
        return;
      }
      if (res.vault_security) {
        latestSecurity = res.vault_security;
      }
      renderSecuritySlotsContent(latestSecurity);
      showSecurityBanner("success", "Updated vault session mode.");
    } catch (err) {
      saveSessionModeBtn.disabled = false;
      saveSessionModeBtn.textContent = "Save Session Mode";
      sessionErrorBanner.textContent =
        err instanceof Error ? err.message : String(err);
      sessionErrorBanner.hidden = false;
    }
  });

  sealSessionBtn.addEventListener("click", async () => {
    sessionErrorBanner.textContent = "";
    sessionErrorBanner.hidden = true;
    sealSessionBtn.disabled = true;
    sealSessionBtn.textContent = "Sealing...";
    try {
      const res = await callbacks.onManageSession({ action: "seal" });
      sealSessionBtn.disabled = false;
      sealSessionBtn.textContent = "Seal Workday Session";
      if (!res.ok) {
        sessionErrorBanner.textContent = res.error;
        sessionErrorBanner.hidden = false;
        return;
      }
      if (res.vault_security) {
        latestSecurity = res.vault_security;
      }
      renderSecuritySlotsContent(latestSecurity);
      showSecurityBanner(
        "info",
        "Workday session sealed. Tap unlock is paused until unsealed.",
      );
    } catch (err) {
      sealSessionBtn.disabled = false;
      sealSessionBtn.textContent = "Seal Workday Session";
      sessionErrorBanner.textContent =
        err instanceof Error ? err.message : String(err);
      sessionErrorBanner.hidden = false;
    }
  });

  unsealForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    sessionErrorBanner.textContent = "";
    sessionErrorBanner.hidden = true;
    unsealMasterPwField.setInvalid(null);
    unsealTtlPicker.setInvalid(null);

    const masterPassword = unsealMasterPwField.input.value;
    unsealMasterPwField.clear();

    if (!masterPassword) {
      unsealMasterPwField.setInvalid("Master Password is required.");
      unsealMasterPwField.input.focus();
      return;
    }
    const sel = unsealTtlPicker.getSelection();
    const ttlRes = resolveEffectiveTtl(sel.ttlPreset, sel.customTtl);
    if (!ttlRes.valid) {
      unsealTtlPicker.setInvalid(ttlRes.error);
      return;
    }

    unsealSubmitBtn.disabled = true;
    unsealSubmitBtn.textContent = "Unsealing...";
    try {
      const res = await callbacks.onManageSession({
        action: "unseal",
        master_password: masterPassword,
        ttl: ttlRes.ttl,
      });
      unsealSubmitBtn.disabled = false;
      unsealSubmitBtn.textContent = "Unseal Workday Session";
      if (!res.ok) {
        sessionErrorBanner.textContent = res.error;
        sessionErrorBanner.hidden = false;
        return;
      }
      if (res.vault_security) {
        latestSecurity = res.vault_security;
      }
      renderSecuritySlotsContent(latestSecurity);
      showSecurityBanner(
        "success",
        `Workday session unsealed (${ttlRes.ttl}).`,
      );
    } catch (err) {
      unsealSubmitBtn.disabled = false;
      unsealSubmitBtn.textContent = "Unseal Workday Session";
      sessionErrorBanner.textContent =
        err instanceof Error ? err.message : String(err);
      sessionErrorBanner.hidden = false;
    }
  });

  const sessionSection = el(
    "section",
    {
      className: "vault-security-section",
      ariaLabelledby: "sec-session-heading",
    },
    el(
      "h2",
      { id: "sec-session-heading", className: "vault-section-heading" },
      "Session Mode & Workday Session",
    ),
    sessionErrorBanner,
    sessionStatusRow,
    sessionModeRadios.fieldset,
    el(
      "div",
      { className: "vault-drawer-actions" },
      saveSessionModeBtn,
      sealSessionBtn,
    ),
    unsealForm,
  );

  // Change Master Password section (collapsible <details>)
  const changePwErrorBanner = el("div", {
    className: "km-banner km-banner--danger",
    role: "alert",
    hidden: true,
  });
  const currentPwField = createPasswordInput({
    id: "change-pw-current",
    name: "current_password",
    label: "Current Master Password",
    autocomplete: "current-password",
    required: true,
  });
  const newPwField = createPasswordInput({
    id: "change-pw-new",
    name: "new_password",
    label: "New Master Password",
    autocomplete: "new-password",
    required: true,
  });
  const confirmNewPwField = createPasswordInput({
    id: "change-pw-confirm",
    name: "confirm_new_password",
    label: "Confirm New Master Password",
    autocomplete: "new-password",
    required: true,
  });
  const changePwSubmitBtn = el(
    "button",
    { type: "submit", className: "btn btn-sm btn-primary" },
    "Update Master Password",
  );
  const changePwForm = el(
    "form",
    { className: "vault-form-stack", noValidate: true },
    changePwErrorBanner,
    currentPwField.container,
    newPwField.container,
    confirmNewPwField.container,
    el("div", { className: "vault-drawer-actions" }, changePwSubmitBtn),
  );

  const changePwDetails = el(
    "details",
    { className: "vault-disclosure" },
    el("summary", null, "Change Master Password"),
    el("div", { className: "vault-disclosure-body" }, changePwForm),
  );

  changePwForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    changePwErrorBanner.textContent = "";
    changePwErrorBanner.hidden = true;
    currentPwField.setInvalid(null);
    newPwField.setInvalid(null);
    confirmNewPwField.setInvalid(null);

    const currentPassword = currentPwField.input.value;
    const newPassword = newPwField.input.value;
    const confirmNewPassword = confirmNewPwField.input.value;
    currentPwField.clear();
    newPwField.clear();
    confirmNewPwField.clear();

    const validation = validateChangeMasterPasswordForm({
      currentPassword,
      newPassword,
      confirmNewPassword,
    });
    if (!validation.ok) {
      changePwErrorBanner.textContent = validation.summary;
      changePwErrorBanner.hidden = false;
      let firstInvalid: HTMLElement | null = null;
      if (validation.fieldErrors.currentPassword) {
        currentPwField.setInvalid(validation.fieldErrors.currentPassword);
        firstInvalid ??= currentPwField.input;
      }
      if (validation.fieldErrors.newPassword) {
        newPwField.setInvalid(validation.fieldErrors.newPassword);
        firstInvalid ??= newPwField.input;
      }
      if (validation.fieldErrors.confirmNewPassword) {
        confirmNewPwField.setInvalid(validation.fieldErrors.confirmNewPassword);
        firstInvalid ??= confirmNewPwField.input;
      }
      firstInvalid?.focus();
      return;
    }

    changePwSubmitBtn.disabled = true;
    changePwSubmitBtn.textContent = "Updating...";
    try {
      const res = await callbacks.onChangeMasterPassword(validation.payload);
      changePwSubmitBtn.disabled = false;
      changePwSubmitBtn.textContent = "Update Master Password";
      if (!res.ok) {
        changePwErrorBanner.textContent = res.error;
        changePwErrorBanner.hidden = false;
        return;
      }
      if (res.vault_security) {
        latestSecurity = res.vault_security;
      }
      changePwDetails.open = false;
      renderSecuritySlotsContent(latestSecurity);
      showSecurityBanner("success", "Master Password rotated successfully.");
    } catch (err) {
      changePwSubmitBtn.disabled = false;
      changePwSubmitBtn.textContent = "Update Master Password";
      changePwErrorBanner.textContent =
        err instanceof Error ? err.message : String(err);
      changePwErrorBanner.hidden = false;
    }
  });

  function showSecurityBanner(
    tone: "info" | "success" | "warning" | "danger",
    message: string,
  ): void {
    securityStatusBanner.className = `km-banner km-banner--${tone}`;
    securityStatusBanner.setAttribute(
      "role",
      tone === "danger" ? "alert" : "status",
    );
    securityStatusBanner.textContent = message;
    securityStatusBanner.hidden = false;
  }

  function clearSecuritySensitiveInputs(): void {
    enrollMasterPwField.clear();
    unsealMasterPwField.clear();
    currentPwField.clear();
    newPwField.clear();
    confirmNewPwField.clear();
    for (const handle of activeRevokeInputs) {
      handle.clear();
    }
  }

  function renderSlotCard(
    slot: KeySlotSummary,
    passwordSlotCount: number,
  ): HTMLElement {
    const isLastPasswordSlot =
      slot.slot_type === "password" && passwordSlotCount <= 1;
    const isRevokingThis = revokingSlotId === slot.slot_id;

    const revokeBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-sm btn-danger",
        disabled: isLastPasswordSlot || revokeBusy,
        ariaExpanded: isRevokingThis ? "true" : "false",
      },
      isRevokingThis ? "Cancel Revoke" : "Revoke",
    );

    if (!isLastPasswordSlot) {
      revokeBtn.addEventListener("click", () => {
        revokingSlotId = isRevokingThis ? null : slot.slot_id;
        renderSlotsList(latestSecurity);
      });
    }

    const actionsEl = el(
      "div",
      { className: "vault-slot-actions" },
      isLastPasswordSlot
        ? el("span", { className: "km-hint" }, "Required fallback slot")
        : null,
      revokeBtn,
    );

    let revokeFormEl: HTMLElement | null = null;
    if (isRevokingThis && !isLastPasswordSlot) {
      const safeId = slot.slot_id.replace(/[^a-zA-Z0-9_-]/g, "_");
      const revokePwField = createPasswordInput({
        id: `revoke-pw-${safeId}`,
        name: "revoke_master_password",
        label: "Confirm Master Password",
        autocomplete: "current-password",
        required: true,
        autofocus: true,
        placeholder: "Enter Master Password to revoke this slot",
      });
      activeRevokeInputs.add(revokePwField);

      const revokeErr = el("div", {
        className: "km-banner km-banner--danger",
        role: "alert",
        hidden: true,
      });
      const confirmRevokeBtn = el(
        "button",
        {
          type: "submit",
          className: "btn btn-sm btn-danger",
          disabled: revokeBusy,
        },
        revokeBusy ? "Revoking..." : "Confirm Revoke",
      );

      const form = el(
        "form",
        { className: "vault-slot-revoke-form", noValidate: true },
        revokeErr,
        revokePwField.container,
        el("div", { className: "vault-drawer-actions" }, confirmRevokeBtn),
      );

      form.addEventListener("submit", async (event) => {
        event.preventDefault();
        revokeErr.textContent = "";
        revokeErr.hidden = true;
        revokePwField.setInvalid(null);

        const masterPassword = revokePwField.input.value;
        revokePwField.clear();
        if (!masterPassword) {
          revokePwField.setInvalid("Master Password is required.");
          revokePwField.input.focus();
          return;
        }

        revokeBusy = true;
        confirmRevokeBtn.disabled = true;
        confirmRevokeBtn.textContent = "Revoking...";

        try {
          const res = await callbacks.onRevokeSlot({
            slot_id: slot.slot_id,
            master_password: masterPassword,
          });
          revokeBusy = false;
          if (!res.ok) {
            revokeErr.textContent = res.error;
            revokeErr.hidden = false;
            confirmRevokeBtn.disabled = false;
            confirmRevokeBtn.textContent = "Confirm Revoke";
            return;
          }
          revokingSlotId = null;
          if (res.vault_security) {
            latestSecurity = res.vault_security;
          }
          renderSecuritySlotsContent(latestSecurity);
          showSecurityBanner("info", `Revoked key slot '${slot.label}'.`);
        } catch (err) {
          revokeBusy = false;
          revokeErr.textContent =
            err instanceof Error ? err.message : String(err);
          revokeErr.hidden = false;
          confirmRevokeBtn.disabled = false;
          confirmRevokeBtn.textContent = "Confirm Revoke";
        }
      });

      revokeFormEl = form;
    }

    const metaParts: string[] = [slot.slot_id];
    const createdStr = formatCreatedAt(slot.created_at);
    if (createdStr) {
      metaParts.push(`Created ${createdStr}`);
    }

    return el(
      "div",
      { className: "vault-slot-card", dataset: { slotId: slot.slot_id } },
      el(
        "div",
        { className: "vault-slot-header" },
        el(
          "div",
          { className: "vault-slot-title-group" },
          el("span", { className: "vault-slot-label" }, slot.label || slot.slot_id),
          el(
            "span",
            {
              className:
                slot.slot_type === "password"
                  ? "badge"
                  : "badge badge-info",
            },
            formatSlotTypeBadge(slot.slot_type),
          ),
        ),
        actionsEl,
      ),
      el("div", { className: "vault-slot-meta km-mono" }, metaParts.join(" · ")),
      revokeFormEl,
    );
  }

  function renderSlotsList(security: VaultSecuritySummary | null): void {
    activeRevokeInputs.clear();
    clearElement(slotsListContainer);
    const slots = security?.slots ?? [];
    if (slots.length === 0) {
      slotsListContainer.appendChild(
        el("p", { className: "km-hint" }, "No key slots enrolled."),
      );
      return;
    }
    const passwordSlotCount = slots.filter(
      (s) => s.slot_type === "password",
    ).length;
    for (const slot of slots) {
      slotsListContainer.appendChild(renderSlotCard(slot, passwordSlotCount));
    }
  }

  function renderSecuritySlotsContent(
    security: VaultSecuritySummary | null,
  ): void {
    renderSlotsList(security);

    // Providers for enrollment
    const { available, unavailable } = getPresenceProviders(security);
    const prevSelected = enrollProviderSelect.value;
    enrollProviderSelect.replaceChildren(
      ...available.map((p) =>
        el("option", { value: p.slot_type }, p.label),
      ),
    );
    if (available.length === 0) {
      enrollNoProvidersHint.hidden = false;
      enrollForm.hidden = true;
    } else {
      enrollNoProvidersHint.hidden = true;
      enrollForm.hidden = false;
      const keepPrev = available.some((p) => p.slot_type === prevSelected);
      enrollProviderSelect.value = keepPrev
        ? prevSelected
        : available[0].slot_type;
      enrollLabelInput.placeholder = formatSlotPlaceholder(
        enrollProviderSelect.value,
      );
    }

    clearElement(enrollUnavailableList);
    if (unavailable.length > 0) {
      enrollUnavailableList.hidden = false;
      for (const p of unavailable) {
        enrollUnavailableList.appendChild(
          el(
            "li",
            { className: "vault-provider-item--unavailable" },
            el("strong", null, p.label),
            p.detail ? ` — ${p.detail}` : " — Unavailable on this host",
          ),
        );
      }
    } else {
      enrollUnavailableList.hidden = true;
    }

    // Session mode & workday session
    const mode: SessionMode = security?.session_mode ?? "keychain_plus_tap";
    const isWorkday = mode === "password_session_plus_tap";
    const unsealed = security?.session_unsealed ?? true;

    sessionModeRadios.setSelected(mode);
    clearElement(sessionStatusRow);
    if (isWorkday) {
      sessionStatusRow.appendChild(
        el(
          "span",
          {
            className: unsealed
              ? "badge badge-success"
              : "badge badge-warning",
          },
          unsealed ? "Workday Session Unsealed" : "Workday Session Sealed",
        ),
      );
      if (unsealed && security?.session_expires_at) {
        sessionStatusRow.appendChild(
          el(
            "span",
            { className: "km-hint" },
            `Expires ${formatCreatedAt(security.session_expires_at)}`,
          ),
        );
      }
    } else {
      sessionStatusRow.appendChild(
        el("span", { className: "badge badge-success" }, "OS Keychain Active"),
      );
    }

    sealSessionBtn.hidden = !(isWorkday && unsealed);
    unsealForm.hidden = !(isWorkday && !unsealed);
  }

  const securityDoneBtn = el(
    "button",
    { type: "button", className: "btn" },
    "Done",
  );

  const closeSecurity = (): void => {
    clearSecuritySensitiveInputs();
    revokingSlotId = null;
    securityDialog.close("close");
  };
  securityCloseBtn.addEventListener("click", closeSecurity);
  securityDoneBtn.addEventListener("click", closeSecurity);
  securityDialog.addEventListener("close", () => {
    clearSecuritySensitiveInputs();
    revokingSlotId = null;
    securityDialog.returnValue = "";
  });

  securityDialog.appendChild(
    el(
      "div",
      { className: "km-dialog-header" },
      securityTitle,
      securityCloseBtn,
    ),
  );
  securityDialog.appendChild(
    el(
      "div",
      { className: "km-dialog-body vault-form-stack" },
      securityStatusBanner,
      slotsSection,
      enrollSection,
      sessionSection,
      changePwDetails,
    ),
  );
  securityDialog.appendChild(
    el("div", { className: "km-dialog-footer" }, securityDoneBtn),
  );

  hostContainer.replaceChildren(setupDialog, securityDialog);

  return {
    openSetupWizard: (
      security: VaultSecuritySummary | null,
      requestedMode?: "init" | "migrate",
    ) => {
      latestSecurity = security;
      const hasLegacy = (security?.legacy_v1_services?.length ?? 0) > 0;
      const mode: "init" | "migrate" =
        requestedMode ??
        (security?.vault_version === "v1_legacy" || hasLegacy
          ? "migrate"
          : "init");
      setupMode = mode;

      clearSetupSensitiveInputs();
      clearSetupValidation();
      populateSetupEnrollProviders(security);
      setupSlotLabelInput.value = "";
      const { available } = getPresenceProviders(security);
      const hasMacOrFido = available.some(
        (p) => p.slot_type === "macos_touchid" || p.slot_type === "fido2_hmac",
      );
      const hasWindowsHelloOnly =
        !hasMacOrFido && available.some((p) => p.slot_type === "windows_hello");
      const defaultSessionMode: SessionMode =
        security?.session_mode ??
        (hasWindowsHelloOnly ? "password_session_plus_tap" : "keychain_plus_tap");
      setupSessionRadios.setSelected(defaultSessionMode);

      const isAlreadyV2 = security?.vault_version === "v2";

      if (mode === "init") {
        setupTitle.textContent = "Initialize Vault v2";
        setupIntro.textContent =
          "Set one Master Password for your vault and optionally enroll Touch ID, a FIDO2 security key, or Windows Hello for 1-tap unlocks.";
        migrateLegacySection.hidden = true;
        setupConfirmPwField.container.hidden = false;
        setupSessionRadios.fieldset.hidden = false;
        setupEnrollFieldset.hidden = false;
        setupSubmitBtn.textContent = "Initialize Vault v2";
      } else {
        setupTitle.textContent = "Migrate Legacy v1 Secrets";
        setupIntro.textContent = isAlreadyV2
          ? "Re-encrypt your remaining legacy v1 secret files into Vault v2."
          : "Upgrade your legacy v1 vault files to Vault v2 with one Master Password and optional 1-tap Touch ID / FIDO2 unlock.";
        rebuildLegacyOverrides(security?.legacy_v1_services ?? []);
        overrideDetails.open = false;
        migrateLegacySection.hidden = false;
        setupConfirmPwField.container.hidden = isAlreadyV2;
        setupSessionRadios.fieldset.hidden = isAlreadyV2;
        setupEnrollFieldset.hidden = isAlreadyV2;
        setupSubmitBtn.textContent = "Migrate Legacy Secrets";
      }

      setupSubmitBtn.disabled = false;
      if (!setupDialog.open) {
        setupDialog.showModal();
      }
      if (mode === "migrate") {
        sharedV1PwField.input.focus();
      } else {
        setupMasterPwField.input.focus();
      }
    },

    openSecuritySlotsDialog: (security: VaultSecuritySummary | null) => {
      latestSecurity = security;
      revokingSlotId = null;
      securityStatusBanner.textContent = "";
      securityStatusBanner.hidden = true;
      enrollErrorBanner.textContent = "";
      enrollErrorBanner.hidden = true;
      enrollProgressBanner.hidden = true;
      sessionErrorBanner.textContent = "";
      sessionErrorBanner.hidden = true;
      changePwErrorBanner.textContent = "";
      changePwErrorBanner.hidden = true;
      changePwDetails.open = false;
      clearSecuritySensitiveInputs();
      unsealTtlPicker.setSelection("8h", "");
      renderSecuritySlotsContent(security);

      if (!securityDialog.open) {
        securityDialog.showModal();
      }
    },

    syncSecurity: (security: VaultSecuritySummary | null) => {
      latestSecurity = security;
      // Never clobber active inputs or open revoke forms during 30s background resyncs.
    },
  };
}
