import { copyToClipboard, el } from "../shared/dom";
import {
  formatTapUnlockCta,
  getEnrolledAvailableTapSlots,
  resolvePrimaryTapSlot,
  type AddServiceInput,
  type ImportSecretInput,
  type KmAppMutatePayload,
  type KmAppRemovePayload,
  type ServiceSummary,
  type ServiceType,
  type VaultSecuritySummary,
} from "../shared/types";
import {
  isVaultTapAvailable,
  resolveInitialTtlSelection,
  validateAddServiceForm,
  validateImportSecretForm,
  type CardAuthMode,
} from "./state";
import { createPasswordInput, createTtlPicker } from "./ttl-picker";

export interface ManifestDialogOptions {
  manifestPath: string;
  manifestYaml: string;
  canOpenInEditor: boolean;
  onOpenInEditor?: () => Promise<boolean | void>;
}

export interface VaultDialogsCallbacks {
  onAddService: (payload: AddServiceInput) => Promise<KmAppMutatePayload>;
  onImportSecret: (payload: ImportSecretInput) => Promise<KmAppMutatePayload>;
  onRemoveService: (
    service: string,
    deleteVaultFile: boolean,
  ) => Promise<KmAppRemovePayload>;
}

export interface VaultDialogsController {
  openAddDialog: (vaultSecurity?: VaultSecuritySummary | null) => void;
  openImportDialog: (
    service: ServiceSummary,
    vaultSecurity?: VaultSecuritySummary | null,
  ) => void;
  openDeleteDialog: (service: ServiceSummary) => void;
  openManifestDialog: (options: ManifestDialogOptions) => void;
}

export function createVaultDialogs(
  hostContainer: HTMLElement,
  callbacks: VaultDialogsCallbacks,
): VaultDialogsController {
  // -------------------------------------------------------------------------
  // 1. Unified Add & Import Service <dialog>
  // -------------------------------------------------------------------------
  const addDialog = el("dialog", {
    id: "dialog-add-service",
    className: "km-dialog",
    ariaLabelledby: "add-dialog-title",
  });

  const addTitle = el(
    "h1",
    { id: "add-dialog-title", className: "km-dialog-title" },
    "Add Credential Service",
  );
  const addCloseBtn = el(
    "button",
    {
      type: "button",
      className: "btn btn-ghost btn-sm",
      ariaLabel: "Close Add Service dialog",
    },
    "Close",
  );

  const addErrorBanner = el("div", {
    className: "km-banner km-banner--danger",
    role: "alert",
    hidden: true,
  });

  let selectedType: ServiceType = "secret";
  const typeRadios: Record<ServiceType, HTMLInputElement> = {
    secret: el("input", {
      type: "radio",
      name: "add_type",
      value: "secret",
      checked: true,
    }),
    ssh: el("input", {
      type: "radio",
      name: "add_type",
      value: "ssh",
    }),
    oauth: el("input", {
      type: "radio",
      name: "add_type",
      value: "oauth",
    }),
  };

  const serviceErrorEl = el("span", {
    id: "add-service-error",
    className: "km-error-text",
    hidden: true,
  });

  const serviceInput = el("input", {
    id: "add-service-name",
    name: "service",
    type: "text",
    className: "km-input km-mono",
    required: true,
    autofocus: true,
    placeholder: "e.g. openai, prod-ssh, gcp",
    ariaDescribedby: "add-service-hint",
    autocorrect: "off",
    autocapitalize: "none",
    spellcheck: "false",
  });

  const descriptionInput = el("input", {
    id: "add-service-description",
    name: "description",
    type: "text",
    className: "km-input",
    placeholder: "Short description for agents and operators",
  });

  const addTtlPicker = createTtlPicker({
    idPrefix: "add-service",
    label: "Default TTL",
    ttlPreset: "4h",
    customTtl: "",
  });

  // Secret fields
  const envVarInput = el("input", {
    id: "add-env-var",
    name: "env_var",
    type: "text",
    className: "km-input km-mono",
    placeholder: "e.g. OPENAI_API_KEY",
    autocorrect: "off",
    autocapitalize: "none",
    spellcheck: "false",
  });

  const baseUrlErrorEl = el("span", {
    id: "add-base-url-error",
    className: "km-error-text",
    hidden: true,
  });
  const baseUrlInput = el("input", {
    id: "add-base-url",
    name: "base_url",
    type: "url",
    className: "km-input km-mono",
    placeholder: "e.g. https://api.openai.com",
    autocorrect: "off",
    autocapitalize: "none",
    spellcheck: "false",
  });

  const authHeaderInput = el("input", {
    id: "add-auth-header",
    name: "auth_header",
    type: "text",
    className: "km-input km-mono",
    value: "Authorization",
    autocorrect: "off",
    autocapitalize: "none",
    spellcheck: "false",
  });

  const authPrefixInput = el("input", {
    id: "add-auth-prefix",
    name: "auth_prefix",
    type: "text",
    className: "km-input km-mono",
    value: "Bearer ",
    ariaDescribedby: "add-auth-prefix-hint",
    autocorrect: "off",
    autocapitalize: "none",
    spellcheck: "false",
  });

  let addVaultSecurity: VaultSecuritySummary | null = null;
  let addAuthMode: CardAuthMode = "password";
  let addSelectedSlotId: string | null = null;

  const addSecretValField = createPasswordInput({
    id: "add-secret-value",
    name: "secret_value",
    label: "Secret value (optional)",
    autocomplete: "new-password",
    placeholder: "API key or token",
  });

  const addVaultPwField = createPasswordInput({
    id: "add-vault-password",
    name: "vault_password",
    label: "Vault encryption password",
    autocomplete: "new-password",
    hint: "Required whenever saving a secret value.",
  });

  const addTapSlotSelect = el("select", {
    id: "add-tap-slot-select",
    name: "add_slot_id",
    className: "km-select",
  });
  const addTapSlotRow = el(
    "div",
    { className: "km-field", hidden: true },
    el("label", { className: "km-label", htmlFor: "add-tap-slot-select" }, "Tap encryption method"),
    addTapSlotSelect,
  );
  const addTapHintText = el(
    "span",
    { className: "km-hint" },
    "Vault v2 tap encryption active — no password needed to encrypt.",
  );
  const addSwitchToPwBtn = el(
    "button",
    { type: "button", className: "btn btn-sm btn-ghost" },
    "Use Master Password instead",
  );
  const addTapBox = el(
    "div",
    { className: "vault-tap-box", hidden: true },
    addTapHintText,
    addTapSlotRow,
    el("div", { className: "vault-drawer-actions" }, addSwitchToPwBtn),
  );

  const addSwitchToTapBtn = el(
    "button",
    { type: "button", className: "btn btn-sm btn-ghost", hidden: true },
    "Use Tap Encryption instead",
  );

  const addUnlockImmediatelyCheckbox = el("input", {
    id: "add-unlock-immediately",
    name: "unlock_immediately",
    type: "checkbox",
  });

  const addEncryptLegend = el(
    "legend",
    null,
    "Set & encrypt secret now (optional)",
  );
  const addEncryptFieldset = el(
    "fieldset",
    { className: "vault-fieldset" },
    addEncryptLegend,
    addSecretValField.container,
    addTapBox,
    addVaultPwField.container,
    addSwitchToTapBtn,
    el(
      "label",
      { className: "km-checkbox-row", htmlFor: "add-unlock-immediately" },
      addUnlockImmediatelyCheckbox,
      "Unlock immediately after saving",
    ),
  );

  addTapSlotSelect.addEventListener("change", () => {
    addSelectedSlotId = addTapSlotSelect.value || null;
  });
  addSwitchToPwBtn.addEventListener("click", () => {
    addAuthMode = "password";
    syncAddAuthUi();
    addVaultPwField.input.focus();
  });
  addSwitchToTapBtn.addEventListener("click", () => {
    addVaultPwField.clear();
    addAuthMode = "tap";
    syncAddAuthUi();
  });

  const secretSection = el(
    "div",
    { className: "vault-section-group" },
    el(
      "div",
      { className: "km-field" },
      el("label", { className: "km-label", htmlFor: "add-env-var" }, "Environment variable"),
      el("span", { className: "km-hint" }, "Used by run_with_credential (optional)."),
      envVarInput,
    ),
    el(
      "div",
      { className: "km-field" },
      el("label", { className: "km-label", htmlFor: "add-base-url" }, "HTTP base URL"),
      el("span", { className: "km-hint" }, "Used by authenticated_request (optional)."),
      baseUrlInput,
      baseUrlErrorEl,
    ),
    el(
      "div",
      { className: "vault-form-row" },
      el(
        "div",
        { className: "km-field" },
        el("label", { className: "km-label", htmlFor: "add-auth-header" }, "Auth header"),
        authHeaderInput,
      ),
      el(
        "div",
        { className: "km-field" },
        el("label", { className: "km-label", htmlFor: "add-auth-prefix" }, "Auth prefix"),
        authPrefixInput,
        el(
          "span",
          { id: "add-auth-prefix-hint", className: "km-hint" },
          "Clear for raw header value without 'Bearer '.",
        ),
      ),
    ),
  );

  // SSH fields
  const keyPathInput = el("input", {
    id: "add-key-path",
    name: "key_path",
    type: "text",
    className: "km-input km-mono",
    placeholder: "~/.ssh/id_ed25519",
    autocorrect: "off",
    autocapitalize: "none",
    spellcheck: "false",
  });
  const sshHostInput = el("input", {
    id: "add-ssh-host",
    name: "ssh_host",
    type: "text",
    className: "km-input km-mono",
    placeholder: "prod-server",
    autocorrect: "off",
    autocapitalize: "none",
    spellcheck: "false",
  });
  const sshManagedInVaultCheckbox = el("input", {
    id: "add-ssh-managed-in-vault",
    name: "ssh_managed_in_vault",
    type: "checkbox",
  });
  const sshSection = el(
    "div",
    { className: "vault-section-group", hidden: true },
    el(
      "div",
      { className: "km-field" },
      el("label", { className: "km-label", htmlFor: "add-key-path" }, "SSH private key path"),
      keyPathInput,
    ),
    el(
      "div",
      { className: "km-field" },
      el("label", { className: "km-label", htmlFor: "add-ssh-host" }, "SSH host alias"),
      sshHostInput,
    ),
    el(
      "label",
      { className: "km-checkbox-row", htmlFor: "add-ssh-managed-in-vault" },
      sshManagedInVaultCheckbox,
      "Manage SSH private key / passphrase in Vault",
    ),
  );

  sshManagedInVaultCheckbox.addEventListener("change", () => {
    syncAddTypeSections();
  });

  // OAuth fields
  const unlockCmdInput = el("input", {
    id: "add-unlock-command",
    name: "unlock_command",
    type: "text",
    className: "km-input km-mono",
    placeholder: "gcloud auth application-default login",
    autocorrect: "off",
    autocapitalize: "none",
    spellcheck: "false",
  });
  const oauthSection = el(
    "div",
    { className: "vault-section-group", hidden: true },
    el(
      "div",
      { className: "km-field" },
      el("label", { className: "km-label", htmlFor: "add-unlock-command" }, "Unlock command"),
      el(
        "span",
        { className: "km-hint" },
        "External CLI flow users run to authenticate.",
      ),
      unlockCmdInput,
    ),
  );

  // Collapsible Advanced Security Policy <details>
  const lockOnSleepCheckbox = el("input", {
    id: "add-lock-on-sleep",
    name: "lock_on_sleep",
    type: "checkbox",
    checked: false,
  });
  const confirmEachUseCheckbox = el("input", {
    id: "add-confirm-each-use",
    name: "confirm_each_use",
    type: "checkbox",
    checked: false,
  });
  const allowedCommandsInput = el("input", {
    id: "add-allowed-commands",
    name: "allowed_commands",
    type: "text",
    className: "km-input km-mono",
    placeholder: "e.g. curl, gh, python3",
    autocorrect: "off",
    autocapitalize: "none",
    spellcheck: "false",
  });
  const allowedCommandsField = el(
    "div",
    { className: "km-field" },
    el(
      "label",
      { className: "km-label", htmlFor: "add-allowed-commands" },
      "Allowed commands (optional)",
    ),
    el(
      "span",
      { className: "km-hint" },
      "Comma-separated executable allowlist for run_with_credential.",
    ),
    allowedCommandsInput,
  );
  const advancedPolicyDetails = el(
    "details",
    { className: "vault-disclosure" },
    el("summary", null, "Advanced Security Policy"),
    el(
      "div",
      { className: "vault-disclosure-body vault-form-stack" },
      el(
        "div",
        { className: "km-field" },
        el(
          "label",
          { className: "km-checkbox-row", htmlFor: "add-lock-on-sleep" },
          lockOnSleepCheckbox,
          "Lock on system sleep",
        ),
        el(
          "span",
          { className: "km-hint" },
          "Unchecked by default so long background tasks survive display or lid sleep.",
        ),
      ),
      el(
        "div",
        { className: "km-field" },
        el(
          "label",
          { className: "km-checkbox-row", htmlFor: "add-confirm-each-use" },
          confirmEachUseCheckbox,
          "Confirm each use",
        ),
        el(
          "span",
          { className: "km-hint" },
          "Require a live user presence tap on every proxy execution.",
        ),
      ),
      allowedCommandsField,
    ),
  );

  const addCancelBtn = el(
    "button",
    { type: "button", className: "btn" },
    "Cancel",
  );
  const addSubmitBtn = el(
    "button",
    { type: "submit", className: "btn btn-primary" },
    "Save Service",
  );

  function syncAddAuthUi(): void {
    const isV2 = addVaultSecurity?.vault_version === "v2";
    const tapAvailable = isVaultTapAvailable(addVaultSecurity);
    const tapSlots = tapAvailable
      ? getEnrolledAvailableTapSlots(addVaultSecurity)
      : [];
    const activeSlot = tapAvailable
      ? resolvePrimaryTapSlot(addVaultSecurity, addSelectedSlotId)
      : null;

    if (!tapAvailable) {
      addAuthMode = "password";
    }

    const useTap = Boolean(isV2 && tapAvailable && activeSlot && addAuthMode === "tap");
    addTapBox.hidden = !useTap;
    addVaultPwField.container.hidden = useTap;
    addSwitchToTapBtn.hidden = !(isV2 && tapAvailable && !useTap);

    const pwLabelEl = addVaultPwField.container.querySelector("label");
    if (pwLabelEl) {
      pwLabelEl.textContent = isV2
        ? "Master Password"
        : "Vault encryption password";
    }
    const pwHintEl = addVaultPwField.container.querySelector(".km-hint");
    if (pwHintEl) {
      pwHintEl.textContent = isV2
        ? "Uses your Vault v2 Master Password whenever saving a secret."
        : "Required whenever saving a secret value.";
    }

    if (useTap && activeSlot) {
      addTapHintText.textContent = `${formatTapUnlockCta(activeSlot, "encrypt")} — no password typing required.`;
      addTapSlotRow.hidden = tapSlots.length < 2;
      if (tapSlots.length >= 2) {
        addTapSlotSelect.replaceChildren(
          ...tapSlots.map((slot) =>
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
        addTapSlotSelect.value = activeSlot.slot_id;
        addSelectedSlotId = activeSlot.slot_id;
      }
    }
  }

  function syncAddTypeSections(): void {
    secretSection.hidden = selectedType !== "secret";
    sshSection.hidden = selectedType !== "ssh";
    oauthSection.hidden = selectedType !== "oauth";
    allowedCommandsField.hidden = selectedType !== "secret";

    const showEncrypt =
      selectedType === "secret" ||
      (selectedType === "ssh" && sshManagedInVaultCheckbox.checked);
    addEncryptFieldset.hidden = !showEncrypt;

    if (selectedType === "ssh") {
      addEncryptLegend.textContent =
        "Store SSH private key or passphrase in Vault (optional)";
      addSecretValField.input.placeholder = "SSH private key or passphrase";
    } else {
      addEncryptLegend.textContent = "Set & encrypt secret now (optional)";
      addSecretValField.input.placeholder = "API key or token";
    }

    if (!showEncrypt) {
      addSecretValField.clear();
      addVaultPwField.clear();
      addUnlockImmediatelyCheckbox.checked = false;
    }
    syncAddAuthUi();
  }

  for (const [typeKey, radio] of Object.entries(typeRadios) as Array<
    [ServiceType, HTMLInputElement]
  >) {
    radio.addEventListener("change", () => {
      if (radio.checked) {
        selectedType = typeKey;
        syncAddTypeSections();
      }
    });
  }

  function clearAddSensitiveInputs(): void {
    addSecretValField.clear();
    addVaultPwField.clear();
  }

  function clearAddValidation(): void {
    addErrorBanner.textContent = "";
    addErrorBanner.hidden = true;
    serviceErrorEl.textContent = "";
    serviceErrorEl.hidden = true;
    serviceInput.removeAttribute("aria-invalid");
    serviceInput.setAttribute("aria-describedby", "add-service-hint");
    baseUrlErrorEl.textContent = "";
    baseUrlErrorEl.hidden = true;
    baseUrlInput.removeAttribute("aria-invalid");
    baseUrlInput.removeAttribute("aria-describedby");
    addTtlPicker.setInvalid(null);
    addSecretValField.setInvalid(null);
    addVaultPwField.setInvalid(null);
  }

  function resetAddDialog(vaultSecurity?: VaultSecuritySummary | null): void {
    addVaultSecurity = vaultSecurity ?? null;
    const tapAvail = isVaultTapAvailable(addVaultSecurity);
    addAuthMode = tapAvail ? "tap" : "password";
    addSelectedSlotId = tapAvail
      ? (resolvePrimaryTapSlot(addVaultSecurity)?.slot_id ?? null)
      : null;

    selectedType = "secret";
    typeRadios.secret.checked = true;
    typeRadios.ssh.checked = false;
    typeRadios.oauth.checked = false;
    serviceInput.value = "";
    descriptionInput.value = "";
    addTtlPicker.setSelection("4h", "");
    envVarInput.value = "";
    baseUrlInput.value = "";
    authHeaderInput.value = "Authorization";
    authPrefixInput.value = "Bearer ";
    addUnlockImmediatelyCheckbox.checked = false;
    keyPathInput.value = "";
    sshHostInput.value = "";
    sshManagedInVaultCheckbox.checked = false;
    unlockCmdInput.value = "";
    lockOnSleepCheckbox.checked = false;
    confirmEachUseCheckbox.checked = false;
    allowedCommandsInput.value = "";
    advancedPolicyDetails.open = false;
    clearAddSensitiveInputs();
    clearAddValidation();
    syncAddTypeSections();
    addSubmitBtn.disabled = false;
    addSubmitBtn.textContent = "Save Service";
  }

  serviceInput.addEventListener("input", () => {
    serviceErrorEl.textContent = "";
    serviceErrorEl.hidden = true;
    serviceInput.removeAttribute("aria-invalid");
    serviceInput.setAttribute("aria-describedby", "add-service-hint");
  });

  baseUrlInput.addEventListener("input", () => {
    baseUrlErrorEl.textContent = "";
    baseUrlErrorEl.hidden = true;
    baseUrlInput.removeAttribute("aria-invalid");
    baseUrlInput.removeAttribute("aria-describedby");
  });

  const addForm = el(
    "form",
    { className: "vault-form-stack", noValidate: true },
    el(
      "div",
      { className: "km-dialog-body vault-form-stack" },
      addErrorBanner,
      el(
        "fieldset",
        { className: "vault-fieldset" },
        el("legend", null, "Credential type"),
        el(
          "div",
          { className: "vault-type-options" },
          el("label", { className: "vault-type-card" }, typeRadios.secret, "Secret"),
          el("label", { className: "vault-type-card" }, typeRadios.ssh, "SSH"),
          el("label", { className: "vault-type-card" }, typeRadios.oauth, "OAuth"),
        ),
      ),
      el(
        "div",
        { className: "km-field" },
        el(
          "label",
          { className: "km-label", htmlFor: "add-service-name" },
          "Service name",
          el("span", { ariaHidden: "true" }, " *"),
        ),
        el(
          "span",
          { id: "add-service-hint", className: "km-hint" },
          "Letters, numbers, '.', '_', '-' (1-64 chars, starts alphanumeric).",
        ),
        serviceInput,
        serviceErrorEl,
      ),
      el(
        "div",
        { className: "km-field" },
        el("label", { className: "km-label", htmlFor: "add-service-description" }, "Description"),
        descriptionInput,
      ),
      addTtlPicker.container,
      secretSection,
      sshSection,
      oauthSection,
      addEncryptFieldset,
      advancedPolicyDetails,
    ),
    el("div", { className: "km-dialog-footer" }, addCancelBtn, addSubmitBtn),
  );

  addForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    clearAddValidation();

    // Capture secret inputs into local variables and clear DOM inputs immediately.
    const secretValue = addSecretValField.input.value;
    const vaultPassword = addVaultPwField.input.value;
    clearAddSensitiveInputs();

    const isV2 = addVaultSecurity?.vault_version === "v2";
    const ttlSel = addTtlPicker.getSelection();
    const validation = validateAddServiceForm(
      {
        service: serviceInput.value,
        type: selectedType,
        description: descriptionInput.value,
        ttlPreset: ttlSel.ttlPreset,
        customTtl: ttlSel.customTtl,
        envVar: envVarInput.value,
        baseUrl: baseUrlInput.value,
        authHeader: authHeaderInput.value,
        authPrefix: authPrefixInput.value,
        keyPath: keyPathInput.value,
        sshHost: sshHostInput.value,
        unlockCommand: unlockCmdInput.value,
        secretValue,
        vaultPassword,
        unlockImmediately: addUnlockImmediatelyCheckbox.checked,
        lockOnSleep: lockOnSleepCheckbox.checked,
        confirmEachUse: confirmEachUseCheckbox.checked,
        allowedCommandsRaw: allowedCommandsInput.value,
        sshManagedInVault:
          selectedType === "ssh"
            ? sshManagedInVaultCheckbox.checked
            : undefined,
      },
      {
        isV2,
        authMode: addAuthMode,
        slotId: addSelectedSlotId,
      },
    );

    if (!validation.ok) {
      addErrorBanner.textContent = validation.summary;
      addErrorBanner.hidden = false;

      let firstInvalid: HTMLElement | null = null;
      if (validation.fieldErrors.service) {
        serviceErrorEl.textContent = validation.fieldErrors.service;
        serviceErrorEl.hidden = false;
        serviceInput.setAttribute("aria-invalid", "true");
        serviceInput.setAttribute(
          "aria-describedby",
          "add-service-hint add-service-error",
        );
        firstInvalid ??= serviceInput;
      }
      if (validation.fieldErrors.ttl) {
        addTtlPicker.setInvalid(validation.fieldErrors.ttl);
        firstInvalid ??=
          ttlSel.ttlPreset === "custom"
            ? addTtlPicker.customInput
            : addTtlPicker.select;
      }
      if (validation.fieldErrors.baseUrl) {
        baseUrlErrorEl.textContent = validation.fieldErrors.baseUrl;
        baseUrlErrorEl.hidden = false;
        baseUrlInput.setAttribute("aria-invalid", "true");
        baseUrlInput.setAttribute("aria-describedby", "add-base-url-error");
        firstInvalid ??= baseUrlInput;
      }
      if (validation.fieldErrors.secretValue) {
        addSecretValField.setInvalid(validation.fieldErrors.secretValue);
        firstInvalid ??= addSecretValField.input;
      }
      if (validation.fieldErrors.vaultPassword) {
        addVaultPwField.setInvalid(validation.fieldErrors.vaultPassword);
        firstInvalid ??= addVaultPwField.input;
      }
      firstInvalid?.focus();
      return;
    }

    const usedTap = validation.payload.auth_method === "tap";
    addSubmitBtn.disabled = true;
    addSubmitBtn.textContent = usedTap ? "Waiting for tap..." : "Saving...";
    try {
      const res = await callbacks.onAddService(validation.payload);
      if (!res.ok) {
        addErrorBanner.textContent = res.error;
        addErrorBanner.hidden = false;
        if (usedTap) {
          addAuthMode = "password";
          syncAddAuthUi();
        }
        addSubmitBtn.disabled = false;
        addSubmitBtn.textContent = "Save Service";
        return;
      }
      addDialog.close("submitted");
    } catch (err) {
      addErrorBanner.textContent =
        err instanceof Error ? err.message : String(err);
      addErrorBanner.hidden = false;
      if (usedTap) {
        addAuthMode = "password";
        syncAddAuthUi();
      }
      addSubmitBtn.disabled = false;
      addSubmitBtn.textContent = "Save Service";
    }
  });

  const closeAdd = (): void => {
    clearAddSensitiveInputs();
    addDialog.close("cancel");
  };
  addCancelBtn.addEventListener("click", closeAdd);
  addCloseBtn.addEventListener("click", closeAdd);
  addDialog.addEventListener("close", () => {
    clearAddSensitiveInputs();
    addDialog.returnValue = "";
  });

  addDialog.appendChild(
    el("div", { className: "km-dialog-header" }, addTitle, addCloseBtn),
  );
  addDialog.appendChild(addForm);

  // -------------------------------------------------------------------------
  // 2. Import Secret <dialog>
  // -------------------------------------------------------------------------
  const importDialog = el("dialog", {
    id: "dialog-import-secret",
    className: "km-dialog",
    ariaLabelledby: "import-dialog-title",
  });

  let importTargetService = "";
  let importVaultSecurity: VaultSecuritySummary | null = null;
  let importAuthMode: CardAuthMode = "password";
  let importSelectedSlotId: string | null = null;

  const importTitle = el(
    "h1",
    { id: "import-dialog-title", className: "km-dialog-title" },
    "Import Secret",
  );
  const importCloseBtn = el(
    "button",
    {
      type: "button",
      className: "btn btn-ghost btn-sm",
      ariaLabel: "Close Import Secret dialog",
    },
    "Close",
  );
  const importSubtitle = el("p", { className: "km-hint" }, "");
  const importErrorBanner = el("div", {
    className: "km-banner km-banner--danger",
    role: "alert",
    hidden: true,
  });

  const importSecretValField = createPasswordInput({
    id: "import-secret-value",
    name: "secret_value",
    label: "Secret value",
    autocomplete: "new-password",
    required: true,
    autofocus: true,
    placeholder: "Enter API key, token, or password",
  });

  const importVaultPwField = createPasswordInput({
    id: "import-vault-password",
    name: "vault_password",
    label: "Vault encryption password",
    autocomplete: "new-password",
    required: true,
    hint: "Used to encrypt the credential into ~/.key-manager/vault/.",
  });

  const importTapSlotSelect = el("select", {
    id: "import-tap-slot-select",
    name: "import_slot_id",
    className: "km-select",
  });
  const importTapSlotRow = el(
    "div",
    { className: "km-field", hidden: true },
    el(
      "label",
      { className: "km-label", htmlFor: "import-tap-slot-select" },
      "Tap encryption method",
    ),
    importTapSlotSelect,
  );
  const importTapHintText = el(
    "span",
    { className: "km-hint" },
    "Vault v2 tap encryption active — no password needed.",
  );
  const importSwitchToPwBtn = el(
    "button",
    { type: "button", className: "btn btn-sm btn-ghost" },
    "Use Master Password instead",
  );
  const importTapBox = el(
    "div",
    { className: "vault-tap-box", hidden: true },
    importTapHintText,
    importTapSlotRow,
    el("div", { className: "vault-drawer-actions" }, importSwitchToPwBtn),
  );
  const importSwitchToTapBtn = el(
    "button",
    { type: "button", className: "btn btn-sm btn-ghost", hidden: true },
    "Use Tap Encryption instead",
  );

  const importTtlPicker = createTtlPicker({
    idPrefix: "import-secret",
    label: "Unlock TTL",
    ttlPreset: "4h",
    customTtl: "",
  });

  const importUnlockImmediately = el("input", {
    id: "import-unlock-immediately",
    name: "unlock_immediately",
    type: "checkbox",
    checked: true,
  });

  const importCancelBtn = el(
    "button",
    { type: "button", className: "btn" },
    "Cancel",
  );
  const importSubmitBtn = el(
    "button",
    { type: "submit", className: "btn btn-primary" },
    "Encrypt & Save",
  );

  function syncImportAuthUi(): void {
    const isV2 = importVaultSecurity?.vault_version === "v2";
    const tapAvailable = isVaultTapAvailable(importVaultSecurity);
    const tapSlots = tapAvailable
      ? getEnrolledAvailableTapSlots(importVaultSecurity)
      : [];
    const activeSlot = tapAvailable
      ? resolvePrimaryTapSlot(importVaultSecurity, importSelectedSlotId)
      : null;

    if (!tapAvailable) {
      importAuthMode = "password";
    }

    const useTap = Boolean(
      isV2 && tapAvailable && activeSlot && importAuthMode === "tap",
    );
    importTapBox.hidden = !useTap;
    importVaultPwField.container.hidden = useTap;
    importSwitchToTapBtn.hidden = !(isV2 && tapAvailable && !useTap);

    const pwLabelEl = importVaultPwField.container.querySelector("label");
    if (pwLabelEl) {
      pwLabelEl.textContent = isV2
        ? "Master Password *"
        : "Vault encryption password *";
    }
    const pwHintEl = importVaultPwField.container.querySelector(".km-hint");
    if (pwHintEl) {
      pwHintEl.textContent = isV2
        ? "Uses your Vault v2 Master Password."
        : "Used to encrypt the credential into ~/.key-manager/vault/.";
    }

    if (useTap && activeSlot) {
      importTapHintText.textContent =
        "Vault v2 tap encryption active — no password typing required.";
      importTapSlotRow.hidden = tapSlots.length < 2;
      if (tapSlots.length >= 2) {
        importTapSlotSelect.replaceChildren(
          ...tapSlots.map((slot) =>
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
        importTapSlotSelect.value = activeSlot.slot_id;
        importSelectedSlotId = activeSlot.slot_id;
      }
      importSubmitBtn.textContent = formatTapUnlockCta(activeSlot, "encrypt");
    } else {
      importSubmitBtn.textContent = "Encrypt & Save";
    }
  }

  importTapSlotSelect.addEventListener("change", () => {
    importSelectedSlotId = importTapSlotSelect.value || null;
    syncImportAuthUi();
  });
  importSwitchToPwBtn.addEventListener("click", () => {
    importAuthMode = "password";
    syncImportAuthUi();
    importVaultPwField.input.focus();
  });
  importSwitchToTapBtn.addEventListener("click", () => {
    importVaultPwField.clear();
    importAuthMode = "tap";
    syncImportAuthUi();
  });

  function clearImportSensitiveInputs(): void {
    importSecretValField.clear();
    importVaultPwField.clear();
  }

  function clearImportValidation(): void {
    importErrorBanner.textContent = "";
    importErrorBanner.hidden = true;
    importSecretValField.setInvalid(null);
    importVaultPwField.setInvalid(null);
    importTtlPicker.setInvalid(null);
  }

  const importForm = el(
    "form",
    { className: "vault-form-stack", noValidate: true },
    el(
      "div",
      { className: "km-dialog-body vault-form-stack" },
      importSubtitle,
      importErrorBanner,
      importSecretValField.container,
      importTapBox,
      importVaultPwField.container,
      importSwitchToTapBtn,
      importTtlPicker.container,
      el(
        "label",
        { className: "km-checkbox-row", htmlFor: "import-unlock-immediately" },
        importUnlockImmediately,
        "Unlock immediately after encrypting",
      ),
    ),
    el("div", { className: "km-dialog-footer" }, importCancelBtn, importSubmitBtn),
  );

  importForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    clearImportValidation();

    // Capture secret inputs and wipe DOM fields immediately.
    const secretValue = importSecretValField.input.value;
    const vaultPassword = importVaultPwField.input.value;
    clearImportSensitiveInputs();

    const isV2 = importVaultSecurity?.vault_version === "v2";
    const ttlSel = importTtlPicker.getSelection();
    const validation = validateImportSecretForm(
      {
        service: importTargetService,
        secretValue,
        vaultPassword,
        ttlPreset: ttlSel.ttlPreset,
        customTtl: ttlSel.customTtl,
        unlockImmediately: importUnlockImmediately.checked,
      },
      {
        isV2,
        authMode: importAuthMode,
        slotId: importSelectedSlotId,
      },
    );

    if (!validation.ok) {
      importErrorBanner.textContent = validation.summary;
      importErrorBanner.hidden = false;
      let firstInvalid: HTMLElement | null = null;
      if (validation.fieldErrors.secretValue) {
        importSecretValField.setInvalid(validation.fieldErrors.secretValue);
        firstInvalid ??= importSecretValField.input;
      }
      if (validation.fieldErrors.vaultPassword) {
        importVaultPwField.setInvalid(validation.fieldErrors.vaultPassword);
        firstInvalid ??= importVaultPwField.input;
      }
      if (validation.fieldErrors.ttl) {
        importTtlPicker.setInvalid(validation.fieldErrors.ttl);
        firstInvalid ??=
          ttlSel.ttlPreset === "custom"
            ? importTtlPicker.customInput
            : importTtlPicker.select;
      }
      firstInvalid?.focus();
      return;
    }

    const usedTap = validation.payload.auth_method === "tap";
    importSubmitBtn.disabled = true;
    importSubmitBtn.textContent = usedTap
      ? "Waiting for tap..."
      : "Encrypting...";
    try {
      const res = await callbacks.onImportSecret(validation.payload);
      if (!res.ok) {
        importErrorBanner.textContent = res.error;
        importErrorBanner.hidden = false;
        if (usedTap) {
          importAuthMode = "password";
        }
        importSubmitBtn.disabled = false;
        syncImportAuthUi();
        return;
      }
      importDialog.close("submitted");
    } catch (err) {
      importErrorBanner.textContent =
        err instanceof Error ? err.message : String(err);
      importErrorBanner.hidden = false;
      if (usedTap) {
        importAuthMode = "password";
      }
      importSubmitBtn.disabled = false;
      syncImportAuthUi();
    }
  });

  const closeImport = (): void => {
    clearImportSensitiveInputs();
    importDialog.close("cancel");
  };
  importCancelBtn.addEventListener("click", closeImport);
  importCloseBtn.addEventListener("click", closeImport);
  importDialog.addEventListener("close", () => {
    clearImportSensitiveInputs();
    importDialog.returnValue = "";
  });

  importDialog.appendChild(
    el("div", { className: "km-dialog-header" }, importTitle, importCloseBtn),
  );
  importDialog.appendChild(importForm);

  // -------------------------------------------------------------------------
  // 3. Delete Confirmation <dialog>
  // -------------------------------------------------------------------------
  const deleteDialog = el("dialog", {
    id: "dialog-delete-service",
    className: "km-dialog",
    ariaLabelledby: "delete-dialog-title",
  });

  let deleteTargetService = "";
  const deleteTitle = el(
    "h1",
    { id: "delete-dialog-title", className: "km-dialog-title" },
    "Remove Service",
  );
  const deleteCloseBtn = el(
    "button",
    {
      type: "button",
      className: "btn btn-ghost btn-sm",
      ariaLabel: "Close Remove Service dialog",
    },
    "Close",
  );
  const deleteBodyText = el("p", { className: "vault-card-desc" }, "");
  const deleteErrorBanner = el("div", {
    className: "km-banner km-banner--danger",
    role: "alert",
    hidden: true,
  });
  const deleteVaultCheckbox = el("input", {
    id: "delete-vault-file-checkbox",
    name: "delete_vault_file",
    type: "checkbox",
    checked: false,
  });
  const deleteVaultLabelText = el(
    "span",
    null,
    "Also delete encrypted vault file from disk",
  );
  const deleteVaultHint = el("span", { className: "km-hint", hidden: true }, "");
  const deleteCancelBtn = el(
    "button",
    { type: "button", className: "btn", autofocus: true },
    "Cancel",
  );
  const deleteConfirmBtn = el(
    "button",
    { type: "submit", className: "btn btn-danger" },
    "Remove Service",
  );

  const deleteForm = el(
    "form",
    { className: "vault-form-stack" },
    el(
      "div",
      { className: "km-dialog-body vault-form-stack" },
      deleteBodyText,
      deleteErrorBanner,
      el(
        "div",
        { className: "km-field" },
        el(
          "label",
          {
            className: "km-checkbox-row",
            htmlFor: "delete-vault-file-checkbox",
          },
          deleteVaultCheckbox,
          deleteVaultLabelText,
        ),
        deleteVaultHint,
      ),
    ),
    el("div", { className: "km-dialog-footer" }, deleteCancelBtn, deleteConfirmBtn),
  );

  deleteForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    deleteErrorBanner.textContent = "";
    deleteErrorBanner.hidden = true;
    deleteConfirmBtn.disabled = true;
    deleteConfirmBtn.textContent = "Removing...";

    try {
      const res = await callbacks.onRemoveService(
        deleteTargetService,
        !deleteVaultCheckbox.disabled && deleteVaultCheckbox.checked,
      );
      if (!res.ok) {
        deleteErrorBanner.textContent = res.error;
        deleteErrorBanner.hidden = false;
        deleteConfirmBtn.disabled = false;
        deleteConfirmBtn.textContent = "Remove Service";
        return;
      }
      deleteDialog.close("deleted");
    } catch (err) {
      deleteErrorBanner.textContent =
        err instanceof Error ? err.message : String(err);
      deleteErrorBanner.hidden = false;
      deleteConfirmBtn.disabled = false;
      deleteConfirmBtn.textContent = "Remove Service";
    }
  });

  const closeDelete = (): void => {
    deleteDialog.close("cancel");
  };
  deleteCancelBtn.addEventListener("click", closeDelete);
  deleteCloseBtn.addEventListener("click", closeDelete);
  deleteDialog.addEventListener("close", () => {
    deleteDialog.returnValue = "";
  });

  deleteDialog.appendChild(
    el("div", { className: "km-dialog-header" }, deleteTitle, deleteCloseBtn),
  );
  deleteDialog.appendChild(deleteForm);

  // -------------------------------------------------------------------------
  // 4. Read-Only manifest.yaml Viewer <dialog>
  // -------------------------------------------------------------------------
  const manifestDialog = el("dialog", {
    id: "dialog-view-manifest",
    className: "km-dialog km-dialog--wide",
    ariaLabelledby: "manifest-dialog-title",
  });

  let manifestCurrentPath = "";
  let manifestCurrentYaml = "";
  let manifestOpenEditorHandler: (() => Promise<boolean | void>) | undefined;
  let manifestFeedbackTimer: number | undefined;

  const manifestTitle = el(
    "h1",
    { id: "manifest-dialog-title", className: "km-dialog-title" },
    "manifest.yaml (Read-Only)",
  );
  const manifestCloseBtn = el(
    "button",
    {
      type: "button",
      className: "btn btn-ghost btn-sm",
      ariaLabel: "Close manifest.yaml viewer",
    },
    "Close",
  );

  const manifestPathCode = el(
    "code",
    { className: "vault-code vault-manifest-path" },
    "",
  );
  const manifestCopyPathBtn = el(
    "button",
    { type: "button", className: "btn btn-sm" },
    "Copy Path",
  );
  const manifestCopyYamlBtn = el(
    "button",
    { type: "button", className: "btn btn-sm" },
    "Copy YAML",
  );
  const manifestOpenEditorBtn = el(
    "button",
    { type: "button", className: "btn btn-sm", hidden: true },
    "Open in Editor",
  );
  const manifestFeedbackEl = el("span", {
    className: "km-hint vault-manifest-feedback",
    role: "status",
    hidden: true,
  });
  const manifestEmptyHint = el(
    "p",
    { className: "km-hint", hidden: true },
    "manifest.yaml does not exist yet or is empty. Add a service to populate it.",
  );
  const manifestCodeEl = el("code", null, "");
  const manifestPreEl = el(
    "pre",
    {
      className: "vault-manifest-pre",
      role: "region",
      ariaLabel: "manifest.yaml contents",
      tabIndex: 0,
    },
    manifestCodeEl,
  );

  const showManifestFeedback = (text: string): void => {
    if (manifestFeedbackTimer !== undefined) {
      window.clearTimeout(manifestFeedbackTimer);
      manifestFeedbackTimer = undefined;
    }
    manifestFeedbackEl.textContent = text;
    manifestFeedbackEl.hidden = false;
    manifestFeedbackTimer = window.setTimeout(() => {
      manifestFeedbackEl.textContent = "";
      manifestFeedbackEl.hidden = true;
      manifestFeedbackTimer = undefined;
    }, 2500);
  };

  manifestCopyPathBtn.addEventListener("click", async () => {
    if (!manifestCurrentPath) return;
    const ok = await copyToClipboard(manifestCurrentPath);
    showManifestFeedback(ok ? "Copied path" : "Clipboard unavailable");
  });

  manifestCopyYamlBtn.addEventListener("click", async () => {
    const ok = await copyToClipboard(manifestCurrentYaml);
    showManifestFeedback(ok ? "Copied YAML" : "Clipboard unavailable");
  });

  manifestOpenEditorBtn.addEventListener("click", async () => {
    if (!manifestOpenEditorHandler) return;
    manifestOpenEditorBtn.disabled = true;
    try {
      const result = await manifestOpenEditorHandler();
      if (result === false) {
        manifestOpenEditorBtn.hidden = true;
      }
    } finally {
      manifestOpenEditorBtn.disabled = false;
    }
  });

  const manifestFooterCloseBtn = el(
    "button",
    { type: "button", className: "btn btn-primary", autofocus: true },
    "Close",
  );
  const closeManifest = (): void => {
    manifestDialog.close("close");
  };
  manifestCloseBtn.addEventListener("click", closeManifest);
  manifestFooterCloseBtn.addEventListener("click", closeManifest);
  manifestDialog.addEventListener("close", () => {
    if (manifestFeedbackTimer !== undefined) {
      window.clearTimeout(manifestFeedbackTimer);
      manifestFeedbackTimer = undefined;
    }
    manifestFeedbackEl.textContent = "";
    manifestFeedbackEl.hidden = true;
    manifestDialog.returnValue = "";
  });

  manifestDialog.appendChild(
    el("div", { className: "km-dialog-header" }, manifestTitle, manifestCloseBtn),
  );
  manifestDialog.appendChild(
    el(
      "div",
      { className: "km-dialog-body vault-form-stack" },
      el(
        "div",
        { className: "vault-manifest-path-row" },
        el("span", { className: "km-label" }, "Path"),
        manifestPathCode,
        manifestCopyPathBtn,
      ),
      el(
        "div",
        { className: "vault-manifest-toolbar" },
        manifestCopyYamlBtn,
        manifestOpenEditorBtn,
        manifestFeedbackEl,
      ),
      manifestEmptyHint,
      manifestPreEl,
    ),
  );
  manifestDialog.appendChild(
    el("div", { className: "km-dialog-footer" }, manifestFooterCloseBtn),
  );

  hostContainer.replaceChildren(
    addDialog,
    importDialog,
    deleteDialog,
    manifestDialog,
  );

  return {
    openAddDialog: (vaultSecurity?: VaultSecuritySummary | null) => {
      resetAddDialog(vaultSecurity);
      if (!addDialog.open) {
        addDialog.showModal();
      }
      serviceInput.focus();
    },
    openImportDialog: (
      service: ServiceSummary,
      vaultSecurity?: VaultSecuritySummary | null,
    ) => {
      importTargetService = service.service;
      importVaultSecurity = vaultSecurity ?? null;
      const tapAvail = isVaultTapAvailable(importVaultSecurity);
      importAuthMode = tapAvail ? "tap" : "password";
      importSelectedSlotId = tapAvail
        ? (resolvePrimaryTapSlot(importVaultSecurity)?.slot_id ?? null)
        : null;

      importTitle.textContent = `Import Secret: ${service.service}`;
      importSubtitle.textContent = service.has_vault_file
        ? `Rotate the encrypted vault file for '${service.service}'.`
        : `Encrypt and store a secret for '${service.service}'.`;
      const initialTtl = resolveInitialTtlSelection(service.default_ttl);
      importTtlPicker.setSelection(initialTtl.ttlPreset, initialTtl.customTtl);
      importUnlockImmediately.checked = true;
      importSubmitBtn.disabled = false;
      clearImportSensitiveInputs();
      clearImportValidation();
      syncImportAuthUi();
      if (!importDialog.open) {
        importDialog.showModal();
      }
      importSecretValField.input.focus();
    },
    openDeleteDialog: (service: ServiceSummary) => {
      deleteTargetService = service.service;
      deleteTitle.textContent = `Remove ${service.service}?`;
      deleteBodyText.textContent =
        `This removes '${service.service}' from manifest.yaml and unloads it from memory.`;
      deleteErrorBanner.textContent = "";
      deleteErrorBanner.hidden = true;
      deleteVaultCheckbox.checked = false;
      deleteVaultCheckbox.disabled = !service.has_vault_file;
      if (service.has_vault_file) {
        deleteVaultLabelText.textContent = `Also delete encrypted vault file (${service.service}.enc)`;
        deleteVaultHint.textContent = "";
        deleteVaultHint.hidden = true;
      } else {
        deleteVaultLabelText.textContent = "Also delete encrypted vault file";
        deleteVaultHint.textContent =
          "No encrypted vault file exists for this service.";
        deleteVaultHint.hidden = false;
      }
      deleteConfirmBtn.disabled = false;
      deleteConfirmBtn.textContent = "Remove Service";
      if (!deleteDialog.open) {
        deleteDialog.showModal();
      }
      deleteCancelBtn.focus();
    },
    openManifestDialog: (options: ManifestDialogOptions) => {
      manifestCurrentPath = options.manifestPath;
      manifestCurrentYaml = options.manifestYaml;
      manifestOpenEditorHandler = options.onOpenInEditor;

      manifestPathCode.textContent = options.manifestPath || "manifest.yaml";
      manifestCopyPathBtn.disabled = !options.manifestPath;
      manifestCopyYamlBtn.disabled = options.manifestYaml.length === 0;
      manifestOpenEditorBtn.hidden = !(
        options.canOpenInEditor && Boolean(options.onOpenInEditor)
      );
      manifestFeedbackEl.textContent = "";
      manifestFeedbackEl.hidden = true;

      const hasYaml = options.manifestYaml.trim().length > 0;
      manifestEmptyHint.hidden = hasYaml;
      manifestPreEl.hidden = !hasYaml;
      manifestCodeEl.textContent = options.manifestYaml;

      if (!manifestDialog.open) {
        manifestDialog.showModal();
      }
      manifestFooterCloseBtn.focus();
    },
  };
}
