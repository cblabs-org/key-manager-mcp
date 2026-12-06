import { el } from "../shared/dom";
import type {
  AddServiceInput,
  ImportSecretInput,
  KmAppMutatePayload,
  KmAppRemovePayload,
  ServiceSummary,
  ServiceType,
} from "../shared/types";
import {
  resolveInitialTtlSelection,
  validateAddServiceForm,
  validateImportSecretForm,
} from "./state";
import { createPasswordInput, createTtlPicker } from "./ttl-picker";

export interface VaultDialogsCallbacks {
  onAddService: (payload: AddServiceInput) => Promise<KmAppMutatePayload>;
  onImportSecret: (payload: ImportSecretInput) => Promise<KmAppMutatePayload>;
  onRemoveService: (
    service: string,
    deleteVaultFile: boolean,
  ) => Promise<KmAppRemovePayload>;
}

export interface VaultDialogsController {
  openAddDialog: () => void;
  openImportDialog: (service: ServiceSummary) => void;
  openDeleteDialog: (service: ServiceSummary) => void;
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

  const addUnlockImmediatelyCheckbox = el("input", {
    id: "add-unlock-immediately",
    name: "unlock_immediately",
    type: "checkbox",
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
    el(
      "fieldset",
      { className: "vault-fieldset" },
      el("legend", null, "Set & encrypt secret now (optional)"),
      addSecretValField.container,
      addVaultPwField.container,
      el(
        "label",
        { className: "km-checkbox-row", htmlFor: "add-unlock-immediately" },
        addUnlockImmediatelyCheckbox,
        "Unlock immediately after saving",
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
  );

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

  function syncAddTypeSections(): void {
    secretSection.hidden = selectedType !== "secret";
    sshSection.hidden = selectedType !== "ssh";
    oauthSection.hidden = selectedType !== "oauth";
    if (selectedType !== "secret") {
      addSecretValField.clear();
      addVaultPwField.clear();
      addUnlockImmediatelyCheckbox.checked = false;
    }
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

  function resetAddDialog(): void {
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
    unlockCmdInput.value = "";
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

    const ttlSel = addTtlPicker.getSelection();
    const validation = validateAddServiceForm({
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
    });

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

    addSubmitBtn.disabled = true;
    addSubmitBtn.textContent = "Saving...";
    try {
      const res = await callbacks.onAddService(validation.payload);
      if (!res.ok) {
        addErrorBanner.textContent = res.error;
        addErrorBanner.hidden = false;
        addSubmitBtn.disabled = false;
        addSubmitBtn.textContent = "Save Service";
        return;
      }
      addDialog.close("submitted");
    } catch (err) {
      addErrorBanner.textContent =
        err instanceof Error ? err.message : String(err);
      addErrorBanner.hidden = false;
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
      importVaultPwField.container,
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

    const ttlSel = importTtlPicker.getSelection();
    const validation = validateImportSecretForm({
      service: importTargetService,
      secretValue,
      vaultPassword,
      ttlPreset: ttlSel.ttlPreset,
      customTtl: ttlSel.customTtl,
      unlockImmediately: importUnlockImmediately.checked,
    });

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

    importSubmitBtn.disabled = true;
    importSubmitBtn.textContent = "Encrypting...";
    try {
      const res = await callbacks.onImportSecret(validation.payload);
      if (!res.ok) {
        importErrorBanner.textContent = res.error;
        importErrorBanner.hidden = false;
        importSubmitBtn.disabled = false;
        importSubmitBtn.textContent = "Encrypt & Save";
        return;
      }
      importDialog.close("submitted");
    } catch (err) {
      importErrorBanner.textContent =
        err instanceof Error ? err.message : String(err);
      importErrorBanner.hidden = false;
      importSubmitBtn.disabled = false;
      importSubmitBtn.textContent = "Encrypt & Save";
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

  hostContainer.replaceChildren(addDialog, importDialog, deleteDialog);

  return {
    openAddDialog: () => {
      resetAddDialog();
      if (!addDialog.open) {
        addDialog.showModal();
      }
      serviceInput.focus();
    },
    openImportDialog: (service: ServiceSummary) => {
      importTargetService = service.service;
      importTitle.textContent = `Import Secret: ${service.service}`;
      importSubtitle.textContent = service.has_vault_file
        ? `Rotate the encrypted vault file for '${service.service}'.`
        : `Encrypt and store a secret for '${service.service}'.`;
      const initialTtl = resolveInitialTtlSelection(service.default_ttl);
      importTtlPicker.setSelection(initialTtl.ttlPreset, initialTtl.customTtl);
      importUnlockImmediately.checked = true;
      importSubmitBtn.disabled = false;
      importSubmitBtn.textContent = "Encrypt & Save";
      clearImportSensitiveInputs();
      clearImportValidation();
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
  };
}
