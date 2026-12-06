import {
  extractToolPayload,
  type ToolResultLike,
} from "../shared/app-client";
import { isValidTtlInput, TTL_PRESETS } from "../shared/ttl";
import {
  isValidServiceName,
  RequestUnlockPayloadSchema,
  type AddServiceInput,
  type ImportSecretInput,
  type KmAppStatePayload,
  type RequestUnlockPayload,
  type ServiceSummary,
  type ServiceType,
} from "../shared/types";

export interface UnknownServiceDraft {
  service: string;
  type: ServiceType;
  envVar: string;
  description: string;
  ttlPreset: string;
  customTtl: string;
  baseUrl: string;
  authHeader: string;
  authPrefix: string;
  keyPath: string;
  sshHost: string;
  unlockCommand: string;
  unlockImmediately: boolean;
}

export type UnlockCardState =
  | {
      kind: "loading";
      serviceHint: string;
      ttlHint: string;
    }
  | {
      kind: "cancelled";
      reason: string;
    }
  | {
      kind: "error";
      error: string;
    }
  | {
      kind: "locked";
      entry: ServiceSummary;
      requestedTtl: string;
      ttlPreset: string;
      customTtl: string;
      inlineError: string | null;
      statusNotice: string | null;
      cooldownUntilMs: number | null;
      busy: boolean;
    }
  | {
      kind: "unlocked";
      entry: ServiceSummary;
      alreadyUnlocked: boolean;
      extendOpen: boolean;
      extendTtlPreset: string;
      extendCustomTtl: string;
      inlineError: string | null;
      statusNotice: string | null;
      cooldownUntilMs: number | null;
      busy: boolean;
      sendBusy: boolean;
      zeroCrossChecked: boolean;
    }
  | {
      kind: "unknown";
      service: string;
      requestedTtl: string;
      suggestedEnvVar: string;
      suggestedDescription: string;
      available: string[];
      cliHint: string;
      draft: UnknownServiceDraft;
      inlineError: string | null;
      busy: boolean;
    };

export type FormValidationResult<T> =
  | { ok: true; payload: T }
  | { ok: false; fieldErrors: Record<string, string>; summary: string };

/** Create initial or `ontoolinput` loading skeleton state. */
export function createLoadingState(
  serviceHint = "",
  ttlHint = "",
): UnlockCardState {
  return {
    kind: "loading",
    serviceHint: serviceHint.trim(),
    ttlHint: ttlHint.trim(),
  };
}

/**
 * Resolve initial TTL selector state (`30m` | `1h` | `4h` | `8h` | `custom`),
 * preferring `preferredTtl`, then `fallbackTtl`, then `"4h"`.
 */
export function resolveTtlSelection(
  preferredTtl?: string | null,
  fallbackTtl?: string | null,
): { ttlPreset: string; customTtl: string } {
  const candidates = [preferredTtl, fallbackTtl, "4h"];
  for (const raw of candidates) {
    const trimmed = (raw ?? "").trim();
    if (!trimmed || !isValidTtlInput(trimmed)) {
      continue;
    }
    if ((TTL_PRESETS as readonly string[]).includes(trimmed)) {
      return { ttlPreset: trimmed, customTtl: "" };
    }
    return { ttlPreset: "custom", customTtl: trimmed };
  }
  return { ttlPreset: "4h", customTtl: "" };
}

/** Resolve and validate the effective TTL string from preset + custom inputs. */
export function resolveEffectiveTtl(
  ttlPreset: string,
  customTtl: string,
): { valid: true; ttl: string } | { valid: false; error: string } {
  const candidate =
    ttlPreset === "custom" ? customTtl.trim() : ttlPreset.trim();
  if (!candidate || !isValidTtlInput(candidate)) {
    return {
      valid: false,
      error: "Enter a positive TTL duration such as 30m, 2h30m, or 90s.",
    };
  }
  return { valid: true, ttl: candidate };
}

/** Convert a validated `RequestUnlockPayload` into the initial card state. */
export function createStateFromPayload(
  payload: RequestUnlockPayload,
): UnlockCardState {
  switch (payload.state) {
    case "already_unlocked": {
      const extendSel = resolveTtlSelection(payload.entry.default_ttl, "4h");
      return {
        kind: "unlocked",
        entry: payload.entry,
        alreadyUnlocked: true,
        extendOpen: false,
        extendTtlPreset: extendSel.ttlPreset,
        extendCustomTtl: extendSel.customTtl,
        inlineError: null,
        statusNotice: null,
        cooldownUntilMs: null,
        busy: false,
        sendBusy: false,
        zeroCrossChecked: false,
      };
    }

    case "locked": {
      const ttlSel = resolveTtlSelection(
        payload.requested_ttl,
        payload.entry.default_ttl,
      );
      const requestedTtl =
        (payload.requested_ttl ?? "").trim() ||
        payload.entry.default_ttl ||
        "4h";
      return {
        kind: "locked",
        entry: payload.entry,
        requestedTtl,
        ttlPreset: ttlSel.ttlPreset,
        customTtl: ttlSel.customTtl,
        inlineError: null,
        statusNotice: null,
        cooldownUntilMs: null,
        busy: false,
      };
    }

    case "unknown": {
      const ttlSel = resolveTtlSelection(payload.requested_ttl, "4h");
      const suggestedEnvVar = (payload.suggested_env_var ?? "").trim();
      const suggestedDescription = (payload.suggested_description ?? "").trim();
      const requestedTtl = (payload.requested_ttl ?? "").trim() || "4h";
      return {
        kind: "unknown",
        service: payload.service,
        requestedTtl,
        suggestedEnvVar,
        suggestedDescription,
        available: payload.available,
        cliHint: payload.cli_hint,
        draft: {
          service: payload.service,
          type: "secret",
          envVar: suggestedEnvVar,
          description: suggestedDescription,
          ttlPreset: ttlSel.ttlPreset,
          customTtl: ttlSel.customTtl,
          baseUrl: "",
          authHeader: "Authorization",
          authPrefix: "Bearer ",
          keyPath: "",
          sshHost: "",
          unlockCommand: "",
          unlockImmediately: true,
        },
        inlineError: null,
        busy: false,
      };
    }

    case "error":
      return {
        kind: "error",
        error: payload.error,
      };
  }
}

/** Safely parse a host `ontoolresult` payload into an `UnlockCardState`. */
export function parseToolResultToState(
  result: ToolResultLike,
): UnlockCardState {
  try {
    const raw = extractToolPayload(result);
    const parsed = RequestUnlockPayloadSchema.safeParse(raw);
    if (parsed.success) {
      return createStateFromPayload(parsed.data);
    }
    if (typeof raw === "object" && raw !== null && "error" in raw) {
      const errMsg = (raw as { error?: unknown }).error;
      if (typeof errMsg === "string" && errMsg.trim().length > 0) {
        return { kind: "error", error: errMsg.trim() };
      }
    }
    return {
      kind: "error",
      error: "Received an unrecognized unlock payload from Key Manager.",
    };
  } catch (err) {
    return {
      kind: "error",
      error:
        err instanceof Error
          ? err.message
          : "Failed to parse unlock tool result.",
    };
  }
}

/** Transition to the green `unlocked` confirmation state after unlock/import/extend. */
export function applyUnlockSuccess(
  state: UnlockCardState,
  entry: ServiceSummary,
): UnlockCardState {
  const fallbackTtl =
    state.kind === "locked"
      ? state.requestedTtl
      : state.kind === "unlocked"
        ? state.extendTtlPreset === "custom"
          ? state.extendCustomTtl
          : state.extendTtlPreset
        : entry.default_ttl;
  const extendSel = resolveTtlSelection(entry.default_ttl, fallbackTtl);

  return {
    kind: "unlocked",
    entry,
    alreadyUnlocked: false,
    extendOpen: false,
    extendTtlPreset: extendSel.ttlPreset,
    extendCustomTtl: extendSel.customTtl,
    inlineError: null,
    statusNotice: null,
    cooldownUntilMs: null,
    busy: false,
    sendBusy: false,
    zeroCrossChecked: false,
  };
}

/**
 * Record a failed unlock/extend/import attempt.
 * Starts a cooldown timer ONLY when `retryAfterSeconds > 0`.
 */
export function applyUnlockFailure(
  state: UnlockCardState,
  error: string,
  retryAfterSeconds?: number,
  nowMs: number = Date.now(),
): UnlockCardState {
  const hasCooldown =
    typeof retryAfterSeconds === "number" &&
    Number.isFinite(retryAfterSeconds) &&
    retryAfterSeconds > 0;
  const cooldownUntilMs = hasCooldown
    ? nowMs + Math.ceil(retryAfterSeconds) * 1000
    : null;

  if (state.kind === "locked") {
    return {
      ...state,
      busy: false,
      inlineError: error,
      statusNotice: null,
      cooldownUntilMs,
    };
  }
  if (state.kind === "unlocked") {
    return {
      ...state,
      busy: false,
      inlineError: error,
      statusNotice: null,
      cooldownUntilMs,
    };
  }
  if (state.kind === "unknown") {
    return {
      ...state,
      busy: false,
      inlineError: error,
    };
  }
  return state;
}

/**
 * Transition after `km_app_add_service` succeeds from the `unknown` state:
 * - Directly to `unlocked` when `secret` + `unlock_immediately` succeeded (`entry.status === "unlocked"`)
 * - Otherwise to `locked` with the newly created `entry` (e.g. `ssh`, `oauth`, or `unlock_immediately: false`).
 */
export function applyServiceCreated(
  state: UnlockCardState,
  entry: ServiceSummary,
  options: { requestedTtl?: string } = {},
): UnlockCardState {
  if (entry.status === "unlocked") {
    return applyUnlockSuccess(state, entry);
  }

  const preferredTtl =
    (options.requestedTtl ?? "").trim() ||
    (state.kind === "unknown" ? state.requestedTtl : "") ||
    entry.default_ttl ||
    "4h";
  const ttlSel = resolveTtlSelection(preferredTtl, entry.default_ttl);

  let statusNotice = `Registered '${entry.service}'.`;
  if (entry.type === "ssh") {
    statusNotice = `Registered '${entry.service}'. Enter your SSH passphrase to unlock.`;
  } else if (entry.type === "oauth") {
    statusNotice = `Registered '${entry.service}'. Run the unlock command below, then click Refresh Status.`;
  } else if (!entry.has_vault_file) {
    statusNotice = `Registered '${entry.service}'. Import and unlock the secret below.`;
  } else {
    statusNotice = `Registered '${entry.service}'. Enter your vault password to unlock.`;
  }

  return {
    kind: "locked",
    entry,
    requestedTtl: preferredTtl,
    ttlPreset: ttlSel.ttlPreset,
    customTtl: ttlSel.customTtl,
    inlineError: null,
    statusNotice,
    cooldownUntilMs: null,
    busy: false,
  };
}

/**
 * Reconcile current card state against a fresh `km_app_state` response
 * (used for OAuth Refresh Status and unlocked zero-crossing checks).
 */
export function applyVaultStateRefresh(
  state: UnlockCardState,
  vaultState: KmAppStatePayload,
): UnlockCardState {
  if (state.kind !== "locked" && state.kind !== "unlocked") {
    return state;
  }

  const targetName = state.entry.service;
  const fresh = vaultState.services.find((svc) => svc.service === targetName);
  if (!fresh) {
    return {
      ...state,
      busy: false,
      inlineError: `Service '${targetName}' was not found in the manifest.`,
      statusNotice: null,
    };
  }

  if (state.kind === "locked") {
    if (fresh.status === "unlocked") {
      return applyUnlockSuccess(state, fresh);
    }
    return {
      ...state,
      entry: fresh,
      busy: false,
      inlineError: null,
      statusNotice:
        fresh.type === "oauth"
          ? "Still locked. Run the unlock command in your terminal, then refresh."
          : "Still locked.",
    };
  }

  // state.kind === "unlocked"
  if (fresh.status === "locked") {
    const ttlSel = resolveTtlSelection(fresh.default_ttl, "4h");
    return {
      kind: "locked",
      entry: fresh,
      requestedTtl: fresh.default_ttl || "4h",
      ttlPreset: ttlSel.ttlPreset,
      customTtl: ttlSel.customTtl,
      inlineError: null,
      statusNotice: `Credential '${fresh.service}' expired and is now locked.`,
      cooldownUntilMs: null,
      busy: false,
    };
  }

  return {
    ...state,
    entry: fresh,
    busy: false,
    zeroCrossChecked: false,
  };
}

/** Compute whole seconds remaining in a rate-limit cooldown. */
export function getCooldownRemainingSeconds(
  cooldownUntilMs: number | null,
  nowMs: number = Date.now(),
): number {
  if (cooldownUntilMs === null || !Number.isFinite(cooldownUntilMs)) {
    return 0;
  }
  const diffMs = cooldownUntilMs - nowMs;
  if (diffMs <= 0) {
    return 0;
  }
  return Math.ceil(diffMs / 1000);
}

/** Validate inline unlock or extend-TTL form submission. */
export function validateUnlockCredentialsForm(input: {
  password: string;
  ttlPreset: string;
  customTtl: string;
  passwordLabel: string;
}): FormValidationResult<{ password: string; ttl: string }> {
  const fieldErrors: Record<string, string> = {};
  if (!input.password) {
    fieldErrors.password = `${input.passwordLabel} is required.`;
  }

  const ttlRes = resolveEffectiveTtl(input.ttlPreset, input.customTtl);
  if (!ttlRes.valid) {
    fieldErrors.ttl = ttlRes.error;
  }

  const keys = Object.keys(fieldErrors);
  if (keys.length > 0) {
    return {
      ok: false,
      fieldErrors,
      summary: fieldErrors[keys[0]],
    };
  }

  return {
    ok: true,
    payload: {
      password: input.password,
      ttl: ttlRes.valid ? ttlRes.ttl : "4h",
    },
  };
}

/** Validate inline Import & Unlock form for unimported `secret` services. */
export function validateImportAndUnlockForm(input: {
  service: string;
  secretValue: string;
  vaultPassword: string;
  ttlPreset: string;
  customTtl: string;
}): FormValidationResult<ImportSecretInput> {
  const fieldErrors: Record<string, string> = {};
  if (!input.secretValue) {
    fieldErrors.secretValue = "Secret value is required.";
  }
  if (!input.vaultPassword) {
    fieldErrors.vaultPassword = "Vault password is required.";
  }

  const ttlRes = resolveEffectiveTtl(input.ttlPreset, input.customTtl);
  if (!ttlRes.valid) {
    fieldErrors.ttl = ttlRes.error;
  }

  const keys = Object.keys(fieldErrors);
  if (keys.length > 0) {
    return {
      ok: false,
      fieldErrors,
      summary: fieldErrors[keys[0]],
    };
  }

  return {
    ok: true,
    payload: {
      service: input.service,
      secret_value: input.secretValue,
      vault_password: input.vaultPassword,
      unlock_immediately: true,
      ttl: ttlRes.valid ? ttlRes.ttl : "4h",
    },
  };
}

function isValidHttpBaseUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return false;
    }
    return Boolean(parsed.host) && !parsed.username && !parsed.password;
  } catch {
    return false;
  }
}

/** Validate the inline Register & Unlock form for `unknown` services. */
export function validateUnknownRegisterForm(
  draft: UnknownServiceDraft,
  secrets: { secretValue: string; vaultPassword: string },
): FormValidationResult<AddServiceInput> {
  const fieldErrors: Record<string, string> = {};
  const service = draft.service.trim();

  if (!service) {
    fieldErrors.service = "Service name is required.";
  } else if (!isValidServiceName(service)) {
    fieldErrors.service =
      "Use 1-64 letters, digits, '.', '_', or '-', starting with a letter or digit.";
  }

  const ttlRes = resolveEffectiveTtl(draft.ttlPreset, draft.customTtl);
  if (!ttlRes.valid) {
    fieldErrors.ttl = ttlRes.error;
  }

  const baseUrl = draft.baseUrl.trim();
  if (draft.type === "secret" && baseUrl && !isValidHttpBaseUrl(baseUrl)) {
    fieldErrors.baseUrl =
      "Base URL must be an http:// or https:// URL without embedded credentials.";
  }

  if (draft.type === "secret") {
    const hasSecret = secrets.secretValue.length > 0;
    const hasPassword = secrets.vaultPassword.length > 0;

    if (draft.unlockImmediately && (!hasSecret || !hasPassword)) {
      if (!hasSecret) {
        fieldErrors.secretValue =
          "Secret value is required when Unlock immediately is checked.";
      }
      if (!hasPassword) {
        fieldErrors.vaultPassword =
          "Vault password is required when Unlock immediately is checked.";
      }
    } else if (hasSecret && !hasPassword) {
      fieldErrors.vaultPassword =
        "Vault password is required to encrypt the secret value.";
    } else if (hasPassword && !hasSecret) {
      fieldErrors.secretValue =
        "Secret value is required when providing a vault password.";
    }
  }

  const keys = Object.keys(fieldErrors);
  if (keys.length > 0) {
    return {
      ok: false,
      fieldErrors,
      summary: fieldErrors[keys[0]],
    };
  }

  const ttl = ttlRes.valid ? ttlRes.ttl : "4h";
  const payload: AddServiceInput = {
    service,
    type: draft.type,
    description: draft.description.trim(),
    ttl,
  };

  if (draft.type === "secret") {
    payload.env_var = draft.envVar.trim();
    payload.base_url = baseUrl;
    if (baseUrl) {
      payload.auth_header = draft.authHeader.trim() || "Authorization";
      payload.auth_prefix = draft.authPrefix;
    }
    if (secrets.secretValue.length > 0) {
      payload.secret_value = secrets.secretValue;
      payload.vault_password = secrets.vaultPassword;
      payload.unlock_immediately = draft.unlockImmediately;
    }
  } else if (draft.type === "ssh") {
    payload.key_path = draft.keyPath.trim();
    payload.ssh_host = draft.sshHost.trim();
  } else if (draft.type === "oauth") {
    payload.unlock_command = draft.unlockCommand.trim();
  }

  return { ok: true, payload };
}

/** Build the exact non-secret message sent when clicking "Continue in chat". */
export function buildContinueInChatMessage(service: string): string {
  return `Credential '${service}' is unlocked. Please continue.`;
}

/** Build the CLI fallback command for a locked service card. */
export function buildLockedCliCommand(
  entry: ServiceSummary,
  effectiveTtl?: string,
): string {
  const ttl = (effectiveTtl ?? "").trim() || entry.default_ttl || "4h";

  if (entry.type === "oauth") {
    return (
      entry.unlock_command ||
      entry.cli_unlock_command ||
      `key-manager unlock ${entry.service} ${ttl}`
    );
  }

  if (entry.type === "secret" && !entry.has_vault_file) {
    return `key-manager import ${entry.service} && key-manager unlock ${entry.service} ${ttl}`;
  }

  if (ttl !== entry.default_ttl) {
    return `key-manager unlock ${entry.service} ${ttl}`;
  }

  return (
    entry.cli_unlock_command || `key-manager unlock ${entry.service} ${ttl}`
  );
}

/** Return the server `cli_hint` for unknown services or synthesize a clean fallback. */
export function buildUnknownCliHint(
  service: string,
  cliHint: string,
  draft?: Partial<UnknownServiceDraft>,
): string {
  const trimmed = cliHint.trim();
  if (trimmed) {
    return trimmed;
  }
  const target = (draft?.service ?? service).trim() || service;
  const ttl =
    draft?.ttlPreset === "custom"
      ? (draft.customTtl ?? "").trim() || "4h"
      : (draft?.ttlPreset ?? "").trim() || "4h";
  const envArg = (draft?.envVar ?? "").trim() || "<ENV_VAR>";
  const descArg = (draft?.description ?? "").trim() || "<description>";
  return (
    `key-manager add ${target} --type secret --env-var ${envArg} ` +
    `--description "${descArg}" --ttl ${ttl}\n` +
    `key-manager import ${target}\n` +
    `key-manager unlock ${target} ${ttl}`
  );
}
