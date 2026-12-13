/*
 * Key Manager MCP (c) 2026 CB Labs
 * https://github.com/matthewmcneill/key-manager-mcp
 * SPDX-License-Identifier: Apache-2.0
 * Module: ui/src/unlock-card/state.ts
 * Description: Pure state machine, tap-eligibility resolver, and form validators
 *              for the inline Unlock Card MCP App.
 * Exported API: parseToolResultToState, resolveTapEligibility, validateUnlockCredentialsForm, validateImportAndUnlockForm, validateUnknownRegisterForm
 */

import {
  extractToolPayload,
  type ToolResultLike,
} from "../shared/app-client";
import { isValidTtlInput, TTL_PRESETS } from "../shared/ttl";
import {
  formatTapWaitingLabel,
  getEnrolledAvailableTapSlots,
  isValidServiceName,
  parseAllowedCommandsInput,
  RequestUnlockPayloadSchema,
  resolvePrimaryTapSlot,
  type AddServiceInput,
  type ImportSecretInput,
  type KeySlotSummary,
  type KmAppStatePayload,
  type RequestUnlockPayload,
  type ServiceSummary,
  type ServiceType,
  type VaultSecuritySummary,
} from "../shared/types";

export { formatTapWaitingLabel };

export type UnlockAuthMode = "tap" | "password";

export interface TapEligibility {
  availableSlots: KeySlotSummary[];
  isV2: boolean;
  sessionSealed: boolean;
  isLegacyV1Entry: boolean;
  isExternalUnvaultedSsh: boolean;
  canTap: boolean;
  fallbackReason: string | null;
}

export interface V2AuthContext {
  isV2?: boolean;
  authMode?: UnlockAuthMode;
  slotId?: string | null;
}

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
  allowedCommandsRaw?: string;
  allowShell?: boolean;
  lockOnSleep?: boolean;
  confirmEachUse?: boolean;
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
      vaultSecurity: VaultSecuritySummary | null;
      authMode: UnlockAuthMode;
      selectedSlotId: string | null;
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
      vaultSecurity: VaultSecuritySummary | null;
      authMode: UnlockAuthMode;
      selectedSlotId: string | null;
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
      vaultSecurity: VaultSecuritySummary | null;
      authMode: UnlockAuthMode;
      selectedSlotId: string | null;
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
      error: "Enter a positive TTL up to 7d (such as 30m, 2h30m, or 90s).",
    };
  }
  return { valid: true, ttl: candidate };
}

/**
 * Determine whether 1-click biometric / hardware-key tap unlock is eligible
 * for the given service entry and vault security summary.
 */
export function resolveTapEligibility(
  entry: ServiceSummary | null,
  vaultSecurity: VaultSecuritySummary | null,
): TapEligibility {
  const availableSlots = getEnrolledAvailableTapSlots(vaultSecurity);
  const isV2 = vaultSecurity?.vault_version === "v2";
  const sessionSealed = Boolean(
    isV2 &&
      vaultSecurity?.session_mode === "password_session_plus_tap" &&
      !vaultSecurity.session_unsealed,
  );
  const isLegacyV1Entry = entry?.vault_format === "v1";
  const isExternalUnvaultedSsh = Boolean(
    entry?.type === "ssh" && !entry.ssh_managed_in_vault && !entry.has_vault_file,
  );
  const canTap =
    isV2 &&
    availableSlots.length > 0 &&
    !sessionSealed &&
    !isLegacyV1Entry &&
    !isExternalUnvaultedSsh;

  let fallbackReason: string | null = null;
  if (isV2 && !canTap) {
    if (isExternalUnvaultedSsh) {
      fallbackReason = "External SSH key — enter its SSH passphrase.";
    } else if (isLegacyV1Entry) {
      fallbackReason =
        "Legacy v1 secret — unlock with its v1 password or migrate in Key Manager Vault.";
    } else if (sessionSealed) {
      fallbackReason =
        "Workday session is sealed — use Master Password below or unseal in Key Manager Vault.";
    } else if (availableSlots.length === 0) {
      fallbackReason =
        "No Touch ID, Windows Hello, or FIDO2 Security Key slot is currently available — enter your Master Password.";
    }
  }

  return {
    availableSlots,
    isV2,
    sessionSealed,
    isLegacyV1Entry,
    isExternalUnvaultedSsh,
    canTap,
    fallbackReason,
  };
}

function resolveInitialAuthState(
  entry: ServiceSummary | null,
  vaultSecurity: VaultSecuritySummary | null,
  preferredSlotId?: string | null,
): { authMode: UnlockAuthMode; selectedSlotId: string | null } {
  const eligibility = resolveTapEligibility(entry, vaultSecurity);
  if (!eligibility.canTap) {
    return { authMode: "password", selectedSlotId: null };
  }
  const primarySlot = resolvePrimaryTapSlot(vaultSecurity, preferredSlotId);
  return {
    authMode: "tap",
    selectedSlotId: primarySlot?.slot_id ?? null,
  };
}

function getStateVaultSecurity(
  state: UnlockCardState,
): VaultSecuritySummary | null {
  if (
    state.kind === "locked" ||
    state.kind === "unlocked" ||
    state.kind === "unknown"
  ) {
    return state.vaultSecurity;
  }
  return null;
}

function getStateSelectedSlotId(state: UnlockCardState): string | null {
  if (
    state.kind === "locked" ||
    state.kind === "unlocked" ||
    state.kind === "unknown"
  ) {
    return state.selectedSlotId;
  }
  return null;
}

/** Convert a validated `RequestUnlockPayload` into the initial card state. */
export function createStateFromPayload(
  payload: RequestUnlockPayload,
): UnlockCardState {
  switch (payload.state) {
    case "already_unlocked": {
      const vaultSecurity = payload.vault_security ?? null;
      const extendSel = resolveTtlSelection(payload.entry.default_ttl, "4h");
      const auth = resolveInitialAuthState(payload.entry, vaultSecurity);
      return {
        kind: "unlocked",
        entry: payload.entry,
        vaultSecurity,
        authMode: auth.authMode,
        selectedSlotId: auth.selectedSlotId,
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
      const vaultSecurity = payload.vault_security ?? null;
      const ttlSel = resolveTtlSelection(
        payload.requested_ttl,
        payload.entry.default_ttl,
      );
      const requestedTtl =
        (payload.requested_ttl ?? "").trim() ||
        payload.entry.default_ttl ||
        "4h";
      const auth = resolveInitialAuthState(payload.entry, vaultSecurity);
      return {
        kind: "locked",
        entry: payload.entry,
        vaultSecurity,
        authMode: auth.authMode,
        selectedSlotId: auth.selectedSlotId,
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
      const vaultSecurity = payload.vault_security ?? null;
      const ttlSel = resolveTtlSelection(payload.requested_ttl, "4h");
      const suggestedEnvVar = (payload.suggested_env_var ?? "").trim();
      const suggestedDescription = (payload.suggested_description ?? "").trim();
      const requestedTtl = (payload.requested_ttl ?? "").trim() || "4h";
      const auth = resolveInitialAuthState(null, vaultSecurity);
      return {
        kind: "unknown",
        service: payload.service,
        vaultSecurity,
        authMode: auth.authMode,
        selectedSlotId: auth.selectedSlotId,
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
          allowedCommandsRaw: "",
          allowShell: false,
          lockOnSleep: false,
          confirmEachUse: false,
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
  const vaultSecurity = getStateVaultSecurity(state);
  const preferredSlotId = getStateSelectedSlotId(state);
  const auth = resolveInitialAuthState(entry, vaultSecurity, preferredSlotId);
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
    vaultSecurity,
    authMode: auth.authMode,
    selectedSlotId: auth.selectedSlotId,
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
 * When `options.fromTap` is true, automatically transitions `authMode` to
 * `"password"` while preserving the user's chosen TTL selection untouched.
 */
export function applyUnlockFailure(
  state: UnlockCardState,
  error: string,
  retryAfterSeconds?: number,
  nowMs: number = Date.now(),
  options?: { fromTap?: boolean; sessionSealed?: boolean },
): UnlockCardState {
  const hasCooldown =
    typeof retryAfterSeconds === "number" &&
    Number.isFinite(retryAfterSeconds) &&
    retryAfterSeconds > 0;
  const cooldownUntilMs = hasCooldown
    ? nowMs + Math.ceil(retryAfterSeconds) * 1000
    : null;

  const nextVaultSecurity = (
    current: VaultSecuritySummary | null,
  ): VaultSecuritySummary | null => {
    if (options?.sessionSealed && current) {
      return { ...current, session_unsealed: false };
    }
    return current;
  };

  if (state.kind === "locked") {
    return {
      ...state,
      vaultSecurity: nextVaultSecurity(state.vaultSecurity),
      authMode: options?.fromTap ? "password" : state.authMode,
      busy: false,
      inlineError: error,
      statusNotice: null,
      cooldownUntilMs,
    };
  }
  if (state.kind === "unlocked") {
    return {
      ...state,
      vaultSecurity: nextVaultSecurity(state.vaultSecurity),
      authMode: options?.fromTap ? "password" : state.authMode,
      busy: false,
      inlineError: error,
      statusNotice: null,
      cooldownUntilMs,
    };
  }
  if (state.kind === "unknown") {
    return {
      ...state,
      vaultSecurity: nextVaultSecurity(state.vaultSecurity),
      authMode: options?.fromTap ? "password" : state.authMode,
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

  const vaultSecurity = getStateVaultSecurity(state);
  const preferredSlotId = getStateSelectedSlotId(state);
  const eligibility = resolveTapEligibility(entry, vaultSecurity);
  const auth = resolveInitialAuthState(entry, vaultSecurity, preferredSlotId);

  const preferredTtl =
    (options.requestedTtl ?? "").trim() ||
    (state.kind === "unknown" ? state.requestedTtl : "") ||
    entry.default_ttl ||
    "4h";
  const ttlSel = resolveTtlSelection(preferredTtl, entry.default_ttl);

  let statusNotice = `Registered '${entry.service}'.`;
  if (entry.type === "ssh") {
    statusNotice = eligibility.canTap
      ? `Registered '${entry.service}'. Tap to unlock below.`
      : `Registered '${entry.service}'. Enter your SSH passphrase to unlock.`;
  } else if (entry.type === "oauth") {
    statusNotice = `Registered '${entry.service}'. Run the unlock command below, then click Refresh Status.`;
  } else if (!entry.has_vault_file) {
    statusNotice = `Registered '${entry.service}'. Import and unlock the secret below.`;
  } else if (eligibility.canTap) {
    statusNotice = `Registered '${entry.service}'. Tap to unlock below.`;
  } else if (eligibility.isV2 && !eligibility.isLegacyV1Entry) {
    statusNotice = `Registered '${entry.service}'. Enter your Master Password to unlock.`;
  } else {
    statusNotice = `Registered '${entry.service}'. Enter your vault password to unlock.`;
  }

  return {
    kind: "locked",
    entry,
    vaultSecurity,
    authMode: auth.authMode,
    selectedSlotId: auth.selectedSlotId,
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

  const nextVaultSecurity = vaultState.vault_security ?? state.vaultSecurity;
  const targetName = state.entry.service;
  const fresh = vaultState.services.find((svc) => svc.service === targetName);
  if (!fresh) {
    return {
      ...state,
      vaultSecurity: nextVaultSecurity,
      busy: false,
      inlineError: `Service '${targetName}' was not found in the manifest.`,
      statusNotice: null,
    };
  }

  const nextEligibility = resolveTapEligibility(fresh, nextVaultSecurity);
  const nextSlotId = nextEligibility.canTap
    ? (resolvePrimaryTapSlot(nextVaultSecurity, state.selectedSlotId)?.slot_id ??
      null)
    : null;
  const nextAuthMode: UnlockAuthMode = nextEligibility.canTap
    ? state.authMode
    : "password";

  if (state.kind === "locked") {
    const stateWithSecurity: UnlockCardState = {
      ...state,
      vaultSecurity: nextVaultSecurity,
      selectedSlotId: nextSlotId,
    };
    if (fresh.status === "unlocked") {
      return applyUnlockSuccess(stateWithSecurity, fresh);
    }
    return {
      ...state,
      entry: fresh,
      vaultSecurity: nextVaultSecurity,
      authMode: nextAuthMode,
      selectedSlotId: nextSlotId,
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
    const lockedAuth = resolveInitialAuthState(
      fresh,
      nextVaultSecurity,
      state.selectedSlotId,
    );
    return {
      kind: "locked",
      entry: fresh,
      vaultSecurity: nextVaultSecurity,
      authMode: lockedAuth.authMode,
      selectedSlotId: lockedAuth.selectedSlotId,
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
    vaultSecurity: nextVaultSecurity,
    authMode: nextAuthMode,
    selectedSlotId: nextSlotId,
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
export function validateImportAndUnlockForm(
  input: {
    service: string;
    secretValue: string;
    vaultPassword: string;
    ttlPreset: string;
    customTtl: string;
  } & V2AuthContext,
  v2Auth?: V2AuthContext,
): FormValidationResult<ImportSecretInput> {
  const isV2 = Boolean(v2Auth?.isV2 ?? input.isV2);
  const authMode: UnlockAuthMode =
    v2Auth?.authMode ?? input.authMode ?? "password";
  const slotId = v2Auth?.slotId !== undefined ? v2Auth.slotId : input.slotId;

  const fieldErrors: Record<string, string> = {};
  if (!input.secretValue) {
    fieldErrors.secretValue = "Secret value is required.";
  }
  if (isV2 && authMode === "tap") {
    // Passwordless Vault v2 import via tap slot
  } else if (isV2 && authMode === "password") {
    if (!input.vaultPassword) {
      fieldErrors.vaultPassword = "Master password is required.";
    }
  } else if (!input.vaultPassword) {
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

  const payload: ImportSecretInput = {
    service: input.service,
    secret_value: input.secretValue,
    vault_password: isV2 && authMode === "tap" ? "" : input.vaultPassword,
    unlock_immediately: true,
    ttl: ttlRes.valid ? ttlRes.ttl : "4h",
  };

  if (isV2) {
    payload.auth_method = authMode;
    if (authMode === "tap" && slotId) {
      payload.slot_id = slotId;
    }
  }

  return {
    ok: true,
    payload,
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
  v2Auth?: V2AuthContext,
): FormValidationResult<AddServiceInput> {
  const isV2 = Boolean(v2Auth?.isV2);
  const authMode: UnlockAuthMode = v2Auth?.authMode ?? "password";
  const slotId = v2Auth?.slotId;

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

  const hasPassword = secrets.vaultPassword.length > 0;
  if (draft.type === "secret") {
    const hasSecret = secrets.secretValue.length > 0;

    if (isV2 && authMode === "tap") {
      if (draft.unlockImmediately && !hasSecret) {
        fieldErrors.secretValue =
          "Secret value is required when Unlock immediately is checked.";
      }
    } else if (isV2 && authMode === "password") {
      if (draft.unlockImmediately && !hasSecret) {
        fieldErrors.secretValue =
          "Secret value is required when Unlock immediately is checked.";
      }
      if (!hasPassword) {
        fieldErrors.vaultPassword = "Master password is required.";
      }
    } else {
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
  } else if (isV2 && authMode === "password" && !hasPassword) {
    fieldErrors.vaultPassword = "Master password is required.";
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
      payload.unlock_immediately = draft.unlockImmediately;
    } else if (!isV2) {
      // Legacy v1 metadata-only registration omits vault_password/unlock_immediately
    }
    const parsedCommands = draft.allowedCommandsRaw
      ? parseAllowedCommandsInput(draft.allowedCommandsRaw)
      : [];
    if (parsedCommands.length > 0) {
      payload.allowed_commands = parsedCommands;
    } else if (draft.allowShell) {
      payload.allow_shell = true;
    }
  } else if (draft.type === "ssh") {
    payload.key_path = draft.keyPath.trim();
    payload.ssh_host = draft.sshHost.trim();
  } else if (draft.type === "oauth") {
    payload.unlock_command = draft.unlockCommand.trim();
  }

  if (isV2) {
    if (authMode === "tap") {
      payload.auth_method = "tap";
      if (slotId) {
        payload.slot_id = slotId;
      }
    } else {
      payload.vault_password = secrets.vaultPassword;
      payload.auth_method = "password";
    }
  } else if (draft.type === "secret" && secrets.secretValue.length > 0) {
    payload.vault_password = secrets.vaultPassword;
  }

  if (draft.lockOnSleep !== undefined) {
    payload.lock_on_sleep = draft.lockOnSleep;
  }
  if (draft.confirmEachUse !== undefined) {
    payload.confirm_each_use = draft.confirmEachUse;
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
