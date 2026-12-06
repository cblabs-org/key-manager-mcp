import {
  computeRemainingSeconds,
  formatCountdown,
  isValidTtlInput,
  TTL_PRESETS,
} from "../shared/ttl";
import {
  isValidServiceName,
  type AddServiceInput,
  type AuditEvent,
  type ImportSecretInput,
  type KmAppStatePayload,
  type OpenVaultPayload,
  type ServiceSummary,
  type ServiceType,
} from "../shared/types";

export type FilterPill = "all" | "unlocked" | "locked" | "secret" | "ssh" | "oauth";
export type VaultTab = "vault" | "audit";
export type DrawerKind = "unlock" | "extend" | null;
export type BannerTone = "info" | "success" | "warning" | "danger";

export const FILTER_PILLS: ReadonlyArray<{ id: FilterPill; label: string }> = [
  { id: "all", label: "All" },
  { id: "unlocked", label: "Unlocked" },
  { id: "locked", label: "Locked" },
  { id: "secret", label: "Secret" },
  { id: "ssh", label: "SSH" },
  { id: "oauth", label: "OAuth" },
];

const PILL_IDS = new Set<string>(FILTER_PILLS.map((pill) => pill.id));

export interface ServiceCardUiState {
  openDrawer: DrawerKind;
  ttlPreset: string;
  customTtl: string;
  inlineError: string | null;
  cooldownUntilMs: number | null;
  busy: boolean;
  feedbackText: string | null;
}

export interface GlobalBanner {
  tone: BannerTone;
  message: string;
}

export interface VaultState {
  services: ServiceSummary[];
  auditLog: AuditEvent[];
  manifestPath: string;
  unlockedCount: number;
  totalCount: number;
  activeTab: VaultTab;
  activePill: FilterPill;
  searchQuery: string;
  focusService: string | null;
  auditServiceFilter: string;
  auditSearchQuery: string;
  isLoading: boolean;
  isConnected: boolean;
  hasInitialHydration: boolean;
  auxPaneFileUnsupported: boolean;
  globalBanner: GlobalBanner | null;
  cardStates: Record<string, ServiceCardUiState>;
  zeroCrossRefreshed: Record<string, string>;
}

export function resolveInitialTtlSelection(
  defaultTtl: string | null | undefined,
): { ttlPreset: string; customTtl: string } {
  const trimmed = (defaultTtl ?? "").trim();
  if (!trimmed) {
    return { ttlPreset: "4h", customTtl: "" };
  }
  if ((TTL_PRESETS as readonly string[]).includes(trimmed)) {
    return { ttlPreset: trimmed, customTtl: "" };
  }
  if (isValidTtlInput(trimmed)) {
    return { ttlPreset: "custom", customTtl: trimmed };
  }
  return { ttlPreset: "4h", customTtl: "" };
}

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

export function createCardUiState(svc: ServiceSummary): ServiceCardUiState {
  const initialTtl = resolveInitialTtlSelection(svc.default_ttl);
  return {
    openDrawer: null,
    ttlPreset: initialTtl.ttlPreset,
    customTtl: initialTtl.customTtl,
    inlineError: null,
    cooldownUntilMs: null,
    busy: false,
    feedbackText: null,
  };
}

export function createInitialVaultState(): VaultState {
  return {
    services: [],
    auditLog: [],
    manifestPath: "",
    unlockedCount: 0,
    totalCount: 0,
    activeTab: "vault",
    activePill: "all",
    searchQuery: "",
    focusService: null,
    auditServiceFilter: "",
    auditSearchQuery: "",
    isLoading: true,
    isConnected: false,
    hasInitialHydration: false,
    auxPaneFileUnsupported: false,
    globalBanner: null,
    cardStates: {},
    zeroCrossRefreshed: {},
  };
}

/**
 * Initialize pill + search input from `open_vault.filter`.
 * Matches `All`, `Unlocked`, `Locked`, `Secret`, `SSH`, `OAuth` case-insensitively;
 * any other non-empty text populates the search query under `All`.
 */
export function resolveFilterInitialization(
  rawFilter: string | null | undefined,
): { pill: FilterPill; searchQuery: string } {
  if (typeof rawFilter !== "string") {
    return { pill: "all", searchQuery: "" };
  }
  const trimmed = rawFilter.trim();
  if (!trimmed) {
    return { pill: "all", searchQuery: "" };
  }
  const lower = trimmed.toLowerCase();
  if (PILL_IDS.has(lower)) {
    return { pill: lower as FilterPill, searchQuery: "" };
  }
  return { pill: "all", searchQuery: trimmed };
}

export function matchesServiceFilter(
  service: ServiceSummary,
  pill: FilterPill,
  searchQuery: string,
): boolean {
  switch (pill) {
    case "unlocked":
      if (service.status !== "unlocked") return false;
      break;
    case "locked":
      if (service.status !== "locked") return false;
      break;
    case "secret":
    case "ssh":
    case "oauth":
      if (service.type !== pill) return false;
      break;
    case "all":
      break;
  }

  const query = searchQuery.trim().toLowerCase();
  if (!query) {
    return true;
  }

  const haystack = [
    service.service,
    service.description,
    service.env_var,
    service.base_url,
    service.ssh_host,
  ];
  return haystack.some(
    (field) => typeof field === "string" && field.toLowerCase().includes(query),
  );
}

export function filterServices(
  services: readonly ServiceSummary[],
  pill: FilterPill,
  searchQuery: string,
): ServiceSummary[] {
  return services.filter((svc) => matchesServiceFilter(svc, pill, searchQuery));
}

export function filterAuditEvents(
  events: readonly AuditEvent[],
  serviceFilter: string,
  searchQuery: string,
): AuditEvent[] {
  const svcTrimmed = serviceFilter.trim();
  const query = searchQuery.trim().toLowerCase();

  return events.filter((event) => {
    if (svcTrimmed && event.service !== svcTrimmed) {
      return false;
    }
    if (!query) {
      return true;
    }
    const statusLabel = event.ok ? "ok" : "failed";
    const fields = [
      event.timestamp,
      event.service,
      event.tool,
      event.target,
      event.detail,
      statusLabel,
    ];
    return fields.some((field) => field.toLowerCase().includes(query));
  });
}

export function collectAuditServiceOptions(
  services: readonly ServiceSummary[],
  events: readonly AuditEvent[],
): string[] {
  const names = new Set<string>();
  for (const svc of services) {
    if (svc.service) {
      names.add(svc.service);
    }
  }
  for (const event of events) {
    if (event.service) {
      names.add(event.service);
    }
  }
  return Array.from(names).sort((a, b) => a.localeCompare(b));
}

/**
 * Merge a fresh `km_app_state` or `open_vault` payload into current UI state
 * while preserving active inline card drawers, TTL selections, inline errors,
 * and rate-limit cooldowns across background resyncs.
 */
export function mergeVaultPayload(
  state: VaultState,
  payload: KmAppStatePayload | OpenVaultPayload,
  options: { applyOpenParams?: boolean } = {},
): VaultState {
  const nextCardStates: Record<string, ServiceCardUiState> = {};
  const nextZeroCrossed: Record<string, string> = {};

  for (const svc of payload.services) {
    const prev = state.cardStates[svc.service];
    if (!prev) {
      nextCardStates[svc.service] = createCardUiState(svc);
    } else {
      let openDrawer = prev.openDrawer;
      let inlineError = prev.inlineError;
      let cooldownUntilMs = prev.cooldownUntilMs;

      if (svc.status === "unlocked" && openDrawer === "unlock") {
        openDrawer = null;
        inlineError = null;
        cooldownUntilMs = null;
      } else if (svc.status === "locked" && openDrawer === "extend") {
        openDrawer = null;
        inlineError = null;
      }

      nextCardStates[svc.service] = {
        ...prev,
        openDrawer,
        inlineError,
        cooldownUntilMs,
      };
    }

    const prevZero = state.zeroCrossRefreshed[svc.service];
    if (
      prevZero &&
      svc.status === "unlocked" &&
      svc.expires_at &&
      svc.expires_at === prevZero
    ) {
      nextZeroCrossed[svc.service] = prevZero;
    }
  }

  let activePill = state.activePill;
  let searchQuery = state.searchQuery;
  let focusService = state.focusService;
  let activeTab = state.activeTab;

  if (options.applyOpenParams) {
    const openPayload = payload as Partial<OpenVaultPayload>;
    const hasExplicitFilter =
      typeof openPayload.filter === "string" &&
      openPayload.filter.trim() !== "";

    if (hasExplicitFilter) {
      const resolved = resolveFilterInitialization(openPayload.filter);
      activePill = resolved.pill;
      searchQuery = resolved.searchQuery;
    }

    if (
      typeof openPayload.focus_service === "string" &&
      openPayload.focus_service.trim() !== ""
    ) {
      focusService = openPayload.focus_service.trim();
      activeTab = "vault";
      if (!hasExplicitFilter) {
        const target = payload.services.find((s) => s.service === focusService);
        if (target && !matchesServiceFilter(target, activePill, searchQuery)) {
          activePill = "all";
          searchQuery = "";
        }
      }
    } else if (openPayload.focus_service === null) {
      focusService = null;
    }
  }

  return {
    ...state,
    services: payload.services,
    auditLog: payload.audit_log,
    manifestPath: payload.manifest_path || state.manifestPath,
    unlockedCount: payload.unlocked_count,
    totalCount: payload.total_count,
    activePill,
    searchQuery,
    focusService,
    activeTab,
    isLoading: false,
    hasInitialHydration: true,
    cardStates: nextCardStates,
    zeroCrossRefreshed: nextZeroCrossed,
  };
}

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

export interface AddServiceFormValues {
  service: string;
  type: ServiceType;
  description: string;
  ttlPreset: string;
  customTtl: string;
  envVar: string;
  baseUrl: string;
  authHeader: string;
  authPrefix: string;
  keyPath: string;
  sshHost: string;
  unlockCommand: string;
  secretValue: string;
  vaultPassword: string;
  unlockImmediately: boolean;
}

export type FormValidationResult<T> =
  | { ok: true; payload: T }
  | { ok: false; fieldErrors: Record<string, string>; summary: string };

function isValidHttpBaseUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return false;
    }
    if (!parsed.host || parsed.username || parsed.password) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

export function validateAddServiceForm(
  values: AddServiceFormValues,
): FormValidationResult<AddServiceInput> {
  const fieldErrors: Record<string, string> = {};
  const service = values.service.trim();

  if (!service) {
    fieldErrors.service = "Service name is required.";
  } else if (!isValidServiceName(service)) {
    fieldErrors.service =
      "Use 1-64 letters, digits, '.', '_', or '-', starting with a letter or digit.";
  }

  const ttlResult = resolveEffectiveTtl(values.ttlPreset, values.customTtl);
  if (!ttlResult.valid) {
    fieldErrors.ttl = ttlResult.error;
  }

  const baseUrl = values.baseUrl.trim();
  if (values.type === "secret" && baseUrl && !isValidHttpBaseUrl(baseUrl)) {
    fieldErrors.baseUrl =
      "Base URL must be a valid http:// or https:// URL without embedded credentials.";
  }

  if (values.type === "secret") {
    const hasSecret = values.secretValue.length > 0;
    const hasPassword = values.vaultPassword.length > 0;

    if (values.unlockImmediately && (!hasSecret || !hasPassword)) {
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

  const errorKeys = Object.keys(fieldErrors);
  if (errorKeys.length > 0) {
    return {
      ok: false,
      fieldErrors,
      summary: fieldErrors[errorKeys[0]],
    };
  }

  const ttl = ttlResult.valid ? ttlResult.ttl : "4h";
  const payload: AddServiceInput = {
    service,
    type: values.type,
    description: values.description.trim(),
    ttl,
  };

  if (values.type === "secret") {
    payload.env_var = values.envVar.trim();
    payload.base_url = baseUrl;
    if (baseUrl) {
      payload.auth_header = values.authHeader.trim() || "Authorization";
      payload.auth_prefix = values.authPrefix;
    }
    if (values.secretValue.length > 0) {
      payload.secret_value = values.secretValue;
      payload.vault_password = values.vaultPassword;
      payload.unlock_immediately = values.unlockImmediately;
    }
  } else if (values.type === "ssh") {
    payload.key_path = values.keyPath.trim();
    payload.ssh_host = values.sshHost.trim();
  } else if (values.type === "oauth") {
    payload.unlock_command = values.unlockCommand.trim();
  }

  return { ok: true, payload };
}

export interface ImportSecretFormValues {
  service: string;
  secretValue: string;
  vaultPassword: string;
  ttlPreset: string;
  customTtl: string;
  unlockImmediately: boolean;
}

export function validateImportSecretForm(
  values: ImportSecretFormValues,
): FormValidationResult<ImportSecretInput> {
  const fieldErrors: Record<string, string> = {};

  if (values.secretValue.length === 0) {
    fieldErrors.secretValue = "Secret value is required.";
  }
  if (values.vaultPassword.length === 0) {
    fieldErrors.vaultPassword = "Vault password is required.";
  }

  const ttlResult = resolveEffectiveTtl(values.ttlPreset, values.customTtl);
  if (!ttlResult.valid) {
    fieldErrors.ttl = ttlResult.error;
  }

  const errorKeys = Object.keys(fieldErrors);
  if (errorKeys.length > 0) {
    return {
      ok: false,
      fieldErrors,
      summary: fieldErrors[errorKeys[0]],
    };
  }

  return {
    ok: true,
    payload: {
      service: values.service,
      secret_value: values.secretValue,
      vault_password: values.vaultPassword,
      unlock_immediately: values.unlockImmediately,
      ttl: ttlResult.valid ? ttlResult.ttl : "4h",
    },
  };
}

export function buildCliUnlockCommand(
  service: ServiceSummary,
  ttl?: string,
): string {
  const effectiveTtl = (ttl ?? "").trim();
  if (effectiveTtl && effectiveTtl !== service.default_ttl) {
    return `key-manager unlock ${service.service} ${effectiveTtl}`;
  }
  return (
    service.cli_unlock_command ??
    `key-manager unlock ${service.service} ${service.default_ttl || "4h"}`
  );
}

/**
 * Build a strictly non-secret summary for `app.updateModelContext()` ("Pin to prompt").
 */
export function buildPinContextText(
  service: ServiceSummary,
  nowMs: number = Date.now(),
): string {
  const parts: string[] = [
    `Key Manager credential '${service.service}' (${service.type})`,
  ];

  if (service.status === "unlocked") {
    const remaining = computeRemainingSeconds(service.expires_at, nowMs);
    const label =
      remaining > 0 ? formatCountdown(remaining) : service.ttl_remaining ?? "active";
    parts.push(`status=unlocked (${label} remaining)`);
  } else if (service.type === "secret" && !service.has_vault_file) {
    parts.push("status=not_imported");
  } else {
    parts.push("status=locked");
  }

  if (service.env_var) {
    parts.push(`env_var=${service.env_var}`);
  }
  if (service.base_url) {
    parts.push(`base_url=${service.base_url}`);
  }
  if (service.ssh_host) {
    parts.push(`ssh_host=${service.ssh_host}`);
  }
  if (service.description) {
    parts.push(`description=${service.description}`);
  }

  return parts.join(" | ");
}

/**
 * Build a strictly non-secret status message for `app.sendMessage()` ("Notify agent").
 */
export function buildNotifyAgentMessage(
  service: ServiceSummary,
  nowMs: number = Date.now(),
): string {
  const metaParts: string[] = [];
  if (service.env_var) metaParts.push(`env_var=${service.env_var}`);
  if (service.base_url) metaParts.push(`base_url=${service.base_url}`);
  if (service.ssh_host) metaParts.push(`ssh_host=${service.ssh_host}`);
  const metaSuffix = metaParts.length > 0 ? ` (${metaParts.join(", ")})` : "";

  if (service.status === "unlocked") {
    const remaining = computeRemainingSeconds(service.expires_at, nowMs);
    const label =
      remaining > 0 ? formatCountdown(remaining) : service.ttl_remaining ?? "active";
    return `Key Manager status: '${service.service}' (${service.type}) is unlocked (${label} remaining)${metaSuffix}.`;
  }

  if (service.type === "secret" && !service.has_vault_file) {
    return `Key Manager status: '${service.service}' is configured${metaSuffix} but has no imported vault secret yet.`;
  }

  if (service.type === "oauth" && service.unlock_command) {
    return `Key Manager status: '${service.service}' (oauth) uses external auth command: \`${service.unlock_command}\`.`;
  }

  return `Key Manager status: '${service.service}' (${service.type}) is currently locked${metaSuffix}.`;
}
