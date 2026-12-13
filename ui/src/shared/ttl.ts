/*
 * Key Manager MCP (c) 2026 CB Labs
 * https://github.com/matthewmcneill/key-manager-mcp
 * SPDX-License-Identifier: Apache-2.0
 * Module: ui/src/shared/ttl.ts
 * Description: Duration parsing (bounded to 7 days), countdown formatting, and
 *              TTL urgency classification shared across UI views.
 * Exported API: TTL_PRESETS, MAX_TTL_SECONDS, parseDurationSeconds, isValidTtlInput, computeRemainingSeconds, formatCountdown, getTtlUrgency, computeProgressRatio
 */

export type TtlUrgency = "ok" | "warning" | "danger" | "expired";

export const TTL_PRESETS = ["30m", "1h", "4h", "8h"] as const;

export const MAX_TTL_SECONDS = 7 * 24 * 3600; // 7 days

const DURATION_RE = /^(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?$/;

/**
 * Parse a human-readable duration string matching backend `parse_duration`
 * (`"4h"`, `"30m"`, `"2h30m"`, `"90s"`, or positive integer seconds) bounded by
 * `MAX_TTL_SECONDS` (7 days).
 * Returns seconds (> 0) or `null` when invalid or above 7d.
 */
export function parseDurationSeconds(ttl: string): number | null {
  if (typeof ttl !== "string") {
    return null;
  }
  const s = ttl.trim();
  if (!s) {
    return null;
  }

  if (/^\d+$/.test(s)) {
    const seconds = Number(s);
    return Number.isSafeInteger(seconds) &&
      seconds > 0 &&
      seconds <= MAX_TTL_SECONDS
      ? seconds
      : null;
  }

  const match = DURATION_RE.exec(s);
  if (!match) {
    return null;
  }

  const hours = Number(match[1] ?? 0);
  const minutes = Number(match[2] ?? 0);
  const secs = Number(match[3] ?? 0);
  const total = hours * 3600 + minutes * 60 + secs;

  return Number.isSafeInteger(total) && total > 0 && total <= MAX_TTL_SECONDS
    ? total
    : null;
}

/** Return true if `ttl` matches backend `parse_duration` positive duration rules. */
export function isValidTtlInput(ttl: string): boolean {
  return parseDurationSeconds(ttl) !== null;
}

/**
 * Compute remaining whole seconds until `expiresAtIso`.
 * Returns `0` when missing, unparseable, or already expired.
 */
export function computeRemainingSeconds(
  expiresAtIso: string | null | undefined,
  nowMs: number = Date.now(),
): number {
  if (!expiresAtIso) {
    return 0;
  }
  const expiresMs = Date.parse(expiresAtIso);
  if (Number.isNaN(expiresMs)) {
    return 0;
  }
  return Math.max(0, Math.floor((expiresMs - nowMs) / 1000));
}

/**
 * Format remaining seconds for live 1s countdown display
 * (e.g. `"3h 59m 05s"`, `"14m 59s"`, `"45s"`, or `"expired"`).
 */
export function formatCountdown(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds <= 0) {
    return "expired";
  }
  const total = Math.floor(seconds);
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;

  if (h > 0) {
    return `${h}h ${String(m).padStart(2, "0")}m ${String(s).padStart(2, "0")}s`;
  }
  if (m > 0) {
    return `${m}m ${String(s).padStart(2, "0")}s`;
  }
  return `${s}s`;
}

/**
 * Classify remaining TTL urgency:
 * - `"expired"` when `<= 0`
 * - `"danger"` when `< 300s` (5m)
 * - `"warning"` when `< 900s` (15m)
 * - `"ok"` when `>= 900s`
 */
export function getTtlUrgency(
  seconds: number,
  _totalSeconds?: number,
): TtlUrgency {
  if (!Number.isFinite(seconds) || seconds <= 0) {
    return "expired";
  }
  if (seconds < 300) {
    return "danger";
  }
  if (seconds < 900) {
    return "warning";
  }
  return "ok";
}

/**
 * Compute remaining ratio in `[0, 1]` between `loadedAtIso` and `expiresAtIso`.
 */
export function computeProgressRatio(
  loadedAtIso: string | null | undefined,
  expiresAtIso: string | null | undefined,
  nowMs: number = Date.now(),
): number {
  if (!loadedAtIso || !expiresAtIso) {
    return 0;
  }
  const loadedMs = Date.parse(loadedAtIso);
  const expiresMs = Date.parse(expiresAtIso);
  if (Number.isNaN(loadedMs) || Number.isNaN(expiresMs)) {
    return 0;
  }
  const totalMs = expiresMs - loadedMs;
  if (totalMs <= 0) {
    return 0;
  }
  const remainingMs = expiresMs - nowMs;
  return Math.min(1, Math.max(0, remainingMs / totalMs));
}
