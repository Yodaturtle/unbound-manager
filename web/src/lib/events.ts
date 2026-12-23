import { t } from "./i18n.svelte";

export interface AuditEvent { id: number; at: string; area: string; action: string; object: string; detail: Record<string, any>; success: boolean; username: string; clientIp: string }

/** Flattens the details of an event to simple pairs. */
export function flatten(value: unknown, prefix = ""): [string, string][] {
  if (value === null || value === undefined || value === "") return [];
  if (Array.isArray(value)) return value.length > 0 ? [[prefix, value.map(String).join(", ")]] : [];
  if (typeof value === "object") return Object.entries(value).flatMap(([k, v]) => flatten(v, prefix ? `${prefix}.${k}` : k));
  return [[prefix, String(value)]];
}

/** The affected object as text; operating modes are stored as identifiers. */
export function objectName(e: AuditEvent): string {
  return e.object === "opnsense" || e.object === "resolver" ? t(`backend.${e.object}`) : e.object;
}
