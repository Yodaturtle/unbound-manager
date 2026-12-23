import type { ErrorBody } from "./types";

export interface Provider {
  profile: string; displayName: string; serverUrl: string; realm: string; tenant: string; issuerUrl: string; private: boolean; clientId: string; secretExpires: string;
  redirect: boolean; logoutAlso: boolean; autoCreate: boolean; linkByEmail: boolean; deleteOrphans: boolean; orphanDays: number;
  directory: boolean; autoSync: boolean; syncMinutes: number; scopes: string; claimGroups: string; claimUsername: string; claimName: string; claimEmail: string; skewSeconds: number;
}
export interface ProviderView extends Provider {
  status: "none" | "saved" | "active" | "active_error"; issuer: string; secretStored: boolean; secretEnv: boolean; publicUrl: string; maxSessionHours: number;
  state: { checkedAt: string; checkOk: boolean; clientOk: boolean; testOk: boolean; syncedAt: string; syncError: string; steps: { key: string; status: "ok" | "failed" | "warning" | "skipped"; error?: ErrorBody; params?: Record<string, unknown> }[] | null };
}
export interface Mapping { id: number; kind: string; externalId: string; name: string; subgroups: boolean; role: string; status: string }
export interface IdentityView { provider: ProviderView; mappings: Mapping[] }
export interface Entry { kind: string; id: string; name: string; path: string }

export const kinds: Record<string, string[]> = { keycloak: ["group", "realm_role", "client_role"], entra: ["group", "app_role"], generic: ["claim"] };
