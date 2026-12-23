export type Role = "viewer" | "editor" | "admin";

export interface User {
  id: number;
  username: string;
  displayName: string;
  email: string;
  role: Role | "";
  emergency: boolean;
  disabled: boolean;
  external: boolean;
  orphanedSince: string;
  orphanReason: string;
  language: string;
  createdAt: string;
  lastLoginAt: string;
}

export interface Notice { key: string; date: string; name?: string }

export interface Session {
  version: string;
  product: string;
  instance: string;
  language: string;
  accent: string;
  setupRequired: boolean;
  user: User | null;
  resolverAvailable: boolean;
  provider?: { name: string; redirect: boolean };
  notices?: Notice[];
}

export interface ErrorBody { code: string; field?: string; params?: Record<string, unknown> }
export interface Sync { state: "synced" | "pending" | "error"; error?: string }

export type RecordType = "A" | "AAAA" | "MX" | "TXT";

export interface DnsRecord {
  id: string;
  enabled: boolean;
  host: string;
  zone: string;
  type: RecordType;
  value: string;
  priority: number;
  ttl: number | null;
  ptr: boolean;
  description: string;
  sync?: Sync;
}

export interface Alias {
  id: string;
  enabled: boolean;
  host: string;
  zone: string;
  target: string;
  description: string;
  types: string[];
  values: string[];
  complete: boolean;
  sync?: Sync;
}

export interface Zone { name: string; description: string; defaultTtl: number | null; exclusive: boolean; records: number; aliases: number }

export interface Forward {
  id: string;
  enabled: boolean;
  domain: string;
  tls: boolean;
  server: string;
  port: number;
  tlsName: string;
  first: boolean;
  tcp: boolean;
  insecure: boolean;
  description: string;
  sync?: Sync;
}

export interface Acl { id: string; enabled: boolean; name: string; action: string; networks: string[]; description: string; sync?: Sync }

export interface Blocklist {
  id: string;
  enabled: boolean;
  name: string;
  providers: string[];
  urls: string[];
  allow: string[];
  block: string[];
  wildcards: string[];
  networks: string[];
  nxdomain: boolean;
  address: string;
  sync?: Sync;
}

export interface Template { id: number; name: string; ipv4: string; ipv6: string; ttl: number | null; description: string }

export interface QueueEntry { id: number; kind: string; action: string; label: string; status: string; error: string; attempts: number; createdAt: string; username: string }

export interface SyncStatus { pending: number; failed: number; busy: boolean; lastRefresh: string; error?: ErrorBody; queue: QueueEntry[] | null }

export interface ResolverState { reachable: boolean; applied: boolean; updating: boolean; error?: ErrorBody }

export interface State {
  backend: "" | "opnsense" | "resolver";
  zones: Zone[];
  records: DnsRecord[];
  aliases: Alias[];
  forwards: Forward[];
  acls: Acl[];
  blocklists: Blocklist[];
  templates: Template[];
  sync?: SyncStatus;
  resolver?: ResolverState;
  mode?: "recursive" | "forward";
  defaultTtl: number;
}

export interface ChangeSet<T> { create?: T[]; update?: T[]; delete?: string[] }

export interface Changes {
  zones?: ChangeSet<Omit<Zone, "records" | "aliases">> & { rename?: { from: string; to: string }[] };
  records?: ChangeSet<DnsRecord>;
  aliases?: ChangeSet<Alias>;
  forwards?: ChangeSet<Forward>;
  acls?: ChangeSet<Acl>;
  blocklists?: ChangeSet<Blocklist>;
}

export interface Option {
  key: string;
  group: string;
  type: "bool" | "int" | "select" | "text" | "list" | "domains";
  default: unknown;
  min?: number;
  max?: number;
  unit?: string;
  choices?: string[];
  advanced?: boolean;
  showIf?: string;
  optional?: boolean;
}

export interface Stats {
  enabled: boolean;
  since?: string;
  total: number;
  blocked: number;
  cached: number;
  nxdomain: number;
  servfail: number;
  listSize: number;
  top: Count[];
  topBlocked: Count[];
  history: { time: string; total: number; blocked: number; cached: number }[];
  queries: boolean;
}
export interface Count { name: string; count: number; percent: number; list?: string }

export interface Lease { id: string; host: string; zone: string; type: string; value: string; static: boolean; provider: string; interface: string; deletable: boolean }

export interface CheckStep { key: string; ok: boolean; warning?: boolean; error?: ErrorBody; params?: Record<string, unknown> }

export interface Certificate { fingerprint: string; subject: string; issuer: string; notAfter: string; isCa: boolean; addedAt?: string }
