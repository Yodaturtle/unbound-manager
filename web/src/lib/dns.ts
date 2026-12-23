import type { Alias, Changes, DnsRecord, Lease, State, Template } from "./types";

export function fullName(host: string, zone: string): string {
  return host ? `${host}.${zone}` : zone;
}

/** Names of hosts and aliases; the server decides about the details. */
export const hostName = /^[^\s.;,:"'/\\@*]+(\.[^\s.;,:"'/\\@*]+)*$/;
export const v4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;

export function isIPv4(s: string): boolean {
  return v4.test(s.trim());
}

/** The canonical form of an IPv6 address, or an empty text. */
export function normalizeIPv6(raw: string): string {
  const s = raw.trim();
  if (!s.includes(":") || s.includes("%") || s.includes("[")) return "";
  try {
    return new URL(`http://[${s}]/`).hostname.slice(1, -1);
  } catch {
    return "";
  }
}

/** Splits a full name at the longest known zone. */
export function splitName(name: string, zones: string[]): { host: string; zone: string } {
  const n = name.trim().toLowerCase().replace(/\.+$/, "");
  const zone = zones.filter((z) => n === z || n.endsWith(`.${z}`)).sort((a, b) => b.length - a.length)[0];
  if (zone !== undefined) return { host: n === zone ? "" : n.slice(0, -(zone.length + 1)), zone };
  const i = n.indexOf(".");
  return i < 0 ? { host: n, zone: "" } : { host: n.slice(0, i), zone: n.slice(i + 1) };
}

/** Everything that exists under one name. */
export interface NameEntry {
  name: string;
  host: string;
  zone: string;
  records: DnsRecord[];
  aliases: Alias[];
  enabled: boolean;
}

export function groupNames(state: Pick<State, "records" | "aliases">, zone?: string): NameEntry[] {
  const map = new Map<string, NameEntry>();
  for (const r of state.records) {
    if (zone !== undefined && r.zone !== zone) continue;
    const name = fullName(r.host, r.zone);
    let e = map.get(name);
    if (!e) map.set(name, (e = { name, host: r.host, zone: r.zone, records: [], aliases: [], enabled: false }));
    e.records.push(r);
    e.enabled ||= r.enabled;
  }
  for (const a of state.aliases) map.get(a.target)?.aliases.push(a);
  return [...map.values()];
}

/** Orders addresses by value instead of by text. */
export function addressKey(ip: string): string {
  if (isIPv4(ip)) return `4${ip.split(".").map((p) => p.padStart(3, "0")).join(".")}`;
  const [head, tail = ""] = normalizeIPv6(ip).split("::");
  const h = head ? head.split(":") : [];
  const l = tail ? tail.split(":") : [];
  const fill = ip.includes("::") ? Array<string>(Math.max(0, 8 - h.length - l.length)).fill("0") : [];
  return `6${[...h, ...fill, ...l].map((p) => p.padStart(4, "0")).join(":")}`;
}

export interface AddressEntry {
  address: string;
  records: DnsRecord[];
  aliases: Alias[];
  templates: Template[];
  leases: Lease[];
  reverse: number;
}

/** Groups all names by the address they point to. */
export function groupAddresses(state: State, leases: Lease[] = []): AddressEntry[] {
  const map = new Map<string, AddressEntry>();
  const entry = (address: string) => {
    let e = map.get(address);
    if (!e) map.set(address, (e = { address, records: [], aliases: [], templates: [], leases: [], reverse: 0 }));
    return e;
  };
  const owners = new Map<string, Set<string>>();
  for (const r of state.records) {
    if (r.type !== "A" && r.type !== "AAAA") continue;
    const e = entry(r.value);
    e.records.push(r);
    if (r.enabled && r.ptr) e.reverse++;
    const name = fullName(r.host, r.zone);
    if (!owners.has(name)) owners.set(name, new Set());
    owners.get(name)!.add(r.value);
  }
  for (const a of state.aliases) for (const ip of owners.get(a.target) ?? []) map.get(ip)?.aliases.push(a);
  for (const t of state.templates) for (const ip of [t.ipv4, t.ipv6]) if (ip) entry(ip).templates.push(t);
  for (const l of leases) entry(l.value).leases.push(l);
  return [...map.values()].sort((a, b) => addressKey(a.address).localeCompare(addressKey(b.address)));
}

export function templateNames(templates: Template[], address: string): string {
  const v = isIPv4(address) ? address.trim() : normalizeIPv6(address);
  if (!v) return "";
  return templates.filter((t) => t.ipv4 === v || t.ipv6 === v).map((t) => t.name).join(", ");
}

/** Changes that replace an address in all records and templates. */
export function replaceAddress(state: State, from: string, to: string): Changes {
  const update = state.records.filter((r) => (r.type === "A" || r.type === "AAAA") && r.value === from).map((r) => ({ ...r, value: to }));
  return { records: { update } };
}

export interface NameForm {
  host: string;
  zone: string;
  ipv4: string[];
  ipv6: string[];
  mx: { priority: number; target: string }[];
  txt: string[];
  aliases: string[]; // full names
  ttl: number | null;
  ptr: boolean;
  enabled: boolean;
  description: string;
}

/**
 * Compares the form with the existing name. Existing records are changed
 * instead of being replaced, because aliases are connected to them. Fields
 * that were not touched keep their individual values.
 */
export function nameChanges(before: NameEntry | null, f: NameForm, zones: string[], untouched: ("ttl" | "ptr" | "enabled" | "description")[] = []): Changes {
  const base = { host: f.host, zone: f.zone, ttl: f.ttl, enabled: f.enabled, description: f.description };
  const wanted: DnsRecord[] = [
    ...f.ipv4.map((value) => ({ ...base, id: "", type: "A" as const, value, priority: 0, ptr: f.ptr && f.host !== "*" })),
    ...f.ipv6.map((value) => ({ ...base, id: "", type: "AAAA" as const, value, priority: 0, ptr: f.ptr && f.host !== "*" })),
    ...f.mx.map((m) => ({ ...base, id: "", type: "MX" as const, value: m.target, priority: m.priority, ptr: false })),
    ...f.txt.map((value) => ({ ...base, id: "", type: "TXT" as const, value, priority: 0, ptr: false })),
  ];
  const rest = [...(before?.records ?? [])];
  const take = (test: (r: DnsRecord) => boolean) => {
    const i = rest.findIndex(test);
    return i < 0 ? undefined : rest.splice(i, 1)[0];
  };
  const records: Required<Changes>["records"] = { create: [], update: [], delete: [] };
  // First pass: identical values keep their record. Second pass: a changed
  // value takes over a remaining record of the same type.
  const open: DnsRecord[] = [];
  const pairs: [DnsRecord, DnsRecord][] = [];
  for (const w of wanted) {
    const same = take((r) => r.type === w.type && r.value === w.value);
    if (same) pairs.push([same, w]);
    else open.push(w);
  }
  for (const w of open) {
    const other = take((r) => r.type === w.type);
    if (other) pairs.push([other, w]);
    else records.create!.push(w);
  }
  for (const [old, w] of pairs) {
    const next: DnsRecord = { ...w, id: old.id };
    for (const k of untouched) Object.assign(next, { [k]: old[k] });
    const changed = (["host", "zone", "value", "priority", "ttl", "ptr", "enabled", "description"] as const).some((k) => old[k] !== next[k]);
    if (changed) records.update!.push(next);
  }
  records.delete = rest.map((r) => r.id);

  const target = fullName(f.host, f.zone);
  const known = new Map((before?.aliases ?? []).map((a) => [fullName(a.host, a.zone), a]));
  const aliases: Required<Changes>["aliases"] = { create: [], update: [], delete: [] };
  for (const name of f.aliases) {
    if (known.delete(name)) continue;
    const { host, zone } = splitName(name, zones);
    aliases.create!.push({ id: "", enabled: true, host, zone, target, description: "", types: [], values: [], complete: true });
  }
  // An alias is identified by its name and target. The target may be renamed
  // in the same step, so the new name is part of the identifier.
  aliases.delete = [...known.keys()].map((name) => `${name}|${target}`);
  return { records, aliases };
}

export function changeCount(c: Changes): number {
  return Object.values(c).reduce((n, s) => n + (s?.create?.length ?? 0) + (s?.update?.length ?? 0) + (s?.delete?.length ?? 0), 0);
}

export interface ImportResult { records: DnsRecord[]; aliases: Alias[]; skipped: { line: number; text: string }[] }

/**
 * Reads hosts files ("address name name ...") and lists separated by
 * semicolon or comma ("name;type;value"). Further names of a hosts line become
 * aliases of the first one.
 */
export function parseImport(text: string, zones: string[], fallbackZone: string): ImportResult {
  const out: ImportResult = { records: [], aliases: [], skipped: [] };
  const all = fallbackZone && !zones.includes(fallbackZone) ? [...zones, fallbackZone] : zones;
  const place = (name: string) => {
    const clean = name.trim().toLowerCase().replace(/\.+$/, "");
    if (!/^(\*\.)?[^\s.;,"]+(\.[^\s.;,"]+)*$/.test(clean)) return null;
    if (!clean.includes(".")) return fallbackZone ? { host: clean, zone: fallbackZone } : null;
    const p = splitName(clean, all);
    return p.zone ? p : null;
  };
  const record = (p: { host: string; zone: string }, type: DnsRecord["type"], value: string, priority = 0): DnsRecord =>
    ({ id: "", enabled: true, ...p, type, value, priority, ttl: null, ptr: type === "A" || type === "AAAA", description: "" });
  const targets = new Map<string, string>();
  text.split(/\r?\n/).forEach((raw, index) => {
    const line = raw.replace(/(^|\s)#.*$/, "").trim();
    if (!line) return;
    const skip = () => out.skipped.push({ line: index + 1, text: line });
    if (/[;,]/.test(line)) {
      const cells = line.split(/[;,]/).map((c) => c.trim().replace(/^"(.*)"$/, "$1"));
      const type = (cells[1] ?? "").toUpperCase();
      if (index === 0 && !["A", "AAAA", "MX", "TXT", "ALIAS"].includes(type)) return; // heading
      const p = place(cells[0]);
      const value = cells[2] ?? "";
      if (!p || !value) return skip();
      if (type === "A" && isIPv4(value)) out.records.push(record(p, "A", value));
      else if (type === "AAAA" && normalizeIPv6(value)) out.records.push(record(p, "AAAA", normalizeIPv6(value)));
      else if (type === "TXT") out.records.push(record(p, "TXT", value));
      else if (type === "MX") {
        const m = /^(\d+)\s+(\S+)$/.exec(value);
        out.records.push(record(p, "MX", m ? m[2] : value, m ? Number(m[1]) : 10));
      } else if (type === "ALIAS") {
        out.aliases.push({ id: "", enabled: true, ...p, target: value.toLowerCase(), description: "", types: [], values: [], complete: true });
      } else skip();
      return;
    }
    const [address, ...names] = line.split(/\s+/);
    const value = isIPv4(address) ? address : normalizeIPv6(address);
    const places = names.map(place);
    if (!value || names.length === 0 || places.some((p) => !p)) return skip();
    const first = places[0]!;
    const target = fullName(first.host, first.zone);
    out.records.push(record(first, isIPv4(value) ? "A" : "AAAA", value));
    for (const p of places.slice(1)) {
      const name = fullName(p!.host, p!.zone);
      if (name === target || targets.get(name) === target) continue;
      targets.set(name, target);
      out.aliases.push({ id: "", enabled: true, ...p!, target, description: "", types: [], values: [], complete: true });
    }
  });
  return out;
}

export function csvCell(v: string | number): string {
  let s = String(v);
  // Spreadsheets would run a cell that starts like a formula.
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[;"\n\r]/.test(s) ? `"${s.replaceAll('"', '""')}"` : s;
}
