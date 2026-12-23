import { describe, expect, it } from "vitest";
import { addressKey, csvCell, groupAddresses, groupNames, hostName, nameChanges, normalizeIPv6, parseImport, replaceAddress, splitName, templateNames, type NameForm } from "../src/lib/dns";
import type { Alias, DnsRecord, State } from "../src/lib/types";

const record = (id: string, host: string, type: DnsRecord["type"], value: string, more: Partial<DnsRecord> = {}): DnsRecord =>
  ({ id, enabled: true, host, zone: "example.org", type, value, priority: 0, ttl: null, ptr: true, description: "", ...more });
const alias = (host: string, target: string): Alias =>
  ({ id: `${host}.example.org|${target}`, enabled: true, host, zone: "example.org", target, description: "", types: [], values: [], complete: true });
const form = (more: Partial<NameForm> = {}): NameForm =>
  ({ host: "nas", zone: "example.org", ipv4: ["192.0.2.10"], ipv6: ["2001:db8::10"], mx: [], txt: [], aliases: ["files.example.org"], ttl: null, ptr: true, enabled: true, description: "", ...more });
const zones = ["example.org", "home.example.org"];
const state = {
  records: [record("1", "nas", "A", "192.0.2.10"), record("2", "nas", "AAAA", "2001:db8::10"), record("3", "web", "A", "192.0.2.10")],
  aliases: [alias("files", "nas.example.org")],
  templates: [{ id: "t", name: "NAS", ipv4: "192.0.2.10", ipv6: "2001:db8::10", description: "" }],
} as unknown as State;

describe("names", () => {
  it("prefers the longest matching zone", () => {
    expect(splitName("tv.home.example.org.", zones)).toEqual({ host: "tv", zone: "home.example.org" });
    expect(splitName("home.example.org", zones)).toEqual({ host: "", zone: "home.example.org" });
    expect(splitName("a.b.example.net", zones)).toEqual({ host: "a", zone: "b.example.net" });
  });
  it("rejects separators in host names", () => {
    for (const s of ["nas", "a.b", "_dmarc", "gerät"]) expect(hostName.test(s), s).toBe(true);
    for (const s of ["", "a,", "a b", "a..b", ".a", "a/b", "a:b", "a@b"]) expect(hostName.test(s), s).toBe(false);
  });
});

describe("addresses", () => {
  it("normalizes IPv6", () => {
    expect(normalizeIPv6("2001:DB8:0:0:0:0:0:10")).toBe("2001:db8::10");
    expect(normalizeIPv6("192.0.2.1")).toBe("");
    expect(normalizeIPv6("2001:db8::zz")).toBe("");
  });
  it("sorts by value", () => {
    const list = ["2001:db8::a", "192.0.2.100", "192.0.2.9", "2001:db8::9"];
    expect(list.sort((a, b) => addressKey(a).localeCompare(addressKey(b)))).toEqual(["192.0.2.9", "192.0.2.100", "2001:db8::9", "2001:db8::a"]);
  });
  it("groups names, aliases and templates", () => {
    const [first, second] = groupAddresses(state);
    expect(first.address).toBe("192.0.2.10");
    expect(first.reverse).toBe(2);
    expect(first.records.map((r) => r.host)).toEqual(["nas", "web"]);
    expect(first.aliases).toHaveLength(1);
    expect(second.templates[0].name).toBe("NAS");
    expect(templateNames(state.templates, "2001:0db8::0010")).toBe("NAS");
  });
  it("replaces an address everywhere", () => {
    expect(replaceAddress(state, "192.0.2.10", "192.0.2.11").records!.update!.map((r) => [r.id, r.value])).toEqual([["1", "192.0.2.11"], ["3", "192.0.2.11"]]);
  });
});

describe("changes of a name", () => {
  const before = groupNames(state).find((n) => n.host === "nas")!;
  it("creates records and aliases of a new name", () => {
    const c = nameChanges(null, form({ aliases: ["tv.home.example.org"] }), zones);
    expect(c.records!.create!.map((r) => r.type)).toEqual(["A", "AAAA"]);
    expect(c.aliases!.create![0]).toMatchObject({ host: "tv", zone: "home.example.org", target: "nas.example.org" });
  });
  it("sends nothing without a change", () => {
    const c = nameChanges(before, form(), zones);
    expect([c.records, c.aliases]).toEqual([{ create: [], update: [], delete: [] }, { create: [], update: [], delete: [] }]);
  });
  it("updates the record when its address changes", () => {
    const c = nameChanges(before, form({ ipv4: ["192.0.2.20"] }), zones);
    expect(c.records!.update!.map((r) => [r.id, r.value])).toEqual([["1", "192.0.2.20"]]);
    expect(c.records!.create).toEqual([]);
  });
  it("deletes removed values and aliases", () => {
    const c = nameChanges(before, form({ ipv6: [], aliases: [] }), zones);
    expect(c.records!.delete).toEqual(["2"]);
    expect(c.aliases!.delete).toEqual(["files.example.org|nas.example.org"]);
  });
  it("keeps individual values of untouched fields", () => {
    const own = { ...before, records: [{ ...before.records[0], ttl: 60 }, before.records[1]] };
    expect(nameChanges(own, form({ ttl: 300 }), zones, ["ttl"]).records!.update).toEqual([]);
  });
});

describe("import and export", () => {
  it("reads hosts files and lists", () => {
    const r = parseImport("# comment\n192.0.2.7 web.example.org www.example.org\nmail.example.org;A;192.0.2.8\nshort;A;192.0.2.9\nbroken", zones, "home.example.org");
    expect(r.records.map((x) => `${x.host}.${x.zone} ${x.value}`)).toEqual(["web.example.org 192.0.2.7", "mail.example.org 192.0.2.8", "short.home.example.org 192.0.2.9"]);
    expect(r.aliases.map((a) => [a.host, a.target])).toEqual([["www", "web.example.org"]]);
    expect(r.skipped).toEqual([{ line: 5, text: "broken" }]);
  });
  it("protects spreadsheets from formulas", () => {
    expect(csvCell("=1+1")).not.toMatch(/^"?=/);
    expect(csvCell('a;"b"')).toBe('"a;""b"""');
  });
});
