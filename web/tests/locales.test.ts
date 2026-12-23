import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const root = join(import.meta.dirname, "../..");
function files(dir: string, ending: RegExp): string {
  return readdirSync(join(root, dir), { recursive: true, encoding: "utf8" }).filter((f) => ending.test(f)).map((f) => readFileSync(join(root, dir, f), "utf8")).join("\n");
}
function flat(node: object, prefix = ""): Map<string, string> {
  return new Map(Object.entries(node).flatMap(([k, v]) => (typeof v === "string" ? [[prefix + k, v] as [string, string]] : [...flat(v, `${prefix}${k}.`)])));
}
const read = (name: string) => flat(JSON.parse(readFileSync(join(root, "locales", name), "utf8")));
const en = read("en.json");
const web = files("web/src", /\.(svelte|ts)$/);
const go = files("internal", /\.go$/);
// Prefixes of keys that are put together at run time: t(`prefix.${value}`).
const dynamic = [...web.matchAll(/[`]([a-z_]+(?:\.[a-z_]+)*)\.\$\{/g)].map((m) => `${m[1]}.`);
const literal = new Set([...(web + go).matchAll(/"([a-z_]+(?:\.[A-Za-z0-9_]+)+)"/g)].map((m) => m[1]));

describe("language packs", () => {
  for (const name of readdirSync(join(root, "locales")).filter((f) => f !== "en.json")) {
    it(`${name} is complete`, () => {
      const other = read(name);
      expect([...other.keys()].sort()).toEqual([...en.keys()].sort());
      const variables = (s = "") => [...s.matchAll(/\{\{(\w+)/g)].map((m) => m[1]).sort();
      for (const [key, text] of en) expect(variables(other.get(key)), key).toEqual(variables(text));
    });
  }
  it("contains every used key", () => {
    const used = [...web.matchAll(/\bt\(\s*"([^"]+)"/g)].map((m) => m[1]);
    expect(used.length).toBeGreaterThan(200);
    expect(used.filter((k) => !en.has(k))).toEqual([]);
  });
  it("contains no unused key", () => {
    const backend = ["privacy.", "notice."];
    expect([...en.keys()].filter((k) => !literal.has(k) && ![...dynamic, ...backend].some((p) => k.startsWith(p)))).toEqual([]);
  });
  it("contains every error code", () => {
    const codes = [...go.matchAll(/(?:Bad|NotFound|Conflict|Forbidden|Unauth|TooMany|Unavailable)\("([a-z0-9_]+)"/g), ...web.matchAll(/fail\("[a-zA-Z0-9]+", "([a-z_0-9]+)"/g)].map((m) => m[1]);
    expect(codes.length).toBeGreaterThan(50);
    expect([...new Set(codes)].filter((c) => !en.has(`errors.${c}`))).toEqual([]);
  });
});
