import { expect, it } from "vitest";
import { fitting } from "../src/lib/overflow.svelte";

it("shows everything if there is enough space", () => expect(fitting([100, 100, 100], 60, 10, 320)).toBe(3));
it("reserves space for the menu", () => expect(fitting([100, 100, 100], 60, 10, 300)).toBe(2));
it("shows only the menu in very little space", () => expect(fitting([100, 100], 60, 10, 90)).toBe(0));
