/**
 * ReDoS en subproceso con timeout duro (review WALLS #1, segunda vuelta, Alta): si un patrón
 * pasara el escáner y colgara, el proceso del test no se cuelga con él.
 * Usa dist/ (npm run check compila antes).
 */
import { spawnSync } from "node:child_process";
import * as path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { describe, expect, it } from "vitest";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const SAFEREGEX = pathToFileURL(path.join(ROOT, "dist", "analyzers", "lab", "saferegex.js")).href;

const CHILD = `
const { compileSafeRegex } = await import(process.argv[1]);
const [pattern, kind] = [process.argv[2], process.argv[3]];
const input = kind === "a40" ? "a".repeat(40) + "!" : "a".repeat(4096) + "!";
const c = compileSafeRegex(pattern, "");
if (!c.ok) { console.log("RECHAZADO: " + c.reason); process.exit(0); }
const t0 = performance.now(); for (const _ of input.matchAll(c.re)) {}
console.log("PASA " + (performance.now() - t0).toFixed(1) + " ms");
`;

function run(pattern: string, kind: "a40" | "a4096") {
  const r = spawnSync(process.execPath, ["--input-type=module", "-e", CHILD, SAFEREGEX, pattern, kind], {
    timeout: 8_000,
    encoding: "utf8",
  });
  return { hung: r.signal !== null || r.error !== undefined, out: `${r.stdout}${r.stderr}`.trim() };
}

describe("ReDoS acotado: las 3 variantes del PoC de WALLS (subproceso, timeout 8 s)", () => {
  it.each([
    ["(a|aa){0,24}$", "a40"],
    ["(a|aa){0,1000}$", "a40"],
    ["a{0,50}a{0,50}a{0,50}a{0,50}b", "a4096"],
    ["(a|aa){0,16}$", "a40"],
    ["a{0,16}a{0,16}a{0,16}a{0,16}b", "a4096"],
    ["(a|aa){2}(a|aa){2}(a|aa){2}(a|aa){2}$", "a40"],
  ] as const)("%s se rechaza sin colgar", (pattern, kind) => {
    const r = run(pattern, kind);
    expect(r.hung).toBe(false);
    expect(r.out).toMatch(/^RECHAZADO/);
  });

  it.each([
    ["a{0,16}a{0,16}b", "a4096"],
    ["[a-z]+@[a-z]+", "a4096"],
  ] as const)("%s se acepta y termina rápido", (pattern, kind) => {
    const r = run(pattern, kind);
    expect(r.hung).toBe(false);
    expect(r.out).toMatch(/^PASA/);
    expect(Number(/PASA ([\d.]+)/.exec(r.out)?.[1])).toBeLessThan(1_000);
  });
});
