import { mkdirSync, symlinkSync, writeFileSync, readFileSync, existsSync } from "node:fs";
import * as path from "node:path";
import { beforeAll, describe, expect, it } from "vitest";

import { homedir, tmpdir } from "node:os";

import { assertSafeLabRoot, labRoot, readLabFile, resetLabRootCache, resolveInLab, runDir, walkLab, writeRunFile, newRunId, isInside } from "../../src/core/jail.js";
import { freshLab } from "../helpers/lab.js";

let lab: string;
let outside: string;

beforeAll(async () => {
  ({ lab, outside } = freshLab());
  await labRoot();
  mkdirSync(outside, { recursive: true });
  writeFileSync(path.join(outside, "secreto.txt"), "fuera del lab");
  writeFileSync(path.join(lab, "dentro.txt"), "hola");
  mkdirSync(path.join(lab, "sub"));
  symlinkSync(path.join(outside, "secreto.txt"), path.join(lab, "link-afuera.txt"));
  symlinkSync(outside, path.join(lab, "dir-afuera"));
  symlinkSync(path.join(lab, "dentro.txt"), path.join(lab, "link-adentro.txt"));
});

describe("core/jail (§2.3)", () => {
  it("resuelve rutas relativas dentro del lab", async () => {
    expect(await resolveInLab("dentro.txt")).toBe(path.join(lab, "dentro.txt"));
    expect(await resolveInLab("sub/../dentro.txt")).toBe(path.join(lab, "dentro.txt"));
  });

  it("rechaza ../ que sale del lab", async () => {
    await expect(resolveInLab("../outside/secreto.txt")).rejects.toThrow(/sale del lab/);
    await expect(resolveInLab("sub/../../outside/secreto.txt")).rejects.toThrow(/sale del lab/);
  });

  it("rechaza rutas absolutas fuera del lab y acepta absolutas dentro", async () => {
    await expect(resolveInLab("/etc/passwd")).rejects.toThrow(/sale del lab/);
    await expect(resolveInLab(path.join(outside, "secreto.txt"))).rejects.toThrow(/sale del lab/);
    expect(await resolveInLab(path.join(lab, "dentro.txt"))).toBe(path.join(lab, "dentro.txt"));
  });

  it("rechaza symlinks (archivo y carpeta) que apuntan fuera del lab", async () => {
    await expect(resolveInLab("link-afuera.txt")).rejects.toThrow(/symlink/);
    await expect(resolveInLab("dir-afuera/secreto.txt")).rejects.toThrow(/symlink/);
    await expect(readLabFile("link-afuera.txt")).rejects.toThrow();
  });

  it("acepta un symlink que apunta dentro del lab (resuelto a su destino real)", async () => {
    expect(await resolveInLab("link-adentro.txt")).toBe(path.join(lab, "dentro.txt"));
  });

  it("rechaza byte nulo y ruta vacía", async () => {
    await expect(resolveInLab("dentro.txt\0.png")).rejects.toThrow(/nulo/);
    await expect(resolveInLab("")).rejects.toThrow(/vacía/);
  });

  it("readLabFile respeta el tope de bytes y exige archivo regular", async () => {
    await expect(readLabFile("dentro.txt", 2)).rejects.toThrow(/tope/);
    await expect(readLabFile("sub")).rejects.toThrow(/regular/);
    const f = await readLabFile("dentro.txt");
    expect(f.data.toString()).toBe("hola");
    expect(f.rel).toBe("dentro.txt");
  });

  it("runDir crea runs/<id>/ dentro del lab y valida el id", async () => {
    const id = newRunId("lens_test");
    expect(id).toMatch(/^\d{8}T\d{6}Z-lens_test-[0-9a-f]{12}$/);
    const run = await runDir(id);
    expect(isInside(path.join(lab, "runs"), run.dir)).toBe(true);
    await expect(runDir("../escape")).rejects.toThrow(/run id/);
  });

  it("writeRunFile nunca sobrescribe ni sale del run", async () => {
    const run = await runDir(newRunId("lens_test"));
    const rel = await writeRunFile(run, "a/b.txt", "uno");
    expect(rel).toBe(path.relative(lab, path.join(run.dir, "a/b.txt")));
    await expect(writeRunFile(run, "a/b.txt", "dos")).rejects.toThrow();
    expect(readFileSync(path.join(run.dir, "a/b.txt"), "utf8")).toBe("uno");
    await expect(writeRunFile(run, "../../../outside/x.txt", "x")).rejects.toThrow(/sale del run/);
    await expect(writeRunFile(run, "/tmp/x.txt", "x")).rejects.toThrow(/sale del run/);
  });

  it("writeRunFile no escribe a través de un symlink plantado en el run", async () => {
    const run = await runDir(newRunId("lens_test"));
    symlinkSync(outside, path.join(run.dir, "trampa"));
    await expect(writeRunFile(run, "trampa/pwned.txt", "x")).rejects.toThrow(/sale del run/);
    symlinkSync(path.join(outside, "destino.txt"), path.join(run.dir, "archivo-trampa.txt"));
    await expect(writeRunFile(run, "archivo-trampa.txt", "x")).rejects.toThrow();
    expect(existsSync(path.join(outside, "pwned.txt"))).toBe(false);
    expect(existsSync(path.join(outside, "destino.txt"))).toBe(false);
  });

  it("walkLab lista sin seguir symlinks", async () => {
    const { entries } = await walkLab(".", { maxDepth: 4 });
    const byPath = new Map(entries.map((e) => [e.path, e]));
    expect(byPath.get("dentro.txt")?.kind).toBe("file");
    expect(byPath.get("link-afuera.txt")?.kind).toBe("symlink");
    expect(byPath.get("dir-afuera")?.kind).toBe("symlink");
    expect(entries.some((e) => e.path.startsWith("dir-afuera/"))).toBe(false);
  });
});

describe("purgeRuns (TTL de runs/, review WALLS #1 Media 3)", () => {
  it("borra solo corridas viejas con forma de run id, nunca symlinks ni carpetas ajenas", async () => {
    const { utimesSync } = await import("node:fs");
    const { purgeRuns } = await import("../../src/core/jail.js");
    const old = await runDir(newRunId("lens_viejo"));
    writeFileSync(path.join(old.dir, "dato.txt"), "x");
    const fresh = await runDir(newRunId("lens_nuevo"));
    const runs = path.join(lab, "runs");
    mkdirSync(path.join(runs, "carpeta-ajena"));
    const fakeId = "20200101T000000Z-lens_trampa-aaaaaaaaaaaa";
    symlinkSync(outside, path.join(runs, fakeId));
    const past = new Date(Date.now() - 10 * 24 * 3600 * 1000);
    for (const p of [old.dir, path.join(runs, "carpeta-ajena")]) utimesSync(p, past, past);

    const dry = await purgeRuns({ olderThanMs: 7 * 24 * 3600 * 1000, dryRun: true });
    expect(dry.removed).toEqual([old.runId]);
    expect(existsSync(old.dir)).toBe(true);

    const real = await purgeRuns({ olderThanMs: 7 * 24 * 3600 * 1000 });
    expect(real.removed).toEqual([old.runId]);
    expect(existsSync(old.dir)).toBe(false);
    expect(existsSync(fresh.dir)).toBe(true);
    expect(existsSync(path.join(runs, "carpeta-ajena"))).toBe(true);
    expect(existsSync(path.join(outside, "secreto.txt"))).toBe(true);
    expect(real.ignored).toBeGreaterThanOrEqual(2);
  });
});

describe("validación de LENS_LAB (review WALLS #1, Baja 8)", () => {
  it.each([
    ["/", /raíz/],
    [homedir(), /HOME/],
    [path.dirname(homedir()), /HOME|dentro de/],
    ["/etc/mbc-lab", /mbc-lens/],
    [path.join(homedir(), "Developer"), /mbc-lens/],
    [path.join(homedir(), "Developer", "metabuild"), /mbc-lens/],
    [path.join(homedir(), "Developer", "metabuild", "mbc-lens", ".lens-lab"), /mbc-lens/],
    [path.join(homedir(), ".ssh", "lab"), /mbc-lens/],
    [path.join(homedir(), ".config", "mbc-lens"), /mbc-lens/],
    [path.join(homedir(), ".mbc-lens"), /mbc-lens/],
    ["/tmp", /mbc-lens/],
  ])("rechaza LENS_LAB=%s", (p, re) => {
    expect(() => assertSafeLabRoot(p)).toThrow(re);
  });

  it.each([path.join(homedir(), ".mbc-lens", "lab"), path.join(homedir(), ".mbc-lens", "otro"), path.join(tmpdir(), "x", "lab"), "/tmp/x"])(
    "acepta %s",
    (p) => {
      expect(() => assertSafeLabRoot(p)).not.toThrow();
    },
  );

  it("labRoot falla con LENS_LAB=/ y no crea nada", async () => {
    const saved = process.env.LENS_LAB;
    process.env.LENS_LAB = "/";
    resetLabRootCache();
    try {
      await expect(labRoot()).rejects.toThrow(/raíz/);
    } finally {
      process.env.LENS_LAB = saved;
      resetLabRootCache();
    }
  });
});
