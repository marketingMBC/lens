import { existsSync, readFileSync } from "node:fs";
import * as path from "node:path";
import { beforeAll, describe, expect, it } from "vitest";

import { checkArchiveRatio, extractZip, listAsar, listZip, newBudget, readAsarFile, readZipEntry, safeEntryName } from "../../src/core/archive.js";
import { labRoot, newRunId, runDir } from "../../src/core/jail.js";
import { buildAsar, buildOverlappingZip, buildZip } from "../helpers/fixtures.js";
import { freshLab } from "../helpers/lab.js";

const enc = (s: string) => new TextEncoder().encode(s);
let lab: string;
let outside: string;

beforeAll(async () => {
  ({ lab, outside } = freshLab());
  await labRoot();
});

describe("safeEntryName (anti zip-slip)", () => {
  it.each([
    ["../evil.txt", "contiene .."],
    ["a/../../evil.txt", "contiene .."],
    ["..\\..\\evil.txt", "contiene .."],
    ["/etc/passwd", "ruta absoluta"],
    ["\\windows\\system32", "ruta absoluta"],
    ["C:\\evil.txt", "unidad de Windows"],
    ["a\0b", "byte nulo en el nombre"],
    ["", "nombre vacío"],
  ])("rechaza %j", (name, reason) => {
    expect(safeEntryName(name)).toEqual({ name: null, reason });
  });

  it("normaliza nombres legítimos", () => {
    expect(safeEntryName("res/./layout/main.xml")).toEqual({ name: "res/layout/main.xml" });
    expect(safeEntryName("META-INF\\MANIFEST.MF")).toEqual({ name: "META-INF/MANIFEST.MF" });
  });
});

describe("zip", () => {
  it("lista y lee entradas stored y deflate", () => {
    const zip = buildZip([
      { name: "a.txt", data: enc("hola mundo"), method: 0 },
      { name: "dir/b.txt", data: enc("x".repeat(5000)) },
    ]);
    const { entries, rejected } = listZip(zip);
    expect(rejected).toBe(0);
    expect(entries.map((e) => e.name)).toEqual(["a.txt", "dir/b.txt"]);
    expect(new TextDecoder().decode(readZipEntry(zip, entries[0]!))).toBe("hola mundo");
    expect(readZipEntry(zip, entries[1]!).length).toBe(5000);
  });

  it("zip-slip: las entradas peligrosas no se extraen y nada cae fuera del run", async () => {
    const zip = buildZip([
      { name: "ok.txt", data: enc("ok") },
      { name: "../../../outside/pwned.txt", data: enc("pwned") },
      { name: "/tmp/abs-pwned.txt", data: enc("pwned") },
      { name: "sub/../../escape.txt", data: enc("pwned") },
    ]);
    const run = await runDir(newRunId("lens_test"));
    const rep = await extractZip(zip, run, "x");
    expect(rep.written).toHaveLength(1);
    expect(readFileSync(path.join(lab, rep.written[0]!), "utf8")).toBe("ok");
    expect(rep.skipped.map((s) => s.reason).sort()).toEqual(["contiene ..", "contiene ..", "ruta absoluta"]);
    expect(existsSync(path.join(outside, "pwned.txt"))).toBe(false);
    expect(existsSync("/tmp/abs-pwned.txt")).toBe(false);
  });

  it("zip bomb sintética: razón de compresión excesiva se rechaza", () => {
    const zeros = new Uint8Array(16 * 1024 * 1024); // 16 MiB de ceros → ~16 KiB comprimido
    const zip = buildZip([{ name: "bomba.bin", data: zeros }]);
    const [entry] = listZip(zip).entries;
    expect(entry!.size / entry!.compressedSize).toBeGreaterThan(200);
    expect(() => readZipEntry(zip, entry!)).toThrow(/zip bomb/);
  });

  it("zip que miente sobre el tamaño: se corta al pasar lo declarado", () => {
    const data = new Uint8Array(512 * 1024).fill(65);
    const zip = buildZip([{ name: "miente.bin", data, declaredSize: 1000 }]);
    const [entry] = listZip(zip).entries;
    expect(() => readZipEntry(zip, entry!)).toThrow(/más de lo declarado/);
  });

  it("presupuesto total compartido entre entradas", () => {
    const zip = buildZip([{ name: "a.bin", data: new Uint8Array(1000) }]);
    const [entry] = listZip(zip).entries;
    expect(() => readZipEntry(zip, entry!, { budget: { totalBytes: 1024 * 1024 * 1024, compressedBytes: 0 } })).toThrow(/tope total/);
  });

  it("razón AGREGADA: 64 entradas de 1 MiB de ceros no se cuelan bajo el piso por entrada (PoC WALLS #1)", async () => {
    const entries = Array.from({ length: 64 }, (_, i) => ({ name: `z${i}.bin`, data: new Uint8Array(1024 * 1024) }));
    const zip = buildZip(entries);
    const listing = listZip(zip);
    // Cada entrada sola pasa el chequeo por entrada (≤ 1 MiB declarado)…
    expect(() => readZipEntry(zip, listing.entries[0]!)).not.toThrow();
    // …pero acumuladas se cortan en la segunda.
    const budget = newBudget();
    readZipEntry(zip, listing.entries[0]!, { budget });
    expect(() => readZipEntry(zip, listing.entries[1]!, { budget })).toThrow(/agregada/);
    const rep = await extractZip(zip, await runDir(newRunId("lens_test")), "agg");
    expect(rep.written).toHaveLength(1);
    expect(rep.totalBytes).toBe(1024 * 1024);
    expect(rep.limitsHit.some((l) => l.includes("agregada"))).toBe(true);
  });

  it("razón agregada también con un presupuesto armado a mano sin compressedBytes (forma vieja)", () => {
    const zip = buildZip(Array.from({ length: 4 }, (_, i) => ({ name: `z${i}.bin`, data: new Uint8Array(1024 * 1024) })));
    const entries = listZip(zip).entries;
    const legacy = { totalBytes: 0 } as unknown as Parameters<typeof readZipEntry>[2] extends infer O ? O extends { budget?: infer B } ? B : never : never;
    readZipEntry(zip, entries[0]!, { budget: legacy });
    expect(() => readZipEntry(zip, entries[1]!, { budget: legacy })).toThrow(/agregada/);
  });

  it("entradas SOLAPADAS (mismo localHeaderOffset) se cortan en la segunda (PoC WALLS, 2a vuelta)", async () => {
    const zip = buildOverlappingZip(3, new Uint8Array(4096).fill(7));
    const entries = listZip(zip).entries;
    expect(entries).toHaveLength(3);
    expect(new Set(entries.map((e) => e.localHeaderOffset)).size).toBe(1);
    const budget = newBudget();
    readZipEntry(zip, entries[0]!, { budget });
    expect(() => readZipEntry(zip, entries[1]!, { budget })).toThrow(/solapadas/);
    const rep = await extractZip(zip, await runDir(newRunId("lens_test")), "overlap");
    expect(rep.written).toHaveLength(1);
    expect(rep.skipped[0]!.reason).toMatch(/solapadas/);
  });

  it("512 entradas solapadas de 1 MiB: se extrae 1 y se corta (la forma exacta del PoC)", async () => {
    const zip = buildOverlappingZip(512, new Uint8Array(1024 * 1024));
    const rep = await extractZip(zip, await runDir(newRunId("lens_test")), "overlap512");
    expect(rep.totalBytes).toBe(1024 * 1024);
    expect(rep.written).toHaveLength(1);
  });

  it("cota absoluta: lo inflado no supera maxRatio × tamaño del archivo", () => {
    const b = newBudget();
    expect(() => checkArchiveRatio(b, 512 * 1024, 100)).not.toThrow(); // bajo el piso de 1 MiB
    expect(() => checkArchiveRatio(b, 2 * 1024 * 1024, 100_000)).not.toThrow(); // 21:1
    expect(() => checkArchiveRatio(b, 2 * 1024 * 1024, 5_000)).toThrow(/tamaño del archivo/); // 419:1
  });

  it("presupuesto viejo sin `ranges` sigue funcionando y detecta solapes", () => {
    const zip = buildOverlappingZip(2, new Uint8Array(100));
    const legacy = { totalBytes: 0, compressedBytes: 0 };
    const [a, b] = listZip(zip).entries;
    readZipEntry(zip, a!, { budget: legacy });
    expect(() => readZipEntry(zip, b!, { budget: legacy })).toThrow(/solapadas/);
  });

  it("razón agregada no molesta a un zip normal (texto 3-10:1)", () => {
    const text = (i: number) => new TextEncoder().encode(Array.from({ length: 40_000 }, (_, k) => `línea ${i}-${k} ${(k * 7919) % 1000}`).join("\n"));
    const zip = buildZip(Array.from({ length: 8 }, (_, i) => ({ name: `t${i}.txt`, data: text(i) })));
    const budget = newBudget();
    for (const e of listZip(zip).entries) readZipEntry(zip, e, { budget });
    expect(budget.totalBytes).toBeGreaterThan(4 * 1024 * 1024);
  });

  it("las entradas symlink nunca se extraen", async () => {
    const zip = buildZip([{ name: "link", data: enc("/etc/passwd"), method: 0, unixMode: 0o120777 }]);
    const [entry] = listZip(zip).entries;
    expect(entry!.isSymlink).toBe(true);
    expect(() => readZipEntry(zip, entry!)).toThrow(/symlink/);
    const rep = await extractZip(zip, await runDir(newRunId("lens_test")), "x");
    expect(rep.written).toHaveLength(0);
    expect(rep.skipped[0]!.reason).toMatch(/symlink/);
  });

  it("CRC incorrecto se detecta", () => {
    const zip = buildZip([{ name: "a.txt", data: enc("abc"), method: 0 }]);
    zip[30 + "a.txt".length] = "z".charCodeAt(0); // corrompe el dato stored
    const [entry] = listZip(zip).entries;
    expect(() => readZipEntry(zip, entry!)).toThrow(/CRC32/);
  });

  it("basura no es zip", () => {
    expect(() => listZip(Buffer.from("no soy un zip, soy texto plano con más de 22 bytes"))).toThrow(/no es un zip/);
  });
});

describe("asar", () => {
  it("lista archivos, carpetas y links; lee contenido", () => {
    const data = Buffer.from("console.log(1)PKG");
    const asar = buildAsar(
      {
        files: {
          "main.js": { size: 14, offset: "0" },
          lib: { files: { "package.json": { size: 3, offset: "14" } } },
          "native.node": { size: 10, unpacked: true },
          enlace: { link: "../../../etc/passwd" },
        },
      },
      data,
    );
    const l = listAsar(asar);
    expect(l.rejected).toEqual([]);
    const byPath = new Map(l.entries.map((e) => [e.path, e]));
    expect(byPath.get("lib")?.kind).toBe("dir");
    expect(byPath.get("native.node")?.unpacked).toBe(true);
    expect(byPath.get("enlace")?.kind).toBe("link");
    expect(readAsarFile(asar, byPath.get("main.js")!).toString()).toBe("console.log(1)");
    expect(readAsarFile(asar, byPath.get("lib/package.json")!).toString()).toBe("PKG");
  });

  it("rechaza segmentos peligrosos y offsets fuera del archivo", () => {
    const asar = buildAsar(
      {
        files: {
          "..": { files: { "x.js": { size: 1, offset: "0" } } },
          "a/b": { size: 1, offset: "0" },
          "fuera.js": { size: 999999, offset: "0" },
          "neg.js": { size: 1, offset: "-5" },
        },
      },
      Buffer.from("x"),
    );
    const l = listAsar(asar);
    expect(l.entries).toEqual([]);
    expect(l.rejected.map((r) => r.reason).sort()).toEqual([
      "offset fuera del archivo",
      "offset fuera del archivo",
      "segmento inválido",
      "segmento inválido",
    ]);
  });

  it("header gigante o corrupto se rechaza", () => {
    const bad = Buffer.alloc(32);
    bad.writeUInt32LE(4, 0);
    bad.writeUInt32LE(0xfffffff0, 4);
    expect(() => listAsar(bad)).toThrow(/fuera de rango/);
    const notAsar = Buffer.alloc(32);
    expect(() => listAsar(notAsar)).toThrow(/no es un asar/);
  });

  it("profundidad máxima", () => {
    let node: Record<string, unknown> = { files: { "f.js": { size: 0, offset: "0" } } };
    for (let i = 0; i < 80; i++) node = { files: { d: node } };
    const l = listAsar(buildAsar(node, Buffer.alloc(0)));
    expect(l.limitsHit.some((x) => x.startsWith("archive.maxDepth"))).toBe(true);
  });
});
