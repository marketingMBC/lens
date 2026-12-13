/**
 * Tests del analizador `unity-webgl`. Todo fixture se arma en el test (SPEC §2.10): loader.js falso,
 * UnityWebData1.0 a mano, wasm mínimo, archivos .br/.gz generados con node:zlib.
 */
import { randomBytes } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import * as path from "node:path";
import * as zlib from "node:zlib";
import { beforeAll, describe, expect, it } from "vitest";

import { freshLab } from "../../../tests/helpers/lab.js";
import { newBudget } from "../../core/archive.js";
import { labRoot } from "../../core/jail.js";
import { LIMITS } from "../../core/limits.js";
import type { LensResult } from "../../core/result.js";
import { runTool } from "../../core/tool.js";
import type { FetchResult } from "../../core/net.js";
import { acquireFromUrl, isHubPlayUrl, roleOf } from "./acquire.js";
import { parseRobots, PoliteFetcher, registrableDomain, robotsAllows } from "./polite.js";
import { analyzeBuild } from "./analyze.js";
import { decompressCapped, guessCompression, inflateWebDataSelective } from "./compression.js";
import { extractUnityConfig, parseLegacyJson, quotedPathEndingWith, scanHtml } from "./config.js";
import { inspect } from "./inspect.js";
import { devBootKeys, findUnityVersions, frameworkSignals } from "./signals.js";
import { importsByModule, parseWasm } from "./wasm.js";
import { parseBootConfig, parseUnityFsHeader, parseUnityWebData } from "./webdata.js";

// ---------------------------------------------------------------------------------------------
// Fixtures sintéticos
// ---------------------------------------------------------------------------------------------

/** UnityWebData1.0 con control total de offsets/tamaños (para armar casos hostiles). */
function buildWebData(entries: Array<{ name: string; data: Buffer; offset?: number; size?: number }>, headerSizeOverride?: number): Buffer {
  const names = entries.map((e) => Buffer.from(e.name, "utf8"));
  const headerSize = 20 + names.reduce((s, n) => s + 12 + n.length, 0);
  const head = Buffer.alloc(headerSize);
  head.write("UnityWebData1.0\0", 0, "latin1");
  head.writeUInt32LE(headerSizeOverride ?? headerSize, 16);
  let p = 20;
  let off = headerSize;
  entries.forEach((e, i) => {
    head.writeUInt32LE(e.offset ?? off, p);
    head.writeUInt32LE(e.size ?? e.data.length, p + 4);
    head.writeUInt32LE(names[i]!.length, p + 8);
    names[i]!.copy(head, p + 12);
    p += 12 + names[i]!.length;
    off += e.data.length;
  });
  return Buffer.concat([head, ...entries.map((e) => e.data)]);
}

function unityFs(version: string): Buffer {
  const v = Buffer.alloc(4);
  v.writeUInt32BE(8, 0);
  return Buffer.concat([Buffer.from("UnityFS\0", "latin1"), v, Buffer.from(`5.x.x\0${version}\0`, "latin1"), Buffer.alloc(64, 7)]);
}

const leb = (n: number): number[] => {
  const out: number[] = [];
  do {
    let b = n & 0x7f;
    n >>>= 7;
    if (n !== 0) b |= 0x80;
    out.push(b);
  } while (n !== 0);
  return out;
};
const wname = (s: string) => [...leb(Buffer.byteLength(s)), ...Buffer.from(s)];
const section = (id: number, body: number[]) => [id, ...leb(body.length), ...body];

/** Wasm mínimo válido: imports (func + memoria), memoria propia, export, custom «name» opcional. */
function buildWasm(opts: { nameSection?: boolean; shared?: boolean; invokes?: number } = {}): Buffer {
  const type = section(1, [1, 0x60, 0, 0]); // 1 tipo: () -> ()
  const imports: number[][] = [[...wname("env"), ...wname("_emscripten_log"), 0, 0]];
  for (let i = 0; i < (opts.invokes ?? 2); i++) imports.push([...wname("env"), ...wname(`invoke_v${i}`), 0, 0]);
  imports.push([...wname("wasi_snapshot_preview1"), ...wname("fd_write"), 0, 0]);
  const imp = section(2, [...leb(imports.length), ...imports.flat()]);
  const func = section(3, [1, 0]);
  // memoria: 4096 páginas (256 MiB) mín, 32768 máx; flag 0x03 = máx + compartida
  const mem = section(5, [1, opts.shared ? 0x03 : 0x01, ...leb(4096), ...leb(32768)]);
  const exp = section(7, [2, ...wname("main"), 0, ...leb(imports.length), ...wname("memory"), 2, 0]);
  const code = section(10, [1, 2, 0, 0x0b]);
  const custom = opts.nameSection ? section(0, [...wname("name"), 1, 2, 3]) : [];
  return Buffer.from([0x00, 0x61, 0x73, 0x6d, 1, 0, 0, 0, ...type, ...imp, ...func, ...mem, ...exp, ...code, ...custom]);
}

const AWS = "AKIA" + "IOSFODNN7EXAMPLE"; // ejemplo público de la doc de AWS, armado por partes

const FRAMEWORK = [
  "var Module=typeof Module!=='undefined'?Module:{};",
  'var INITIAL_MEMORY=Module["INITIAL_MEMORY"]||268435456;',
  'function ctx(c){return c.getContext("webgl2")||c.getContext("webgl")}',
  "var v='2022.3.60f1';",
]
  .join("")
  .repeat(4);

const LOADER = "function createUnityInstance(t,n,c){" + "var a=1;".repeat(400) + "}";

function indexHtml(extraConfig = ""): string {
  return `<!DOCTYPE html><html><head><title>t</title></head><body>
<canvas id="unity-canvas"></canvas>
<script>
  var buildUrl = "Build";
  var loaderUrl = buildUrl + "/demo.loader.js";
  var config = {
    dataUrl: buildUrl + "/demo.data.br",
    frameworkUrl: \`\${buildUrl}/demo.framework.js.gz\`,
    codeUrl: buildUrl + "/demo.wasm",
    streamingAssetsUrl: "StreamingAssets",
    companyName: "ACME \u202Eevil",
    productName: "Demo ${AWS}",
    productVersion: "1.0",
    showBanner: function () {},
    ${extraConfig}
  };
  var script = document.createElement("script");
  script.src = loaderUrl;
  script.onload = () => { createUnityInstance(document.querySelector("#unity-canvas"), config); };
  document.body.appendChild(script);
</script></body></html>`;
}

let lab: string;
let outside: string;

beforeAll(async () => {
  ({ lab, outside } = freshLab());
  await labRoot();
  mkdirSync(outside, { recursive: true });
  writeFileSync(path.join(outside, "secreto.data"), "no debe leerse");

  // Build «bueno» con compresión de archivo (.gz framework, .br data) y señales de dev.
  const good = path.join(lab, "demo", "Build");
  mkdirSync(good, { recursive: true });
  const boot = Buffer.from("wait-for-native-debugger=0\nplayer-connection-mode=Connect\nplayer-connection-ip=192.168.1.20\nprofiler-enable=1\n");
  const data = buildWebData([
    { name: "data.unity3d", data: unityFs("2022.3.60f1") },
    { name: "boot.config", data: boot },
    { name: "Il2CppData/Metadata/global-metadata.dat", data: Buffer.alloc(256, 1) },
    { name: "StreamingAssets/aa/catalog.json", data: Buffer.from("{}") },
  ]);
  writeFileSync(path.join(lab, "demo", "index.html"), indexHtml());
  writeFileSync(path.join(good, "demo.loader.js"), LOADER);
  writeFileSync(path.join(good, "demo.framework.js.gz"), zlib.gzipSync(Buffer.from(FRAMEWORK)));
  writeFileSync(path.join(good, "demo.wasm"), buildWasm({ nameSection: true, invokes: 3 }));
  writeFileSync(path.join(good, "demo.data.br"), zlib.brotliCompressSync(data));

  // Build hostil: config que apunta afuera, .data con nombres ../ y offsets fuera de rango, wasm basura.
  const bad = path.join(lab, "hostil");
  mkdirSync(path.join(bad, "Build"), { recursive: true });
  writeFileSync(
    path.join(bad, "index.html"),
    `<script>createUnityInstance(c, { dataUrl: "../../outside/secreto.data", codeUrl: "Build/x.wasm", frameworkUrl: "https://evil.example/f.js" });</script>`,
  );
  writeFileSync(path.join(bad, "Build", "x.wasm"), Buffer.from([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff, 0x0f]));
  writeFileSync(
    path.join(bad, "Build", "x.data"),
    buildWebData([
      { name: "../../etc/passwd", data: Buffer.from("x") },
      { name: "/abs", data: Buffer.from("y") },
      { name: "data.unity3d", data: Buffer.from("z"), offset: 0xfffffff0, size: 0x100 },
    ]),
  );

  // Bomba: .data.br que descomprime a 64 MiB de ceros (razón ≫ 200).
  const bomb = path.join(lab, "bomba", "Build");
  mkdirSync(bomb, { recursive: true });
  writeFileSync(path.join(bomb, "b.data.br"), zlib.brotliCompressSync(Buffer.alloc(64 * 1024 * 1024)));
  writeFileSync(path.join(bomb, "b.wasm"), buildWasm());
});

// ---------------------------------------------------------------------------------------------
// Parsers puros
// ---------------------------------------------------------------------------------------------

describe("UnityWebData1.0", () => {
  it("lista entradas con tamaños y offsets", () => {
    const buf = buildWebData([
      { name: "data.unity3d", data: Buffer.alloc(10, 1) },
      { name: "boot.config", data: Buffer.from("a=1\nb=2") },
    ]);
    const l = parseUnityWebData(buf);
    expect(l.ok).toBe(true);
    expect(l.entries.map((e) => [e.rawName, e.size, e.inBounds])).toEqual([
      ["data.unity3d", 10, true],
      ["boot.config", 7, true],
    ]);
  });

  it("hostil: offsets fuera de rango, nombres ../ y absolutos se marcan, sin lanzar", () => {
    const buf = buildWebData([
      { name: "../../x", data: Buffer.from("a") },
      { name: "/etc/passwd", data: Buffer.from("b") },
      { name: "ok", data: Buffer.from("c"), offset: 0xffffffff, size: 0xffffffff },
    ]);
    const l = parseUnityWebData(buf);
    expect(l.entries[0]!.unsafeName).toBe("contiene ..");
    expect(l.entries[1]!.unsafeName).toBe("ruta absoluta");
    expect(l.entries[2]!.inBounds).toBe(false);
  });

  it("hostil: headerSize mentiroso, registros cortados y nombre gigante", () => {
    const base = buildWebData([{ name: "a", data: Buffer.from("1") }]);
    expect(parseUnityWebData(buildWebData([{ name: "a", data: Buffer.from("1") }], 0xffffff)).truncated).toBe(true);
    expect(parseUnityWebData(buildWebData([{ name: "a", data: Buffer.from("1") }], 4)).ok).toBe(false);
    expect(parseUnityWebData(base.subarray(0, 25)).truncated).toBe(true);
    const huge = Buffer.from(base);
    huge.writeUInt32LE(0x7fffffff, 28); // nameLength
    expect(() => parseUnityWebData(huge)).not.toThrow();
    expect(parseUnityWebData(huge).truncated).toBe(true);
    expect(parseUnityWebData(Buffer.from("no soy unity")).ok).toBe(false);
    expect(parseUnityWebData(Buffer.alloc(0)).ok).toBe(false);
  });

  it("cabecera UnityFS y boot.config", () => {
    expect(parseUnityFsHeader(unityFs("6000.0.23f1"))).toEqual({ format: 8, bundleVersion: "5.x.x", unityVersion: "6000.0.23f1" });
    expect(parseUnityFsHeader(Buffer.from("UnityFS\0\0\0\0\x08sin-cierre"))).toBeUndefined();
    const pairs = parseBootConfig(Buffer.from("player-connection-ip=10.0.0.1\nprofiler-enable=0\nhdr=0\n"));
    expect(devBootKeys(pairs)).toEqual(["player-connection-ip=10.0.0.1"]);
  });
});

describe("wasm", () => {
  it("lee imports, exports, memoria y secciones custom", () => {
    const w = parseWasm(buildWasm({ nameSection: true, shared: true, invokes: 2 }));
    expect(w.ok).toBe(true);
    expect(w.imports.filter((i) => i.name.startsWith("invoke_"))).toHaveLength(2);
    expect(importsByModule(w.imports)).toEqual([
      { module: "env", count: 3 },
      { module: "wasi_snapshot_preview1", count: 1 },
    ]);
    expect(w.exports.map((e) => `${e.name}:${e.kind}`)).toEqual(["main:func", "memory:memory"]);
    expect(w.memories[0]).toMatchObject({ initialPages: 4096, maxPages: 32768, shared: true, imported: false });
    expect(w.sections.some((s) => s.customName === "name")).toBe(true);
  });

  it("hostil: tamaños que mienten, LEB128 eterno y basura no lanzan", () => {
    const lying = Buffer.from([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, 2, 0xff, 0xff, 0x03]);
    const r = parseWasm(lying);
    expect(r.truncated).toBe(true);
    expect(parseWasm(Buffer.from([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff])).error).toBeDefined();
    expect(parseWasm(Buffer.from("no wasm")).ok).toBe(false);
    // import con nombre más largo que la sección
    const badImport = Buffer.from([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, ...section(2, [1, 100, 0x61])]);
    expect(() => parseWasm(badImport)).not.toThrow();
    expect(parseWasm(badImport).error).toMatch(/import/);
    // módulo «__proto__» no contamina prototipos
    expect(importsByModule([{ module: "__proto__", name: "x", kind: "func" }])).toEqual([{ module: "__proto__", count: 1 }]);
    expect(({} as Record<string, unknown>).x).toBeUndefined();
  });
});

describe("compresión", () => {
  it("detecta gzip por firma y Brotli por extensión/marca, y descomprime", async () => {
    const raw = Buffer.from("hola unity ".repeat(100));
    const gz = zlib.gzipSync(raw);
    expect(guessCompression("x.framework.js.gz", gz)).toMatchObject({ byExtension: "gzip", byMagic: "gzip" });
    expect(guessCompression("x.data", Buffer.from("UnityWebData1.0\0xxxx"))).toMatchObject({ byMagic: "none" });
    expect(guessCompression("x.wasm.unityweb", zlib.brotliCompressSync(raw))).toMatchObject({ unityweb: true });
    expect((await decompressCapped(gz, "gzip")).data.equals(raw)).toBe(true);
    expect((await decompressCapped(zlib.brotliCompressSync(raw), "br")).data.equals(raw)).toBe(true);
  });

  it("bomba de descompresión: corta por razón sin reservar el total", async () => {
    const bomb = zlib.gzipSync(Buffer.alloc(32 * 1024 * 1024));
    const r = await decompressCapped(bomb, "gzip");
    expect(r.capped).toBe(true);
    expect(r.cap).toMatch(/maxRatio/);
    expect(r.data.length).toBeLessThanOrEqual(Math.max(1024 * 1024, bomb.length * 200));
  });

  it("presupuesto compartido por build: razón agregada y total del núcleo", async () => {
    const budget = newBudget();
    // 600 KiB de ceros pasan solos (bajo el piso de 1 MiB) …
    const small = zlib.gzipSync(Buffer.alloc(600 * 1024));
    expect((await decompressCapped(small, "gzip", { budget })).capped).toBe(false);
    // … pero la segunda ya cruza la razón AGREGADA 200:1.
    const second = await decompressCapped(small, "gzip", { budget });
    expect(second.capped).toBe(true);
    expect(second.cap).toMatch(/maxRatio=200 \(agregada\)/);
    // Presupuesto agotado: el total de 512 MiB corta sin inflar nada.
    const full = { totalBytes: LIMITS.archive.maxTotalBytes, compressedBytes: LIMITS.archive.maxTotalBytes };
    const none = await decompressCapped(zlib.gzipSync(Buffer.from("x".repeat(1000))), "gzip", { budget: full });
    expect(none.capped).toBe(true);
    expect(none.cap).toMatch(/maxTotalBytes/);
  });

  it(".data comprimido: guarda solo índice + boot.config + cabecera UnityFS, no el archivo entero", async () => {
    const payload = randomBytes(3 * 1024 * 1024);
    const data = buildWebData([
      { name: "data.unity3d", data: Buffer.concat([unityFs("2022.3.60f1"), payload]) },
      { name: "boot.config", data: Buffer.from("player-connection-ip=10.1.1.1\n") },
    ]);
    const r = await inflateWebDataSelective(zlib.brotliCompressSync(data, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 1 } }), "br", {
      maxIndexBytes: 4 * 1024 * 1024,
      wanted: (idx) => {
        const l = parseUnityWebData(idx, Number.MAX_SAFE_INTEGER);
        return l.entries.map((e) => ({ key: e.rawName, start: e.offset, len: Math.min(e.size, 256) }));
      },
    });
    expect([r.cap, r.error]).toEqual([undefined, undefined]);
    expect(r.total).toBe(data.length);
    expect(r.index.length).toBeLessThan(200);
    expect(parseUnityFsHeader(r.slices.get("data.unity3d")!)?.unityVersion).toBe("2022.3.60f1");
    expect(r.slices.get("boot.config")!.toString()).toContain("10.1.1.1");
  });

  it("flujo truncado o corrupto: devuelve lo que sale, sin lanzar", async () => {
    let seed = 1;
    const noisy = Buffer.from(Array.from({ length: 400_000 }, () => (seed = (seed * 1103515245 + 12345) >>> 0) % 26 + 97));
    const gz = zlib.gzipSync(noisy);
    const part = await decompressCapped(gz.subarray(0, gz.length >> 1), "gzip");
    expect(part.data.length).toBeGreaterThan(0);
    expect(noisy.subarray(0, part.data.length).equals(part.data)).toBe(true);
    const br = zlib.brotliCompressSync(noisy);
    await expect(decompressCapped(br.subarray(0, br.length >> 1), "br")).resolves.toBeDefined();
    const junk = await decompressCapped(Buffer.from("esto no es gzip"), "gzip");
    expect(junk.error).toBeDefined();
  });
});

describe("config desde el HTML (sin ejecutar)", () => {
  it("pliega la plantilla por defecto de Unity (buildUrl + …, template literal)", () => {
    const cfg = extractUnityConfig(scanHtml(indexHtml()));
    expect(cfg.flavor).toBe("createUnityInstance");
    expect(cfg.via).toBe("ast");
    expect(cfg.values.dataUrl).toBe("Build/demo.data.br");
    expect(cfg.values.frameworkUrl).toBe("Build/demo.framework.js.gz");
    expect(cfg.loaderUrl).toBe("Build/demo.loader.js");
    expect(cfg.extraKeys).toContain("showBanner");
  });

  it("loader legado UnityLoader.instantiate + JSON", () => {
    const cfg = extractUnityConfig(scanHtml(`<script src="Build/UnityLoader.js"></script><script>var g = UnityLoader.instantiate("c", "Build/web.json");</script>`));
    expect(cfg.flavor).toBe("UnityLoader");
    expect(cfg.legacyJsonUrl).toBe("Build/web.json");
    expect(cfg.loaderUrl).toBe("Build/UnityLoader.js");
    const j = parseLegacyJson('{"dataUrl":"w.data.unityweb","wasmCodeUrl":"w.wasm.code.unityweb","unityVersion":"2019.4.1f1","developmentBuild":true,"TOTAL_MEMORY":268435456}');
    expect(j).toMatchObject({ unityVersion: "2019.4.1f1", developmentBuild: true, totalMemory: 268435456 });
    expect(parseLegacyJson("[1,2]")).toBeUndefined();
    expect(parseLegacyJson("{roto")).toBeUndefined();
  });

  it("respaldo por regex si el script no parsea; búsqueda lineal del loader", () => {
    const cfg = extractUnityConfig(scanHtml(`<script>var x = {{{ ; config = { dataUrl: "B/a.data", codeUrl: 'B/a.wasm' }; load("B/a.loader.js")</script>`));
    expect(cfg.via).toBe("regex");
    expect(cfg.values.dataUrl).toBe("B/a.data");
    expect(cfg.loaderUrl).toBe("B/a.loader.js");
    expect(quotedPathEndingWith("x".repeat(100_000) + '"a.loader.js', [".loader.js"])).toBeUndefined();
  });

  it("hostil: HTML sin cierre, scripts anidados hasta el infinito, base href e iframes", () => {
    const deep = "<script>" + "(".repeat(50_000) + "1" + ")".repeat(50_000) + "</script>";
    expect(() => extractUnityConfig(scanHtml(deep))).not.toThrow();
    const open = "<script>".repeat(10_000);
    const t0 = Date.now();
    expect(() => extractUnityConfig(scanHtml(open))).not.toThrow();
    expect(Date.now() - t0).toBeLessThan(2_000);
    const many = scanHtml(`<script>${"x".repeat(2 * 1024 * 1024)}</script>`.repeat(20));
    expect(many.inlineScripts.reduce((n, c) => n + c.length, 0)).toBeLessThanOrEqual(8 * 1024 * 1024);
    expect(many.truncated).toBe(true);
    const s = scanHtml(`<base href="https://cdn.example/b/"><iframe src="/play/x"></iframe><script src=a.loader.js></script>`);
    expect(s.baseHref).toBe("https://cdn.example/b/");
    expect(s.iframeSrcs).toEqual(["/play/x"]);
    expect(s.scriptSrcs).toEqual(["a.loader.js"]);
  });
});

describe("señales", () => {
  it("versiones de Unity y framework", () => {
    const v = findUnityVersions(Buffer.from("xx 2022.3.60f1 yy 6000.0.23f1 2022.3.60f1 5.x.x"));
    expect(v.get("2022.3.60f1")).toBe(2);
    expect(v.get("6000.0.23f1")).toBe(1);
    const f = frameworkSignals(FRAMEWORK);
    expect(f.initialMemoryBytes).toBe(268435456);
    expect(f.webglContexts).toContain("webgl2");
  });

  it("roles por nombre", () => {
    expect(roleOf("Build/a.data.br")).toBe("data");
    expect(roleOf("Build/a.wasm.gz")).toBe("code");
    expect(roleOf("Build/a.framework.js.unityweb")).toBe("framework");
    expect(roleOf("Build/a.loader.js")).toBe("loader");
    expect(roleOf("Build/UnityLoader.js")).toBe("loader");
    expect(roleOf("Build/a.symbols.json")).toBe("symbols");
    expect(roleOf("index.html")).toBeUndefined();
  });

  it("analyzeBuild sin archivos no lanza", async () => {
    const a = await analyzeBuild([], { mode: "path" });
    expect(a.findings.some((f) => f.id === "unity.missing_files")).toBe(true);
  });
});

// ---------------------------------------------------------------------------------------------
// Tool completo sobre el lab
// ---------------------------------------------------------------------------------------------

async function run(input: Record<string, unknown>): Promise<LensResult> {
  const out = await runTool(inspect, input);
  if (!out.ok) throw new Error(out.error);
  return out.result;
}

describe("lens_unity_webgl_inspect (path)", () => {
  it("build sintético: versión, compresión, UnityWebData, wasm, dev build y presupuesto", async () => {
    const r = await run({ path: "demo" });
    // oxlint-disable-next-line typescript/no-explicit-any
    const d = r.data as Record<string, any>;
    expect(d.unity.version).toBe("2022.3.60f1");
    expect(d.unity.backend).toMatch(/IL2CPP/);
    expect(d.unity.heap_initial_bytes).toBe(268435456);
    expect(d.unity.development_build.verdict).toBe("sí");
    const pesos = d.pesos as Array<Record<string, unknown>>;
    expect(pesos.map((p) => [p.rol, p.compresion_archivo])).toEqual([
      ["loader", "none"],
      ["framework", "gzip"],
      ["code", "none"],
      ["data", "br"],
    ]);
    expect(d.webdata.entries.map((e: { name: string }) => e.name)).toContain("Il2CppData/Metadata/global-metadata.dat");
    expect(d.webdata.streaming_assets_inside).toBe(1);
    expect(d.wasm.invoke_imports).toBe(3);
    const ids = r.findings.map((f) => f.id);
    expect(ids).toEqual(expect.arrayContaining(["unity.wasm_symbols", "unity.development_build", "unity.autoconnect_profiler", "unity.boot_config_ip", "unity.exceptions_enabled"]));
    expect(ids).not.toContain("unity.weight_over_budget");
    expect(d.presupuesto_orbi.fuente).toMatch(/estándar XR interno de MBC/);
    // Texto del objetivo saneado: sin bidi y con el secreto redactado.
    const json = JSON.stringify(r);
    expect(json).not.toContain("\u202E");
    expect(json).not.toContain(AWS);
    expect(r.untrusted.some((u) => u.label.includes("boot.config"))).toBe(true);
  });

  it("hostil: config que sale del build, wasm roto y .data con ../ y offsets fuera de rango", async () => {
    const r = await run({ path: "hostil" });
    // oxlint-disable-next-line typescript/no-explicit-any
    const d = r.data as Record<string, any>;
    expect(d.notas.join(" ")).toMatch(/sale de la carpeta|URL externa/);
    expect(JSON.stringify(r)).not.toContain("no debe leerse");
    const ids = r.findings.map((f) => f.id);
    expect(ids).toContain("unity.webdata_unsafe_name");
    expect(ids).toContain("unity.webdata_out_of_range");
    expect(d.wasm.ok === false || typeof d.wasm.error === "string").toBe(true);
  });

  it("bomba en .data.br: corta por tope y lo informa en limits_hit", async () => {
    const r = await run({ path: "bomba/Build" });
    expect(r.limits_hit.some((l) => /archive\.maxRatio/.test(l))).toBe(true);
  });

  it("entradas inválidas y rutas fuera del lab no lanzan", async () => {
    expect((await runTool(inspect, {})).ok).toBe(false);
    expect((await runTool(inspect, { path: "a", url: "https://example.com" })).ok).toBe(false);
    const escape = await runTool(inspect, { path: "../outside" });
    expect(escape.ok).toBe(false);
    if (!escape.ok) expect(escape.error).toMatch(/sale del lab/);
    const ssrf = await runTool(inspect, { url: "http://127.0.0.1/index.html" });
    expect(ssrf.ok).toBe(false);
    if (!ssrf.ok) expect(ssrf.error).toMatch(/no pública|bloquead/);
  });
});

// ---------------------------------------------------------------------------------------------
// Cortesía de red, /play y cruce de dominio (review WALLS #4)
// ---------------------------------------------------------------------------------------------

/** Red falsa: mapa URL → (status, cuerpo). Registra el orden de pedidos. */
function fakeNet(routes: Record<string, [number, string | Buffer]>) {
  const calls: string[] = [];
  const fetch = async (url: string): Promise<FetchResult> => {
    calls.push(url);
    const [status, body] = routes[url] ?? [404, ""];
    const buf = Buffer.isBuffer(body) ? body : Buffer.from(body);
    return { url, status, headers: { "content-length": String(buf.length) }, body: buf, bytes: buf.length, truncated: false, redirects: [], address: "203.0.114.1" };
  };
  return { calls, fetch };
}

describe("robots.txt y cortesía", () => {
  it("parsea grupos, comodines y el más largo gana", () => {
    const rules = parseRobots("User-agent: *\nDisallow: /privado\nAllow: /privado/publico\nDisallow: /*.data$\n\nUser-agent: otro\nDisallow: /");
    expect(robotsAllows(rules, "/privado/x")).toBe(false);
    expect(robotsAllows(rules, "/privado/publico/a")).toBe(true);
    expect(robotsAllows(rules, "/Build/a.data")).toBe(false);
    expect(robotsAllows(rules, "/Build/a.data.br")).toBe(true);
    expect(robotsAllows(parseRobots("User-agent: MBC-Lens\nDisallow: /\nUser-agent: *\nAllow: /"), "/x")).toBe(false);
  });

  it("dominio registrable aproximado", () => {
    expect(registrableDomain("hub.metabuild.city")).toBe("metabuild.city");
    expect(registrableDomain("abcd.supabase.co")).toBe("abcd.supabase.co");
    expect(registrableDomain("a.static.hf.space")).toBe("a.static.hf.space");
    expect(registrableDomain("x.y.co.uk")).toBe("y.co.uk");
  });

  it("pausa 1 s por host, respeta robots (5xx = no) y corta por tope de host", async () => {
    let now = 0;
    const slept: number[] = [];
    const net = fakeNet({
      "https://a.example/robots.txt": [200, "User-agent: *\nDisallow: /no"],
      "https://a.example/1": [200, "x"],
      "https://a.example/2": [200, "y"],
      "https://b.example/robots.txt": [503, ""],
    });
    const p = new PoliteFetcher({ fetch: net.fetch, now: () => now, sleep: async (ms) => { slept.push(ms); now += ms; }, maxPerHost: 3 });
    await p.get("https://a.example/1");
    await p.get("https://a.example/2");
    expect(slept.every((ms) => ms > 0 && ms <= 1000)).toBe(true);
    expect(slept.length).toBe(2); // robots → 1 → 2: dos esperas
    await expect(p.get("https://a.example/no")).rejects.toMatchObject({ code: "robots" });
    await expect(p.get("https://a.example/3")).rejects.toMatchObject({ code: "host_cap" });
    await expect(p.get("https://b.example/x")).rejects.toMatchObject({ code: "robots" });
    expect(net.calls).not.toContain("https://a.example/no");
  });
});

describe("modo url sin red real", () => {
  const html = (base: string) => `<base href="${base}"><script>createUnityInstance(c,{dataUrl:"Build/a.data",codeUrl:"Build/a.wasm",frameworkUrl:"Build/a.framework.js"})</script>`;
  const opts = (fetcher: PoliteFetcher, allowCrossOrigin: boolean) => ({
    maxTotalBytes: 10 * 1024 * 1024,
    followIframe: true,
    allowCrossOrigin,
    signal: new AbortController().signal,
    runDir: async () => {
      throw new Error("sin disco en este test");
    },
    fetcher,
  });
  const quiet = (fetch: (u: string) => Promise<FetchResult>) => new PoliteFetcher({ fetch, sleep: async () => undefined });

  it("base href a otro dominio: hallazgo y no se descarga sin allow_cross_origin", async () => {
    const net = fakeNet({ "https://www.site.example/p": [200, html("https://cdn.otro.example/x/")] });
    const acq = await acquireFromUrl("https://www.site.example/p", opts(quiet(net.fetch), false));
    expect(acq.findings.map((f) => f.id)).toContain("unity.cross_origin_blocked");
    expect(acq.files).toHaveLength(0);
    expect(net.calls.some((u) => u.startsWith("https://cdn.otro.example/x/Build"))).toBe(false);
  });

  it("con allow_cross_origin sigue y lo anota", async () => {
    const data = buildWebData([{ name: "data.unity3d", data: unityFs("2022.3.60f1") }]);
    const net = fakeNet({
      "https://www.site.example/p": [200, html("https://cdn.otro.example/x/")],
      "https://cdn.otro.example/x/Build/a.data": [200, data],
      "https://cdn.otro.example/x/Build/a.wasm": [200, buildWasm()],
      "https://cdn.otro.example/x/Build/a.framework.js": [200, FRAMEWORK],
    });
    const acq = await acquireFromUrl("https://www.site.example/p", opts(quiet(net.fetch), true));
    expect(acq.findings.map((f) => f.id)).toContain("unity.cross_origin");
    expect(acq.files.map((f) => f.role).sort()).toEqual(["code", "data", "framework"]);
    expect(net.calls).toContain("https://cdn.otro.example/robots.txt");
  });

  it("iframe a otro dominio: no se sigue sin permiso; /play nunca", async () => {
    const net = fakeNet({
      "https://www.site.example/p": [200, `<iframe src="https://juego.otro.example/index.html"></iframe>`],
      "https://www.site.example/q": [200, `<iframe src="https://hub.metabuild.city/metaversos/x/play"></iframe>`],
    });
    const a = await acquireFromUrl("https://www.site.example/p", opts(quiet(net.fetch), false));
    expect(a.findings.map((f) => f.id)).toContain("unity.cross_origin_blocked");
    expect(net.calls).not.toContain("https://juego.otro.example/index.html");
    const b = await acquireFromUrl("https://www.site.example/q", opts(quiet(net.fetch), true));
    expect(b.notes.join(" ")).toMatch(/visita/);
    expect(net.calls.some((u) => u.includes("hub.metabuild.city"))).toBe(false);
  });

  it("el tool rechaza hub.metabuild.city/…/play y sugiere Storage", async () => {
    expect(isHubPlayUrl("https://hub.metabuild.city/metaversos/lobby-mbc/play?mbcTp=1,2,3")).toBe(true);
    expect(isHubPlayUrl("https://hub.metabuild.city/metaversos/lobby-mbc")).toBe(false);
    const out = await runTool(inspect, { url: "https://hub.metabuild.city/metaversos/lobby-mbc/play" });
    expect(out.ok).toBe(false);
    if (!out.ok) expect(out.error).toMatch(/Storage/);
  });
});
