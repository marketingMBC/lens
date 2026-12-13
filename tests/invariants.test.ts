/**
 * Invariantes de SPEC §2 verificadas mecánicamente. Si una falla, el PR no se mergea.
 */
import { readdirSync, readFileSync, statSync } from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

import { ALLOWED_IMPORTS, checkSource } from "./helpers/ast.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const SRC = path.join(ROOT, "src");

function walk(dir: string, skip: (p: string) => boolean = () => false): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const p = path.join(dir, name);
    if (skip(p)) continue;
    const st = statSync(p);
    if (st.isDirectory()) out.push(...walk(p, skip));
    else out.push(p);
  }
  return out;
}

/**
 * El grep corre sobre el fuente CRUDO (comentarios incluidos): quitar comentarios con regex tenía un
 * hueco (un string "/*" seguido de un string "*\/" borraba el código entre ambos). Es un cable
 * trampa; la defensa principal es el chequeo de AST sobre dist/ (más abajo) y las banderas de
 * Node en examples/mcp.json.
 */
const raw = (code: string) => code;

const srcFiles = walk(SRC).filter((f) => f.endsWith(".ts"));

describe("§2.1 nunca ejecuta lo que analiza", () => {
  const FORBIDDEN: Array<[string, RegExp]> = [
    ["child_process", /child_process/],
    ["eval(", /(^|[^\w.])eval\s*\(/],
    ["new Function", /new\s+Function\b/],
    ["Function(", /(^|[^\w.])Function\s*\(/],
    ["vm", /from\s+["'](node:)?vm["']|require\(\s*["'](node:)?vm["']/],
    ["worker_threads", /worker_threads/],
    ["cluster", /from\s+["'](node:)?cluster["']/],
    ["import() dinámico", /(^|[^\w.])import\s*\(/],
    ["require()", /(^|[^\w.])require\s*\(/],
    ["createRequire", /createRequire/],
    ["node:module", /from\s+["'](node:)?module["']/],
    ["navegador headless", /puppeteer|playwright|chromium|selenium|webdriver/i],
    ["process.binding / dlopen", /process\.(binding|dlopen)|\bdlopen\b/],
    ["setTimeout/setInterval con string", /set(Timeout|Interval)\s*\(\s*["'`]/],
  ];

  it("src/ tiene archivos", () => {
    expect(srcFiles.length).toBeGreaterThan(10);
  });

  for (const [label, re] of FORBIDDEN) {
    it(`no aparece: ${label}`, () => {
      const hits = srcFiles.filter((f) => re.test(raw(readFileSync(f, "utf8")))).map((f) => path.relative(ROOT, f));
      expect(hits).toEqual([]);
    });
  }

  it("sin caracteres bidi/invisibles en el código fuente (Trojan Source)", () => {
    const re = /[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF\u00AD]/;
    const hits = srcFiles.filter((f) => re.test(readFileSync(f, "utf8"))).map((f) => path.relative(ROOT, f));
    expect(hits).toEqual([]);
  });
});

describe("§2.1 sobre el AST de dist/ (acorn)", () => {
  const DIST = path.join(ROOT, "dist");
  it("dist/ existe (corré npm run build o npm run check)", () => {
    expect(readdirSync(DIST).length).toBeGreaterThan(0);
  });

  it("ningún archivo de dist/ tiene construcciones prohibidas ni imports fuera de la allowlist", () => {
    const files = walk(DIST).filter((f) => f.endsWith(".js"));
    expect(files.length).toBeGreaterThan(10);
    const violations = files.flatMap((f) => checkSource(readFileSync(f, "utf8")).map((v) => `${path.relative(ROOT, f)}: ${v.rule} · ${v.snippet}`));
    expect(violations).toEqual([]);
  });

  it("el chequeo atrapa las 4 formas ofuscadas del PoC de WALLS y las clásicas", () => {
    const evil = [
      'globalThis["ev"+"al"]("1");',
      '(async()=>{}).constructor("return 1")();',
      'Reflect.get(globalThis, "Function")("return 1")();',
      'process["bind"+"ing"]("fs");',
      'import("./x.js");',
      'eval("1");',
      'new Function("return 1");',
      'import { exec } from "node:child_process";',
      'import * as fs from "fs";',
      'const m = "child_" + "process"; const n = "vm";',
      'process.binding("fs");',
      'const k = `worker_threads`;',
      // segunda vuelta de WALLS: alias, destructuring y reflexión
      'const p = process; p["bind" + "ing"]("fs");',
      'const { binding } = process; binding("fs");',
      'Object.getOwnPropertyDescriptor(Object.getPrototypeOf(async function () {}), "cons" + "tructor").value("return 1");',
      'f(process);',
      'process.binding;',
    ];
    for (const code of evil) expect(checkSource(code).length, code).toBeGreaterThan(0);
    expect(checkSource('import { z } from "zod"; const x = { constructor: 1, eval: 2, process: 3 }; x.eval; x.process;')).toEqual([]);
    expect(checkSource("process.env.X; process.argv[1]; process.stdout.write('x'); process.exitCode = 1;")).toEqual([]);
  });

  it("la allowlist de imports no incluye módulos de ejecución", () => {
    for (const bad of ["node:child_process", "node:vm", "node:worker_threads", "node:module", "child_process"]) {
      expect(ALLOWED_IMPORTS.has(bad)).toBe(false);
    }
  });
});

describe("§2.2 entorno limpio", () => {
  it("server.ts y cli.ts importan core/env-init PRIMERO", () => {
    for (const f of ["server.ts", "cli.ts"]) {
      const code = raw(readFileSync(path.join(SRC, f), "utf8"));
      const firstImport = /^\s*import\s[^;]*;/m.exec(code)?.[0] ?? "";
      expect(firstImport.trim(), f).toBe('import "./core/env-init.js";');
    }
  });

  it("al importar el servidor, process.env queda solo con la allowlist", async () => {
    process.env.GITHUB_TOKEN = "falso-para-test";
    process.env.NOTION_MBC_TOKEN = "falso-para-test";
    process.env.NODE_OPTIONS = "--require=/tmp/x.js";
    const saved = { ...process.env };
    try {
      const mod = await import("../src/server.js");
      expect(typeof mod.buildServer).toBe("function");
      const keys = Object.keys(process.env);
      expect(keys.filter((k) => !["LENS_LAB", "LENS_MAX_BYTES", "NODE_ENV", "HOME", "TMPDIR"].includes(k))).toEqual([]);
      expect(process.env.GITHUB_TOKEN).toBeUndefined();
    } finally {
      Object.assign(process.env, saved); // devolvemos el entorno al runner de tests
    }
  });
});

describe("§2.8 solo stdio", () => {
  it("no hay servidores HTTP, puertos ni transportes de red en src/", () => {
    const re = /\.listen\s*\(|createServer\s*\(|StreamableHTTP|SSEServerTransport|from\s+["'](express|hono|@hono\/[^"']+|ws)["']|server\/(sse|streamableHttp|websocket)/;
    const hits = srcFiles
      .filter((f) => !f.endsWith(".test.ts"))
      .filter((f) => re.test(raw(readFileSync(f, "utf8"))))
      .map((f) => path.relative(ROOT, f));
    expect(hits).toEqual([]);
  });

  it("el servidor usa StdioServerTransport", () => {
    expect(readFileSync(path.join(SRC, "server.ts"), "utf8")).toMatch(/new StdioServerTransport\(\)/);
  });
});

describe("§2.9 dependencias mínimas y fijadas", () => {
  const pkg = JSON.parse(readFileSync(path.join(ROOT, "package.json"), "utf8")) as {
    dependencies?: Record<string, string>;
    devDependencies?: Record<string, string>;
    optionalDependencies?: Record<string, string>;
    peerDependencies?: Record<string, string>;
    scripts?: Record<string, string>;
  };
  const RUNTIME_ALLOWED = ["@modelcontextprotocol/sdk", "zod", "fflate", "acorn", "acorn-walk"];
  // Herramientas de desarrollo (no se instalan con `npm ci --omit=dev`). Sumar una requiere justificar en el PR.
  const DEV_ALLOWED = ["typescript", "vitest", "@types/node", "oxlint"];
  const EXACT = /^\d+\.\d+\.\d+$/;

  it("runtime: solo las permitidas", () => {
    expect(Object.keys(pkg.dependencies ?? {}).filter((d) => !RUNTIME_ALLOWED.includes(d))).toEqual([]);
    expect(pkg.optionalDependencies ?? {}).toEqual({});
    expect(pkg.peerDependencies ?? {}).toEqual({});
  });

  it("dev: solo las permitidas", () => {
    expect(Object.keys(pkg.devDependencies ?? {}).filter((d) => !DEV_ALLOWED.includes(d))).toEqual([]);
  });

  it("todas con versión exacta", () => {
    const all = { ...pkg.dependencies, ...pkg.devDependencies };
    expect(Object.entries(all).filter(([, v]) => !EXACT.test(v))).toEqual([]);
  });

  it("package-lock.json commiteado y coherente con package.json", () => {
    const lock = JSON.parse(readFileSync(path.join(ROOT, "package-lock.json"), "utf8")) as {
      lockfileVersion: number;
      packages: Record<string, { version?: string; dependencies?: Record<string, string>; devDependencies?: Record<string, string> }>;
    };
    expect(lock.lockfileVersion).toBeGreaterThanOrEqual(3);
    const root = lock.packages[""]!;
    expect(root.dependencies ?? {}).toEqual(pkg.dependencies ?? {});
    expect(root.devDependencies ?? {}).toEqual(pkg.devDependencies ?? {});
    for (const [name, version] of Object.entries({ ...pkg.dependencies, ...pkg.devDependencies })) {
      expect(lock.packages[`node_modules/${name}`]?.version, name).toBe(version);
    }
  });

  it(".npmrc con ignore-scripts=true", () => {
    const npmrc = readFileSync(path.join(ROOT, ".npmrc"), "utf8");
    expect(npmrc).toMatch(/^ignore-scripts=true$/m);
  });

  it("sin scripts de ciclo de vida que corran al instalar", () => {
    const life = ["preinstall", "install", "postinstall", "prepare", "prepublish", "preprepare", "postprepare"];
    expect(Object.keys(pkg.scripts ?? {}).filter((s) => life.includes(s))).toEqual([]);
  });
});

describe("§2.10 sin binarios de terceros en el repo", () => {
  it("todos los archivos versionables son texto", () => {
    const skip = (p: string) => /[/\\](node_modules|dist|\.git|coverage|\.lens-lab)$/.test(p);
    const files = walk(ROOT, skip);
    const binary = files.filter((f) => {
      const head = readFileSync(f).subarray(0, 8192);
      return head.includes(0);
    });
    expect(binary.map((f) => path.relative(ROOT, f))).toEqual([]);
  });
});

describe("§3 registro y contrato de tools", () => {
  it("cada tool: nombre lens_*, «no ejecuta» y costo en la descripción, sin duplicados", async () => {
    const { allTools } = await import("../src/analyzers/registry.js");
    const tools = allTools();
    expect(tools.length).toBeGreaterThan(0);
    for (const t of tools) {
      expect(t.name).toMatch(/^lens_[a-z0-9]+(_[a-z0-9]+)*$/);
      expect(t.description).toMatch(/no ejecuta/i);
      expect(t.description).toMatch(/costo/i);
    }
    expect(new Set(tools.map((t) => t.name)).size).toBe(tools.length);
  });
});

describe("versión", () => {
  it("LENS_VERSION coincide con package.json", async () => {
    const { LENS_VERSION } = await import("../src/core/result.js");
    const pkg = JSON.parse(readFileSync(path.join(ROOT, "package.json"), "utf8")) as { version: string };
    expect(LENS_VERSION).toBe(pkg.version);
  });
});
