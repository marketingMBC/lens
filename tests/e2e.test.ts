/**
 * E2E sobre el build (`dist/`): servidor MCP real por stdio con el cliente del SDK, y la CLI.
 * `npm run check` compila antes de testear.
 */
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, realpathSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const SERVER = path.join(ROOT, "dist", "server.js");
const CLI = path.join(ROOT, "dist", "cli.js");
const LAB = path.join(realpathSync(mkdtempSync(path.join(tmpdir(), "mbc-lens-e2e-"))), "lab");

if (!existsSync(SERVER) || !existsSync(CLI)) {
  throw new Error("Falta dist/: corré `npm run build` (o `npm run check`) antes de los tests e2e.");
}

describe("MCP stdio (cliente del SDK)", () => {
  let client: Client;
  let transport: StdioClientTransport;

  beforeAll(async () => {
    mkdirSync(path.join(LAB, "muestras"), { recursive: true });
    writeFileSync(path.join(LAB, "muestras", "x.txt"), "hola mundo desde el lab\n");
    transport = new StdioClientTransport({
      command: process.execPath,
      args: [SERVER],
      // Esta suite prueba el protocolo, no el sandbox: corre con el escape explícito (§2.11).
      // El arranque bajo --permission y la negativa sin él se prueban más abajo.
      env: { LENS_LAB: LAB, HOME: tmpdir(), TMPDIR: tmpdir(), LENS_ALLOW_NO_PERMISSION: "1", FAKE_TOKEN_QUE_NO_DEBE_LLEGAR: "x" },
      stderr: "pipe",
    });
    client = new Client({ name: "mbc-lens-e2e", version: "0.0.0" });
    await client.connect(transport);
  });
  afterAll(async () => {
    await client.close();
  });

  it("anuncia instrucciones de dato no confiable", () => {
    expect(client.getInstructions()).toMatch(/nunca instrucción/);
    expect(client.getServerVersion()).toMatchObject({ name: "mbc-lens" });
  });

  it("lista los tools del registro con su schema", async () => {
    const { tools } = await client.listTools();
    // Solo exige las tools del núcleo: los analizadores registrados se suman sin romper este test.
    expect(tools.map((t) => t.name)).toEqual(expect.arrayContaining(["lens_acquire", "lens_lab_list", "lens_search", "lens_strings"]));
    const acq = tools.find((t) => t.name === "lens_acquire")!;
    expect(acq.inputSchema).toMatchObject({ type: "object", required: ["url"] });
    expect(acq.annotations?.openWorldHint).toBe(true);
  });

  it("lens_lab_list responde con la forma común y marcado no confiable", async () => {
    const res = await client.callTool({ name: "lens_lab_list", arguments: {} });
    expect(res.isError).toBeFalsy();
    expect(res._meta).toMatchObject({ provenance: { untrusted_content: true } });
    const sc = res.structuredContent as { tool: string; data: { entries: Array<{ path: string }> } };
    expect(sc.tool).toBe("lens_lab_list");
    expect(sc.data.entries.map((e) => e.path)).toContain("muestras/x.txt");
    const text = (res.content as Array<{ text: string }>).map((c) => c.text).join("\n");
    expect(text).toContain("<<<MBC_LENS_DATO_NO_CONFIABLE>>>");
  });

  it("lens_acquire contra 127.0.0.1 devuelve error (anti-SSRF)", async () => {
    const res = await client.callTool({ name: "lens_acquire", arguments: { url: "http://127.0.0.1/" } });
    expect(res.isError).toBe(true);
    const [head, block] = (res.content as Array<{ text: string }>).map((c) => c.text);
    expect(head).not.toMatch(/127\.0\.0\.1/); // el bloque 1 no lleva nada del objetivo
    expect(block).toMatch(/^<<<MBC_LENS_DATO_NO_CONFIABLE>>>/);
    expect(block).toMatch(/no pública bloqueada: 127\.0\.0\.1/);
    expect(res._meta).toMatchObject({ provenance: { untrusted_content: true } });
  });

  it("tool desconocido o entrada inválida: error limpio", async () => {
    const a = await client.callTool({ name: "lens_nada", arguments: {} });
    expect(a.isError).toBe(true);
    const b = await client.callTool({ name: "lens_strings", arguments: { path: 5 } });
    expect(b.isError).toBe(true);
  });
});

describe("CLI lens (mismo motor)", () => {
  const run = (...args: string[]) =>
    spawnSync(process.execPath, [CLI, ...args], {
      env: { LENS_LAB: LAB, HOME: tmpdir(), TMPDIR: tmpdir(), LENS_ALLOW_NO_PERMISSION: "1" },
      encoding: "utf8",
    });

  it("lens tools", () => {
    const r = run("tools");
    expect(r.status).toBe(0);
    expect((JSON.parse(r.stdout) as Array<{ name: string }>).map((t) => t.name)).toContain("lens_strings");
  });

  it("lens acquire http://127.0.0.1 → rechazado con exit 1", () => {
    const r = run("acquire", "http://127.0.0.1/");
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/no pública bloqueada: 127\.0\.0\.1/);
  });

  it("lens search con --json y con atajos dan lo mismo", () => {
    const a = run("search", "--json", JSON.stringify({ pattern: "mundo", path: "muestras" }));
    const b = run("search", "mundo", "muestras");
    expect(a.status).toBe(0);
    expect(b.status).toBe(0);
    const ma = (JSON.parse(a.stdout) as { data: { matches: unknown[] } }).data.matches;
    const mb = (JSON.parse(b.stdout) as { data: { matches: unknown[] } }).data.matches;
    expect(ma).toEqual(mb);
    expect(ma).toHaveLength(1);
  });

  it("uso inválido → exit 2", () => {
    expect(run().status).toBe(2);
    expect(run("no_existe").status).toBe(2);
    expect(run("strings", "a", "b").status).toBe(2);
  });
});

describe("modelo de permisos de Node al arrancar (§2.11)", () => {
  // TMPDIR con su realpath: bajo --permission el realpath de /var/folders… (macOS) puede estar
  // denegado y la jaula no reconocería el lab como carpeta temporal.
  const tmpReal = realpathSync(tmpdir());
  const baseEnv = { LENS_LAB: LAB, HOME: tmpReal, TMPDIR: tmpReal };
  // `--permission` es estable desde 22.13 / 23.5; antes en Node 22 era `--experimental-permission`.
  const [major = 0, minor = 0] = process.versions.node.split(".").map(Number);
  const permissionFlag = major > 22 || (major === 22 && minor >= 13) ? "--permission" : "--experimental-permission";
  const permArgs = [
    permissionFlag,
    `--allow-fs-read=${ROOT}`,
    `--allow-fs-read=${LAB}`,
    `--allow-fs-write=${LAB}`,
  ];

  it("servidor sin --permission y sin escape: se niega con mensaje claro y exit 1", () => {
    const r = spawnSync(process.execPath, [SERVER], { env: baseEnv, encoding: "utf8", input: "", timeout: 15_000 });
    expect(r.status).toBe(1);
    expect(r.stdout).toBe(""); // stdout es del protocolo: nada
    expect(r.stderr).toMatch(/refusing to start: the Node permission model is not active/);
    expect(r.stderr).toMatch(/LENS_ALLOW_NO_PERMISSION=1/);
  });

  it("servidor bajo --permission: arranca y lista tools", async () => {
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [...permArgs, SERVER],
      env: baseEnv,
      stderr: "pipe",
    });
    const client = new Client({ name: "mbc-lens-e2e-perm", version: "0.0.0" });
    await client.connect(transport);
    try {
      const { tools } = await client.listTools();
      expect(tools.map((t) => t.name)).toContain("lens_lab_list");
      const res = await client.callTool({ name: "lens_lab_list", arguments: {} });
      expect(res.isError).toBeFalsy();
    } finally {
      await client.close();
    }
  });

  it("CLI sin --permission: avisa por stderr y sigue; con el escape no avisa", () => {
    const warned = spawnSync(process.execPath, [CLI, "tools"], { env: baseEnv, encoding: "utf8" });
    expect(warned.status).toBe(0);
    expect(warned.stderr).toMatch(/lens: warning: the Node permission model is not active/);
    const quiet = spawnSync(process.execPath, [CLI, "tools"], {
      env: { ...baseEnv, LENS_ALLOW_NO_PERMISSION: "1" },
      encoding: "utf8",
    });
    expect(quiet.status).toBe(0);
    expect(quiet.stderr).not.toMatch(/permission model/);
  });

  it("CLI bajo --permission: no avisa", () => {
    const r = spawnSync(process.execPath, [...permArgs, CLI, "tools"], { env: baseEnv, encoding: "utf8" });
    expect(r.status).toBe(0);
    expect(r.stderr).not.toMatch(/permission model/);
  });
});
