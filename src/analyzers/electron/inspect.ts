/**
 * `lens_electron_inspect`: análisis estático de una app Electron del lab (`.app` de macOS, carpeta
 * `resources`, carpeta de instalación Windows/Linux o un `.asar` suelto).
 *
 * Lee el `app.asar` con el parser de `core/archive.ts` (header + offsets, sin extraer salvo
 * `extract: true` con topes), el `package.json`, la versión de Electron y de Chrome (Info.plist del
 * framework o bytes del binario), los fuses, los flags de `webPreferences` y otros puntos de
 * seguridad del JS propio (AST con acorn: nunca se evalúa), protocolos, auto-update, endpoints y
 * secretos. NUNCA ejecuta la app, ni su JS, ni sus módulos nativos.
 *
 * El análisis JS profundo es de `lens_javascript_analyze`: este tool deja el main y los preload en
 * `runs/<id>/asar/` y los lista en `artifacts` para que el agente lo llame.
 */
import { createHash } from "node:crypto";
import * as path from "node:path";
import { z } from "zod";

import { ArchiveError, type AsarEntry, listAsar, readAsarFile } from "../../core/archive.js";
import { labRoot, labRelative, readLabFile, resolveInLab, walkLab, writeRunFile } from "../../core/jail.js";
import { LIMITS } from "../../core/limits.js";
import type { Finding, Severity } from "../../core/result.js";
import { scanSecrets } from "../../core/secrets.js";
import { defineTool } from "../../core/tool.js";
import { clean, untrusted } from "../../core/untrusted.js";
import { findAll, latin1 } from "../binary/bytes.js";
import { analyzeBinary } from "../binary/inspect.js";
import { arr, dict, isDict, parsePlist, type PlistDict, str } from "../shared/plist.js";
import { readFuses, type FuseReport } from "./fuses.js";
import { mergeScans, scanElectronJs, SECURITY_FLAGS } from "./jsscan.js";

// ---------------------------------------------------------------------------------------------
// Fuente de archivos de la app: asar en memoria o carpeta del lab
// ---------------------------------------------------------------------------------------------

interface AppFile {
  /** Ruta dentro de la app (`/`), validada por listAsar o relativa a la carpeta. */
  path: string;
  size: number;
  /** Para asar: la entrada; para carpeta: ruta absoluta interna (nunca se devuelve). */
  entry?: AsarEntry;
  abs?: string;
  unpacked?: boolean;
}

interface AppSource {
  kind: "asar" | "dir";
  files: AppFile[];
  read(f: AppFile, max: number): Promise<Buffer | undefined>;
  rejected: Array<{ rawName: string; reason: string }>;
  limits: string[];
  links: number;
}

async function asarSource(asarAbs: string, buf: Buffer): Promise<AppSource> {
  const listing = listAsar(buf);
  const files: AppFile[] = [];
  let links = 0;
  for (const e of listing.entries) {
    if (e.kind === "link") links++;
    if (e.kind !== "file") continue;
    files.push({ path: e.path, size: e.size ?? 0, entry: e, ...(e.unpacked ? { unpacked: true } : {}) });
  }
  return {
    kind: "asar",
    files,
    rejected: listing.rejected,
    limits: listing.limitsHit,
    links,
    async read(f, max) {
      if (f.size > max) return undefined;
      if (f.unpacked) {
        // app.asar.unpacked/<ruta>: la ruta ya pasó la validación de segmentos de listAsar.
        try {
          return (await readLabFile(`${asarAbs}.unpacked/${f.path}`, max)).data;
        } catch {
          return undefined;
        }
      }
      try {
        return readAsarFile(buf, f.entry!, max);
      } catch {
        return undefined;
      }
    },
  };
}

async function dirSource(dirAbs: string): Promise<AppSource> {
  const { entries, limitsHit } = await walkLab(dirAbs, { maxDepth: LIMITS.lab.maxDepth, maxEntries: LIMITS.lab.maxListEntries });
  const files: AppFile[] = [];
  for (const e of entries) {
    if (e.kind !== "file") continue;
    const rel = path.relative(dirAbs, e.abs).split(path.sep).join("/");
    if (rel.startsWith("..")) continue;
    files.push({ path: rel, size: e.bytes ?? 0, abs: e.abs });
  }
  return {
    kind: "dir",
    files,
    rejected: [],
    limits: limitsHit,
    links: entries.filter((e) => e.kind === "symlink").length,
    async read(f, max) {
      if (f.size > max || !f.abs) return undefined;
      try {
        return (await readLabFile(f.abs, max)).data;
      } catch {
        return undefined;
      }
    },
  };
}

// ---------------------------------------------------------------------------------------------
// Ubicación de las piezas (layout)
// ---------------------------------------------------------------------------------------------

async function existsAbs(p: string): Promise<string | undefined> {
  try {
    return await resolveInLab(p, { mustExist: true });
  } catch {
    return undefined;
  }
}

interface Layout {
  /** Raíz del `.app` (macOS) si aplica. */
  appRoot?: string;
  /** Carpeta de instalación Windows/Linux (contiene `resources/`). */
  installRoot?: string;
  resources?: string;
  asar?: string;
  appDir?: string;
}

async function findLayout(input: string): Promise<Layout | undefined> {
  const abs = await resolveInLab(input, { mustExist: true });
  const { entries } = await walkLab(abs, { maxDepth: 1, maxEntries: 5 });
  const isFile = entries.length === 1 && entries[0]!.abs === abs && entries[0]!.kind === "file";
  if (isFile) {
    const resources = path.dirname(abs);
    const l: Layout = { asar: abs, resources };
    if (resources.endsWith(`${path.sep}Contents${path.sep}Resources`)) l.appRoot = path.dirname(path.dirname(resources));
    else if (path.basename(resources).toLowerCase() === "resources") l.installRoot = path.dirname(resources);
    return l;
  }
  const tries: Array<[string, (p: string) => Layout]> = [
    [path.join(abs, "Contents", "Resources", "app.asar"), (p) => ({ appRoot: abs, resources: path.dirname(p), asar: p })],
    [path.join(abs, "app.asar"), (p) => ({ resources: abs, asar: p, ...(abs.endsWith(`${path.sep}Contents${path.sep}Resources`) ? { appRoot: path.dirname(path.dirname(abs)) } : {}) })],
    [path.join(abs, "resources", "app.asar"), (p) => ({ installRoot: abs, resources: path.dirname(p), asar: p })],
    [path.join(abs, "Contents", "Resources", "app", "package.json"), (p) => ({ appRoot: abs, resources: path.dirname(path.dirname(p)), appDir: path.dirname(p) })],
    [path.join(abs, "resources", "app", "package.json"), (p) => ({ installRoot: abs, resources: path.dirname(path.dirname(p)), appDir: path.dirname(p) })],
    [path.join(abs, "app", "package.json"), (p) => ({ resources: abs, appDir: path.dirname(p) })],
    [path.join(abs, "package.json"), () => ({ appDir: abs })],
  ];
  for (const [cand, mk] of tries) {
    const hit = await existsAbs(cand);
    if (hit) return mk(hit);
  }
  return undefined;
}

// ---------------------------------------------------------------------------------------------
// Utilidades puras
// ---------------------------------------------------------------------------------------------

/** Versión `X.Y.Z(.W)` que sigue a `prefix` en los bytes (ej. `Chrome/`, `Electron/`). */
export function versionAfter(data: Uint8Array, prefix: string): string | undefined {
  for (const at of findAll(data, Buffer.from(prefix, "latin1"), 16)) {
    const s = latin1(data.subarray(at + prefix.length, Math.min(data.length, at + prefix.length + 24)));
    const m = /^\d{1,4}\.\d{1,4}\.\d{1,6}(?:\.\d{1,6})?/.exec(s);
    if (m) return m[0];
  }
  return undefined;
}

/** `app-update.yml` de electron-builder: solo pares `clave: valor` de primer nivel. */
export function parseAppUpdateYml(text: string): Record<string, string> {
  const out = new Map<string, string>();
  for (const line of text.split(/\r?\n/).slice(0, 200)) {
    const m = /^([A-Za-z][A-Za-z0-9_]{0,40}):\s*(.*)$/.exec(line);
    if (m) out.set(m[1]!, m[2]!.trim().replace(/^["']|["']$/g, "").slice(0, 500));
  }
  return Object.fromEntries(out);
}

const URL_RE = /\b(?:https?|wss?):\/\/[A-Za-z0-9.-]{1,253}(?::\d{1,5})?(?:\/[A-Za-z0-9\-._~%!$&'()*+,;=:@/?#[\]]{0,300})?/g;
const NOISE = /^(?:https?:\/\/)(?:www\.)?(?:w3\.org|schemas\.|json-schema\.org|example\.(?:com|org)|localhost|127\.0\.0\.1|purl\.org|xmlns\.|ns\.adobe\.com)/i;

const FUSE_RISK: Record<string, { bad: "enabled" | "disabled"; severity: Severity; why: string }> = {
  RunAsNode: { bad: "enabled", severity: "medium", why: "ELECTRON_RUN_AS_NODE convierte la app firmada en un Node genérico (abuso de su firma y permisos TCC)" },
  EnableNodeOptionsEnvironmentVariable: { bad: "enabled", severity: "medium", why: "NODE_OPTIONS permite inyectar código al arrancar" },
  EnableNodeCliInspectArguments: { bad: "enabled", severity: "medium", why: "--inspect permite adjuntar un depurador e inyectar código" },
  EnableEmbeddedAsarIntegrityValidation: { bad: "disabled", severity: "low", why: "no se valida la integridad del app.asar: se puede modificar sin romper la firma" },
  OnlyLoadAppFromAsar: { bad: "disabled", severity: "low", why: "la app puede cargarse desde una carpeta app/ en vez del asar" },
  EnableCookieEncryption: { bad: "disabled", severity: "low", why: "cookies en disco sin cifrar" },
  GrantFileProtocolExtraPrivileges: { bad: "enabled", severity: "low", why: "file:// conserva privilegios extra" },
};

const DANGEROUS_SWITCHES: Record<string, Severity> = {
  "ignore-certificate-errors": "high",
  "disable-web-security": "high",
  "no-sandbox": "high",
  "remote-debugging-port": "medium",
  "disable-site-isolation-trials": "medium",
  "allow-insecure-localhost": "low",
  "ignore-certificate-errors-spki-list": "medium",
};

const FLAG_SEVERITY: Record<string, Severity> = {
  nodeIntegration: "high",
  contextIsolation: "high",
  webSecurity: "high",
  allowRunningInsecureContent: "high",
  sandbox: "medium",
  enableRemoteModule: "medium",
  webviewTag: "medium",
  nodeIntegrationInWorker: "medium",
  nodeIntegrationInSubFrames: "medium",
  experimentalFeatures: "low",
};

const isOwnCode = (p: string) => !p.split("/").includes("node_modules");
const isJs = (p: string) => /\.(?:c|m)?js$/i.test(p);
const isText = (p: string) => /\.(?:c|m)?js$|\.json$|\.html?$/i.test(p);

// ---------------------------------------------------------------------------------------------
// Tool
// ---------------------------------------------------------------------------------------------

export const inspect = defineTool({
  name: "lens_electron_inspect",
  description:
    "Analiza una app Electron del lab (.app de macOS, carpeta resources o de instalación, o un .asar) sin ejecutarla: lee el " +
    "app.asar (header y offsets, sin extraer salvo extract=true con topes), package.json (nombre, versión, main, dependencias), " +
    "versión de Electron y Chrome, fuses, flags de webPreferences (nodeIntegration, contextIsolation, sandbox, webSecurity, " +
    "allowRunningInsecureContent, enableRemoteModule…) en el JS propio vía AST, protocolos, auto-update, switches, firma y " +
    "entitlements del ejecutable, endpoints y secretos (redactados). No ejecuta la app, ni su JS, ni sus módulos nativos. " +
    "Deja main y preload en runs/<id>/asar/ para lens_javascript_analyze. Costo: medio-alto (lee el asar y, si existe, el binario del framework, hasta 200 MiB).",
  cost: "alto",
  positional: ["path"],
  input: z
    .object({
      path: z.string().min(1).max(4096).describe("`.app`, carpeta resources/instalación o `.asar` dentro del lab."),
      extract: z.boolean().default(false).describe("Extraer TODO el asar a runs/<id>/asar/ (con topes de archive y electron.maxExtractBytes)."),
    })
    .strict(),

  async handler(input, ctx) {
    const root = await labRoot();
    const rel = (abs: string) => labRelative(root, abs);
    const layout = await findLayout(input.path);
    const inAbs = await resolveInLab(input.path, { mustExist: true });
    if (!layout) {
      const r = ctx.result({ kind: "electron", ref: rel(inAbs) });
      r.finding({ id: "electron.not_found", severity: "info", title: "No se encontró una app Electron", evidence: "sin app.asar ni package.json en las ubicaciones conocidas (Contents/Resources, resources/, app/)" });
      return r.done("No parece una app Electron: no hay app.asar ni carpeta app con package.json.", {});
    }

    let asarBuf: Buffer | undefined;
    let sha256: string | undefined;
    if (layout.asar) {
      const f = await readLabFile(layout.asar);
      asarBuf = f.data;
      sha256 = createHash("sha256").update(f.data).digest("hex");
    }
    const r = ctx.result({ kind: "electron", ref: rel(layout.appRoot ?? layout.installRoot ?? layout.asar ?? layout.appDir!), ...(sha256 ? { sha256 } : {}), ...(asarBuf ? { bytes: asarBuf.length } : {}) });
    const add = (f: Finding) => r.finding(f);
    const data: Record<string, unknown> = { layout: layout.appRoot ? "macos-app" : layout.installRoot ? "install-dir" : layout.asar ? "asar" : "app-dir" };

    // --- Fuente ---
    let src: AppSource;
    try {
      src = asarBuf ? await asarSource(layout.asar!, asarBuf) : await dirSource(layout.appDir!);
    } catch (e) {
      add({ id: "electron.asar_invalid", severity: "medium", title: "app.asar inválido", evidence: e instanceof ArchiveError ? e.message : "no se pudo leer" });
      return r.done("El app.asar no se pudo interpretar (header inválido o fuera de rango).", data);
    }
    for (const l of src.limits) r.limitHit(l);
    if (src.kind === "dir") add({ id: "electron.no_asar", severity: "info", title: "App sin asar (carpeta app/)", evidence: "el código va en texto plano en disco; no aplica la validación de integridad del asar" });
    if (src.rejected.length > 0) {
      add({ id: "electron.asar_rejected_entries", severity: "medium", title: "Entradas del asar con nombres peligrosos (rechazadas)", evidence: `${src.rejected.length}: ${src.rejected.slice(0, 3).map((x) => `«${clean(x.rawName, 60)}» (${x.reason})`).join(", ")}` });
    }
    data.asar = asarBuf ? { files: src.files.length, unpacked: src.files.filter((f) => f.unpacked).length, links: src.links, rejected: src.rejected.length } : undefined;
    const byPath = new Map(src.files.map((f) => [f.path, f]));

    // --- package.json ---
    const pkgFile = byPath.get("package.json");
    let main = "index.js";
    let pkg: Record<string, unknown> | undefined;
    if (pkgFile) {
      const raw = await src.read(pkgFile, 4 * 1024 * 1024);
      try {
        const parsed: unknown = raw ? JSON.parse(raw.toString("utf8")) : undefined;
        if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) pkg = parsed as Record<string, unknown>;
      } catch {
        add({ id: "electron.package_json_invalid", severity: "info", title: "package.json no parsea", evidence: "JSON inválido" });
      }
    }
    const s = (v: unknown, n = 200): string | undefined => (typeof v === "string" ? clean(v, n) : undefined);
    const depsOf = (v: unknown): Record<string, string> => {
      if (v === null || typeof v !== "object" || Array.isArray(v)) return {};
      return Object.fromEntries(Object.entries(v as Record<string, unknown>).slice(0, 300).map(([k, x]) => [clean(k, 120), typeof x === "string" ? clean(x, 80) : "?"]));
    };
    if (pkg) {
      if (typeof pkg.main === "string" && pkg.main.trim()) main = pkg.main.trim();
      data.package = {
        name: s(pkg.name),
        product_name: s(pkg.productName),
        version: s(pkg.version, 60),
        main: s(main),
        homepage: s(pkg.homepage),
        dependencies: depsOf(pkg.dependencies),
        dev_dependencies: depsOf(pkg.devDependencies),
        has_build_config: typeof pkg.build === "object",
      };
      if (typeof pkg.description === "string") r.addUntrusted(untrusted("package.json · description", pkg.description));
    }
    // Normaliza main: ./dist/main.js → dist/main.js; carpeta → index.js.
    const mainNorm = path.posix.normalize(main.replace(/\\/g, "/")).replace(/^(\.\/)+/, "");
    const mainFile = byPath.get(mainNorm) ?? byPath.get(`${mainNorm}.js`) ?? byPath.get(`${mainNorm}/index.js`);
    if (!mainFile) add({ id: "electron.main_missing", severity: "info", title: "No se encontró el archivo main", evidence: `main=${clean(main, 120)}` });

    // --- Módulos instalados (node_modules de primer nivel) ---
    const modules: Array<{ name: string; version: string }> = [];
    for (const f of src.files) {
      const m = /^node_modules\/((?:@[^/]+\/)?[^/@][^/]*)\/package\.json$/.exec(f.path);
      if (!m) continue;
      if (modules.length >= LIMITS.binary.maxLibraries) {
        r.limitHit(`binary.maxLibraries=${LIMITS.binary.maxLibraries}`);
        break;
      }
      const raw = await src.read(f, 1024 * 1024);
      let version = "?";
      try {
        const v = raw ? (JSON.parse(raw.toString("utf8")) as { version?: unknown }).version : undefined;
        if (typeof v === "string") version = v;
      } catch {
        // package.json ilegible: versión desconocida
      }
      modules.push({ name: clean(m[1]!, 120), version: clean(version, 60) });
    }
    data.node_modules = { total: modules.length, list: modules.slice(0, LIMITS.binary.maxSymbolsInline) };
    const native = src.files.filter((f) => f.path.endsWith(".node"));
    data.native_modules = native.slice(0, 100).map((f) => ({
      path: clean(f.path, 300),
      unpacked: f.unpacked === true,
      ...(f.unpacked && layout.asar ? { lab_path: rel(`${layout.asar}.unpacked/${f.path}`), next: "lens_binary_inspect" } : {}),
    }));

    // --- JS propio: flags, protocolos, update, switches; endpoints y secretos ---
    const own = src.files.filter((f) => isOwnCode(f.path));
    const preloads = own.filter((f) => isJs(f.path) && /preload/i.test(f.path));
    const ordered = [...(mainFile ? [mainFile] : []), ...preloads, ...own.filter((f) => isJs(f.path) && f !== mainFile && !preloads.includes(f))];
    let jsBytes = 0;
    let jsCount = 0;
    const scans: Array<{ file: string; scan: ReturnType<typeof scanElectronJs> }> = [];
    const urls = new Map<string, number>();
    let urlsTotal = 0;
    const secretSeen = new Map<string, { sev: Severity; type: string; evidence: string; files: string[] }>();
    const scanText = (file: string, text: string) => {
      URL_RE.lastIndex = 0;
      for (let m = URL_RE.exec(text); m; m = URL_RE.exec(text)) {
        const u = m[0].replace(/[).,;:'"]+$/, "");
        if (NOISE.test(u)) continue;
        urlsTotal++;
        if (urls.size < LIMITS.electron.maxEndpoints || urls.has(u)) urls.set(u, (urls.get(u) ?? 0) + 1);
      }
      // El mismo valor se repite en cada bundle: se agrupa por (tipo, prefijo, largo) y se cuentan los archivos.
      for (const sec of scanSecrets(text)) {
        const key = `${sec.type}|${sec.preview}|${sec.length}`;
        const prev = secretSeen.get(key);
        if (prev) {
          if (!prev.files.includes(file) && prev.files.length < 50) prev.files.push(file);
          continue;
        }
        if (secretSeen.size >= 100) break;
        secretSeen.set(key, { sev: sec.severity, type: sec.type, evidence: `empieza con «${sec.preview}», largo ${sec.length}${sec.note ? `, ${sec.note}` : ""}`, files: [file] });
      }
    };
    for (const f of ordered) {
      if (jsCount >= LIMITS.electron.maxJsFiles) {
        r.limitHit(`electron.maxJsFiles=${LIMITS.electron.maxJsFiles}`);
        break;
      }
      if (f.size > LIMITS.electron.maxJsFileBytes) {
        r.limitHit(`electron.maxJsFileBytes=${LIMITS.electron.maxJsFileBytes}`);
        continue;
      }
      if (jsBytes + f.size > LIMITS.electron.maxJsTotalBytes) {
        r.limitHit(`electron.maxJsTotalBytes=${LIMITS.electron.maxJsTotalBytes}`);
        break;
      }
      const buf = await src.read(f, LIMITS.electron.maxJsFileBytes);
      if (!buf) continue;
      jsBytes += buf.length;
      jsCount++;
      const code = buf.toString("utf8");
      scans.push({ file: f.path, scan: scanElectronJs(code) });
      scanText(f.path, code);
    }
    let htmlNoCsp = 0;
    let htmlTotal = 0;
    for (const f of own.filter((x) => isText(x.path) && !isJs(x.path) && x.path !== "package.json").slice(0, LIMITS.electron.maxJsFiles)) {
      const buf = await src.read(f, 4 * 1024 * 1024);
      if (!buf) continue;
      const text = buf.toString("utf8");
      if (/\.html?$/i.test(f.path)) {
        htmlTotal++;
        if (!/http-equiv\s*=\s*["']?Content-Security-Policy/i.test(text)) htmlNoCsp++;
      }
      scanText(f.path, text);
    }
    for (const v of secretSeen.values()) {
      add({ id: `secret.${v.type}`, severity: v.sev, title: `Posible secreto (${v.type})`, evidence: `${v.evidence}; en ${v.files.length} archivo(s)`, location: clean(v.files[0]!, 300) });
    }
    const js = mergeScans(scans);
    data.js = { files_parsed: jsCount, bytes_parsed: jsBytes, unparsed_files: js.unparsed.slice(0, 20).map((x) => clean(x, 200)) };

    // Flags: explícitos e inseguros → hallazgo; el resto en data (los defaults modernos son seguros).
    const seenRows = new Set<string>();
    const flagRows = js.flags
      .filter((f) => {
        const k = `${f.file}|${f.flag}|${String(f.value)}`;
        if (seenRows.has(k)) return false;
        seenRows.add(k);
        return true;
      })
      .slice(0, 200)
      .map((f) => ({ flag: f.flag, value: f.value, file: clean(f.file, 200), line: f.line }));
    data.webpreferences = flagRows;
    for (const f of js.flags) {
      const bad = SECURITY_FLAGS[f.flag];
      if (f.value === bad) {
        add({ id: `electron.flag.${f.flag}`, severity: FLAG_SEVERITY[f.flag] ?? "medium", title: `webPreferences.${f.flag} = ${String(bad)}`, evidence: `${f.flag}: ${String(f.value)}`, location: `${clean(f.file, 200)}:${f.line}` });
      }
    }
    data.protocols_in_code = js.protocols.slice(0, 50).map((p) => clean(p, 60));
    data.switches = js.switches.slice(0, 50).map((p) => clean(p, 80));
    for (const sw of js.switches) {
      const sev = DANGEROUS_SWITCHES[sw.replace(/^-+/, "")];
      if (sev) add({ id: "electron.dangerous_switch", severity: sev, title: "Switch de Chrome que relaja seguridad", evidence: `appendSwitch("${clean(sw, 60)}")` });
    }
    for (const u of js.httpLoads) add({ id: "electron.http_load", severity: "medium", title: "loadURL con http:// (sin TLS)", evidence: clean(u, 200) });
    data.navigation = { open_external_calls: js.openExternalCalls, open_external_dynamic: js.openExternalDynamic, window_open_handler: js.hasWindowOpenHandler, will_navigate_handler: js.hasWillNavigate, certificate_error_handler: js.hasCertificateErrorHandler };
    if (js.openExternalDynamic > 0) add({ id: "electron.open_external_dynamic", severity: "low", title: "shell.openExternal con URL no literal", evidence: `${js.openExternalDynamic} llamadas: revisar que validen esquema y host (riesgo de abrir file:// o esquemas arbitrarios)` });
    if (js.hasCertificateErrorHandler) add({ id: "electron.certificate_error_handler", severity: "low", title: "Maneja el evento certificate-error", evidence: "revisar que no acepte certificados inválidos (callback(true))" });
    if (htmlTotal > 0) data.html = { files: htmlTotal, without_csp_meta: htmlNoCsp };
    if (htmlNoCsp > 0) add({ id: "electron.html_no_csp", severity: "low", title: "HTML propio sin CSP en meta", evidence: `${htmlNoCsp} de ${htmlTotal} archivos HTML sin <meta http-equiv=Content-Security-Policy> (puede venir por header)` });

    // --- Endpoints ---
    const endpoints = [...urls.keys()];
    const hosts = new Map<string, number>();
    for (const u of endpoints) {
      const h = /^[a-z]+:\/\/([^/:?#]+)/i.exec(u)?.[1]?.toLowerCase();
      if (h) hosts.set(h, (hosts.get(h) ?? 0) + 1);
    }
    data.endpoints = { unique: endpoints.length, seen: urlsTotal, hosts: [...hosts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 50).map(([h, n]) => ({ host: clean(h, 120), urls: n })) };
    if (urls.size >= LIMITS.electron.maxEndpoints) r.limitHit(`electron.maxEndpoints=${LIMITS.electron.maxEndpoints}`);
    if (endpoints.length) r.addUntrusted(untrusted("endpoints (URLs) en el JS/HTML/JSON propio de la app", endpoints.join("\n")));

    // --- Auto-update ---
    const update: Record<string, unknown> = { feed_urls_in_code: js.feedUrls.slice(0, 20).map((u) => clean(u, 300)) };
    if (layout.resources) {
      const yml = await existsAbs(path.join(layout.resources, "app-update.yml"));
      if (yml) {
        const conf = parseAppUpdateYml((await readLabFile(yml, 64 * 1024)).data.toString("utf8"));
        update.app_update_yml = Object.fromEntries(Object.entries(conf).slice(0, 30).map(([k, v]) => [clean(k, 40), clean(v, 300)]));
        if (conf.url) js.feedUrls.push(conf.url);
      }
    }
    if (pkg && typeof pkg.build === "object" && pkg.build !== null) {
      const pub = (pkg.build as { publish?: unknown }).publish;
      const list = Array.isArray(pub) ? pub : pub ? [pub] : [];
      for (const p of list.slice(0, 10)) if (p && typeof p === "object" && typeof (p as { url?: unknown }).url === "string") js.feedUrls.push((p as { url: string }).url);
    }
    for (const u of js.feedUrls) if (/^http:\/\//i.test(u)) add({ id: "electron.update_http", severity: "high", title: "Auto-update por http:// (sin TLS)", evidence: clean(u, 200) });
    data.auto_update = update;

    // --- macOS: Info.plist de la app y del framework, ejecutable, fuses ---
    let electronVersion: string | undefined;
    let chromeVersion: string | undefined;
    let fuses: FuseReport | undefined;
    const readPlist = async (p: string): Promise<PlistDict | undefined> => {
      const a = await existsAbs(p);
      if (!a) return undefined;
      try {
        const v = parsePlist((await readLabFile(a, 8 * 1024 * 1024)).data);
        return isDict(v) ? v : undefined;
      } catch {
        return undefined;
      }
    };
    let frameworkBin: string | undefined;
    if (layout.appRoot) {
      const info = await readPlist(path.join(layout.appRoot, "Contents", "Info.plist"));
      if (info) {
        const schemes = arr(info, "CFBundleURLTypes").flatMap((t) => (isDict(t) ? arr(t, "CFBundleURLSchemes") : [])).filter((x): x is string => typeof x === "string");
        const ats = dict(info, "NSAppTransportSecurity");
        data.info_plist = {
          bundle_id: s(str(info, "CFBundleIdentifier")),
          version: s(str(info, "CFBundleShortVersionString"), 60),
          executable: s(str(info, "CFBundleExecutable")),
          min_macos: s(str(info, "LSMinimumSystemVersion"), 30),
          url_schemes: schemes.slice(0, 50).map((x) => clean(x, 60)),
          asar_integrity: isDict(info.ElectronAsarIntegrity),
          ats_arbitrary_loads: ats?.NSAllowsArbitraryLoads === true,
        };
        if (ats?.NSAllowsArbitraryLoads === true) add({ id: "electron.ats_arbitrary_loads", severity: "medium", title: "ATS permite cargas arbitrarias (NSAllowsArbitraryLoads)", evidence: "Info.plist → NSAppTransportSecurity" });
        if (schemes.length) add({ id: "electron.protocol_handlers", severity: "info", title: "Esquemas de URL registrados (deep links)", evidence: schemes.slice(0, 10).map((x) => clean(x, 40)).join(", ") + ": validar todo lo que entra por ahí" });
        const exe = str(info, "CFBundleExecutable");
        if (exe && !exe.includes("/")) {
          const exeAbs = await existsAbs(path.join(layout.appRoot, "Contents", "MacOS", exe));
          if (exeAbs) {
            try {
              const f = await readLabFile(exeAbs, 64 * 1024 * 1024);
              const rep = analyzeBinary(f.data, rel(exeAbs));
              const imgs = (rep.data.images as Array<Record<string, unknown>> | undefined) ?? [];
              data.main_executable = { path: rel(exeAbs), summary: rep.summary, code_signature: imgs.map((i) => ({ arch: i.arch, signature: i.code_signature })) };
              for (const fd of rep.findings) if (/^binary\.(unsigned|adhoc_signature|no_hardened_runtime|risky_entitlement)$/.test(fd.id)) add({ ...fd, location: rel(exeAbs) });
            } catch {
              add({ id: "electron.main_executable_unreadable", severity: "info", title: "No se pudo leer el ejecutable principal", evidence: "fuera de tope o ilegible" });
            }
          }
        }
      }
      const fw = path.join(layout.appRoot, "Contents", "Frameworks", "Electron Framework.framework");
      const fwInfo = (await readPlist(path.join(fw, "Resources", "Info.plist"))) ?? (await readPlist(path.join(fw, "Versions", "A", "Resources", "Info.plist")));
      if (fwInfo) electronVersion = str(fwInfo, "CFBundleVersion");
      frameworkBin = (await existsAbs(path.join(fw, "Versions", "A", "Electron Framework"))) ?? (await existsAbs(path.join(fw, "Electron Framework")));
    } else if (layout.installRoot) {
      // Windows/Linux: los fuses y la versión están en el ejecutable principal (el más grande de la raíz).
      const { entries } = await walkLab(layout.installRoot, { maxDepth: 1, maxEntries: 500 });
      const exe = entries.filter((e) => e.kind === "file" && (e.bytes ?? 0) > 20 * 1024 * 1024 && /(\.exe|^[^.]+)$/i.test(path.basename(e.abs))).sort((a, b) => (b.bytes ?? 0) - (a.bytes ?? 0))[0];
      if (exe) frameworkBin = exe.abs;
    }
    if (frameworkBin) {
      try {
        const fb = await readLabFile(frameworkBin);
        fuses = readFuses(fb.data);
        chromeVersion = versionAfter(fb.data, "Chrome/");
        electronVersion ??= versionAfter(fb.data, "Electron/");
        data.framework_binary = { path: rel(frameworkBin), bytes: fb.bytes };
      } catch {
        r.limitHit(`maxFileBytes=${LIMITS.maxFileBytes} (binario del framework: fuses y versión de Chrome sin leer)`);
      }
    }
    data.electron_version = electronVersion ? clean(electronVersion, 40) : null;
    data.chrome_version = chromeVersion ? clean(chromeVersion, 40) : null;

    // --- Fuses ---
    if (fuses?.found) {
      const w = fuses.wires[0]!;
      data.fuses = { wire_version: w.version, declared: w.declared, wires: fuses.wires.length, inconsistent: fuses.inconsistent, list: w.fuses.map((f) => ({ name: f.name ?? `fuse_${f.index}`, state: f.state })) };
      if (fuses.inconsistent) add({ id: "electron.fuses_inconsistent", severity: "low", title: "Cables de fuses distintos en el mismo binario", evidence: `${fuses.wires.length} cables que no coinciden (slices de un universal distintos o binario modificado)` });
      for (const f of w.fuses) {
        const risk = f.name ? FUSE_RISK[f.name] : undefined;
        if (risk && f.state === risk.bad) add({ id: `electron.fuse.${f.name}`, severity: risk.severity, title: `Fuse ${f.name} ${f.state === "enabled" ? "habilitado" : "deshabilitado"}`, evidence: risk.why });
      }
    } else if (frameworkBin) {
      data.fuses = { found: false, note: "sin sentinel de fuses: estado desconocido (no significa deshabilitados)" };
      add({ id: "electron.fuses_unknown", severity: "info", title: "No se encontró el cable de fuses", evidence: "estado desconocido: Electron viejo (< 12) o binario sin fuses" });
    }

    // --- Artefactos: main + preload (o todo con extract) ---
    const run = await ctx.runDir();
    const toWrite = input.extract ? src.files.filter((f) => !f.unpacked) : [...(mainFile ? [mainFile] : []), ...preloads].slice(0, 20);
    let written = 0;
    let writtenBytes = 0;
    for (const f of toWrite) {
      if (written >= LIMITS.archive.maxEntries) {
        r.limitHit(`archive.maxEntries=${LIMITS.archive.maxEntries}`);
        break;
      }
      if (writtenBytes + f.size > LIMITS.electron.maxExtractBytes) {
        r.limitHit(`electron.maxExtractBytes=${LIMITS.electron.maxExtractBytes}`);
        break;
      }
      const buf = await src.read(f, LIMITS.archive.maxEntryBytes);
      if (!buf) continue;
      try {
        const a = await writeRunFile(run, `asar/${f.path}`, buf);
        written++;
        writtenBytes += buf.length;
        if (!input.extract || f === mainFile || preloads.includes(f)) r.artifact(a);
      } catch {
        // nombre que la jaula rechaza: se omite
      }
    }
    if (input.extract) r.artifact(`${rel(run.dir)}/asar`);
    data.extracted = { files: written, bytes: writtenBytes, full: input.extract };
    data.next_steps = ["lens_javascript_analyze sobre los artifacts (main y preload)", ...(native.some((n) => n.unpacked) ? ["lens_binary_inspect sobre native_modules[].lab_path"] : [])];

    const insecure = js.flags.filter((f) => f.value === SECURITY_FLAGS[f.flag]).length;
    const summary =
      `Electron ${electronVersion ?? "?"} (Chrome ${chromeVersion ?? "?"}), app ${s(pkg?.name, 80) ?? "?"} ${s(pkg?.version, 40) ?? ""}: ` +
      `${src.files.length} archivos${asarBuf ? " en el asar" : ""}, ${modules.length} módulos npm, ${jsCount} JS propios parseados. ` +
      `${insecure} flags de webPreferences inseguros explícitos, fuses ${fuses?.found ? "leídos" : "no leídos"}, ${endpoints.length} endpoints. ${written} archivos en runs/.`;
    return r.done(summary, data);
  },
});
