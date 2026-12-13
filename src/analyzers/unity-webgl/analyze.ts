/**
 * Análisis de un build Unity WebGL ya adquirido (archivos en memoria). Puro respecto de E/S: recibe
 * los bytes y devuelve hallazgos + datos estructurados; el tool decide de dónde salen los bytes.
 */
import { type InflateBudget, newBudget } from "../../core/archive.js";
import type { Finding } from "../../core/result.js";
import { clean } from "../../core/untrusted.js";
import { ORBI_BUDGET } from "./budget.js";
import { type CompressionGuess, decompressCapped, guessCompression, inflateWebDataSelective } from "./compression.js";
import { UNITY_LIMITS } from "./limits.js";
import { devBootKeys, findUnityVersions, frameworkSignals, loaderSignals } from "./signals.js";
import { importsByModule, isWasm, parseWasm } from "./wasm.js";
import { isUnityWebData, parseBootConfig, parseUnityFsHeader, parseUnityWebData, webDataKind } from "./webdata.js";

export type Role = "loader" | "framework" | "code" | "data" | "symbols";

/** Un archivo del build tal como llegó (de disco o de la red). */
export interface BuildFile {
  role: Role;
  /** Nombre/URL a mostrar (ya nuestro o pasado por clean()). */
  ref: string;
  /** Nombre del archivo (para la extensión). */
  name: string;
  /** Cuerpo tal como lo recibe el loader de Unity (sin la compresión de TRANSPORTE). */
  body: Buffer;
  /** La descarga o lectura se cortó por un tope. */
  truncated: boolean;
  /** Bytes en el cable (Content-Length) o en disco. undefined = desconocido. */
  transferBytes?: number;
  /** Solo URL: header Content-Encoding y Content-Type de la respuesta. */
  contentEncoding?: string;
  contentType?: string;
  status?: number;
  /** URL servida por http: (sin TLS). */
  insecure?: boolean;
}

export interface AnalysisContext {
  mode: "path" | "url";
  /** Origen de la config: valores de createUnityInstance o del JSON legado. */
  legacyDevelopmentBuild?: boolean;
  legacyUnityVersion?: string;
  legacyTotalMemory?: number;
}

export interface Analysis {
  findings: Finding[];
  limits: string[];
  data: Record<string, unknown>;
  /** Texto libre del objetivo (boot.config) para `untrusted()`. */
  untrustedTexts: Array<{ label: string; text: string }>;
  summaryBits: string[];
}

const MB = 1_000_000;
const MiB = 1024 * 1024;
const fmtMB = (n: number) => `${(n / MB).toFixed(1)} MB`;

interface Decoded {
  file: BuildFile;
  guess: CompressionGuess;
  /** Compresión de ARCHIVO que quitamos nosotros (gzip/br) o none. */
  fileCompression: "gzip" | "br" | "none" | "desconocida";
  content: Buffer;
  contentTruncated: boolean;
  note?: string;
  /**
   * Solo para el `.data`: índice UnityWebData + rebanadas (boot.config, cabecera UnityFS) y el largo
   * real. Si venía comprimido NO se infla entero (review WALLS #4): `content` queda en el índice.
   */
  web?: { index: Buffer; total: number; slices: Map<string, Buffer> };
}

/** Rangos del .data que nos interesan, calculados desde su índice. */
function wantedRanges(index: Buffer): Array<{ key: string; start: number; len: number }> {
  const l = parseUnityWebData(index, Number.MAX_SAFE_INTEGER);
  const out: Array<{ key: string; start: number; len: number }> = [];
  const boot = l.entries.find((e) => e.rawName === "boot.config");
  if (boot) out.push({ key: "boot.config", start: boot.offset, len: Math.min(boot.size, UNITY_LIMITS.maxBootConfigBytes) });
  const fs = l.entries.find((e) => e.rawName === "data.unity3d");
  if (fs) out.push({ key: "data.unity3d", start: fs.offset, len: Math.min(fs.size, UNITY_LIMITS.unityFsHeaderBytes) });
  return out;
}

/** Vista del .data sin comprimir: subarrays, sin copiar. */
function webViewOf(body: Buffer): Decoded["web"] {
  const slices = new Map<string, Buffer>();
  for (const w of wantedRanges(body)) {
    if (w.start < body.length) slices.set(w.key, body.subarray(w.start, Math.min(body.length, w.start + w.len)));
  }
  return { index: body, total: body.length, slices };
}

async function decode(f: BuildFile, limits: Set<string>, budget: InflateBudget): Promise<Decoded> {
  const guess = guessCompression(f.name, f.body);
  let kind: "gzip" | "br" | undefined;
  if (guess.byMagic === "gzip") kind = "gzip";
  else if (guess.byMagic === "br") kind = "br";
  else if (guess.byMagic === "unknown" && (guess.byExtension === "br" || guess.unityweb)) kind = "br";
  else if (guess.byMagic === "unknown" && guess.byExtension === "gzip") kind = "gzip";
  if (!kind) {
    const d: Decoded = { file: f, guess, fileCompression: guess.byMagic === "unknown" ? "desconocida" : "none", content: f.body, contentTruncated: f.truncated };
    if (f.role === "data") d.web = webViewOf(f.body);
    return d;
  }
  if (f.role === "data") {
    const r = await inflateWebDataSelective(f.body, kind, { budget, maxIndexBytes: UNITY_LIMITS.maxWebDataIndexBytes, wanted: wantedRanges });
    if (r.cap) limits.add(r.cap);
    if (r.total === 0 && r.error !== undefined) {
      const d: Decoded = { file: f, guess, fileCompression: "desconocida", content: f.body, contentTruncated: f.truncated, note: `no se pudo descomprimir (${r.error})` };
      d.web = webViewOf(f.body);
      return d;
    }
    const d: Decoded = { file: f, guess, fileCompression: kind, content: r.index, contentTruncated: f.truncated || r.capped || r.error !== undefined, web: { index: r.index, total: r.total, slices: r.slices } };
    if (r.error !== undefined) d.note = f.truncated ? "flujo comprimido incompleto (descarga cortada)" : `no se pudo descomprimir del todo (${r.error})`;
    return d;
  }
  const r = await decompressCapped(f.body, kind, { budget });
  if (r.capped && r.cap) limits.add(r.cap);
  const d: Decoded = { file: f, guess, fileCompression: kind, content: r.data, contentTruncated: f.truncated || r.capped || r.error !== undefined };
  if (r.error !== undefined) d.note = f.truncated ? "flujo comprimido incompleto (descarga cortada)" : `no se pudo descomprimir del todo (${r.error})`;
  if (r.data.length === 0 && r.error !== undefined) {
    // No era realmente ese formato: lo tratamos como sin compresión.
    return { file: f, guess, fileCompression: "desconocida", content: f.body, contentTruncated: f.truncated, note: d.note };
  }
  return d;
}

/** true si ningún archivo inicial viene comprimido (ese caso lo cubre `unity.no_transport_compression`). */
function noneAtAll(ds: readonly Decoded[]): boolean {
  return ds.filter((d) => d.file.role !== "symbols").every((d) => d.fileCompression === "none" && !(d.file.contentEncoding ?? ""));
}

function versionSources(add: (src: string, v: string) => void, buf: Buffer | undefined, src: string): void {
  if (!buf) return;
  // Solo la más frecuente: el código de Unity trae otras versiones como literales (chequeos de compatibilidad).
  const top = [...findUnityVersions(buf)].sort((a, b) => b[1] - a[1])[0];
  if (top) add(src, top[0]);
}

export async function analyzeBuild(files: readonly BuildFile[], ctx: AnalysisContext): Promise<Analysis> {
  const findings: Finding[] = [];
  const limits = new Set<string>();
  const untrustedTexts: Array<{ label: string; text: string }> = [];
  const summaryBits: string[] = [];
  const decoded: Decoded[] = [];
  // Un build = un presupuesto de descompresión (razón agregada y total del núcleo, como un zip).
  const inflateBudget = newBudget();
  for (const f of files) decoded.push(await decode(f, limits, inflateBudget));
  const byRole = (r: Role) => decoded.find((d) => d.file.role === r);

  // ---------------------------------------------------------------- pesos
  const table = decoded.map((d) => ({
    rol: d.file.role,
    archivo: d.file.ref,
    bytes_almacenado: d.file.body.length,
    bytes_transferencia: d.file.transferBytes ?? null,
    bytes_descomprimido: d.web?.total ?? d.content.length,
    compresion_archivo: d.fileCompression,
    content_encoding: d.file.contentEncoding ?? null,
    content_type: d.file.contentType ?? null,
    parcial: d.contentTruncated,
    ...(d.note ? { nota: d.note } : {}),
  }));
  const initialRoles: Role[] = ["loader", "framework", "code", "data"];
  const initial = decoded.filter((d) => initialRoles.includes(d.file.role));
  const transferKnown = initial.every((d) => d.file.transferBytes !== undefined);
  // Cota superior: si un archivo llegó con Content-Encoding sin Content-Length no sabemos cuánto pesó en el
  // cable; usamos el tamaño decodificado. Cota inferior: solo lo conocido (para afirmar «sobre presupuesto»).
  const initialTransfer = initial.reduce((s, d) => s + (d.file.transferBytes ?? d.file.body.length), 0);
  const initialKnownTransfer = initial.reduce((s, d) => s + (d.file.transferBytes ?? 0), 0);
  const unknownTransfer = initial.filter((d) => d.file.transferBytes === undefined).map((d) => d.file.role);
  const initialDecompressed = initial.reduce((s, d) => s + (d.web?.total ?? d.content.length), 0);
  const anyPartial = initial.some((d) => d.contentTruncated);
  const missingRoles = initialRoles.filter((r) => !byRole(r));

  // ---------------------------------------------------------------- compresión y servido
  const served: Array<Record<string, unknown>> = [];
  for (const d of decoded) {
    const f = d.file;
    const enc = (f.contentEncoding ?? "").toLowerCase();
    const entry: Record<string, unknown> = { rol: f.role, extension: d.guess.byExtension, firma: d.guess.byMagic, marca_unity: d.guess.unityMark, unityweb: d.guess.unityweb };
    if (ctx.mode === "url") {
      entry.content_encoding = enc || null;
      // Archivo con compresión (por extensión o firma) que llegó todavía comprimido: el servidor no mandó Content-Encoding.
      const stillCompressed = d.fileCompression === "gzip" || d.fileCompression === "br";
      if (stillCompressed && !d.guess.unityweb) {
        findings.push({
          id: "unity.compression_missing_header",
          severity: "medium",
          title: `${f.role}: archivo ${d.fileCompression === "br" ? "Brotli" : "gzip"} servido sin Content-Encoding`,
          evidence:
            `${f.ref} llega comprimido (${d.fileCompression}) y la respuesta no trae «Content-Encoding: ${d.fileCompression === "br" ? "br" : "gzip"}». ` +
            "Sin Decompression Fallback el loader de Unity falla con «Unable to parse … Content-Encoding»; con fallback descomprime en JS (más lento).",
          location: f.ref,
        });
      }
      if ((enc === "br" || d.fileCompression === "br") && f.insecure) {
        findings.push({
          id: "unity.brotli_over_http",
          severity: "medium",
          title: `${f.role}: Brotli servido por http sin TLS`,
          evidence: "Los navegadores solo aceptan Content-Encoding br sobre HTTPS.",
          location: f.ref,
        });
      }
      if (f.role === "code" && f.contentType !== undefined && !/application\/wasm/i.test(f.contentType)) {
        findings.push({
          id: "unity.wasm_content_type",
          severity: "low",
          title: "El .wasm no se sirve como application/wasm",
          evidence: `Content-Type «${clean(f.contentType, 120)}»: el navegador no puede compilar en streaming y Unity cae a la ruta lenta.`,
          location: f.ref,
        });
      }
      if (f.status !== undefined && f.status >= 400) {
        findings.push({ id: "unity.http_error", severity: "low", title: `${f.role}: HTTP ${f.status}`, evidence: "El recurso no se pudo bajar bien; el análisis de ese archivo no es válido.", location: f.ref });
      }
    }
    if (ctx.mode === "url" && (f.role === "data" || f.role === "code") && d.fileCompression === "none" && enc === "" && !noneAtAll(decoded)) {
      findings.push({
        id: "unity.file_uncompressed_in_transit",
        severity: "low",
        title: `${f.role}: viaja sin compresión (${fmtMB(f.body.length)})`,
        evidence: `${f.ref} llega sin Content-Encoding y sin compresión de archivo, aunque otros archivos del build sí llegan comprimidos. Presupuesto ORBI: «Brotli con Content-Encoding correcto» (${ORBI_BUDGET.source}).`,
        location: f.ref,
      });
    }
    served.push(entry);
  }
  const noCompressionAtAll = initial.length > 0 && initial.every((d) => d.fileCompression === "none" && !(d.file.contentEncoding ?? ""));
  if (noCompressionAtAll && initial.some((d) => d.file.role === "data" || d.file.role === "code")) {
    findings.push({
      id: "unity.no_transport_compression",
      severity: "low",
      title: "Build sin compresión (ni de archivo ni de transporte)",
      evidence:
        ctx.mode === "url"
          ? `Ninguno de los ${initial.length} archivos llega con Content-Encoding ni comprimido. Presupuesto ORBI: «Brotli con Content-Encoding correcto» (${ORBI_BUDGET.source}).`
          : `Archivos sin .br/.gz ni firma de compresión (en disco no se ven los headers del servidor). Presupuesto ORBI: «Brotli con Content-Encoding correcto» (${ORBI_BUDGET.source}).`,
    });
  }
  const fallback = decoded.some((d) => d.guess.unityweb);

  // ---------------------------------------------------------------- loader / framework
  const loader = byRole("loader");
  const loaderSig = loader ? loaderSignals(loader.content.toString("utf8")) : undefined;
  const fw = byRole("framework");
  const fwText = fw ? fw.content.toString("utf8") : undefined;
  const fwSig = fwText !== undefined ? frameworkSignals(fwText) : undefined;

  // ---------------------------------------------------------------- wasm
  const code = byRole("code");
  let wasmData: Record<string, unknown> | undefined;
  let wasmNameSection = false;
  let wasmSourceMap = false;
  let invokeImports = 0;
  let wasmMemInitial: number | undefined;
  let wasmMemMax: number | undefined;
  let wasmShared = false;
  if (code) {
    if (!isWasm(code.content)) {
      wasmData = { ok: false, error: "sin firma \\0asm (¿compresión no reconocida o no es wasm?)" };
    } else {
      const w = parseWasm(code.content);
      if (w.truncated) limits.add("unity.wasm=parcial");
      const customs = w.sections.filter((s) => s.id === 0).map((s) => clean(s.customName ?? "?", 80));
      wasmNameSection = w.sections.some((s) => s.id === 0 && s.customName === "name");
      wasmSourceMap = w.sections.some((s) => s.id === 0 && (s.customName === "sourceMappingURL" || s.customName === "external_debug_info"));
      const hasDwarf = w.sections.some((s) => s.id === 0 && (s.customName ?? "").startsWith(".debug_"));
      invokeImports = w.imports.filter((i) => i.name.startsWith("invoke_")).length;
      const mem = w.memories[0];
      if (mem) {
        wasmMemInitial = mem.initialPages * 65_536;
        if (mem.maxPages !== undefined) wasmMemMax = mem.maxPages * 65_536;
        wasmShared = mem.shared;
      }
      const sectionSizes = new Map<string, number>();
      for (const s of w.sections) {
        const key = s.id === 0 ? `custom:${clean(s.customName ?? "?", 60)}` : s.name;
        sectionSizes.set(key, (sectionSizes.get(key) ?? 0) + s.size);
      }
      wasmData = {
        ok: w.ok,
        ...(w.error ? { error: clean(w.error, 300) } : {}),
        version: w.version ?? null,
        bytes: w.bytes,
        sections: [...sectionSizes].map(([name, bytes]) => ({ name, bytes })).sort((a, b) => b.bytes - a.bytes).slice(0, 40),
        custom_sections: customs.slice(0, 40),
        functions: w.functionCount ?? null,
        code_bodies: w.codeBodies ?? null,
        imports_total: w.imports.length,
        imports_by_module: importsByModule(w.imports)
          .slice(0, 20)
          .map((m) => ({ module: clean(m.module, 80), count: m.count })),
        imports_sample: w.imports.slice(0, UNITY_LIMITS.maxWasmListed).map((i) => `${clean(i.module, 60)}.${clean(i.name, 120)}:${i.kind}`),
        imports_listed: Math.min(w.imports.length, UNITY_LIMITS.maxWasmListed),
        invoke_imports: invokeImports,
        exports_total: w.exports.length,
        exports_listed: Math.min(w.exports.length, UNITY_LIMITS.maxWasmListed),
        exports_sample: w.exports.slice(0, UNITY_LIMITS.maxWasmListed).map((e) => `${clean(e.name, 120)}:${e.kind}`),
        memory: mem
          ? { initial_bytes: mem.initialPages * 65_536, max_bytes: mem.maxPages !== undefined ? mem.maxPages * 65_536 : null, shared: mem.shared, memory64: mem.memory64, imported: mem.imported }
          : null,
        dwarf: hasDwarf,
      };
      if (wasmNameSection) {
        findings.push({
          id: "unity.wasm_symbols",
          severity: "medium",
          title: "El .wasm trae la sección «name» (nombres de funciones)",
          evidence: "Expone los nombres de las funciones C#/C++ compiladas: facilita la ingeniería inversa y suma peso. Es típico de Development Build o de «Debug Symbols: embedded».",
          location: code.file.ref,
        });
      }
      if (wasmSourceMap || hasDwarf) {
        findings.push({
          id: "unity.wasm_debug_info",
          severity: "medium",
          title: "El .wasm trae información de depuración",
          evidence: `Secciones custom: ${customs.filter((c) => c === "sourceMappingURL" || c === "external_debug_info" || c.startsWith(".debug_")).join(", ")}.`,
          location: code.file.ref,
        });
      }
    }
  }

  // ---------------------------------------------------------------- data (UnityWebData)
  const data = byRole("data");
  let webData: Record<string, unknown> | undefined;
  let fsVersion: string | undefined;
  let il2cpp = false;
  let bootDev: string[] = [];
  if (data) {
    const web = data.web ?? { index: data.content, total: data.content.length, slices: new Map<string, Buffer>() };
    if (!isUnityWebData(web.index)) {
      webData = { ok: false, error: "sin firma UnityWebData1.0" };
    } else {
      const l = parseUnityWebData(web.index, web.total);
      if (l.truncated) limits.add("unity.webdata=parcial");
      const listed = l.entries.slice(0, UNITY_LIMITS.maxWebDataListed);
      const byKind = new Map<string, { count: number; bytes: number }>();
      for (const e of l.entries) {
        const k = webDataKind(e.rawName);
        const cur = byKind.get(k) ?? { count: 0, bytes: 0 };
        cur.count++;
        cur.bytes += e.size;
        byKind.set(k, cur);
      }
      const outOfRange = l.entries.filter((e) => !e.inBounds);
      const unsafe = l.entries.filter((e) => e.unsafeName !== undefined);
      il2cpp = l.entries.some((e) => e.rawName.endsWith("global-metadata.dat"));
      const fsEntry = l.entries.find((e) => e.rawName === "data.unity3d");
      const fsBytes = fsEntry ? web.slices.get("data.unity3d") : undefined;
      if (fsBytes) fsVersion = parseUnityFsHeader(fsBytes)?.unityVersion;
      const boot = l.entries.find((e) => e.rawName === "boot.config");
      const bootBytes = boot && boot.inBounds ? web.slices.get("boot.config") : undefined;
      if (bootBytes) {
        const pairs = parseBootConfig(bootBytes);
        bootDev = devBootKeys(pairs);
        const ip = pairs.find(([k]) => k === "player-connection-ip");
        if (ip) {
          findings.push({
            id: "unity.boot_config_ip",
            severity: "low",
            title: "boot.config publica la IP de la máquina que compiló (player-connection-ip)",
            evidence: `player-connection-ip=${clean(ip[1], 60)}. Dato de red interna del autor que viaja en el .data público.`,
            location: `${data.file.ref}#boot.config`,
          });
        }
        untrustedTexts.push({ label: "boot.config (dentro del .data)", text: Buffer.from(bootBytes.buffer, bootBytes.byteOffset, bootBytes.byteLength).toString("utf8") });
      }
      webData = {
        ok: l.ok,
        header_size: l.headerSize,
        entries_total: l.entries.length,
        entries_listed: listed.length,
        bytes_declared: l.entries.reduce((s, e) => s + e.size, 0),
        by_kind: [...byKind].map(([kind, v]) => ({ kind, ...v })).sort((a, b) => b.bytes - a.bytes),
        entries: listed.map((e) => ({ name: clean(e.rawName, 300), bytes: e.size, offset: e.offset, in_bounds: e.inBounds, ...(e.unsafeName ? { unsafe_name: e.unsafeName } : {}) })),
        warnings: l.warnings.map((w) => clean(w, 300)),
        streaming_assets_inside: l.entries.filter((e) => e.rawName.startsWith("StreamingAssets/")).length,
      };
      if (unsafe.length > 0) {
        findings.push({
          id: "unity.webdata_unsafe_name",
          severity: "medium",
          title: `${unsafe.length} nombre(s) peligrosos en el índice UnityWebData`,
          evidence: `Ej.: «${clean(unsafe[0]!.rawName, 120)}» (${unsafe[0]!.unsafeName}). Unity nunca genera estos nombres: el .data fue manipulado o está corrupto. MBC Lens no escribe archivos con ellos.`,
          location: data.file.ref,
        });
      }
      if (outOfRange.length > 0) {
        const partial = data.contentTruncated;
        findings.push({
          id: partial ? "unity.webdata_partial" : "unity.webdata_out_of_range",
          severity: partial ? "info" : "medium",
          title: partial ? `${outOfRange.length} entrada(s) del .data quedan fuera de lo descargado` : `${outOfRange.length} entrada(s) del .data apuntan fuera del archivo`,
          evidence: partial
            ? "La descarga se cortó por tope: esas entradas no se pudieron leer (el índice sí)."
            : `Ej.: «${clean(outOfRange[0]!.rawName, 120)}» offset ${outOfRange[0]!.offset} + ${outOfRange[0]!.size} bytes > ${web.total}. Archivo corrupto o manipulado.`,
          location: data.file.ref,
        });
      }
      if (!l.ok && l.error) webData.error = clean(l.error, 200);
    }
  }

  // ---------------------------------------------------------------- versión de Unity
  const versionMap = new Map<string, Set<string>>();
  const addV = (src: string, v: string) => {
    const s = versionMap.get(v) ?? new Set<string>();
    s.add(src);
    versionMap.set(v, s);
  };
  if (fsVersion) addV("data.unity3d (cabecera UnityFS)", fsVersion);
  if (ctx.legacyUnityVersion) addV("JSON de UnityLoader", ctx.legacyUnityVersion);
  versionSources(addV, code?.content, "wasm (strings)");
  versionSources(addV, fw?.content, "framework.js (strings)");
  // El .data no se escanea entero: solo su índice (la versión sale de la cabecera UnityFS).
  if (!fsVersion) versionSources(addV, data?.web?.index, "data (índice)");
  const unityVersion = fsVersion ?? ctx.legacyUnityVersion ?? [...versionMap].sort((a, b) => b[1].size - a[1].size)[0]?.[0];

  // ---------------------------------------------------------------- desarrollo / excepciones / hilos
  const devBasis: string[] = [];
  if (bootDev.length > 0) devBasis.push(`boot.config: ${bootDev.map((k) => clean(k, 80)).join(", ")}`);
  if (ctx.legacyDevelopmentBuild === true) devBasis.push("JSON de UnityLoader: developmentBuild=true");
  if (fwSig && !fwSig.minified) devBasis.push(`framework.js sin minificar (línea promedio ${fwSig.avgLineLength} caracteres)`);
  if (loaderSig && !loaderSig.minified) devBasis.push(`loader.js sin minificar (línea promedio ${loaderSig.avgLineLength} caracteres)`);
  if (fwSig && fwSig.devMarkers.length > 0) devBasis.push(`framework.js: ${fwSig.devMarkers.join(", ")}`);
  if (loaderSig && loaderSig.devMarkers.length > 0) devBasis.push(`loader.js: ${loaderSig.devMarkers.join(", ")}`);
  if (wasmNameSection) devBasis.push("wasm con sección name");
  const profiler = bootDev.some((k) => /player-connection|profiler/i.test(k)) || (fwSig?.devMarkers ?? []).some((m) => /profiler|player-connection/i.test(m));
  const devVerdict = bootDev.length > 0 || ctx.legacyDevelopmentBuild === true ? "sí" : devBasis.length >= 2 ? "probable" : devBasis.length === 1 ? "indicios" : "no (sin señales)";
  if (devVerdict === "sí" || devVerdict === "probable") {
    findings.push({
      id: "unity.development_build",
      severity: "medium",
      title: devVerdict === "sí" ? "Build de desarrollo (Development Build) publicado" : "Probable build de desarrollo publicado",
      evidence: `${devBasis.join(" · ")}. Un Development Build pesa más, corre más lento y expone nombres internos.`,
    });
  }
  if (profiler) {
    findings.push({
      id: "unity.autoconnect_profiler",
      severity: "medium",
      title: "El build intenta conectar el Profiler / player connection",
      evidence: `Señales: ${[...bootDev, ...(fwSig?.devMarkers ?? [])].map((k) => clean(k, 80)).join(", ")}.`,
    });
  }
  const exceptions = !code ? "desconocido" : invokeImports > 0 ? "habilitadas (Explicitly Thrown o Full: no distinguible estáticamente)" : "deshabilitadas o sin invoke_* (None)";
  if (invokeImports > 0) {
    findings.push({
      id: "unity.exceptions_enabled",
      severity: "info",
      title: "Soporte de excepciones habilitado en el wasm",
      evidence: `${invokeImports} imports invoke_* (envoltorios try/catch de Emscripten). Cuestan tamaño y velocidad; «Full With Stacktrace» es el caso más caro y no se distingue de «Explicitly Thrown» sin ejecutar.`,
    });
  }
  const sourceMapsJs = [loaderSig?.sourceMappingUrl ? "loader.js" : undefined, fwSig?.sourceMappingUrl ? "framework.js" : undefined].filter((x): x is string => x !== undefined);
  if (sourceMapsJs.length > 0) {
    findings.push({
      id: "unity.source_map",
      severity: "low",
      title: "Referencia a source map en el JS del build",
      evidence: `sourceMappingURL en ${sourceMapsJs.join(" y ")}: si el .map está publicado, expone el fuente sin minificar.`,
    });
  }
  const symbolsFile = byRole("symbols");
  if (symbolsFile) {
    findings.push({
      id: "unity.symbols_file",
      severity: "medium",
      title: "Archivo de símbolos publicado junto al build",
      evidence: `${symbolsFile.file.ref} (${symbolsFile.content.length} bytes): mapea direcciones del wasm a nombres de funciones.`,
      location: symbolsFile.file.ref,
    });
  }

  // Hilos de Unity WebGL = memoria wasm compartida. Los marcadores del framework solo se informan:
  // Emscripten deja ENVIRONMENT_IS_PTHREAD y SharedArrayBuffer también en builds sin hilos.
  const threads = wasmShared;
  const webgl = fwSig ? (fwSig.webglContexts.some((c) => c.includes("webgl2")) ? (fwSig.webglContexts.some((c) => c === "webgl" || c === "experimental-webgl") ? "WebGL 2 (el framework también admite contexto WebGL 1)" : "WebGL 2") : fwSig.webglContexts.length > 0 ? "WebGL 1" : "desconocido") : "desconocido";

  // ---------------------------------------------------------------- memoria y presupuesto ORBI
  const heapInitial = fwSig?.initialMemoryBytes ?? ctx.legacyTotalMemory ?? wasmMemInitial;
  const heapMax = fwSig?.maximumMemoryBytes ?? wasmMemMax;
  const overBudget = initialKnownTransfer > ORBI_BUDGET.initialDownloadCompressedBytes;
  const maybeOverBudget = !overBudget && initialTransfer > ORBI_BUDGET.initialDownloadCompressedBytes;
  const budget = {
    fuente: ORBI_BUDGET.source,
    unidades: ORBI_BUDGET.unit_note,
    descarga_inicial: {
      presupuesto_bytes: ORBI_BUDGET.initialDownloadCompressedBytes,
      medido_bytes: initialTransfer,
      medido_conocido_bytes: initialKnownTransfer,
      base: transferKnown
        ? ctx.mode === "url"
          ? "bytes en el cable (Content-Length o cuerpo)"
          : "bytes en disco (los headers del servidor no se ven en modo path)"
        : `cota superior: ${unknownTransfer.join(", ")} llegaron con Content-Encoding y sin Content-Length; se usó el tamaño decodificado`,
      dentro: overBudget ? false : maybeOverBudget ? "incierto" : true,
      parcial: anyPartial || missingRoles.length > 0,
    },
    heap_inicial: heapInitial !== undefined ? { medido_bytes: heapInitial, escritorio_max_bytes: ORBI_BUDGET.heapDesktopBytes, movil_max_bytes: ORBI_BUDGET.heapMobileBytes } : null,
    heap_maximo_bytes: heapMax ?? null,
    compresion_transporte: { presupuesto: "br con Content-Encoding", medido: [...new Set(initial.map((d) => d.file.contentEncoding || (d.fileCompression === "none" ? "ninguna" : `${d.fileCompression} (archivo)`)))] },
    version_mbc: ORBI_BUDGET.mbcUnityVersion,
  };
  if (maybeOverBudget) {
    findings.push({
      id: "unity.weight_maybe_over_budget",
      severity: "low",
      title: `Descarga inicial de hasta ${fmtMB(initialTransfer)}: puede superar el presupuesto ORBI de ${fmtMB(ORBI_BUDGET.initialDownloadCompressedBytes)}`,
      evidence: `Conocido en el cable: ${initialKnownTransfer} bytes; ${unknownTransfer.join(", ")} llegaron comprimidos por el servidor sin Content-Length (su peso real es menor que el decodificado). Presupuesto «Descarga inicial ≤ 50 MB comprimido» (${ORBI_BUDGET.source}).`,
    });
  }
  if (overBudget) {
    findings.push({
      id: "unity.weight_over_budget",
      severity: "medium",
      title: `Descarga inicial ${fmtMB(initialTransfer)} sobre el presupuesto ORBI de ${fmtMB(ORBI_BUDGET.initialDownloadCompressedBytes)}`,
      evidence: `loader + framework + wasm + data = ${initialTransfer} bytes${unknownTransfer.length > 0 ? ` (solo lo conocido en el cable ya suma ${initialKnownTransfer})` : ""}${anyPartial ? " (o más: hubo archivos cortados por tope)" : ""}. Presupuesto «Descarga inicial ≤ 50 MB comprimido» (${ORBI_BUDGET.source}).`,
    });
  }
  if (heapInitial !== undefined && heapInitial > ORBI_BUDGET.heapMobileBytes) {
    findings.push({
      id: "unity.heap_over_mobile",
      severity: "info",
      title: `Heap inicial ${Math.round(heapInitial / MiB)} MiB: sobre el presupuesto móvil ORBI (256 MiB)`,
      evidence: `Presupuesto «Heap WASM ≤ 512 MB escritorio · ≤ 256 MB si se aspira a móvil» (${ORBI_BUDGET.source}).`,
    });
  }
  if (unityVersion && unityVersion !== ORBI_BUDGET.mbcUnityVersion) {
    findings.push({
      id: "unity.version_differs",
      severity: "info",
      title: `Unity ${clean(unityVersion, 40)} (el motor MBC usa ${ORBI_BUDGET.mbcUnityVersion})`,
      evidence: "Solo informativo: comparación con la versión de los recintos MBC.",
    });
  }
  if (unityVersion?.startsWith("2022.3.")) {
    findings.push({
      id: "unity.version_2022_3_eol",
      severity: "info",
      title: "Unity 2022.3 LTS fuera de soporte desde el 7-may-2025",
      evidence: "Fuente: estándar XR interno de MBC (ORBI) §4.2.",
    });
  }
  if (missingRoles.length > 0) {
    findings.push({
      id: "unity.missing_files",
      severity: "info",
      title: `No se encontraron/bajaron: ${missingRoles.join(", ")}`,
      evidence: "El análisis de esas partes queda vacío.",
    });
  }

  summaryBits.push(
    `Unity ${unityVersion ? clean(unityVersion, 40) : "versión desconocida"} · ${il2cpp ? "IL2CPP" : code ? "IL2CPP (WebGL siempre lo es; sin global-metadata visible)" : "backend desconocido"} · ${webgl}${threads ? " · con hilos" : ""}.`,
    `Descarga inicial ${unknownTransfer.length > 0 ? "≤ " : ""}${fmtMB(initialTransfer)} (${fmtMB(initialDecompressed)} descomprimido) vs presupuesto ORBI ${fmtMB(ORBI_BUDGET.initialDownloadCompressedBytes)}${anyPartial ? "; análisis parcial por topes" : ""}.`,
  );

  return {
    findings,
    limits: [...limits],
    untrustedTexts,
    summaryBits,
    data: {
      pesos: table,
      totales: {
        descarga_inicial_bytes: initialTransfer,
        descarga_inicial_descomprimido_bytes: initialDecompressed,
        archivos: decoded.length,
        faltan: missingRoles,
      },
      presupuesto_orbi: budget,
      unity: {
        version: unityVersion ? clean(unityVersion, 40) : null,
        version_sources: [...versionMap].map(([v, s]) => ({ version: clean(v, 40), sources: [...s] })),
        backend: il2cpp ? "IL2CPP (global-metadata.dat en el .data)" : code ? "IL2CPP (inferido: WebGL no tiene Mono)" : "desconocido",
        webgl,
        threads: { enabled: threads, shared_memory: wasmShared, markers: fwSig?.threadMarkers ?? [] },
        exceptions,
        decompression_fallback: fallback ? "sí (.unityweb)" : loaderSig?.jsDecompressor ? "probable (loader con descompresor JS)" : "no",
        development_build: { verdict: devVerdict, basis: devBasis },
        heap_initial_bytes: heapInitial ?? null,
        heap_max_bytes: heapMax ?? null,
      },
      loader: loaderSig ?? null,
      framework: fwSig ? { ...fwSig, threadMarkers: undefined } : null,
      wasm: wasmData ?? null,
      webdata: webData ?? null,
      servido: served,
    },
  };
}
