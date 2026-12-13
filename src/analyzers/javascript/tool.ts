/**
 * `lens_javascript_analyze`: análisis estático de un bundle JS (archivo del lab o URL pública).
 *
 * acorn PARSEA el código (nunca lo ejecuta). Si hay source map (comentario, header SourceMap,
 * data: inline o `<archivo>.map`), lo lee como JSON y, con `recover_sources`, escribe las fuentes
 * originales en `runs/<run-id>/sources/` con rutas saneadas (nada de `../`, ni absolutas, ni
 * ocultas) y con los secretos ya redactados.
 */
import { createHash } from "node:crypto";
import * as path from "node:path";
import { z } from "zod";

import { JailError, readLabFile, writeRunFile } from "../../core/jail.js";
import { NetError } from "../../core/net.js";
import type { LensResult, ResultBuilder } from "../../core/result.js";
import { redactSecrets, scanSecrets } from "../../core/secrets.js";
import { defineTool, type ToolContext } from "../../core/tool.js";
import { clean, untrusted } from "../../core/untrusted.js";
import { PoliteFetcher, type PoliteOptions, PoliteSkipError, registrableDomain } from "../website/polite.js";
import { analyzeJavaScript, lineCol } from "./analyze.js";
import { JS_LIMITS } from "./limits.js";
import { decodeDataUrl, findSourceMappingURL, isDataUrl, packagesFromSources, type ParsedSourceMap, parseSourceMap, SourceMapError, uniqueSourcePaths } from "./sourcemap.js";

export const JsInput = z
  .object({
    path: z.string().min(1).max(4_096).optional().describe("Archivo .js dentro del lab (ej. runs/<id>/download/app.js)."),
    url: z.url().max(4_096).optional().describe("URL pública http(s) del bundle."),
    recover_sources: z.boolean().optional().describe("Si hay source map con sourcesContent, escribe las fuentes originales en el run (default false)."),
  })
  .strict()
  .refine((v) => (v.path === undefined) !== (v.url === undefined), { message: "indicá exactamente uno: path o url" });

export type JsInputT = z.infer<typeof JsInput>;

interface MapLoad {
  map?: ParsedSourceMap;
  ref?: string;
  via?: "comentario" | "header" | "inline" | "convención .map";
  location?: string;
  error?: string;
}

function safeLocation(u: string): string {
  return clean(u, 300);
}

async function loadMapFromUrl(fetcher: PoliteFetcher, jsUrl: string, ref: string | undefined, via: MapLoad["via"], r: ResultBuilder): Promise<MapLoad> {
  if (ref !== undefined && isDataUrl(ref)) {
    try {
      return { map: parseSourceMap(decodeDataUrl(ref)), ref: "data: (inline)", via: "inline", location: "inline" };
    } catch (e) {
      return { ref: "data: (inline)", via: "inline", error: e instanceof Error ? e.message : "mapa inline inválido" };
    }
  }
  let mapUrl: URL;
  let how = via;
  try {
    mapUrl = ref !== undefined ? new URL(ref, jsUrl) : new URL(`${jsUrl.split("?")[0]}.map`);
    if (ref === undefined) how = "convención .map";
  } catch {
    return { error: "referencia de source map inválida" };
  }
  if (mapUrl.protocol !== "http:" && mapUrl.protocol !== "https:") return { ref: clean(mapUrl.href, 300), error: "esquema de source map no permitido" };
  // Mismo criterio que website/inspect.ts: un mapa en un dominio ajeno al bundle se informa, no se pide
  // (no le hacemos requests a terceros que el usuario no nombró; review WALLS, PR #5).
  if (registrableDomain(mapUrl.hostname) !== registrableDomain(new URL(jsUrl).hostname)) {
    return { ref: clean(mapUrl.href, 300), via: how!, error: "el mapa está en un dominio ajeno al bundle: no se pide" };
  }
  try {
    const res = await fetcher.polite(mapUrl.href, { maxBytes: JS_LIMITS.maxMapBytes }, "source map");
    if (res.status !== 200) return { ref: clean(mapUrl.href, 300), via: how!, error: `el mapa respondió ${res.status}` };
    if (res.truncated) r.limitHit(`js.maxMapBytes=${JS_LIMITS.maxMapBytes}`);
    return { map: parseSourceMap(res.body.toString("utf8")), ref: clean(res.url, 300), via: how!, location: res.url };
  } catch (e) {
    if (e instanceof PoliteSkipError) return { ref: clean(mapUrl.href, 300), via: how!, error: e.reason === "robots" ? "robots.txt no permite pedir el mapa" : e.reason === "excluded" ? "URL excluida (cuenta visitas)" : "sin presupuesto de requests" };
    if (e instanceof NetError || e instanceof SourceMapError) return { ref: clean(mapUrl.href, 300), via: how!, error: e.message };
    throw e;
  }
}

/** `fileAbs` es la ruta INTERNA (LabFile.abs) para releer; nunca se devuelve al agente. */
async function loadMapFromLab(fileAbs: string, ref: string | undefined): Promise<MapLoad> {
  if (ref !== undefined && isDataUrl(ref)) {
    try {
      return { map: parseSourceMap(decodeDataUrl(ref)), ref: "data: (inline)", via: "inline", location: "inline" };
    } catch (e) {
      return { ref: "data: (inline)", via: "inline", error: e instanceof Error ? e.message : "mapa inline inválido" };
    }
  }
  if (ref !== undefined && /^[a-z][a-z0-9+.-]*:/i.test(ref)) {
    // URL absoluta dentro de un archivo del lab: en modo path no salimos a la red.
    return { ref: clean(ref, 300), via: "comentario", error: "el mapa es una URL remota (modo path no usa red; usá url)" };
  }
  const candidates: Array<{ rel: string; via: MapLoad["via"] }> = [];
  if (ref !== undefined) {
    const clean0 = ref.split(/[?#]/)[0] ?? "";
    let decoded = clean0;
    try {
      decoded = decodeURIComponent(clean0);
    } catch {
      // se usa tal cual
    }
    candidates.push({ rel: path.join(path.dirname(fileAbs), decoded), via: "comentario" });
  } else {
    candidates.push({ rel: `${fileAbs}.map`, via: "convención .map" });
  }
  for (const c of candidates) {
    try {
      const f = await readLabFile(c.rel, JS_LIMITS.maxMapBytes);
      return { map: parseSourceMap(f.data.toString("utf8")), ref: clean(f.rel, 300), via: c.via, location: f.rel };
    } catch (e) {
      if (e instanceof JailError) {
        // Rutas que salen del lab o no existen: no es un mapa disponible.
        if (ref !== undefined) return { ref: clean(ref, 300), via: c.via, error: `no se pudo leer el mapa en el lab (${e.message})` };
        continue;
      }
      if (e instanceof SourceMapError) return { ref: ref !== undefined ? clean(ref, 300) : "<archivo>.map", via: c.via, error: e.message };
      throw e;
    }
  }
  return {};
}

interface Recovery {
  written: number;
  skipped_no_content: number;
  skipped_too_big: number;
  rejected: number;
  bytes: number;
  manifest?: string;
  sample: string[];
}

async function recoverSources(map: ParsedSourceMap, ctx: ToolContext, r: ResultBuilder): Promise<Recovery> {
  const run = await ctx.runDir();
  const paths = uniqueSourcePaths(map.sources);
  const out: Recovery = { written: 0, skipped_no_content: 0, skipped_too_big: 0, rejected: 0, bytes: 0, sample: [] };
  const manifest: Array<{ index: number; source: string; file: string | null; bytes: number; status: string }> = [];
  let secretFindings = 0;
  for (const src of map.sources) {
    if (ctx.signal.aborted) break;
    const rel = paths.get(src.index)!;
    if (src.content === null) {
      out.skipped_no_content++;
      manifest.push({ index: src.index, source: clean(src.raw, 400), file: null, bytes: 0, status: "sin contenido" });
      continue;
    }
    const bytes = Buffer.byteLength(src.content, "utf8");
    if (bytes > JS_LIMITS.maxSourceBytes) {
      out.skipped_too_big++;
      r.limitHit(`js.maxSourceBytes=${JS_LIMITS.maxSourceBytes}`);
      manifest.push({ index: src.index, source: clean(src.raw, 400), file: null, bytes, status: "demasiado grande" });
      continue;
    }
    if (out.bytes + bytes > JS_LIMITS.maxRecoveredTotalBytes) {
      r.limitHit(`js.maxRecoveredTotalBytes=${JS_LIMITS.maxRecoveredTotalBytes}`);
      manifest.push({ index: src.index, source: clean(src.raw, 400), file: null, bytes, status: "tope total" });
      continue;
    }
    // Secretos en la fuente original: se reportan (redactados) y se redactan en el archivo escrito.
    if (secretFindings < JS_LIMITS.maxSecretFindings && !/node_modules\//.test(src.raw)) {
      for (const s of scanSecrets(src.content, { maxFindings: 20 })) {
        if (secretFindings++ >= JS_LIMITS.maxSecretFindings) break;
        const { line, col } = lineCol(src.content, s.offset);
        r.finding({
          id: `secret.${s.type}`,
          severity: s.severity,
          title: `Posible secreto en fuente original (${s.type})`,
          evidence: `${s.preview} (largo ${s.length})${s.note !== undefined ? ` · ${s.note}` : ""}`,
          location: `sources/${clean(rel, 300)}:${line}:${col}`,
        });
      }
    }
    try {
      const file = await writeRunFile(run, `sources/${rel}`, redactSecrets(src.content));
      out.written++;
      out.bytes += bytes;
      if (out.sample.length < 50) out.sample.push(file);
      manifest.push({ index: src.index, source: clean(src.raw, 400), file, bytes, status: "escrito" });
    } catch (e) {
      out.rejected++;
      manifest.push({ index: src.index, source: clean(src.raw, 400), file: null, bytes, status: e instanceof JailError ? "rechazado por la jaula" : "error al escribir" });
    }
  }
  out.manifest = await writeRunFile(run, "recovered-sources.json", JSON.stringify({ sources: manifest }, null, 2));
  return out;
}

/** Núcleo del tool. `net` es inyectable SOLO para tests (el tool usa la red real). */
export async function analyzeJsTool(input: JsInputT, ctx: ToolContext, net: PoliteOptions = {}): Promise<LensResult> {
  let text: string;
  let location: string;
  let headerRef: string | undefined;
  let fetcher: PoliteFetcher | undefined;
  let jsUrl: string | undefined;
  let r: ResultBuilder;
  let truncated = false;
  let fileAbs = "";

  if (input.url !== undefined) {
    fetcher = new PoliteFetcher({ ...net, signal: ctx.signal });
    const res = await fetcher.raw(input.url, { maxBytes: JS_LIMITS.maxJsBytes, accept: "application/javascript,text/javascript,*/*;q=0.5" }, "bundle pedido");
    jsUrl = res.url;
    text = res.body.toString("utf8");
    truncated = res.truncated;
    location = safeLocation(res.url);
    const h = res.headers.sourcemap ?? res.headers["x-sourcemap"];
    if (typeof h === "string") headerRef = h;
    r = ctx.result({ kind: "url", ref: clean(res.url, 2_048), sha256: createHash("sha256").update(res.body).digest("hex"), bytes: res.bytes });
    if (res.status >= 400) r.finding({ id: "js.http_error", severity: "low", title: `El servidor respondió ${res.status}`, evidence: "Se analizó igual el cuerpo de la respuesta." });
    if (truncated) r.limitHit(`js.maxJsBytes=${JS_LIMITS.maxJsBytes}`);
  } else {
    const f = await readLabFile(input.path!, JS_LIMITS.maxJsBytes);
    text = f.data.toString("utf8");
    location = clean(f.rel, 300);
    fileAbs = f.abs; // interno: solo para releer el mapa
    r = ctx.result({ kind: "file", ref: f.rel, sha256: createHash("sha256").update(f.data).digest("hex"), bytes: f.bytes });
  }

  const a = analyzeJavaScript(text, { location });
  for (const l of a.limitsHit) r.limitHit(l);
  if (a.parseError !== undefined) {
    r.finding({ id: "js.parse_error", severity: "info", title: "acorn no pudo parsear el archivo", evidence: `${clean(a.parseError, 200)}; se usó escaneo de texto.` });
  }

  for (const s of a.secrets) {
    r.finding({
      id: `secret.${s.type}`,
      severity: s.severity,
      title: `Posible secreto expuesto (${s.type})`,
      evidence: `${s.preview} (largo ${s.length})${s.note !== undefined ? ` · ${s.note}` : ""}`,
      location: clean(s.location ?? location, 400),
    });
  }
  const dangerous = Object.entries(a.dangerous);
  if (dangerous.length > 0) {
    r.finding({ id: "js.dangerous_sinks", severity: "info", title: "Sumideros peligrosos en el código", evidence: dangerous.map(([k, v]) => `${k}×${v}`).join(", ") });
  }
  a.licenseComments.slice(0, 20).forEach((c) => r.addUntrusted(untrusted("comentario de licencia", c)));

  // Source map
  const ref = headerRef ?? findSourceMappingURL(text);
  const via: MapLoad["via"] = headerRef !== undefined ? "header" : "comentario";
  let mapLoad: MapLoad = {};
  if (fetcher !== undefined && jsUrl !== undefined) mapLoad = await loadMapFromUrl(fetcher, jsUrl, ref, via, r);
  else mapLoad = await loadMapFromLab(fileAbs, ref);

  let recovery: Recovery | undefined;
  let mapData: Record<string, unknown> = { found: false, reference: ref !== undefined ? (isDataUrl(ref) ? "data: (inline)" : clean(ref, 300)) : null };
  if (mapLoad.error !== undefined) mapData = { ...mapData, error: clean(mapLoad.error, 300), ...(mapLoad.ref !== undefined ? { url: mapLoad.ref } : {}) };
  if (mapLoad.map !== undefined) {
    const m = mapLoad.map;
    const withContent = m.sources.filter((s) => s.content !== null).length;
    if (m.capped) r.limitHit(`js.maxSources=${JS_LIMITS.maxSources}`);
    const own = m.sources.filter((s) => !/node_modules\//.test(s.raw));
    mapData = {
      found: true,
      via: mapLoad.via ?? null,
      url: mapLoad.ref ?? null,
      sources: m.declaredSources,
      sources_listed: m.sources.length,
      with_content: withContent,
      sections: m.sections,
      own_sources: own.length,
      sample: own.slice(0, 100).map((s) => clean(s.raw, 300)),
      node_modules_packages: packagesFromSources(m.sources).map((p) => ({ name: clean(p.name, 120), files: p.files })),
    };
    r.finding({
      id: "js.sourcemap_available",
      severity: withContent > 0 ? "medium" : "low",
      title: withContent > 0 ? "Source map con código fuente original" : "Source map disponible (sin sourcesContent)",
      evidence: `${m.declaredSources} fuentes (${withContent} con contenido, ${own.length} propias fuera de node_modules).`,
      ...(mapLoad.location !== undefined ? { location: clean(mapLoad.location, 300) } : {}),
    });
    if (input.recover_sources === true) {
      recovery = await recoverSources(m, ctx, r);
      if (recovery.manifest !== undefined) r.artifact(recovery.manifest);
      for (const f of recovery.sample) r.artifact(f);
    }
  }

  const libs = a.libraries.map((l) => (l.version !== undefined ? `${l.name} ${l.version}` : l.name));
  const summary =
    `${a.parsed ? `Parseado con acorn (${a.esm ? "ESM" : "script"}, ${a.astNodes} nodos)` : "Sin AST (escaneo de texto)"}, ${a.bytes} bytes, sin ejecutar nada. ` +
    `Bundler: ${a.bundlers.length > 0 ? a.bundlers.join(", ") : "no identificado"}.\n` +
    `Librerías: ${libs.length > 0 ? clean(libs.slice(0, 10).join(", "), 500) : "ninguna identificada"}. Endpoints: ${a.endpointsTotal}; dominios: ${a.domainsTotal}; secretos: ${a.secrets.length}.\n` +
    `Source map: ${mapLoad.map !== undefined ? `sí (${mapLoad.map.declaredSources} fuentes)` : "no"}${recovery !== undefined ? `; ${recovery.written} fuentes recuperadas en el run` : ""}.`;

  return r.done(summary, {
    parse: { ok: a.parsed, esm: a.esm, ast_nodes: a.astNodes, error: a.parseError !== undefined ? clean(a.parseError, 200) : null },
    bundlers: a.bundlers,
    webpack_chunk_global: a.webpackChunkGlobal !== undefined ? clean(a.webpackChunkGlobal, 100) : null,
    libraries: a.libraries.map((l) => ({ name: clean(l.name, 80), ...(l.version !== undefined ? { version: clean(l.version, 40) } : {}), evidence: l.evidence })),
    endpoints: a.endpoints.map((e) => ({ kind: e.kind, ...(e.method !== undefined ? { method: clean(e.method, 10) } : {}), url: clean(e.url, 600), count: e.count })),
    endpoints_total: a.endpointsTotal,
    domains: a.domains.map((d) => clean(d, 253)),
    domains_total: a.domainsTotal,
    graphql_operations: a.graphqlOperations.map((g) => clean(g, 120)),
    env_vars: a.envVars.map((v) => clean(v, 100)),
    feature_flags: a.featureFlags.map((v) => clean(v, 100)),
    dangerous_sinks: a.dangerous,
    secrets: a.secrets.length,
    source_map: mapData,
    recovery: recovery !== undefined ? { ...recovery, sample: recovery.sample.slice(0, 50) } : null,
    requests: fetcher !== undefined ? fetcher.log.map((e) => ({ ...e, url: clean(e.url, 300) })) : [],
  });
}

export const javascriptAnalyze = defineTool({
  name: "lens_javascript_analyze",
  description:
    "Análisis estático de un bundle JavaScript (archivo del lab o URL pública): lo parsea con acorn sin ejecutarlo y detecta librerías y versiones, " +
    "bundler (webpack, turbopack, vite, esbuild…), endpoints (fetch/axios/XHR/WebSocket, rutas /api, GraphQL), dominios, variables de entorno públicas, " +
    "feature flags, sumideros peligrosos y claves expuestas (siempre redactadas). Si hay source map lo lee como JSON y, con recover_sources=true, " +
    "escribe las fuentes originales en runs/<run-id>/sources/ con rutas saneadas y secretos redactados. No ejecuta el código analizado. " +
    "Con url: GET sin cookies (anti-SSRF), robots.txt respetado para el mapa, 1 s entre requests al mismo host. " +
    "Costo: medio (CPU proporcional al tamaño; con url, 1 a 3 requests).",
  cost: "medio",
  network: true,
  input: JsInput as unknown as z.ZodObject,
  handler(input, ctx) {
    return analyzeJsTool(input as JsInputT, ctx);
  },
});
