/**
 * Adquisición de un build Unity WebGL: desde el lab (carpeta Build/, raíz con index.html, o un
 * archivo) o desde una URL (página que carga el build). Sin ejecutar JS: la config sale de
 * `config.ts` (acorn + plegado de constantes).
 *
 * Red: SOLO `safeFetch` (anti-SSRF en cada salto, GET, sin cookies) detrás de `PoliteFetcher`
 * (1 s por host, robots.txt, tope de pedidos por host). Disco: SOLO la jaula
 * (`readLabFile`, `walkLab`, `writeRunFile`).
 */
import * as path from "node:path";

import { isInside, labRelative, labRoot, readLabFile, resolveInLab, type RunDir, walkLab, writeRunFile } from "../../core/jail.js";
import { LIMITS } from "../../core/limits.js";
import { NetError } from "../../core/net.js";
import type { Finding } from "../../core/result.js";
import { clean } from "../../core/untrusted.js";
import type { BuildFile, Role } from "./analyze.js";
import { extractUnityConfig, isLoaderPath, type LegacyJson, parseLegacyJson, scanHtml, type UnityConfig } from "./config.js";
import { UNITY_LIMITS } from "./limits.js";
import { PoliteError, PoliteFetcher, registrableDomain } from "./polite.js";

export interface Acquired {
  files: BuildFile[];
  config?: UnityConfig;
  legacy?: LegacyJson;
  /** Página/archivo de entrada, URLs finales, iframes seguidos (todo nuestro o ya limpiado). */
  page: Record<string, unknown>;
  notes: string[];
  limits: string[];
  artifacts: string[];
  /** Bytes descargados en total (modo URL). */
  downloaded: number;
  /** Hallazgos de la adquisición (robots, cruce de dominio). */
  findings: Finding[];
}

/** Rol de un archivo por su nombre (sin importar la compresión). */
export function roleOf(name: string): Role | undefined {
  const n = name.toLowerCase().replace(/[?#].*$/, "").replace(/\.(br|gz|unityweb)$/, "");
  if (n.endsWith(".loader.js") || n.endsWith("unityloader.js")) return "loader";
  if (n.endsWith(".framework.js") || n.endsWith(".wasm.framework.js") || n.endsWith(".asm.framework.js")) return "framework";
  if (n.endsWith(".wasm") || n.endsWith(".wasm.code")) return "code";
  if (n.endsWith(".data")) return "data";
  if (n.endsWith(".symbols.json")) return "symbols";
  return undefined;
}

/** Nombre seguro para guardar una descarga: solo `[A-Za-z0-9._-]`, ≤ 100. */
function safeName(s: string): string {
  const base = s.split(/[/\\]/).filter(Boolean).pop() ?? "";
  const safe = base.replace(/[?#].*$/, "").replace(/[^A-Za-z0-9._-]+/g, "_").replace(/^[.]+/, "").slice(0, 100);
  return safe === "" ? "archivo" : safe;
}

function header(h: Record<string, string | string[]>, k: string): string | undefined {
  const v = h[k];
  return typeof v === "string" ? v : Array.isArray(v) ? v[0] : undefined;
}

// =============================================================================================
// Modo URL
// =============================================================================================

interface UrlOpts {
  maxTotalBytes: number;
  followIframe: boolean;
  allowCrossOrigin: boolean;
  signal: AbortSignal;
  runDir: () => Promise<RunDir>;
  /** Solo tests: fetcher cortés con red inyectada. */
  fetcher?: PoliteFetcher;
}

/**
 * `hub.metabuild.city/…/play` cuenta una visita por GET y el tool no puede mandar
 * `x-mbc-sin-conteo` (review WALLS #4, BAJA 2): se rechaza y se sugiere el index.html de Storage.
 */
export function isHubPlayUrl(raw: string): boolean {
  try {
    const u = new URL(raw);
    return u.hostname.toLowerCase().replace(/\.$/, "") === "hub.metabuild.city" && /(^|\/)play(\/|$)/.test(u.pathname);
  } catch {
    return false;
  }
}

export const HUB_PLAY_HINT =
  "hub.metabuild.city/…/play cuenta una visita en cada GET: usá el index.html del build en Storage " +
  "(la URL pública del bucket donde vive el build, p. ej. https://<project-ref>.supabase.co/storage/v1/object/public/<bucket>/<slug>/index.html)";

export async function acquireFromUrl(rawUrl: string, opts: UrlOpts): Promise<Acquired> {
  const acq: Acquired = { files: [], page: {}, notes: [], limits: [], artifacts: [], downloaded: 0, findings: [] };
  let budget = opts.maxTotalBytes;
  const polite = opts.fetcher ?? new PoliteFetcher({ signal: opts.signal });

  const fetchSmall = async (u: string, max: number) => {
    if (isHubPlayUrl(u)) throw new Error(`no se sigue: ${HUB_PLAY_HINT}`);
    const res = await polite.get(u, { maxBytes: Math.min(max, budget), accept: "text/html,application/json,*/*" });
    budget -= res.bytes;
    acq.downloaded += res.bytes;
    if (res.truncated) acq.limits.push(`unity.small=${max}`);
    return res;
  };

  /** ¿`next` cruza de dominio registrable respecto de `from`? Si cruza: hallazgo y, sin permiso, no se sigue. */
  const crossOk = (kind: "base href" | "iframe", from: string, next: string): boolean => {
    const a = registrableDomain(new URL(from).hostname);
    const b = registrableDomain(new URL(next).hostname);
    if (a === b) return true;
    acq.findings.push({
      id: opts.allowCrossOrigin ? "unity.cross_origin" : "unity.cross_origin_blocked",
      severity: opts.allowCrossOrigin ? "info" : "low",
      title: `El ${kind} cruza de dominio: ${clean(a, 120)} → ${clean(b, 120)}`,
      evidence: opts.allowCrossOrigin
        ? "Se siguió porque se pidió allow_cross_origin: true."
        : "No se siguió. Si es esperable (HUB → Supabase Storage, CDN propio), repetí con allow_cross_origin: true.",
    });
    return opts.allowCrossOrigin;
  };

  // 1. Página (y a lo sumo un iframe) hasta encontrar la config.
  let res = await fetchSmall(rawUrl, UNITY_LIMITS.maxHtmlBytes);
  let scan = scanHtml(res.body.toString("utf8"));
  let cfg = extractUnityConfig(scan);
  const hops: string[] = [];
  const found = (c: UnityConfig) => Object.keys(c.values).length > 0 || c.legacyJsonUrl !== undefined;
  const baseOf = (s: typeof scan, pageUrl: string): string | undefined => {
    if (s.baseHref === undefined) return pageUrl;
    const b = safeResolve(s.baseHref, pageUrl);
    if (b === undefined || !/^https?:/i.test(b)) return pageUrl;
    return crossOk("base href", pageUrl, b) ? b : undefined;
  };
  let base = baseOf(scan, res.url);
  for (let hop = 0; base !== undefined && !found(cfg) && opts.followIframe && hop < UNITY_LIMITS.maxIframeHops && scan.iframeSrcs.length > 0; hop++) {
    const next = scan.iframeSrcs.map((s) => safeResolve(s, base!)).find((u): u is string => u !== undefined && /^https?:/i.test(u));
    if (!next) break;
    if (!crossOk("iframe", res.url, next)) break;
    if (isHubPlayUrl(next)) {
      acq.notes.push(`iframe no seguido: ${HUB_PLAY_HINT}`);
      break;
    }
    hops.push(clean(next, 2048));
    res = await fetchSmall(next, UNITY_LIMITS.maxHtmlBytes);
    scan = scanHtml(res.body.toString("utf8"));
    cfg = extractUnityConfig(scan);
    base = baseOf(scan, res.url);
  }
  if (scan.truncated) acq.limits.push(`unity.maxHtmlBytes=${UNITY_LIMITS.maxHtmlBytes}`);
  acq.config = cfg;
  acq.page = {
    url: clean(rawUrl, 2048),
    final_url: clean(res.url, 2048),
    status: res.status,
    iframes_seguidos: hops,
    base_href: scan.baseHref !== undefined ? clean(scan.baseHref, 2048) : null,
    scripts_externos: scan.scriptSrcs.length,
    scripts_inline: scan.inlineScripts.length,
  };
  const finish = () => {
    acq.page.cortesia = {
      pausa_ms_por_host: UNITY_LIMITS.politeIntervalMs,
      tope_pedidos_por_host: UNITY_LIMITS.maxRequestsPerHost,
      robots: polite.log.robots.map((r) => ({ origin: clean(r.origin, 300), status: r.status, reglas: r.rules, prohibe_todo: r.disallowAll })),
      bloqueados: polite.log.blocked.map((b) => ({ url: clean(b.url, 2048), motivo: b.reason })),
      pedidos_por_host: Object.entries(polite.log.requestsPerHost).map(([host, n]) => ({ host: clean(host, 300), pedidos: n })),
    };
    for (const b of polite.log.blocked) {
      acq.findings.push({
        id: b.reason === "robots" ? "net.robots_disallowed" : "net.host_cap",
        severity: "info",
        title: b.reason === "robots" ? "robots.txt no permite bajar un archivo del build" : "Tope de pedidos por host alcanzado",
        evidence: `${clean(b.url, 500)}: no se descargó; el análisis de esa parte queda vacío.`,
      });
    }
    return acq;
  };
  if (base === undefined) {
    acq.notes.push("no se descargó el build: el base href cruza de dominio (ver hallazgo)");
    return finish();
  }

  // 2. URLs de cada archivo.
  const targets: Array<{ role: Role; url: string }> = [];
  const push = (role: Role, rel: string | undefined, against: string) => {
    if (rel === undefined || rel === "") return;
    const u = safeResolve(rel, against);
    if (u === undefined || !/^https?:/i.test(u)) {
      acq.notes.push(`${role}: URL no resoluble o no http(s), se omite`);
      return;
    }
    if (!targets.some((t) => t.role === role)) targets.push({ role, url: u });
  };
  if (cfg.legacyJsonUrl !== undefined) {
    const ju = safeResolve(cfg.legacyJsonUrl, base);
    if (ju && /^https?:/i.test(ju)) {
      try {
        const jr = await fetchSmall(ju, UNITY_LIMITS.maxLegacyJsonBytes);
        const legacy = parseLegacyJson(jr.body.toString("utf8"));
        if (legacy) {
          acq.legacy = legacy;
          push("framework", legacy.wasmFrameworkUrl ?? legacy.asmFrameworkUrl, jr.url);
          push("code", legacy.wasmCodeUrl ?? legacy.asmCodeUrl, jr.url);
          push("data", legacy.dataUrl, jr.url);
        } else acq.notes.push("el JSON de UnityLoader no parsea");
      } catch (e) {
        acq.notes.push(`JSON de UnityLoader: no se pudo bajar (${e instanceof NetError || e instanceof PoliteError ? e.code : "error"})`);
      }
    }
  }
  push("loader", cfg.loaderUrl, base);
  push("framework", cfg.values.frameworkUrl, base);
  push("code", cfg.values.codeUrl, base);
  push("data", cfg.values.dataUrl, base);
  push("symbols", cfg.values.symbolsUrl, base);

  // 3. Descargas: de menor a mayor (loader, framework, symbols, code, data), dentro del presupuesto.
  const order: Role[] = ["loader", "framework", "symbols", "code", "data"];
  targets.sort((a, b) => order.indexOf(a.role) - order.indexOf(b.role));
  for (const t of targets) {
    if (opts.signal.aborted) break;
    if (budget <= 0) {
      acq.limits.push(`unity.maxTotalDownloadBytes=${opts.maxTotalBytes}`);
      acq.notes.push(`${t.role}: no se bajó, presupuesto de descarga agotado`);
      continue;
    }
    const cap = Math.min(budget, LIMITS.net.maxBytes, t.role === "loader" ? UNITY_LIMITS.maxLoaderBytes : Number.MAX_SAFE_INTEGER);
    try {
      const r = await polite.get(t.url, { maxBytes: cap });
      budget -= r.bytes;
      acq.downloaded += r.bytes;
      if (r.truncated) {
        acq.limits.push(cap === LIMITS.net.maxBytes ? `net.maxBytes=${LIMITS.net.maxBytes}` : `unity.maxTotalDownloadBytes=${opts.maxTotalBytes}`);
      }
      const cl = Number(header(r.headers, "content-length"));
      const enc = header(r.headers, "content-encoding");
      const ct = header(r.headers, "content-type");
      // Bytes en el cable: si hubo Content-Encoding el cuerpo ya viene decodificado y el tamaño real es Content-Length.
      const transfer = r.decoded !== undefined ? (Number.isFinite(cl) && cl >= 0 ? cl : undefined) : r.truncated ? undefined : r.bytes;
      const f: BuildFile = { role: t.role, ref: clean(r.url, 2048), name: new URL(r.url).pathname, body: r.body, truncated: r.truncated, status: r.status, insecure: r.url.startsWith("http:") };
      if (transfer !== undefined) f.transferBytes = transfer;
      else if (Number.isFinite(cl) && cl >= 0 && r.decoded === undefined) f.transferBytes = cl;
      if (enc !== undefined) f.contentEncoding = clean(enc, 40);
      if (ct !== undefined) f.contentType = clean(ct, 120);
      acq.files.push(f);
      try {
        const run = await opts.runDir();
        acq.artifacts.push(await writeRunFile(run, `download/${t.role}-${safeName(r.url)}`, r.body));
      } catch {
        acq.notes.push(`${t.role}: no se pudo guardar la copia en el lab`);
      }
    } catch (e) {
      if (e instanceof NetError && e.code === "timeout") acq.limits.push(`net.timeoutMs=${LIMITS.net.timeoutMs}`);
      acq.notes.push(`${t.role}: no se pudo bajar (${e instanceof NetError || e instanceof PoliteError ? e.code : "error"})`);
    }
  }
  return finish();
}

function safeResolve(rel: string, base: string): string | undefined {
  try {
    const u = new URL(rel, base);
    u.hash = "";
    return u.href;
  } catch {
    return undefined;
  }
}

// =============================================================================================
// Modo path (lab)
// =============================================================================================

export async function acquireFromPath(userPath: string): Promise<Acquired> {
  const acq: Acquired = { files: [], page: {}, notes: [], limits: [], artifacts: [], downloaded: 0, findings: [] };
  const root = await labRoot();
  // Internamente se trabaja con rutas ABSOLUTAS reales (LabEntry.abs / LabFile.abs); las rutas
  // relativas que devuelve la jaula vienen saneadas para mostrar y no sirven para reabrir.
  const abs = await resolveInLab(userPath, { mustExist: true });
  const listing = await walkLab(abs, { maxDepth: 3 });
  for (const l of listing.limitsHit) acq.limits.push(l);
  const isDir = !(listing.entries.length === 1 && listing.entries[0]!.abs === abs && listing.entries[0]!.kind !== "dir");
  const show = (a: string) => labRelative(root, a);

  // ¿Hay un index.html que mande?
  let htmlAbs: string | undefined;
  if (!isDir && /\.html?$/i.test(abs)) htmlAbs = abs;
  else if (isDir) htmlAbs = listing.entries.find((e) => e.kind === "file" && e.abs === path.join(abs, "index.html"))?.abs;

  const chosen = new Map<Role, string>();
  if (htmlAbs !== undefined) {
    const html = await readLabFile(htmlAbs, UNITY_LIMITS.maxHtmlBytes).catch(() => undefined);
    if (html) {
      const scan = scanHtml(html.data.toString("utf8"));
      const cfg = extractUnityConfig(scan);
      acq.config = cfg;
      acq.page = { html: show(htmlAbs), scripts_externos: scan.scriptSrcs.length, scripts_inline: scan.inlineScripts.length };
      const htmlDir = path.dirname(htmlAbs);
      const local = (role: Role, ref: string | undefined, dir: string) => {
        if (ref === undefined || ref === "") return;
        if (/^[a-z][a-z0-9+.-]*:/i.test(ref) || ref.startsWith("//")) {
          acq.notes.push(`${role}: apunta a una URL externa; en modo path no se descarga (usá url)`);
          return;
        }
        const target = path.resolve(dir, ref.replace(/[?#].*$/, ""));
        // La config es del objetivo: no puede sacarnos de la carpeta del html (ni del lab).
        if (!isInside(htmlDir, target) || !isInside(root, target)) {
          acq.notes.push(`${role}: la ruta de la config sale de la carpeta del build, se ignora`);
          return;
        }
        if (!chosen.has(role)) chosen.set(role, target);
      };
      if (cfg.legacyJsonUrl !== undefined) {
        const jabs = path.resolve(htmlDir, cfg.legacyJsonUrl.replace(/[?#].*$/, ""));
        if (isInside(htmlDir, jabs)) {
          const j = await readLabFile(jabs, UNITY_LIMITS.maxLegacyJsonBytes).catch(() => undefined);
          const legacy = j ? parseLegacyJson(j.data.toString("utf8")) : undefined;
          if (legacy) {
            acq.legacy = legacy;
            const jdir = path.dirname(jabs);
            local("framework", legacy.wasmFrameworkUrl ?? legacy.asmFrameworkUrl, jdir);
            local("code", legacy.wasmCodeUrl ?? legacy.asmCodeUrl, jdir);
            local("data", legacy.dataUrl, jdir);
          }
        }
      }
      local("loader", cfg.loaderUrl, htmlDir);
      local("framework", cfg.values.frameworkUrl, htmlDir);
      local("code", cfg.values.codeUrl, htmlDir);
      local("data", cfg.values.dataUrl, htmlDir);
      local("symbols", cfg.values.symbolsUrl, htmlDir);
    }
  }

  // Lo que la config no dijo, se busca por nombre en la carpeta (Build/ o la que se pasó).
  const candidates = isDir ? listing.entries.filter((e) => e.kind === "file") : listing.entries;
  for (const e of candidates) {
    const role = roleOf(e.abs);
    if (role === undefined || chosen.has(role)) continue;
    if (role === "loader" && !isLoaderPath(e.abs.replace(/\.(br|gz|unityweb)$/i, ""))) continue;
    chosen.set(role, e.abs);
  }

  for (const [role, p] of chosen) {
    try {
      const f = await readLabFile(p);
      acq.files.push({ role, ref: f.rel, name: f.abs, body: f.data, truncated: false, transferBytes: f.bytes });
    } catch (e) {
      const msg = e instanceof Error ? e.message : "";
      if (/tope/.test(msg)) acq.limits.push(`maxFileBytes=${LIMITS.maxFileBytes}`);
      acq.notes.push(`${role}: no se pudo leer del lab (${clean(msg, 200)})`);
    }
  }
  const order: Role[] = ["loader", "framework", "code", "data", "symbols"];
  acq.files.sort((a, b) => order.indexOf(a.role) - order.indexOf(b.role));
  return acq;
}
