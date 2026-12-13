/**
 * `lens_website_inspect`: inspección ESTÁTICA de una página pública.
 *
 * Hace un GET de la URL pedida (core/net.ts: anti-SSRF, sin cookies, sin JS) y, con permiso de
 * robots.txt, unos pocos GET más: robots.txt, sitemap, security.txt y algunos scripts PROPIOS
 * para ver si exponen source maps. Nunca ejecuta JavaScript ni renderiza la página.
 *
 * Regla interna de legal (20-oct-2026): máx. 50 requests por dominio por análisis y 1 s entre
 * requests al mismo host (ver ./polite.ts).
 */
import { createHash } from "node:crypto";
import { z } from "zod";

import type { NetDeps } from "../../core/net.js";
import { NetError } from "../../core/net.js";
import type { Finding, LensResult } from "../../core/result.js";
import { defineTool, type ToolContext } from "../../core/tool.js";
import { clean, untrusted } from "../../core/untrusted.js";
import { WEB_LIMITS } from "../javascript/limits.js";
import { findSourceMappingURL, isDataUrl } from "../javascript/sourcemap.js";
import { fingerprint, type Tech } from "./fingerprint.js";
import { type HtmlTag, parseHtml } from "./html.js";
import { PoliteFetcher, type PoliteOptions, PoliteSkipError, registrableDomain } from "./polite.js";
import { robotsAllows } from "./robots.js";
import { evaluateSecurity } from "./security.js";

const URL_IN_TEXT = /\b(?:https?|wss?):\/\/([A-Za-z0-9.-]{1,253})/g;

interface ScriptRef {
  url: URL;
  party: "propio" | "tercero";
  async: boolean;
  defer: boolean;
  module: boolean;
  integrity: boolean;
}

interface ExposedMap {
  script: string;
  map: string;
  via: "comentario" | "header" | "inline" | "convención .map";
  status?: number;
}

function resolveUrl(raw: string | undefined, base: URL): URL | undefined {
  if (raw === undefined) return undefined;
  const v = raw.trim();
  if (v === "" || /^(?:javascript|data|blob|mailto|tel|about):/i.test(v)) return undefined;
  try {
    const u = new URL(v, base);
    return u.protocol === "http:" || u.protocol === "https:" ? u : undefined;
  } catch {
    return undefined;
  }
}

function attr(t: HtmlTag, name: string): string | undefined {
  return t.attrs[name];
}

/** Respuesta parece un source map (sin parsear entero: basta el comienzo). */
export function looksLikeSourceMap(body: Buffer): boolean {
  let s = body.subarray(0, 4_096).toString("utf8").trimStart();
  if (s.startsWith(")]}")) s = s.slice(s.indexOf("\n") + 1).trimStart();
  return s.startsWith("{") && /"(?:version|mappings|sources|sections)"\s*:/.test(s);
}

export interface WebsiteInput {
  url: string;
}

/** Núcleo del tool. `net` es inyectable SOLO para tests (el tool usa la red real). */
export async function inspectWebsite(input: WebsiteInput, ctx: ToolContext, net: PoliteOptions = {}): Promise<LensResult> {
  const fetcher = new PoliteFetcher({ ...net, signal: ctx.signal });

  // 1) La página pedida (sin robots: la pidió el usuario).
  const page = await fetcher.raw(input.url, { maxBytes: WEB_LIMITS.maxHtmlBytes, accept: "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5" }, "página pedida");
  const finalUrl = new URL(page.url);
  const site = registrableDomain(finalUrl.hostname);
  const html = page.body.toString("utf8");
  const sha256 = createHash("sha256").update(page.body).digest("hex");
  const r = ctx.result({ kind: "url", ref: clean(page.url, 2_048), sha256, bytes: page.bytes });
  if (page.truncated) r.limitHit(`web.maxHtmlBytes=${WEB_LIMITS.maxHtmlBytes}`);
  if (page.status >= 400) {
    r.finding({ id: "website.http_error", severity: "low", title: `La página respondió ${page.status}`, evidence: "El análisis se hizo sobre el cuerpo del error." });
  }

  const contentType = typeof page.headers["content-type"] === "string" ? page.headers["content-type"] : "";
  const isHtml = /html|xml/i.test(contentType) || /^\s*<(?:!doctype|html|head)/i.test(html.slice(0, 512));
  const doc = isHtml ? parseHtml(html) : { tags: [], inlineScripts: [], h1: [], capped: false };
  if (doc.capped) r.limitHit(`web.maxTags=${WEB_LIMITS.maxTags}`);

  const metas = doc.tags.filter((t) => t.name === "meta");
  const metaBy = (key: "name" | "property" | "http-equiv", value: string) =>
    metas.find((m) => (attr(m, key) ?? "").toLowerCase() === value)?.attrs.content;
  const baseHref = resolveUrl(doc.tags.find((t) => t.name === "base")?.attrs.href, finalUrl) ?? finalUrl;

  // 2) Seguridad (headers + CSP en <meta>)
  const sec = evaluateSecurity(page.headers, finalUrl, metaBy("http-equiv", "content-security-policy"));
  for (const f of sec.findings) r.finding({ ...f, evidence: clean(f.evidence, 400) });

  // 3) Scripts, recursos y terceros
  const scripts: ScriptRef[] = [];
  const thirdParty = new Map<string, Set<string>>();
  const noteDomain = (u: URL, via: string) => {
    if (registrableDomain(u.hostname) === site) return;
    const host = u.hostname.toLowerCase();
    if (!thirdParty.has(host)) thirdParty.set(host, new Set());
    thirdParty.get(host)!.add(via);
  };
  let mixed = 0;
  for (const t of doc.tags) {
    const pick = (a: string, via: string) => {
      const u = resolveUrl(attr(t, a), baseHref);
      if (u === undefined) return undefined;
      noteDomain(u, via);
      if (finalUrl.protocol === "https:" && u.protocol === "http:" && via !== "enlace") mixed++;
      return u;
    };
    if (t.name === "script") {
      const u = pick("src", "script");
      if (u !== undefined) {
        scripts.push({
          url: u,
          party: registrableDomain(u.hostname) === site ? "propio" : "tercero",
          async: "async" in t.attrs,
          defer: "defer" in t.attrs,
          module: /^\s*module\s*$/i.test(attr(t, "type") ?? ""), // <script type=module>
          integrity: "integrity" in t.attrs,
        });
      }
    } else if (t.name === "link") {
      const rel = (attr(t, "rel") ?? "").toLowerCase();
      const via = /stylesheet/.test(rel) ? "css" : /preconnect|dns-prefetch/.test(rel) ? "preconnect" : /preload|modulepreload/.test(rel) ? "preload" : "enlace";
      const u = pick("href", via);
      if (u !== undefined && /modulepreload/.test(rel) && registrableDomain(u.hostname) === site && scripts.length < WEB_LIMITS.maxListed) {
        scripts.push({ url: u, party: "propio", async: false, defer: false, module: true, integrity: "integrity" in t.attrs });
      }
    } else if (t.name === "iframe") pick("src", "iframe");
    else if (t.name === "img" || t.name === "source" || t.name === "video" || t.name === "audio") pick("src", "media");
    else if (t.name === "form") pick("action", "form");
  }
  for (const s of doc.inlineScripts) {
    for (const m of s.content.slice(0, 2_000_000).matchAll(URL_IN_TEXT)) {
      const u = resolveUrl(m[0], baseHref);
      if (u !== undefined) noteDomain(u, "script inline");
    }
  }
  if (mixed > 0) r.finding({ id: "website.mixed_content", severity: "medium", title: "Contenido mixto", evidence: `${mixed} recurso(s) por http:// en una página https.` });
  const thirdNoSri = scripts.filter((s) => s.party === "tercero" && !s.integrity).length;
  if (thirdNoSri > 0) {
    r.finding({ id: "website.third_party_no_sri", severity: "low", title: "Scripts de terceros sin Subresource Integrity", evidence: `${thirdNoSri} script(s) externos sin atributo integrity: si el proveedor es comprometido, el código corre en el sitio.` });
  }

  // 4) Stack tecnológico
  const cookieNames = sec.summary.cookies.map((c) => c.name);
  const stack: Tech[] = fingerprint({ headers: page.headers, cookieNames, generator: metaBy("name", "generator"), html: html.slice(0, WEB_LIMITS.maxHtmlBytes) });
  const buildId = /"buildId"\s{0,3}:\s{0,3}"([\w-]{1,64})"/.exec(html)?.[1];

  // 5) robots.txt (cuenta como request) y lo que permite
  const robots = await fetcher.robotsFor(finalUrl);
  const robotsRaw = fetcher.robotsRaw.get(finalUrl.origin);
  if (robotsRaw !== undefined && robotsRaw.text !== "") r.addUntrusted(untrusted("robots.txt", robotsRaw.text));
  const robotsData = {
    url: clean(new URL("/robots.txt", finalUrl.origin).href),
    status: robotsRaw?.status ?? null,
    group: robots?.group ?? "sin robots.txt",
    rules: robots?.rules.length ?? 0,
    disallow: robots?.rules.filter((x) => !x.allow).length ?? 0,
    allows_root: robotsAllows(robots, new URL("/", finalUrl.origin)),
    sitemaps: (robots?.sitemaps ?? []).slice(0, 20).map((s) => clean(s, 300)),
    crawl_delay: robots?.crawlDelay ?? null,
  };
  if (robotsRaw?.status === 404) r.finding({ id: "website.robots_missing", severity: "info", title: "Sin robots.txt", evidence: "/robots.txt responde 404." });

  const skipped: string[] = [];
  const politeGet = async (url: string, maxBytes: number, purpose: string) => {
    try {
      return await fetcher.polite(url, { maxBytes, accept: "*/*" }, purpose);
    } catch (e) {
      if (e instanceof PoliteSkipError) {
        if (e.reason === "budget") r.limitHit(`web.maxRequestsPerDomain=${WEB_LIMITS.maxRequestsPerDomain}`);
        skipped.push(`${purpose}: ${e.reason === "robots" ? "robots.txt lo prohíbe" : e.reason === "excluded" ? "URL excluida (cuenta visitas)" : "sin presupuesto de requests"}`);
        return undefined;
      }
      if (e instanceof NetError) {
        skipped.push(`${purpose}: ${e.code}`);
        return undefined;
      }
      throw e;
    }
  };

  // 6) sitemap
  const smCandidate = (robots?.sitemaps ?? [])
    .map((s) => resolveUrl(s, finalUrl))
    .find((u): u is URL => u !== undefined && registrableDomain(u.hostname) === site) ?? new URL("/sitemap.xml", finalUrl.origin);
  const sm = await politeGet(smCandidate.href, WEB_LIMITS.maxSitemapBytes, "sitemap");
  let sitemapData: Record<string, unknown> = { url: clean(smCandidate.href, 300), status: null };
  if (sm !== undefined) {
    const text = sm.status === 200 ? sm.body.toString("utf8") : "";
    const locs = text.match(/<loc>/gi)?.length ?? 0;
    sitemapData = { url: clean(sm.url, 300), status: sm.status, urls: locs, is_index: /<sitemapindex/i.test(text), truncated: sm.truncated };
    if (sm.status !== 200) r.finding({ id: "website.sitemap_missing", severity: "info", title: "Sin sitemap accesible", evidence: `${clean(smCandidate.pathname, 200)} respondió ${sm.status}.` });
  }

  // 7) security.txt (RFC 9116)
  let secTxt: Record<string, unknown> = { present: false };
  const st = await politeGet(new URL("/.well-known/security.txt", finalUrl.origin).href, WEB_LIMITS.maxRobotsBytes, "security.txt");
  if (st !== undefined) {
    const text = st.status === 200 ? st.body.toString("utf8") : "";
    const present = st.status === 200 && /^\s*contact\s*:/im.test(text);
    const expires = /^\s*expires\s*:\s*(\S{1,40})/im.exec(text)?.[1];
    const expired = expires !== undefined && !Number.isNaN(Date.parse(expires)) && Date.parse(expires) < Date.now();
    secTxt = { present, status: st.status, contacts: (text.match(/^\s*contact\s*:/gim) ?? []).length, expires: expires !== undefined ? clean(expires, 40) : null, expired };
    if (present) r.addUntrusted(untrusted("security.txt", text));
    if (!present) r.finding({ id: "website.security_txt_missing", severity: "info", title: "Sin security.txt", evidence: "No hay /.well-known/security.txt con Contact: (RFC 9116)." });
    else if (expired) r.finding({ id: "website.security_txt_expired", severity: "low", title: "security.txt vencido", evidence: "El campo Expires ya pasó." });
  }

  // 8) Source maps de scripts propios
  const exposed: ExposedMap[] = [];
  let checked = 0;
  let probes = 0;
  let guesses = 0;
  const ownScripts = scripts.filter((s) => s.party === "propio");
  const seenScripts = new Set<string>();
  for (const s of ownScripts) {
    if (seenScripts.has(s.url.href)) continue;
    seenScripts.add(s.url.href);
    if (checked >= WEB_LIMITS.maxScriptsFetched) {
      r.limitHit(`web.maxScriptsFetched=${WEB_LIMITS.maxScriptsFetched}`);
      break;
    }
    const res = await politeGet(s.url.href, WEB_LIMITS.maxScriptBytes, "script propio");
    if (res === undefined) continue;
    checked++;
    if (res.status !== 200) continue;
    const hdr = res.headers.sourcemap ?? res.headers["x-sourcemap"];
    const text = res.body.toString("utf8");
    let ref = typeof hdr === "string" ? hdr : findSourceMappingURL(text);
    const via: ExposedMap["via"] = typeof hdr === "string" ? "header" : "comentario";
    if (ref === undefined && res.truncated) r.limitHit(`web.maxScriptBytes=${WEB_LIMITS.maxScriptBytes}`);
    if (ref !== undefined && isDataUrl(ref)) {
      exposed.push({ script: clean(s.url.href, 300), map: "data: (inline)", via: "inline" });
      continue;
    }
    let mapUrl = ref !== undefined ? resolveUrl(ref, new URL(res.url)) : undefined;
    let viaFinal: ExposedMap["via"] = via;
    if (mapUrl === undefined && ref === undefined && guesses < 3) {
      guesses++;
      mapUrl = new URL(`${res.url.split("?")[0]}.map`);
      viaFinal = "convención .map";
    }
    if (mapUrl === undefined) continue;
    if (registrableDomain(mapUrl.hostname) !== site) {
      // Mapa en dominio ajeno: lo informamos sin pedirlo.
      exposed.push({ script: clean(s.url.href, 300), map: clean(mapUrl.href, 300), via: viaFinal });
      continue;
    }
    if (probes >= WEB_LIMITS.maxMapProbes) {
      r.limitHit(`web.maxMapProbes=${WEB_LIMITS.maxMapProbes}`);
      continue;
    }
    probes++;
    const mres = await politeGet(mapUrl.href, WEB_LIMITS.mapProbeBytes, "source map");
    if (mres !== undefined && mres.status === 200 && looksLikeSourceMap(mres.body)) {
      exposed.push({ script: clean(s.url.href, 300), map: clean(mres.url, 300), via: viaFinal, status: mres.status });
    }
    // Declarado pero no servido (404): no es exposición, solo una referencia colgando.
  }
  if (exposed.length > 0) {
    r.finding({
      id: "website.sourcemap_exposed",
      severity: "medium",
      title: "Source maps públicos",
      evidence: `${exposed.length} script(s) propios exponen su source map (código fuente original recuperable). Ej.: ${exposed[0]!.map}. Analizar con lens_javascript_analyze {url, recover_sources:true}.`,
    });
  }

  // 9) SEO básico
  const lang = doc.tags.find((t) => t.name === "html")?.attrs.lang;
  const description = metaBy("name", "description");
  const canonical = doc.tags.find((t) => t.name === "link" && /(^|\s)canonical(\s|$)/i.test(attr(t, "rel") ?? ""))?.attrs.href;
  const ogTitle = metaBy("property", "og:title");
  const ogDesc = metaBy("property", "og:description");
  const ogImage = metaBy("property", "og:image");
  const robotsMeta = metaBy("name", "robots");
  const ldJson = doc.inlineScripts.filter((s) => (s.attrs.type ?? "").toLowerCase() === "application/ld+json");
  const ldTypes = new Set<string>();
  for (const s of ldJson.slice(0, 20)) {
    for (const m of s.content.slice(0, 200_000).matchAll(/"@type"\s{0,3}:\s{0,3}"([A-Za-z]{1,60})"/g)) if (m[1] !== undefined && ldTypes.size < 30) ldTypes.add(m[1]);
  }
  if (doc.title !== undefined) r.addUntrusted(untrusted("<title>", doc.title));
  if (description !== undefined) r.addUntrusted(untrusted('<meta name="description">', description));
  if (ogTitle !== undefined) r.addUntrusted(untrusted("og:title", ogTitle));
  if (ogDesc !== undefined) r.addUntrusted(untrusted("og:description", ogDesc));
  doc.h1.slice(0, 5).forEach((h, i) => r.addUntrusted(untrusted(`<h1> #${i + 1}`, h)));

  const seoFinding = (id: string, severity: Finding["severity"], title: string, evidence: string) => r.finding({ id, severity, title, evidence, location: "html" });
  if (isHtml) {
    if (doc.title === undefined || doc.title === "") seoFinding("website.seo_no_title", "low", "Sin <title>", "La página no declara título.");
    else if (doc.title.length > 65) seoFinding("website.seo_long_title", "info", "Título largo", `${doc.title.length} caracteres (> 65, se corta en buscadores).`);
    if (description === undefined || description.trim() === "") seoFinding("website.seo_no_description", "low", "Sin meta description", "Los buscadores y redes inventan el extracto.");
    if (doc.h1.length === 0) seoFinding("website.seo_no_h1", "info", "Sin <h1> en el HTML servido", "Puede venir del JavaScript (no se ejecuta acá).");
    else if (doc.h1.length > 1) seoFinding("website.seo_many_h1", "info", "Varios <h1>", `${doc.h1.length} encabezados h1.`);
    if (lang === undefined || lang.trim() === "") seoFinding("website.seo_no_lang", "low", "Sin atributo lang en <html>", "Afecta accesibilidad (lectores de pantalla) y SEO.");
    if (canonical === undefined) seoFinding("website.seo_no_canonical", "info", "Sin link canonical", "Riesgo de contenido duplicado entre variantes de URL.");
    if (ogImage === undefined) seoFinding("website.seo_no_og_image", "info", "Sin og:image", "Al compartir en redes no aparece imagen.");
    if (robotsMeta !== undefined && /noindex/i.test(robotsMeta)) seoFinding("website.seo_noindex", "medium", "La página pide noindex", "meta robots contiene noindex: no aparecerá en buscadores.");
  }

  // 10) Armado
  const third = [...thirdParty.entries()]
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([domain, via]) => ({ domain: clean(domain, 253), via: [...via].sort() }));
  if (third.length > WEB_LIMITS.maxListed) r.limitHit(`web.maxListed=${WEB_LIMITS.maxListed}`);

  const perDomain: Record<string, number> = {};
  for (const e of fetcher.log) {
    if (e.outcome !== "ok" && e.outcome !== "error") continue;
    const d = registrableDomain(new URL(e.url).hostname);
    perDomain[d] = (perDomain[d] ?? 0) + 1;
  }

  const secHeadersKept = ["content-security-policy", "content-security-policy-report-only", "strict-transport-security", "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy", "cross-origin-opener-policy", "cross-origin-resource-policy", "server", "x-powered-by", "content-type", "cache-control", "access-control-allow-origin"];
  const headersOut: Record<string, string> = {};
  for (const h of secHeadersKept) {
    const v = page.headers[h];
    if (v !== undefined) headersOut[h] = clean(Array.isArray(v) ? v.join(", ") : v, 1_000);
  }

  const stackNames = stack.map((t) => (t.version !== undefined ? `${t.name} ${t.version}` : t.name));
  const soFar = r.done("", {}).findings; // el builder no expone sus hallazgos; done() es puro
  const sevCount = (s: Finding["severity"]) => soFar.filter((f) => f.severity === s).length;
  const summary =
    `${clean(finalUrl.host, 253)} respondió ${page.status} (${page.bytes} bytes${page.truncated ? ", cortado" : ""}); ${fetcher.log.filter((e) => e.outcome === "ok" || e.outcome === "error").length} requests en total, sin ejecutar JavaScript.\n` +
    `Stack: ${stackNames.length > 0 ? clean(stackNames.slice(0, 12).join(", "), 600) : "sin huellas claras"}. Scripts: ${ownScripts.length} propios, ${scripts.length - ownScripts.length} de terceros; ${third.length} dominios de terceros.\n` +
    `Seguridad: ${sevCount("high")} alto, ${sevCount("medium")} medio, ${sevCount("low")} bajo. Source maps expuestos: ${exposed.length} de ${checked} scripts revisados.`;

  return r.done(summary, {
    request: {
      requested_url: clean(input.url, 2_048),
      final_url: clean(page.url, 2_048),
      status: page.status,
      content_type: clean(contentType, 200),
      bytes: page.bytes,
      truncated: page.truncated,
      decoded: page.decoded ?? null,
      redirects: page.redirects.map((h) => ({ status: h.status, to: clean(h.to, 500) })),
      address: page.address,
    },
    headers: headersOut,
    security: {
      ...sec.summary,
      csp: { ...sec.summary.csp, directives: sec.summary.csp.directives.map((d) => clean(d, 60)) },
      xFrameOptions: sec.summary.xFrameOptions !== null ? clean(sec.summary.xFrameOptions, 100) : null,
      xContentTypeOptions: sec.summary.xContentTypeOptions !== null ? clean(sec.summary.xContentTypeOptions, 100) : null,
      referrerPolicy: sec.summary.referrerPolicy !== null ? clean(sec.summary.referrerPolicy, 200) : null,
      crossOriginOpenerPolicy: sec.summary.crossOriginOpenerPolicy !== null ? clean(sec.summary.crossOriginOpenerPolicy, 100) : null,
      cors: sec.summary.cors !== null ? clean(sec.summary.cors, 300) : null,
      server: sec.summary.server !== null ? clean(sec.summary.server, 200) : null,
      poweredBy: sec.summary.poweredBy !== null ? clean(sec.summary.poweredBy, 200) : null,
      cookies: sec.summary.cookies.map((c) => ({ ...c, name: clean(c.name, 100), sameSite: c.sameSite !== null ? clean(c.sameSite, 20) : null, domain: c.domain !== null ? clean(c.domain, 253) : null, path: c.path !== null ? clean(c.path, 200) : null })),
    },
    stack: stack.map((t) => ({ ...t, ...(t.version !== undefined ? { version: clean(t.version, 40) } : {}), ...(t.id !== undefined ? { id: clean(t.id, 40) } : {}) })),
    next_build_id: buildId !== undefined ? clean(buildId, 64) : null,
    scripts: {
      total: scripts.length,
      first_party: ownScripts.length,
      third_party: scripts.length - ownScripts.length,
      inline: doc.inlineScripts.length,
      list: scripts.slice(0, WEB_LIMITS.maxListed).map((s) => ({ src: clean(s.url.href, 500), party: s.party, async: s.async, defer: s.defer, module: s.module, integrity: s.integrity })),
    },
    third_party_domains: third.slice(0, WEB_LIMITS.maxListed),
    source_maps: { scripts_checked: checked, map_probes: probes, exposed },
    robots: robotsData,
    sitemap: sitemapData,
    security_txt: secTxt,
    seo: {
      title_length: doc.title?.length ?? 0,
      description_length: description?.length ?? 0,
      h1_count: doc.h1.length,
      lang: lang !== undefined ? clean(lang, 20) : null,
      canonical: canonical !== undefined ? clean(resolveUrl(canonical, finalUrl)?.href ?? canonical, 500) : null,
      og: { title: ogTitle !== undefined, description: ogDesc !== undefined, image: ogImage !== undefined ? clean(ogImage, 500) : null, type: metaBy("property", "og:type") !== undefined ? clean(metaBy("property", "og:type")!, 40) : null },
      twitter_card: metaBy("name", "twitter:card") !== undefined ? clean(metaBy("name", "twitter:card")!, 40) : null,
      robots_meta: robotsMeta !== undefined ? clean(robotsMeta, 100) : null,
      viewport: metaBy("name", "viewport") !== undefined,
      hreflang: doc.tags.filter((t) => t.name === "link" && "hreflang" in t.attrs).length,
      structured_data: { blocks: ldJson.length, types: [...ldTypes].map((x) => clean(x, 60)) },
    },
    requests: {
      total: fetcher.log.filter((e) => e.outcome === "ok" || e.outcome === "error").length,
      per_domain: perDomain,
      max_per_domain: fetcher.maxPerDomain,
      min_interval_ms_per_host: fetcher.minIntervalMs,
      skipped,
      log: fetcher.log.slice(0, 100).map((e) => ({ ...e, url: clean(e.url, 300) })),
    },
  });
}

export const websiteInspect = defineTool({
  name: "lens_website_inspect",
  description:
    "Inspección estática de una página web pública: headers y evaluación de seguridad (CSP, HSTS, X-Frame-Options, Referrer-Policy, " +
    "Permissions-Policy, cookies Secure/HttpOnly/SameSite), stack tecnológico por huellas (frameworks, CMS, hosting/CDN, 3D, analítica y píxeles), " +
    "scripts propios vs. de terceros y sus dominios, source maps expuestos, robots.txt, sitemap.xml, security.txt y SEO básico. " +
    "Hace GET sin cookies ni credenciales (anti-SSRF), no ejecuta JavaScript ni renderiza la página: no ejecuta nada del objetivo. " +
    "Respeta robots.txt para todo lo que no sea la URL pedida; máx. 50 requests por dominio y 1 s entre requests al mismo host. " +
    "Rechaza hub.metabuild.city/**/play (cada GET cuenta una visita). " +
    "Costo: medio (≈ 5 a 25 requests, 5 a 30 s por el ritmo de 1 s por host).",
  cost: "medio",
  network: true,
  positional: ["url"],
  input: z.object({ url: z.url().max(4_096).describe("URL pública http(s) de la página.") }).strict(),
  handler(input, ctx) {
    return inspectWebsite(input, ctx);
  },
});

/** Para tests: tipo de las dependencias inyectables. */
export type { NetDeps };
