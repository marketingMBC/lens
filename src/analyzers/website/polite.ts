/**
 * Cliente «educado» sobre `safeFetch` (core/net.ts): aplica la regla interna de legal
 * (20-oct-2026) por análisis:
 *   - máximo 50 requests por dominio (aprox. eTLD+1);
 *   - al menos 1 s entre requests al mismo host;
 *   - robots.txt respetado para todo lo que NO sea la URL que pidió el usuario.
 *
 * Toda la seguridad de red sigue en `safeFetch` (anti-SSRF en cada salto). Este módulo NO abre
 * sockets por su cuenta. `deps` y `sleep` son inyectables SOLO para tests (los tools usan los reales).
 *
 * Límite conocido: las redirecciones las sigue `safeFetch` dentro de una sola llamada, así que
 * los saltos se cuentan contra el presupuesto DESPUÉS (y el 1 s se aplica entre llamadas, no
 * entre saltos de una misma llamada).
 */
import { LIMITS } from "../../core/limits.js";
import { type FetchOptions, type FetchResult, type NetDeps, NetError, REAL_NET, safeFetch } from "../../core/net.js";
import { WEB_LIMITS } from "../javascript/limits.js";
import { parseRobots, type Robots, robotsAllows } from "./robots.js";

/** Segundos niveles comunes bajo ccTLD (para aproximar eTLD+1 sin la Public Suffix List). */
const SECOND_LEVEL = new Set(["co", "com", "org", "net", "gov", "gob", "edu", "ac", "mil", "or", "ne", "go"]);

/**
 * Sufijos multi-tenant: cada subdominio es de un DUEÑO distinto (review WALLS, PR #5). Sin esto,
 * `a.github.io` y `b.github.io` contaban como el mismo sitio («propio») y se compartía presupuesto.
 * Subconjunto de la sección PRIVATE de la Public Suffix List (sin agregar la dependencia).
 */
export const MULTI_TENANT_SUFFIXES: readonly string[] = [
  "github.io", "gitlab.io", "vercel.app", "now.sh", "pages.dev", "workers.dev", "netlify.app", "netlify.com",
  "web.app", "firebaseapp.com", "appspot.com", "herokuapp.com", "azurewebsites.net", "azurestaticapps.net",
  "cloudapp.net", "cloudfront.net", "amplifyapp.com", "elasticbeanstalk.com", "onrender.com", "fly.dev",
  "railway.app", "deno.dev", "replit.app", "repl.co", "glitch.me", "surge.sh", "blogspot.com", "wordpress.com",
  "wixsite.com", "webflow.io", "framer.app", "framer.website", "myshopify.com", "squarespace.com",
  "supabase.co", "ngrok.io", "ngrok-free.app", "trycloudflare.com", "r2.dev", "b-cdn.net", "web.core.windows.net",
];

/**
 * Dominio registrable aproximado (eTLD+1): `hub.metabuild.city` → `metabuild.city`,
 * `x.empresa.com.ar` → `empresa.com.ar`, `foo.github.io` → `foo.github.io`.
 * En `*.amazonaws.com` (buckets y endpoints regionales) cada host es su propio dueño.
 */
export function registrableDomain(host: string): string {
  const h = host.toLowerCase().replace(/\.$/, "").replace(/^\[|\]$/g, "");
  if (/^[\d.]+$/.test(h) || h.includes(":")) return h; // IP literal
  if (h.endsWith(".amazonaws.com")) return h;
  const parts = h.split(".");
  for (const suf of MULTI_TENANT_SUFFIXES) {
    if (h === suf) return h;
    if (h.endsWith(`.${suf}`)) return parts.slice(-(suf.split(".").length + 1)).join(".");
  }
  if (parts.length <= 2) return h;
  const tld = parts[parts.length - 1]!;
  const sld = parts[parts.length - 2]!;
  if (tld.length === 2 && SECOND_LEVEL.has(sld)) return parts.slice(-3).join(".");
  return parts.slice(-2).join(".");
}

export type PoliteSkip = "robots" | "budget" | "excluded";

/**
 * URLs que NUNCA pedimos aunque el usuario las nombre: los `/play` del HUB registran una visita
 * por cada GET y ensucian la telemetría de recintos (memoria T1 26-sep; PR #10 del HUB). Las sondas
 * propias del HUB usan `x-mbc-sin-conteo: 1`, que safeFetch no permite enviar.
 */
export function excludedReason(u: URL): string | undefined {
  if (u.hostname.toLowerCase().replace(/\.$/, "") === "hub.metabuild.city" && u.pathname.split("/").some((seg) => seg.toLowerCase() === "play")) {
    return "hub.metabuild.city/**/play cuenta visitas reales: excluido de MBC Lens (usar las sondas del HUB con x-mbc-sin-conteo)";
  }
  return undefined;
}

export class PoliteSkipError extends Error {
  override readonly name = "PoliteSkipError";
  constructor(
    readonly reason: PoliteSkip,
    message: string,
  ) {
    super(message);
  }
}

export interface PoliteOptions {
  deps?: NetDeps;
  sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
  now?: () => number;
  signal?: AbortSignal;
  maxPerDomain?: number;
  minIntervalMs?: number;
}

function realSleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(t);
      reject(new NetError("timeout", "cancelado"));
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

export interface RequestLogEntry {
  url: string;
  status?: number;
  outcome: "ok" | "error" | "skipped_robots" | "skipped_budget" | "skipped_excluded";
  purpose: string;
}

export class PoliteFetcher {
  private readonly deps: NetDeps;
  private readonly sleep: (ms: number, signal?: AbortSignal) => Promise<void>;
  private readonly now: () => number;
  private readonly signal: AbortSignal | undefined;
  readonly maxPerDomain: number;
  readonly minIntervalMs: number;
  private readonly perDomain = new Map<string, number>();
  private readonly lastByHost = new Map<string, number>();
  private readonly robotsByOrigin = new Map<string, Promise<Robots | undefined>>();
  /** Bitácora de cada request (o intento salteado), para la respuesta. */
  readonly log: RequestLogEntry[] = [];

  constructor(opts: PoliteOptions = {}) {
    this.deps = opts.deps ?? REAL_NET;
    this.sleep = opts.sleep ?? realSleep;
    this.now = opts.now ?? Date.now;
    this.signal = opts.signal;
    this.maxPerDomain = Math.min(opts.maxPerDomain ?? WEB_LIMITS.maxRequestsPerDomain, WEB_LIMITS.maxRequestsPerDomain);
    this.minIntervalMs = Math.max(opts.minIntervalMs ?? WEB_LIMITS.minIntervalMsPerHost, WEB_LIMITS.minIntervalMsPerHost);
  }

  /** Requests ya hechos (o reservados) al dominio de `host`. */
  used(host: string): number {
    return this.perDomain.get(registrableDomain(host)) ?? 0;
  }

  private reserve(host: string) {
    const d = registrableDomain(host);
    const n = this.perDomain.get(d) ?? 0;
    if (n >= this.maxPerDomain) throw new PoliteSkipError("budget", `tope de ${this.maxPerDomain} requests al dominio ${d}`);
    this.perDomain.set(d, n + 1);
  }

  private async pace(host: string) {
    const h = host.toLowerCase();
    const last = this.lastByHost.get(h);
    if (last !== undefined) {
      const wait = last + this.minIntervalMs - this.now();
      if (wait > 0) await this.sleep(wait, this.signal);
    }
    this.lastByHost.set(h, this.now());
  }

  /** robots.txt del origen de `url` (se pide una sola vez por origen; cuenta como request). */
  robotsFor(url: URL): Promise<Robots | undefined> {
    const origin = url.origin;
    let p = this.robotsByOrigin.get(origin);
    if (p === undefined) {
      p = this.fetchRobots(new URL("/robots.txt", origin));
      this.robotsByOrigin.set(origin, p);
    }
    return p;
  }

  /** Último robots.txt crudo pedido por origen (para el informe). */
  readonly robotsRaw = new Map<string, { status: number; text: string; truncated: boolean }>();

  private async fetchRobots(robotsUrl: URL): Promise<Robots | undefined> {
    try {
      const res = await this.raw(robotsUrl.href, { maxBytes: WEB_LIMITS.maxRobotsBytes, accept: "text/plain,*/*;q=0.5" }, "robots.txt");
      const text = res.status === 200 ? res.body.toString("utf8") : "";
      this.robotsRaw.set(robotsUrl.origin, { status: res.status, text, truncated: res.truncated });
      // 4xx: sin restricciones (RFC 9309 §2.3.1.3). 5xx: asumimos todo prohibido.
      if (res.status >= 500) return { rules: [{ allow: false, pattern: "/" }], group: "5xx", sitemaps: [], capped: false };
      return res.status === 200 ? parseRobots(text) : undefined;
    } catch (e) {
      if (e instanceof PoliteSkipError) return { rules: [{ allow: false, pattern: "/" }], group: "sin-presupuesto", sitemaps: [], capped: false };
      // Inalcanzable: conservador, como 5xx.
      return { rules: [{ allow: false, pattern: "/" }], group: "inalcanzable", sitemaps: [], capped: false };
    }
  }

  /** Request sin consultar robots (para la URL pedida y para robots.txt mismo). */
  async raw(url: string, opts: FetchOptions, purpose: string): Promise<FetchResult> {
    const u = new URL(url);
    const excluded = excludedReason(u);
    if (excluded !== undefined) {
      this.log.push({ url, outcome: "skipped_excluded", purpose });
      throw new PoliteSkipError("excluded", excluded);
    }
    try {
      this.reserve(u.hostname);
    } catch (e) {
      this.log.push({ url, outcome: "skipped_budget", purpose });
      throw e;
    }
    await this.pace(u.hostname);
    try {
      const fetchOpts: FetchOptions = { ...opts };
      if (this.signal !== undefined) fetchOpts.signal = this.signal;
      const res = await safeFetch(url, fetchOpts, this.deps);
      // Cada salto de redirección fue un request: lo descontamos del dominio de destino.
      for (const hop of res.redirects) {
        const d = registrableDomain(new URL(hop.to).hostname);
        this.perDomain.set(d, (this.perDomain.get(d) ?? 0) + 1);
        this.lastByHost.set(new URL(hop.to).hostname.toLowerCase(), this.now());
      }
      this.log.push({ url, status: res.status, outcome: "ok", purpose });
      return res;
    } catch (e) {
      // Una cadena que termina en too_many_redirects ya hizo maxRedirects requests más que no vemos
      // (safeFetch no devuelve los saltos al fallar). Los descontamos del dominio pedido, que es el
      // único que conocemos: conservador (review WALLS, PR #5, baja legal 3). El arreglo de fondo
      // (FetchOptions.maxRedirects en core/net.ts) va al PR de consolidación del núcleo.
      if (e instanceof NetError && e.code === "too_many_redirects") {
        const d = registrableDomain(u.hostname);
        this.perDomain.set(d, (this.perDomain.get(d) ?? 0) + LIMITS.net.maxRedirects);
      }
      this.log.push({ url, outcome: "error", purpose });
      throw e;
    }
  }

  /** Request a un recurso que el usuario NO pidió explícitamente: respeta robots.txt. */
  async polite(url: string, opts: FetchOptions, purpose: string): Promise<FetchResult> {
    const u = new URL(url);
    const robots = await this.robotsFor(u);
    if (!robotsAllows(robots, u)) {
      this.log.push({ url, outcome: "skipped_robots", purpose });
      throw new PoliteSkipError("robots", "robots.txt no permite esta ruta");
    }
    return this.raw(url, opts, purpose);
  }
}
