/**
 * Cortesía de red para el único tool con red de este analizador (review WALLS #4, BAJA 1):
 *   - 1 s mínimo entre pedidos al mismo host;
 *   - respeta robots.txt (grupo `MBC-Lens` o `*`; Allow/Disallow con `*` y `$`, gana el más largo);
 *   - tope de pedidos por host en una corrida.
 *
 * Es lo mínimo propio porque `PoliteFetcher` de `website` no está en la base de este PR; la idea es
 * consolidar ambos en `core/` después. Toda la seguridad de red sigue en `safeFetch` (anti-SSRF).
 */
import { type FetchOptions, type FetchResult, safeFetch } from "../../core/net.js";
import { UNITY_LIMITS } from "./limits.js";

export class PoliteError extends Error {
  override readonly name = "PoliteError";
  constructor(
    readonly code: "robots" | "host_cap",
    message: string,
  ) {
    super(message);
  }
}

interface Rule {
  allow: boolean;
  pattern: string;
}

/** Parsea robots.txt y devuelve las reglas que aplican a nuestro agente (`mbc-lens`, si no `*`). */
export function parseRobots(text: string, agent = "mbc-lens"): Rule[] {
  const groups: Array<{ agents: string[]; rules: Rule[] }> = [];
  let cur: { agents: string[]; rules: Rule[] } | undefined;
  let lastWasAgent = false;
  for (const raw of text.split(/\r?\n/).slice(0, 5_000)) {
    const line = raw.replace(/#.*$/, "").trim();
    const i = line.indexOf(":");
    if (i <= 0) continue;
    const key = line.slice(0, i).trim().toLowerCase();
    const value = line.slice(i + 1).trim().slice(0, 1_024);
    if (key === "user-agent") {
      if (!cur || !lastWasAgent) {
        cur = { agents: [], rules: [] };
        groups.push(cur);
      }
      cur.agents.push(value.toLowerCase());
      lastWasAgent = true;
    } else if ((key === "allow" || key === "disallow") && cur) {
      lastWasAgent = false;
      if (value === "") continue;
      if (cur.rules.length < 1_000) cur.rules.push({ allow: key === "allow", pattern: value });
    } else {
      lastWasAgent = false;
    }
  }
  const mine = groups.filter((g) => g.agents.some((a) => a !== "*" && agent.startsWith(a)));
  const chosen = mine.length > 0 ? mine : groups.filter((g) => g.agents.includes("*"));
  return chosen.flatMap((g) => g.rules);
}

/**
 * Dominio registrable APROXIMADO (sin la Public Suffix List, que sería una dependencia): últimas dos
 * etiquetas, o tres si el sufijo es de segundo nivel conocido o una plataforma donde cada subdominio
 * es de un dueño distinto (github.io, hf.space, supabase.co…). Sirve para decidir «cruza de dominio».
 */
const MULTI_SUFFIXES = new Set([
  "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "com.br", "com.ar", "com.mx", "co.jp", "co.nz", "com.co", "com.pe",
  "github.io", "hf.space", "static.hf.space", "supabase.co", "vercel.app", "netlify.app", "pages.dev", "web.app",
  "firebaseapp.com", "herokuapp.com", "cloudfront.net", "s3.amazonaws.com", "appspot.com", "itch.zone", "itch.io",
]);
export function registrableDomain(host: string): string {
  const h = host.toLowerCase().replace(/\.$/, "").replace(/^\[|\]$/g, "");
  if (/^[\d.]+$/.test(h) || h.includes(":")) return h; // IP literal
  const labels = h.split(".");
  for (let n = Math.min(labels.length - 1, 3); n >= 2; n--) {
    if (MULTI_SUFFIXES.has(labels.slice(-n).join("."))) return labels.slice(-(n + 1)).join(".");
  }
  return labels.slice(-2).join(".");
}

/** Coincidencia de un patrón de robots (`*` comodín, `$` fin) contra la ruta, sin regex. */
function matches(pattern: string, pathQ: string): boolean {
  const anchored = pattern.endsWith("$");
  const parts = (anchored ? pattern.slice(0, -1) : pattern).split("*");
  let pos = 0;
  for (let k = 0; k < parts.length; k++) {
    const part = parts[k]!;
    if (k === 0) {
      if (!pathQ.startsWith(part)) return false;
      pos = part.length;
      continue;
    }
    const at = pathQ.indexOf(part, pos);
    if (at < 0) return false;
    pos = at + part.length;
  }
  if (!anchored) return true;
  const last = parts[parts.length - 1]!;
  return parts.length === 1 ? pathQ === parts[0] : pathQ.endsWith(last);
}

/** true si las reglas permiten la ruta (el patrón más largo gana; empate → allow). */
export function robotsAllows(rules: readonly Rule[], pathQ: string): boolean {
  let best: Rule | undefined;
  for (const r of rules) {
    if (!matches(r.pattern, pathQ)) continue;
    if (!best || r.pattern.length > best.pattern.length || (r.pattern.length === best.pattern.length && r.allow)) best = r;
  }
  return best ? best.allow : true;
}

export interface PoliteLog {
  robots: Array<{ origin: string; status: number | "error"; rules: number; disallowAll: boolean }>;
  blocked: Array<{ url: string; reason: "robots" | "host_cap" }>;
  requestsPerHost: Record<string, number>;
}

type Fetcher = (url: string, opts: FetchOptions) => Promise<FetchResult>;

export class PoliteFetcher {
  private readonly last = new Map<string, number>();
  private readonly count = new Map<string, number>();
  private readonly robots = new Map<string, Rule[] | "deny">();
  readonly log: PoliteLog = { robots: [], blocked: [], requestsPerHost: {} };

  constructor(
    private readonly opts: {
      signal?: AbortSignal;
      minIntervalMs?: number;
      maxPerHost?: number;
      fetch?: Fetcher;
      now?: () => number;
      sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
    } = {},
  ) {}

  private get interval(): number {
    return this.opts.minIntervalMs ?? UNITY_LIMITS.politeIntervalMs;
  }

  private async pace(host: string): Promise<void> {
    const now = (this.opts.now ?? Date.now)();
    const prev = this.last.get(host);
    if (prev !== undefined && now - prev < this.interval) await (this.opts.sleep ?? sleep)(this.interval - (now - prev), this.opts.signal);
    this.last.set(host, (this.opts.now ?? Date.now)());
  }

  private bump(host: string, url: string): void {
    const n = (this.count.get(host) ?? 0) + 1;
    const max = this.opts.maxPerHost ?? UNITY_LIMITS.maxRequestsPerHost;
    if (n > max) {
      this.log.blocked.push({ url, reason: "host_cap" });
      throw new PoliteError("host_cap", `tope de ${max} pedidos por host alcanzado en ${host}`);
    }
    this.count.set(host, n);
    this.log.requestsPerHost[host] = n;
  }

  private async rulesFor(u: URL): Promise<Rule[] | "deny"> {
    const cached = this.robots.get(u.origin);
    if (cached !== undefined) return cached;
    const fetch = this.opts.fetch ?? safeFetch;
    let rules: Rule[] | "deny";
    try {
      this.bump(u.host, `${u.origin}/robots.txt`);
      await this.pace(u.host);
      const r = await fetch(`${u.origin}/robots.txt`, { maxBytes: UNITY_LIMITS.maxRobotsBytes, signal: this.opts.signal, accept: "text/plain,*/*" });
      // 2xx: reglas · 4xx: sin restricciones · 5xx: no se rastrea (criterio estándar de RFC 9309).
      rules = r.status >= 200 && r.status < 300 ? parseRobots(r.body.toString("utf8")) : r.status >= 500 ? "deny" : [];
      this.log.robots.push({ origin: u.origin, status: r.status, rules: rules === "deny" ? 0 : rules.length, disallowAll: rules === "deny" });
    } catch (e) {
      if (e instanceof PoliteError) throw e;
      // Inalcanzable: lo tratamos como «sin robots» pero queda registrado (el pedido real dirá si hay red).
      rules = [];
      this.log.robots.push({ origin: u.origin, status: "error", rules: 0, disallowAll: false });
    }
    this.robots.set(u.origin, rules);
    return rules;
  }

  /** GET cortés: robots, tope por host y pausa, y recién ahí `safeFetch`. */
  async get(url: string, fetchOpts: FetchOptions = {}): Promise<FetchResult> {
    const u = new URL(url);
    const rules = await this.rulesFor(u);
    const pathQ = `${u.pathname}${u.search}`;
    if (rules === "deny" || !robotsAllows(rules, pathQ)) {
      this.log.blocked.push({ url, reason: "robots" });
      throw new PoliteError("robots", `robots.txt de ${u.host} no permite ${u.pathname}`);
    }
    this.bump(u.host, url);
    await this.pace(u.host);
    const fetch = this.opts.fetch ?? safeFetch;
    return fetch(url, { ...fetchOpts, ...(this.opts.signal ? { signal: this.opts.signal } : {}) });
  }
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    const t = setTimeout(resolve, ms);
    signal?.addEventListener(
      "abort",
      () => {
        clearTimeout(t);
        resolve();
      },
      { once: true },
    );
  });
}
