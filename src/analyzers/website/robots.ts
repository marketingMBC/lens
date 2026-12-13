/**
 * robots.txt (RFC 9309) leído como dato: grupos por user-agent, Allow/Disallow con `*` y `$`,
 * la regla más larga gana y, a igual largo, Allow. Sin regex construidas desde el objetivo:
 * el comodín se evalúa con un algoritmo lineal propio (sin backtracking exponencial).
 */
import { WEB_LIMITS } from "../javascript/limits.js";

export interface RobotsRule {
  allow: boolean;
  pattern: string;
}

export interface Robots {
  /** Reglas del grupo que nos aplica (`mbc-lens` si existe, si no `*`). */
  rules: RobotsRule[];
  /** Grupo elegido: «mbc-lens», «*» o «ninguno». */
  group: string;
  sitemaps: string[];
  crawlDelay?: number;
  capped: boolean;
}

/** Token de producto con el que nos identificamos en robots.txt. */
export const ROBOTS_TOKEN = "mbc-lens";

export function parseRobots(text: string): Robots {
  const groups: Array<{ agents: string[]; rules: RobotsRule[]; crawlDelay?: number }> = [];
  const sitemaps: string[] = [];
  let current: { agents: string[]; rules: RobotsRule[]; crawlDelay?: number } | undefined;
  let lastWasAgent = false;
  let rulesSeen = 0;
  let capped = false;

  for (const rawLine of text.split(/\r\n|\r|\n/)) {
    const line = rawLine.replace(/#.*$/, "").trim();
    if (line === "") continue;
    const colon = line.indexOf(":");
    if (colon <= 0) continue;
    const key = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();
    if (key === "user-agent") {
      if (!lastWasAgent || current === undefined) {
        current = { agents: [], rules: [] };
        groups.push(current);
      }
      current.agents.push(value.toLowerCase());
      lastWasAgent = true;
      continue;
    }
    lastWasAgent = false;
    if (key === "sitemap") {
      if (sitemaps.length < 50) sitemaps.push(value.slice(0, 2_048));
      continue;
    }
    if (current === undefined) continue;
    if (key === "allow" || key === "disallow") {
      if (++rulesSeen > WEB_LIMITS.maxRobotsRules) {
        capped = true;
        continue;
      }
      // «Disallow:» vacío = permitir todo (no agrega regla).
      if (value === "") continue;
      current.rules.push({ allow: key === "allow", pattern: value.slice(0, WEB_LIMITS.maxRobotsPatternChars) });
    } else if (key === "crawl-delay") {
      const n = Number(value);
      if (Number.isFinite(n) && n >= 0) current.crawlDelay = Math.min(n, 3_600);
    }
  }

  const ours = groups.filter((g) => g.agents.some((a) => a === ROBOTS_TOKEN || a.startsWith(`${ROBOTS_TOKEN}/`)));
  const star = groups.filter((g) => g.agents.includes("*"));
  const chosen = ours.length > 0 ? ours : star;
  const out: Robots = {
    rules: chosen.flatMap((g) => g.rules),
    group: ours.length > 0 ? ROBOTS_TOKEN : star.length > 0 ? "*" : "ninguno",
    sitemaps,
    capped,
  };
  const delay = chosen.find((g) => g.crawlDelay !== undefined)?.crawlDelay;
  if (delay !== undefined) out.crawlDelay = delay;
  return out;
}

/**
 * ¿`pattern` (con `*` y `$` final opcional) calza con el COMIENZO de `path`?
 * Algoritmo greedy de comodines, O(n·m) en el peor caso con n, m acotados por los topes.
 */
export function robotsPatternMatches(pattern: string, path: string, budget: { steps: number } = { steps: 1_000_000 }): boolean {
  let p = pattern;
  const anchored = p.endsWith("$");
  if (anchored) p = p.slice(0, -1);
  const s = path.slice(0, WEB_LIMITS.maxRobotsPathChars);
  // Sin `$`, el patrón es prefijo: equivale a terminar con `*`.
  if (!anchored) p = `${p}*`;
  let si = 0;
  let pi = 0;
  let star = -1;
  let mark = 0;
  while (si < s.length) {
    if (--budget.steps < 0) throw new RobotsBudgetError();
    if (pi < p.length && p[pi] !== "*" && p[pi] === s[si]) {
      si++;
      pi++;
    } else if (pi < p.length && p[pi] === "*") {
      star = pi++;
      mark = si;
    } else if (star >= 0) {
      pi = star + 1;
      si = ++mark;
    } else {
      return false;
    }
  }
  while (pi < p.length && p[pi] === "*") pi++;
  return pi === p.length;
}

/** Se agotó el presupuesto de pasos (robots.txt hostil): tratamos la URL como NO permitida. */
export class RobotsBudgetError extends Error {}

/** Normaliza la ruta para comparar (path + query, con escapes en mayúscula). */
function pathOf(url: URL): string {
  return `${url.pathname}${url.search}`.replace(/%[0-9a-f]{2}/gi, (m) => m.toUpperCase());
}

/** true si robots permite pedir `url`. Sin reglas, permite. */
export function robotsAllows(robots: Robots | undefined, url: URL): boolean {
  if (robots === undefined || robots.rules.length === 0) return true;
  const path = pathOf(url);
  const budget = { steps: 2_000_000 };
  let best: RobotsRule | undefined;
  for (const r of robots.rules) {
    let hit: boolean;
    try {
      hit = robotsPatternMatches(r.pattern, path, budget);
    } catch (e) {
      if (e instanceof RobotsBudgetError) return false; // conservador: ante duda, no pedimos
      throw e;
    }
    if (!hit) continue;
    if (best === undefined || r.pattern.length > best.pattern.length || (r.pattern.length === best.pattern.length && r.allow && !best.allow)) {
      best = r;
    }
  }
  return best === undefined || best.allow;
}
