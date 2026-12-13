/**
 * Regex «seguras» para `lens_search`.
 *
 * JavaScript no permite interrumpir una regex en curso y §2.1 prohíbe `vm`/workers con código
 * ajeno, así que acotamos el PEOR CASO en capas:
 *   1. Motor: el respaldo de V8 al motor LINEAL cuando una regex hace demasiado backtracking
 *      (`--enable-experimental-regexp-engine-on-excessive-backtracks`). La forma soportada es
 *      pasarla en la línea de comando de node (ver examples/mcp.json); además la activamos acá con
 *      `setFlagsFromString` por si se arrancó sin ella. Medido el 20-oct-2026 en Node 26:
 *      `a*a*a*b` sobre 4.096 «a» pasa de no terminar en 20 s a 9 ms.
 *   2. Canarios al cargar: `(a|aa)*$` sobre 28 «a» + «!» (> 50 ms) y `(a|aa){0,16}$` sobre 40 «a»
 *      + «!» (> 20 ms). Si alguno es lento, el respaldo NO cubre y el modo regex se apaga (solo
 *      queda `literal: true`). Medido el 21-oct-2026: sin respaldo 149 ms y 57 ms; con respaldo
 *      2 ms y 3,7 ms.
 *   3. Patrón: se rechazan backreferences y lookarounds (el motor lineal no los soporta),
 *      cuantificadores anidados (`(a+)+`), cualquier cuantificador repetidor (*, +, {n,m} con
 *      m > 1) sobre un grupo con alternancia (`(a|aa)*`, `(a|aa){0,24}`) y más de 2 átomos
 *      seguidos con cuantificador repetidor (`a*a*a*`, `a{0,50}a{0,50}a{0,50}`); `{n,m}` hasta 16
 *      (el borde medido del motor lineal) y patrón de hasta 512 caracteres.
 *   4. Entrada: `lens_search` corta cada línea a `LIMITS.search.maxLineLength` y revisa el
 *      deadline entre líneas (timeout cooperativo).
 */
import { setFlagsFromString } from "node:v8";

import { LIMITS } from "../../core/limits.js";

// Capa 1. Idempotente; afecta solo a regex compiladas desde ahora. No ejecuta nada del objetivo.
setFlagsFromString("--enable-experimental-regexp-engine-on-excessive-backtracks");

/** Patrón y entrada del canario (capa 2). Exportados para los tests. */
export const CANARY = Object.freeze({ pattern: "(a|aa)*$", input: `${"a".repeat(28)}!`, maxMs: 50 });

/**
 * Segundo canario, ACOTADO (review WALLS #1, segunda vuelta): el motor lineal de V8 solo rescata
 * cuantificadores {n,m} hasta cierto tamaño. Medido el 21-oct-2026 en Node 26: `(a|aa){0,16}$`
 * sobre 40 «a»+«!» = 57 ms sin respaldo y 3,7 ms con respaldo; con {0,20} tarda 1,1 s CON respaldo
 * (no lo rescata). Por eso `LIMITS.search.maxRepeat` es 16 y este canario verifica que hasta ese
 * tope el respaldo cubre.
 */
export const CANARY_BOUNDED = Object.freeze({
  pattern: `(a|aa){0,${LIMITS.search.maxRepeat}}$`,
  input: `${"a".repeat(40)}!`,
  maxMs: 20,
});

/** Mide un canario: devuelve los milisegundos que tardó. Usa RegExp directo (es un patrón nuestro). */
export function measureCanary(c: { pattern: string; input: string } = CANARY): number {
  const re = new RegExp(c.pattern);
  const t0 = performance.now();
  re.test(c.input);
  return performance.now() - t0;
}

/** true si el respaldo lineal está activo y cubre los dos canarios: se permiten regex (no literales). */
export const REGEX_MODE_AVAILABLE: boolean =
  measureCanary(CANARY) <= CANARY.maxMs && measureCanary(CANARY_BOUNDED) <= CANARY_BOUNDED.maxMs;

export type RegexCheck = { ok: true; re: RegExp } | { ok: false; reason: string };

const ALLOWED_FLAGS = new Set(["i", "m", "s", "u"]);

/** Escapa un texto para buscarlo literal. */
export function escapeRegex(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\/-]/g, "\\$&");
}

export interface CompileOptions {
  /** El patrón ya viene escapado como literal (no aplica el canario). */
  literal?: boolean;
  /** Solo tests: forzar el resultado del canario. */
  regexModeAvailable?: boolean;
}

interface Frame {
  /** Hubo un cuantificador repetidor dentro del grupo. */
  hasQuant: boolean;
  /** Hubo alternancia `|` dentro del grupo. */
  hasAlt: boolean;
  /** Átomos seguidos con cuantificador no acotado en la secuencia actual. */
  run: number;
  /** Hubo un átomo antes en la secuencia actual. */
  prevAtom: boolean;
  /** Ese átomo previo llevaba cuantificador. */
  prevQuantified: boolean;
}

const newFrame = (): Frame => ({ hasQuant: false, hasAlt: false, run: 0, prevAtom: false, prevQuantified: false });

/** Un átomo nuevo empieza: si el anterior NO tenía cuantificador, corta la racha. */
function atomStart(f: Frame): void {
  if (f.prevAtom && !f.prevQuantified) f.run = 0;
  f.prevAtom = true;
  f.prevQuantified = false;
}

/**
 * Analiza el patrón con un escáner simple (no un parser completo): suficiente para detectar las
 * construcciones peligrosas de los casos clásicos de ReDoS.
 */
export function compileSafeRegex(pattern: string, flags = "", opts: CompileOptions = {}): RegexCheck {
  if (pattern.length === 0) return { ok: false, reason: "patrón vacío" };
  if (pattern.length > LIMITS.search.maxPatternLength) {
    return { ok: false, reason: `patrón de más de ${LIMITS.search.maxPatternLength} caracteres` };
  }
  for (const f of flags) {
    if (!ALLOWED_FLAGS.has(f)) return { ok: false, reason: `flag no permitida: ${f} (solo i, m, s, u)` };
  }
  if (!opts.literal && !(opts.regexModeAvailable ?? REGEX_MODE_AVAILABLE)) {
    return {
      ok: false,
      reason: "modo regex deshabilitado: el respaldo lineal de V8 no está activo (canario lento); usá literal: true",
    };
  }

  const stack: Frame[] = [newFrame()];
  let inClass = false;
  /** El último token fue el cierre de este grupo (el cuantificador siguiente se le aplica). */
  let lastGroup: Frame | null = null;

  for (let i = 0; i < pattern.length; i++) {
    const c = pattern[i]!;
    const top = stack[stack.length - 1]!;
    if (inClass) {
      if (c === "\\") i++;
      else if (c === "]") inClass = false;
      continue;
    }
    if (c === "\\") {
      const n = pattern[i + 1] ?? "";
      if (/[1-9]/.test(n) || n === "k") return { ok: false, reason: "backreferences no permitidas" };
      i++;
      atomStart(top);
      lastGroup = null;
      continue;
    }
    if (c === "[") {
      inClass = true;
      atomStart(top);
      lastGroup = null;
      continue;
    }
    if (c === "(") {
      if (pattern.startsWith("(?=", i) || pattern.startsWith("(?!", i) || pattern.startsWith("(?<=", i) || pattern.startsWith("(?<!", i)) {
        return { ok: false, reason: "lookarounds no permitidos" };
      }
      // `(?:` y `(?<nombre>` abren un grupo: su `?` NO es un cuantificador (antes daba falso «anidado»).
      if (pattern.startsWith("(?:", i)) i += 2;
      else if (pattern.startsWith("(?<", i)) {
        const close = pattern.indexOf(">", i);
        if (close < 0) return { ok: false, reason: "patrón inválido" };
        i = close;
      }
      atomStart(top); // el grupo es un átomo de la secuencia que lo contiene
      stack.push(newFrame());
      lastGroup = null;
      continue;
    }
    if (c === ")") {
      if (stack.length === 1) return { ok: false, reason: "paréntesis desbalanceados" };
      lastGroup = stack.pop()!;
      // Lo que hay dentro de un grupo también «cuenta» para el grupo que lo contiene.
      const parent = stack[stack.length - 1]!;
      parent.hasQuant ||= lastGroup.hasQuant;
      parent.hasAlt ||= lastGroup.hasAlt;
      continue;
    }
    if (c === "|") {
      top.hasAlt = true;
      top.run = 0;
      top.prevAtom = false;
      top.prevQuantified = false;
      lastGroup = null;
      continue;
    }
    const isQuant = c === "*" || c === "+" || c === "?" || c === "{";
    if (isQuant) {
      let repeats = c === "*" || c === "+";
      if (c === "{") {
        const m = /^\{(\d+)(,(\d*))?\}/.exec(pattern.slice(i));
        if (m === null) {
          atomStart(top); // `{` literal
          lastGroup = null;
          continue;
        }
        const lo = Number(m[1]);
        const hi = m[3] === undefined ? lo : m[3] === "" ? Infinity : Number(m[3]);
        if (lo > LIMITS.search.maxRepeat || (hi !== Infinity && hi > LIMITS.search.maxRepeat)) {
          return { ok: false, reason: `repetición mayor a ${LIMITS.search.maxRepeat}` };
        }
        repeats = hi === Infinity || hi > 1;
        i += m[0].length - 1;
      }
      // Las tres reglas aplican a TODO cuantificador que repite (*, +, {n,m} con m > 1): un {0,m}
      // acotado se comporta como * para el backtracking (review WALLS #1, segunda vuelta, Alta).
      if (lastGroup !== null && repeats && lastGroup.hasQuant) {
        return { ok: false, reason: "cuantificadores anidados (riesgo de ReDoS)" };
      }
      if (lastGroup !== null && repeats && lastGroup.hasAlt) {
        return { ok: false, reason: "cuantificador repetidor sobre un grupo con alternancia (riesgo de ReDoS)" };
      }
      if (repeats) {
        top.run++;
        if (top.run > 2) return { ok: false, reason: "más de 2 cuantificadores repetidores seguidos (riesgo de ReDoS)" };
      }
      if (pattern[i + 1] === "?") i++; // lazy
      top.hasQuant = true; // conservador: cualquier cuantificador (también `?`) cuenta para el anidado
      top.prevQuantified = true;
      lastGroup = null;
      continue;
    }
    atomStart(top);
    lastGroup = null;
  }
  if (stack.length !== 1 || inClass) return { ok: false, reason: "paréntesis o corchetes desbalanceados" };

  try {
    // RegExp no evalúa código: solo compila el patrón. `g` lo agrega el buscador.
    return { ok: true, re: new RegExp(pattern, `${flags}g`) };
  } catch {
    return { ok: false, reason: "patrón inválido" };
  }
}
