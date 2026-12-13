/**
 * Source maps (v3) leídos como DATO: JSON.parse con tope, validación de forma propia y rutas de
 * fuentes saneadas antes de escribir nada al run. Funciones puras: sin disco ni red.
 *
 * Amenazas que cubre:
 *   - rutas hostiles en `sources` (`../../etc/passwd`, absolutas, `C:\`, `%2e%2e`, symlinks
 *     implícitos, bytes nulos, nombres gigantes, colisiones por mayúsculas en macOS);
 *   - mapas indexados con secciones anidadas o gigantes;
 *   - prefijo anti-XSSI `)]}'` y BOM;
 *   - `data:` URLs malformadas.
 * Implementación propia (inspirada en la idea de recuperación de fuentes de REA, sin copiar código).
 */
import { JS_LIMITS } from "./limits.js";

export interface SourceMapSource {
  /** Índice global (tras aplanar secciones). */
  index: number;
  /** Ruta tal como viene en el mapa (texto del objetivo; mostrar SIEMPRE con clean()). */
  raw: string;
  /** Contenido original si el mapa lo trae (`sourcesContent`). */
  content: string | null;
}

export interface ParsedSourceMap {
  file: string | null;
  sourceRoot: string | null;
  sources: SourceMapSource[];
  /** Cantidad total declarada (puede ser mayor que `sources.length` si se cortó). */
  declaredSources: number;
  sections: number;
  capped: boolean;
}

export class SourceMapError extends Error {
  override readonly name = "SourceMapError";
}

/** Busca la referencia `sourceMappingURL` (comentario `//#`, `//@`, `/*#`). Lineal, sin regex global. */
export function findSourceMappingURL(text: string): string | undefined {
  const KEY = "sourceMappingURL=";
  let at = text.lastIndexOf(KEY);
  while (at >= 0) {
    const before = text.slice(Math.max(0, at - 4), at);
    if (/(?:\/\/|\/\*)\s?[#@]\s?$/.test(before)) {
      let end = at + KEY.length;
      // El valor termina en espacio, salto o cierre de comentario.
      while (end < text.length) {
        const c = text.charCodeAt(end);
        if (c === 0x20 || c === 0x0a || c === 0x0d || c === 0x09 || c === 0x22 || c === 0x27) break;
        if (c === 0x2a && text.charCodeAt(end + 1) === 0x2f) break;
        end++;
      }
      const value = text.slice(at + KEY.length, end).trim();
      return value === "" ? undefined : value;
    }
    at = at === 0 ? -1 : text.lastIndexOf(KEY, at - 1);
  }
  return undefined;
}

/** Decodifica `data:application/json;base64,...` (o sin base64, percent-encoded). */
export function decodeDataUrl(ref: string, maxBytes: number = JS_LIMITS.maxMapBytes): string {
  const comma = ref.indexOf(",");
  if (!ref.startsWith("data:") || comma < 0) throw new SourceMapError("data: URL malformada");
  const meta = ref.slice(5, comma).toLowerCase();
  const payload = ref.slice(comma + 1);
  if (payload.length > maxBytes * 2) throw new SourceMapError("source map inline supera el tope");
  if (meta.split(";").includes("base64")) {
    const buf = Buffer.from(payload, "base64");
    if (buf.length > maxBytes) throw new SourceMapError("source map inline supera el tope");
    return buf.toString("utf8");
  }
  try {
    return decodeURIComponent(payload);
  } catch {
    throw new SourceMapError("data: URL con escapes inválidos");
  }
}

/** true si la referencia es un `data:` URL. */
export function isDataUrl(ref: string): boolean {
  return /^data:/i.test(ref);
}

function asStringOrNull(v: unknown): string | null {
  return typeof v === "string" ? v : null;
}

/**
 * Parsea un source map v3 (normal o indexado). No confía en nada: tipos, largos y topes propios.
 */
export function parseSourceMap(text: string, maxSources: number = JS_LIMITS.maxSources): ParsedSourceMap {
  if (text.length > JS_LIMITS.maxMapBytes) throw new SourceMapError("source map supera el tope");
  let t = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  if (t.startsWith(")]}")) t = t.slice(t.indexOf("\n") + 1); // prefijo anti-XSSI
  let json: unknown;
  try {
    json = JSON.parse(t);
  } catch {
    throw new SourceMapError("el source map no es JSON válido");
  }
  if (json === null || typeof json !== "object" || Array.isArray(json)) throw new SourceMapError("el source map no es un objeto");
  const root = json as Record<string, unknown>;
  if (root.version !== 3) throw new SourceMapError("versión de source map no soportada (se espera 3)");

  const out: ParsedSourceMap = {
    file: asStringOrNull(root.file),
    sourceRoot: asStringOrNull(root.sourceRoot),
    sources: [],
    declaredSources: 0,
    sections: 0,
    capped: false,
  };

  const addLeaf = (leaf: Record<string, unknown>) => {
    const sources = Array.isArray(leaf.sources) ? leaf.sources : [];
    const contents = Array.isArray(leaf.sourcesContent) ? leaf.sourcesContent : [];
    const leafRoot = asStringOrNull(leaf.sourceRoot) ?? "";
    out.declaredSources += sources.length;
    for (let i = 0; i < sources.length; i++) {
      if (out.sources.length >= maxSources) {
        out.capped = true;
        return;
      }
      const s = asStringOrNull(sources[i]);
      const raw = s === null ? `fuente-${out.sources.length}` : leafRoot !== "" && !/^[a-z][a-z0-9+.-]*:/i.test(s) ? `${leafRoot.replace(/\/?$/, "/")}${s}` : s;
      out.sources.push({ index: out.sources.length, raw, content: asStringOrNull(contents[i]) });
    }
  };

  if (Array.isArray(root.sections)) {
    if (root.sections.length > JS_LIMITS.maxMapSections) {
      out.capped = true;
    }
    for (const sec of root.sections.slice(0, JS_LIMITS.maxMapSections)) {
      if (sec === null || typeof sec !== "object") continue;
      const map = (sec as Record<string, unknown>).map;
      // Una sección con `url` apunta a otro mapa remoto: no lo seguimos (solo contamos).
      if (map === null || typeof map !== "object" || Array.isArray(map)) continue;
      const leaf = map as Record<string, unknown>;
      if (leaf.version !== 3 || Array.isArray(leaf.sections)) continue; // sin anidar
      out.sections++;
      addLeaf(leaf);
      if (out.capped) break;
    }
  } else {
    addLeaf(root);
  }
  return out;
}

const SCHEME_PREFIX = /^(?:webpack|turbopack|vite|rollup|ng|file|app|source|parcel|esbuild|internal|node|https?|wasm|blob):\/*/i;

/**
 * Convierte una ruta del source map en una ruta RELATIVA segura para escribir en el run.
 *
 * - quita esquemas (`webpack://`, `turbopack:///[project]/`, `file:///`…), query y hash;
 * - decodifica `%xx` una vez (y si queda `%`, se trata como carácter);
 * - `\` → `/`; elimina segmentos vacíos, `.` y `..` (NUNCA sube; los descarta);
 * - quita letras de unidad (`C:`), caracteres fuera de `[A-Za-z0-9._@+~ =-]` → `_`;
 * - segmentos que empiezan con `.` → `_.…` (sin archivos ocultos ni `.git/`);
 * - topes de segmentos, largo por segmento y total.
 * Devuelve siempre algo no vacío y sin `..`.
 */
export function sanitizeSourcePath(raw: string, index: number): string {
  let s = raw.slice(0, 4_096).replace(/\0/g, "");
  s = s.replace(SCHEME_PREFIX, "");
  // `webpack://_N_E/./src/x.ts` → el primer segmento es el nombre del bundle; se conserva como carpeta.
  const q = s.search(/[?#]/);
  if (q >= 0) s = s.slice(0, q);
  try {
    s = decodeURIComponent(s);
  } catch {
    // escapes inválidos: se dejan tal cual (luego se sanean los `%`)
  }
  s = s.replace(/\\/g, "/");
  const segments: string[] = [];
  for (let seg of s.split("/")) {
    seg = seg.trim();
    if (seg === "" || seg === "." || seg === "..") continue;
    if (/^[A-Za-z]:$/.test(seg)) continue; // unidad de Windows
    seg = seg.replace(/[^A-Za-z0-9._@+~ =-]/g, "_");
    if (/^\.+$/.test(seg)) continue; // «...» y similares
    if (seg.startsWith(".")) seg = `_${seg}`;
    seg = seg.slice(0, JS_LIMITS.maxSegmentChars);
    segments.push(seg);
  }
  let parts = segments.slice(-JS_LIMITS.maxPathSegments);
  let joined = parts.join("/");
  while (joined.length > JS_LIMITS.maxPathChars && parts.length > 1) {
    parts = parts.slice(1);
    joined = parts.join("/");
  }
  if (joined.length > JS_LIMITS.maxPathChars) joined = joined.slice(-JS_LIMITS.maxPathChars).replace(/^\/+/, "");
  return joined === "" ? `fuente-${index}.js` : joined;
}

/**
 * Asigna rutas únicas (sin colisiones, incluso en sistemas de archivos que no distinguen
 * mayúsculas) a las fuentes. Devuelve pares índice → ruta.
 */
export function uniqueSourcePaths(sources: readonly SourceMapSource[]): Map<number, string> {
  const used = new Set<string>();
  const out = new Map<number, string>();
  for (const src of sources) {
    let p = sanitizeSourcePath(src.raw, src.index);
    if (used.has(p.toLowerCase())) {
      const dot = p.lastIndexOf(".");
      const slash = p.lastIndexOf("/");
      p = dot > slash + 1 ? `${p.slice(0, dot)}~${src.index}${p.slice(dot)}` : `${p}~${src.index}`;
    }
    used.add(p.toLowerCase());
    out.set(src.index, p);
  }
  return out;
}

/** Paquetes de `node_modules/` que aparecen en las rutas del mapa (inventario de dependencias). */
export function packagesFromSources(sources: readonly SourceMapSource[], max = 300): Array<{ name: string; files: number }> {
  const counts = new Map<string, number>();
  for (const s of sources) {
    const at = s.raw.lastIndexOf("node_modules/");
    if (at < 0) continue;
    const rest = s.raw.slice(at + "node_modules/".length).split("/");
    const name = rest[0]?.startsWith("@") ? `${rest[0]}/${rest[1] ?? ""}` : rest[0];
    if (name === undefined || name === "" || !/^(?:@[a-z0-9._~-]{1,100}\/)?[a-z0-9._~-]{1,100}$/i.test(name)) continue;
    counts.set(name, (counts.get(name) ?? 0) + 1);
  }
  return [...counts.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, max)
    .map(([name, files]) => ({ name, files }));
}
