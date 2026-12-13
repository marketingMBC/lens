/**
 * Topes de los analizadores `website` y `javascript`.
 *
 * SPEC/receta piden que los topes vivan en `core/limits.ts`. Este PR no toca `core/` (hay otros
 * analizadores trabajando en paralelo); se dejan acá, en un solo lugar y comentados, con la
 * propuesta de moverlos a `LIMITS.web` / `LIMITS.js` en un PR del núcleo. Ninguno puede superar
 * los topes duros del núcleo (`LIMITS.net.maxBytes`, `LIMITS.untrusted`, `LIMITS.output`).
 */
import { LIMITS } from "../../core/limits.js";

const MiB = 1024 * 1024;
const cap = (n: number) => Math.min(n, LIMITS.net.maxBytes, LIMITS.maxFileBytes);

export const WEB_LIMITS = Object.freeze({
  /** Regla interna de legal (20-oct-2026): máx. 50 requests por dominio por análisis. */
  maxRequestsPerDomain: 50,
  /** Regla interna de legal: 1 s entre requests al mismo host. */
  minIntervalMsPerHost: 1_000,
  /** HTML de la página: más que esto se corta (el análisis queda parcial). */
  maxHtmlBytes: cap(5 * MiB),
  /** Tags HTML que miramos como máximo (acota el tokenizador). */
  maxTags: 50_000,
  /** robots.txt / security.txt: archivos chicos por definición. */
  maxRobotsBytes: cap(512 * 1024),
  /** sitemap.xml: solo contamos `<loc>`, no seguimos sitemaps hijos. */
  maxSitemapBytes: cap(4 * MiB),
  /** Scripts propios que bajamos para buscar `sourceMappingURL` (cada uno, uno por request). */
  maxScriptsFetched: 12,
  maxScriptBytes: cap(8 * MiB),
  /** Sondeos de `<script>.map` / del mapa declarado (cada uno es un request). */
  maxMapProbes: 12,
  /** Para confirmar que un .map existe basta el comienzo del JSON. */
  mapProbeBytes: cap(256 * 1024),
  /** Scripts/links/dominios que listamos en la respuesta. */
  maxListed: 300,
  /** Reglas de robots.txt que procesamos y largo máximo de cada patrón. */
  maxRobotsRules: 2_000,
  maxRobotsPatternChars: 512,
  maxRobotsPathChars: 2_048,
});

export const JS_LIMITS = Object.freeze({
  /**
   * Bundle que parseamos con acorn; más grande se escanea solo como texto (sin AST).
   * acorn arma el AST ENTERO antes de que el tope de nodos pueda cortar: 14 MiB de `a;` llegaron a
   * 1,48 GiB de RSS (review WALLS, PR #5). 4 MiB cubre los chunks reales (metabuild.city: ≤ 230 KB).
   */
  maxParseBytes: cap(4 * MiB),
  /** Bundle que leemos/bajamos (más grande: error claro, no análisis parcial silencioso). */
  maxJsBytes: cap(64 * MiB),
  /** Nodos del AST que visitamos como máximo. */
  maxAstNodes: 4_000_000,
  /** Source map: tamaño máximo del JSON. */
  maxMapBytes: cap(128 * MiB),
  /** Indexed source maps: secciones máximas (y sin anidar más de un nivel). */
  maxMapSections: 1_000,
  /** Fuentes del mapa que listamos/escribimos. */
  maxSources: 10_000,
  /** Bytes de UNA fuente recuperada y del total escrito al run. */
  maxSourceBytes: 8 * MiB,
  maxRecoveredTotalBytes: 256 * MiB,
  /** Ruta saneada de una fuente: segmentos, largo por segmento y total. */
  maxPathSegments: 24,
  maxSegmentChars: 100,
  maxPathChars: 400,
  /** Resultados que devolvemos inline (el resto se cuenta). */
  maxEndpoints: 500,
  maxDomains: 300,
  maxFlags: 200,
  maxLibraries: 200,
  maxStringsScanned: 400_000,
  /** Largo máximo de un literal que miramos (los más largos se ignoran: suelen ser blobs). */
  maxLiteralChars: 4_096,
  /** Hallazgos de secretos por archivo. */
  maxSecretFindings: 100,
  /** Texto escaneado como fallback (sin AST): primeros N bytes. */
  maxTextScanBytes: cap(32 * MiB),
});
