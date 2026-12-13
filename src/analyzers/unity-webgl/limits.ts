/**
 * Topes propios del analizador `unity-webgl`.
 *
 * La regla de la casa (docs/AGREGAR-ANALIZADOR.md §5) es que los topes vivan en `core/limits.ts`.
 * Este PR no toca archivos compartidos (solo `registry.ts`), así que se declaran acá, derivados de
 * `LIMITS` cuando existe un equivalente, y se proponen para migrar a `core/limits.ts` en un PR
 * aparte. Ninguno puede superar un tope del núcleo.
 */
import { LIMITS } from "../../core/limits.js";

const MiB = 1024 * 1024;

export const UNITY_LIMITS = Object.freeze({
  /**
   * Presupuesto TOTAL de descarga de un build por URL (suma de loader, framework, wasm y data).
   * Default 200 MiB (review WALLS #4: el build vive en RAM mientras se analiza); configurable por input hasta `maxTotalDownloadBytes`.
   * Cada recurso además respeta `LIMITS.net.maxBytes` (LENS_MAX_BYTES).
   */
  defaultTotalDownloadBytes: 200 * MiB,
  maxTotalDownloadBytes: 512 * MiB,

  /** HTML de la página, loader.js, JSON legado de UnityLoader: archivos chicos por naturaleza. */
  maxHtmlBytes: 5 * MiB,
  maxLoaderBytes: 20 * MiB,
  maxLegacyJsonBytes: 1 * MiB,

  /** Cortesía (review WALLS #4): pausa mínima por host, tope de pedidos por host y tamaño de robots.txt. */
  politeIntervalMs: 1_000,
  maxRequestsPerHost: 12,
  maxRobotsBytes: 512 * 1024,

  /** Iframes que seguimos desde la página hasta encontrar el build (uno basta para el HUB). */
  maxIframeHops: 1,

  // Descompresión (.br/.gz/.unityweb): se usan los topes del núcleo `LIMITS.archive` con un
  // presupuesto `newBudget()` por build (razón agregada 200:1, total 512 MiB). No hay topes propios.

  /** UnityWebData1.0: entradas máximas y largo máximo de nombre. */
  maxWebDataEntries: 20_000,
  maxWebDataNameLength: LIMITS.archive.maxNameLength,
  /** Entradas de UnityWebData que devolvemos inline (el resto se cuenta). */
  maxWebDataListed: 500,

  /** WASM: secciones y entradas que leemos / listamos. */
  maxWasmSections: 10_000,
  maxWasmImports: 100_000,
  maxWasmExports: 100_000,
  maxWasmListed: 200,

  /** Bytes que escaneamos buscando strings de versión y marcadores (por archivo). */
  maxScanBytes: 256 * MiB,
  /** Trozo de escaneo (con solape) para no crear strings gigantes. */
  scanChunkBytes: 8 * MiB,

  /** Scripts inline que parseamos con acorn y tamaño máximo de cada uno. */
  maxInlineScripts: 200,
  maxScriptChars: 2 * MiB,
  /** Tope TOTAL de scripts inline guardados (review WALLS #4: 20 × 2 MiB disparaban la RSS). */
  maxInlineScriptsTotalChars: 8 * MiB,
  /** Índice UnityWebData que guardamos al inflar un .data comprimido (el resto se cuenta y se descarta). */
  maxWebDataIndexBytes: 4 * MiB,
  /** Rebanadas que guardamos del .data: boot.config y cabecera UnityFS de data.unity3d. */
  maxBootConfigBytes: 64 * 1024,
  unityFsHeaderBytes: 256,
});
