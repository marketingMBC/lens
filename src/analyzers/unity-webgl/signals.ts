/**
 * Señales de un build Unity WebGL a partir de bytes y texto (versión de Unity, WebGL 1/2, hilos,
 * build de desarrollo, source maps). Funciones puras: leen, no ejecutan.
 *
 * Varias señales son HEURÍSTICAS y así se reportan (campo `basis`): Unity no deja un flag único de
 * «Development Build» en el build final.
 */
import { UNITY_LIMITS } from "./limits.js";

const VERSION_RE = /\b(?:20[1-3]\d|6\d{3}|5)\.\d{1,2}\.\d{1,3}[abfpx]\d{1,3}\b/g;

/** Cuenta versiones de Unity (`2022.3.60f1`, `6000.0.23f1`) en un buffer, por trozos con solape. */
export function findUnityVersions(buf: Uint8Array, maxScan: number = UNITY_LIMITS.maxScanBytes): Map<string, number> {
  const out = new Map<string, number>();
  const end = Math.min(buf.length, maxScan);
  const chunk = UNITY_LIMITS.scanChunkBytes;
  const overlap = 32;
  for (let start = 0; start < end; start += chunk) {
    const stop = Math.min(end, start + chunk + overlap);
    const text = Buffer.from(buf.buffer, buf.byteOffset + start, stop - start).toString("latin1");
    VERSION_RE.lastIndex = 0;
    for (let m = VERSION_RE.exec(text); m !== null; m = VERSION_RE.exec(text)) {
      // El solape puede contar dos veces una aparición en el borde: solo contamos las que empiezan antes del borde.
      if (m.index >= chunk && stop < end) continue;
      out.set(m[0], (out.get(m[0]) ?? 0) + 1);
      if (out.size > 50) return out;
    }
  }
  return out;
}

/** true si alguno de los marcadores aparece en el buffer (búsqueda binaria latin1, sin regex). */
export function containsAny(buf: Uint8Array, markers: readonly string[], maxScan: number = UNITY_LIMITS.maxScanBytes): string[] {
  const b = Buffer.from(buf.buffer, buf.byteOffset, Math.min(buf.length, maxScan));
  return markers.filter((m) => b.indexOf(m, 0, "latin1") >= 0);
}

export interface FrameworkSignals {
  initialMemoryBytes?: number;
  maximumMemoryBytes?: number;
  webglContexts: string[];
  threads: boolean;
  threadMarkers: string[];
  sourceMappingUrl: boolean;
  minified: boolean;
  avgLineLength: number;
  devMarkers: string[];
}

const THREAD_MARKERS = ["SharedArrayBuffer", "PThread", "USE_PTHREADS", "ENVIRONMENT_IS_PTHREAD", "Atomics.wait"];
/** Cadenas que aparecen en frameworks/loaders de builds de desarrollo o con profiler. */
const DEV_MARKERS = ["Development Build", "autoConnectProfiler", "AutoConnectProfiler", "ConnectWithProfiler", "player-connection", "ENABLE_PROFILER"];

export function frameworkSignals(text: string): FrameworkSignals {
  const init = /INITIAL_MEMORY\s*=\s*Module\[\s*["']INITIAL_MEMORY["']\s*\]\s*\|\|\s*(\d{1,12})/.exec(text) ?? /TOTAL_MEMORY\s*=\s*Module\[\s*["']TOTAL_MEMORY["']\s*\]\s*\|\|\s*(\d{1,12})/.exec(text);
  const max = /MAXIMUM_MEMORY\s*=\s*(?:Module\[\s*["']MAXIMUM_MEMORY["']\s*\]\s*\|\|\s*)?(\d{1,12})/.exec(text);
  const ctx = new Set<string>();
  for (const c of ["webgl2", "experimental-webgl2", "webgl", "experimental-webgl"]) if (text.includes(`"${c}"`) || text.includes(`'${c}'`)) ctx.add(c);
  const threadMarkers = THREAD_MARKERS.filter((m) => text.includes(m));
  const lines = text.length === 0 ? 0 : text.split("\n", 1_000_000).length;
  const avg = lines === 0 ? 0 : Math.round(text.length / lines);
  const out: FrameworkSignals = {
    webglContexts: [...ctx],
    // SharedArrayBuffer aparece en frameworks sin hilos (chequeos de capacidades): exigimos un marcador de pthreads.
    threads: threadMarkers.some((m) => m !== "SharedArrayBuffer"),
    threadMarkers,
    sourceMappingUrl: /\/[/*][#@]\s*sourceMappingURL\s*=/.test(text),
    // Un framework de release viene minificado en pocas líneas larguísimas.
    minified: text.length < 20_000 || avg > 300,
    avgLineLength: avg,
    devMarkers: DEV_MARKERS.filter((m) => text.includes(m)),
  };
  if (init) out.initialMemoryBytes = Number(init[1]);
  if (max) out.maximumMemoryBytes = Number(max[1]);
  return out;
}

export interface LoaderSignals {
  minified: boolean;
  avgLineLength: number;
  sourceMappingUrl: boolean;
  /** El loader trae un descompresor propio en JS (señal de Decompression Fallback). */
  jsDecompressor: boolean;
  devMarkers: string[];
}

export function loaderSignals(text: string): LoaderSignals {
  const lines = text.length === 0 ? 0 : text.split("\n", 1_000_000).length;
  const avg = lines === 0 ? 0 : Math.round(text.length / lines);
  return {
    minified: text.length < 5_000 || avg > 200,
    avgLineLength: avg,
    sourceMappingUrl: /\/[/*][#@]\s*sourceMappingURL\s*=/.test(text),
    // Con fallback, Unity incrusta un decodificador Brotli/gzip en el loader (decenas de KB extra).
    jsDecompressor: /BrotliDecode|brotli\.decompress|gzip\.inflate|Zlib\.Gunzip|UnityWeb Compressed Content/.test(text) && text.length > 60_000,
    devMarkers: DEV_MARKERS.filter((m) => text.includes(m)),
  };
}

/** Claves de boot.config que delatan build de desarrollo / profiler / depurador. */
export function devBootKeys(pairs: ReadonlyArray<[string, string]>): string[] {
  const bad: string[] = [];
  for (const [k, v] of pairs) {
    if (k.startsWith("player-connection")) bad.push(`${k}=${v}`);
    else if (/profiler/i.test(k) && v !== "0") bad.push(`${k}=${v}`);
    else if (/wait-for-(managed|native)-debugger/.test(k) && v !== "0") bad.push(`${k}=${v}`);
    else if (/^(development|managed-debugger|il2cpp-debugger)/.test(k) && v !== "0") bad.push(`${k}=${v}`);
  }
  return bad;
}
