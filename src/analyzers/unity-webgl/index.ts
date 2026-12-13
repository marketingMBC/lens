/**
 * Analizador `unity-webgl`: builds Unity WebGL (recintos del HUB y de la competencia).
 *
 *   - `inspect.ts`     el tool `lens_unity_webgl_inspect`;
 *   - `acquire.ts`     de dónde salen los bytes (lab o URL, con safeFetch y la jaula);
 *   - `analyze.ts`     hallazgos y datos a partir de los bytes (sin E/S);
 *   - `config.ts`      config de createUnityInstance/UnityLoader desde el HTML (acorn, sin evaluar);
 *   - `webdata.ts`     parser de UnityWebData1.0 y cabecera UnityFS;
 *   - `wasm.ts`        lector mínimo de módulos WebAssembly;
 *   - `compression.ts` detección y descompresión con topes;
 *   - `signals.ts`     versión, hilos, WebGL, señales de Development Build;
 *   - `budget.ts`      presupuesto ORBI citado; `limits.ts` topes propios.
 */
import type { AnyTool } from "../../core/tool.js";
import { inspect } from "./inspect.js";

export const tools: readonly AnyTool[] = [inspect];
