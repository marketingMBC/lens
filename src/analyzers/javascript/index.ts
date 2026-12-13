/**
 * Analizador `javascript`: análisis estático de bundles JS y recuperación de fuentes desde
 * source maps. La lógica pesada son funciones puras (`analyze.ts`, `sourcemap.ts`); `tool.ts`
 * solo lee (jaula o red segura), llama a esas funciones y arma la respuesta.
 */
import type { AnyTool } from "../../core/tool.js";
import { javascriptAnalyze } from "./tool.js";

export const tools: readonly AnyTool[] = [javascriptAnalyze];
