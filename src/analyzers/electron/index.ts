/**
 * Analizador `electron`: apps Electron (.app, carpeta resources/instalación, .asar). Usa el
 * parser asar de core/archive.ts, acorn para el JS (solo AST) y los parsers de `binary` y `shared`.
 * Nunca ejecuta la app ni su JS.
 */
import type { AnyTool } from "../../core/tool.js";
import { inspect } from "./inspect.js";

export const tools: readonly AnyTool[] = [inspect];
