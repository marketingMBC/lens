/**
 * Analizador `lab`: utilidades comunes sobre el lab de MBC Lens.
 *
 * ESTE ES EL EJEMPLO A COPIAR (ver docs/AGREGAR-ANALIZADOR.md):
 *   - un archivo por tool (`list.ts`, `acquire.ts`, `strings.ts`, `search.ts`), cada uno exporta
 *     un `defineTool(...)`;
 *   - la lógica pesada como función pura exportada (`extractStrings`, `searchText`,
 *     `compileSafeRegex`) para testearla sin disco ni red;
 *   - este `index.ts` solo exporta el array de tools, que `registry.ts` importa en UNA línea.
 */
import type { AnyTool } from "../../core/tool.js";
import { acquire } from "./acquire.js";
import { labList } from "./list.js";
import { purge } from "./purge.js";
import { search } from "./search.js";
import { strings } from "./strings.js";

export const tools: readonly AnyTool[] = [labList, acquire, strings, search, purge];
