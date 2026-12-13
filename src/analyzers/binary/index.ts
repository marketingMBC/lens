/**
 * Analizador `binary`: ejecutables Mach-O, ELF, PE y WebAssembly, con parsers propios en TS puro
 * (`macho.ts`, `elf.ts`, `pe.ts`, `wasm.ts`, `plist.ts`). Nunca carga ni ejecuta lo que analiza.
 */
import type { AnyTool } from "../../core/tool.js";
import { inspect } from "./inspect.js";

export const tools: readonly AnyTool[] = [inspect];
