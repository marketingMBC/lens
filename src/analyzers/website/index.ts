/**
 * Analizador `website`: inspección estática de páginas públicas (headers, seguridad, stack,
 * terceros, source maps, robots/sitemap/security.txt, SEO). Ver `inspect.ts`.
 */
import type { AnyTool } from "../../core/tool.js";
import { websiteInspect } from "./inspect.js";

export const tools: readonly AnyTool[] = [websiteInspect];
