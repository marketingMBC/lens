/**
 * Registro de analizadores: el ÚNICO archivo compartido entre analizadores (SPEC §3).
 *
 * Para agregar uno: `import { tools as <nombre> } from "./<nombre>/index.js";` y sumarlo al
 * array. Una línea de import + una entrada; nada más. Ver docs/AGREGAR-ANALIZADOR.md.
 */
import type { AnyTool } from "../core/tool.js";
import { tools as android } from "./android/index.js";
import { tools as binary } from "./binary/index.js";
import { tools as electron } from "./electron/index.js";
import { tools as ios } from "./ios/index.js";
import { tools as javascript } from "./javascript/index.js";
import { tools as lab } from "./lab/index.js";
import { tools as unityWebgl } from "./unity-webgl/index.js";
import { tools as website } from "./website/index.js";

const ALL: readonly AnyTool[] = [
  ...lab,
  ...website,
  ...javascript,
  ...electron,
  ...android,
  ...ios,
  ...binary,
  ...unityWebgl,
];

/** Tools registrados, en orden. Falla al cargar si hay nombres duplicados. */
export function allTools(): readonly AnyTool[] {
  return ALL;
}

/** Busca un tool por nombre completo (`lens_strings`) o corto (`strings`). */
export function findTool(name: string): AnyTool | undefined {
  const full = name.startsWith("lens_") ? name : `lens_${name.replace(/-/g, "_")}`;
  return ALL.find((t) => t.name === full);
}

{
  const seen = new Set<string>();
  for (const t of ALL) {
    if (seen.has(t.name)) throw new Error(`registry: tool duplicado ${t.name}`);
    seen.add(t.name);
  }
}
