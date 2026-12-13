/**
 * `lens_lab_list`: lista lo que hay en el lab (descargas, corridas, artefactos).
 *
 * Es el tool más simple del repo y sirve de plantilla mínima: entrada zod → core → respuesta común.
 */
import { z } from "zod";

import { walkLab } from "../../core/jail.js";
import { LIMITS } from "../../core/limits.js";
import { defineTool } from "../../core/tool.js";
import { clean } from "../../core/untrusted.js";

export const labList = defineTool({
  name: "lens_lab_list",
  description:
    "Lista archivos y carpetas del lab de MBC Lens (LENS_LAB): descargas de lens_acquire, corridas en runs/ y sus artefactos. " +
    "Solo lee metadatos (nombre, tipo, tamaño, fecha); no abre el contenido, no ejecuta nada y no sigue symlinks. " +
    "Los nombres pueden venir de un objetivo (archivos extraídos): se entregan saneados. Costo: bajo (solo disco local).",
  cost: "bajo",
  positional: ["path"],
  input: z
    .object({
      path: z.string().max(4096).default(".").describe("Ruta relativa al lab (default: raíz del lab)."),
      depth: z.number().int().min(1).max(LIMITS.lab.maxDepth).default(3).describe("Profundidad máxima a recorrer."),
    })
    .strict(),

  async handler(input, ctx) {
    const { entries, limitsHit } = await walkLab(input.path, { maxDepth: input.depth });

    const r = ctx.result({ kind: "lab", ref: clean(input.path, 300) });
    for (const l of limitsHit) r.limitHit(l);

    const files = entries.filter((e) => e.kind === "file");
    const totalBytes = files.reduce((s, e) => s + (e.bytes ?? 0), 0);
    const symlinks = entries.filter((e) => e.kind === "symlink");
    if (symlinks.length > 0) {
      r.finding({
        id: "lab.symlink_present",
        severity: "low",
        title: "Hay symlinks dentro del lab",
        evidence: `${symlinks.length} symlink(s); MBC Lens no los sigue. Revisá de dónde salieron.`,
      });
    }

    return r.done(
      `Lab: ${entries.length} entradas bajo «${clean(input.path, 120)}» (${files.length} archivos, ${totalBytes} bytes). ` +
        `La raíz del lab no se muestra; todas las rutas son relativas a ella.`,
      {
        // `root` NO se devuelve: revela el usuario del Mac y no le sirve al agente.
        // `abs` es interno: no se devuelve. `path` ya viene saneado desde la jaula.
        entries: entries.map(({ abs: _abs, ...e }) => e),
      },
    );
  },
});
