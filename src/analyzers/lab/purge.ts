/**
 * `lens_lab_purge`: borra corridas viejas de `runs/` para que el lab no crezca sin fin
 * (review WALLS #1, Media 3: un zip hostil puede dejar cientos de MiB por corrida).
 * Por defecto es dry run: solo informa. El servidor además purga al arrancar lo más viejo que
 * `LIMITS.lab.runTtlHours`.
 */
import { z } from "zod";

import { purgeRuns } from "../../core/jail.js";
import { LIMITS } from "../../core/limits.js";
import { defineTool } from "../../core/tool.js";

export const purge = defineTool({
  name: "lens_lab_purge",
  description:
    "Borra del lab las corridas (runs/<run-id>/) más viejas que N horas, con sus descargas y artefactos. Por defecto solo informa " +
    "qué borraría (dry_run). Solo toca carpetas con forma de run id de MBC Lens, nunca symlinks ni nada fuera de runs/. " +
    "No ejecuta nada. Costo: bajo (disco local).",
  cost: "bajo",
  destructive: true,
  input: z
    .object({
      older_than_hours: z.number().int().min(1).max(24 * 365).default(LIMITS.lab.runTtlHours),
      dry_run: z.boolean().default(true).describe("true: solo lista lo que se borraría."),
    })
    .strict(),

  async handler(input, ctx) {
    const rep = await purgeRuns({ olderThanMs: input.older_than_hours * 3_600_000, dryRun: input.dry_run });
    const r = ctx.result({ kind: "lab", ref: "runs" });
    return r.done(
      `${input.dry_run ? "Se borrarían" : "Se borraron"} ${rep.removed.length} corrida(s) de más de ${input.older_than_hours} h; ` +
        `quedan ${rep.kept}; ${rep.ignored} entrada(s) de runs/ no son corridas y no se tocaron.`,
      { dry_run: input.dry_run, removed: rep.removed, kept: rep.kept, ignored: rep.ignored },
    );
  },
});
