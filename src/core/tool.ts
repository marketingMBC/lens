/**
 * `defineTool()`: el contrato de un tool de MBC Lens.
 *
 * Un tool es { nombre, descripción, costo, schema zod de entrada, handler }. El MCP (server.ts) y
 * la CLI (cli.ts) ejecutan EXACTAMENTE el mismo camino: `runTool()` → valida entrada con zod →
 * crea el contexto (run id, builder de resultado, carpeta de salida perezosa) → handler →
 * valida la forma de salida (§3).
 */
import { z } from "zod";

import { runDir, type RunDir, newRunId } from "./jail.js";
import { type LensResult, LensResultSchema, ResultBuilder, type Target } from "./result.js";
import { clean } from "./untrusted.js";

/** Costo declarado en la descripción (SPEC §3: «cada descripción dice … su costo»). */
export type ToolCost = "bajo" | "medio" | "alto";

export interface ToolContext {
  /** Id de esta corrida: `<fecha>-<tool>-<hex>`. */
  readonly runId: string;
  /** Nombre del tool que corre. */
  readonly tool: string;
  /**
   * Carpeta de salida `LENS_LAB/runs/<run-id>/`. Se crea la primera vez que se pide
   * (los tools que no escriben no dejan carpetas vacías).
   */
  runDir(): Promise<RunDir>;
  /** Builder de la respuesta común. */
  result(target: Target): ResultBuilder;
  /** Señal de cancelación (el cliente MCP canceló o venció el deadline). */
  readonly signal: AbortSignal;
}

export interface ToolDefinition<S extends z.ZodObject = z.ZodObject> {
  /** `lens_<analizador>_<verbo>` o una utilidad común (`lens_acquire`, `lens_strings`…). */
  name: string;
  /** Qué hace, qué NO hace (debe decir «no ejecuta») y su costo. */
  description: string;
  cost: ToolCost;
  /** true si el tool sale a la red (se anuncia como `openWorldHint` en MCP). */
  network?: boolean;
  /** true si el tool borra algo (del lab). Se anuncia como `destructiveHint` en MCP. */
  destructive?: boolean;
  /** Atajo de CLI: nombres de campos que se llenan con argumentos posicionales, en orden. */
  positional?: readonly string[];
  input: S;
  handler(input: z.infer<S>, ctx: ToolContext): Promise<LensResult>;
}

/** Tool ya registrado (tipo borrado para guardarlo en arrays heterogéneos). */
export type AnyTool = ToolDefinition<z.ZodObject>;

const NAME_RE = /^lens_[a-z0-9]+(?:_[a-z0-9]+)*$/;

/**
 * Define un tool. Falla al cargar (no en runtime) si el contrato no se cumple, así un analizador
 * mal definido rompe los tests de inmediato.
 */
export function defineTool<S extends z.ZodObject>(def: ToolDefinition<S>): AnyTool {
  if (!NAME_RE.test(def.name)) throw new Error(`defineTool: nombre inválido «${def.name}» (lens_<analizador>_<verbo>)`);
  if (!/no ejecuta/i.test(def.description)) {
    throw new Error(`defineTool(${def.name}): la descripción debe decir que no ejecuta el objetivo`);
  }
  if (!/costo/i.test(def.description)) {
    throw new Error(`defineTool(${def.name}): la descripción debe declarar su costo`);
  }
  return def as unknown as AnyTool;
}

/** JSON Schema de la entrada (para `tools/list` del MCP y `lens <tool> --help`). */
export function inputJsonSchema(tool: AnyTool): Record<string, unknown> {
  const schema = z.toJSONSchema(tool.input, { target: "draft-2020-12", io: "input" }) as Record<string, unknown>;
  delete schema.$schema;
  return schema;
}

export type RunOutcome = { ok: true; result: LensResult } | { ok: false; error: string };

/**
 * Ejecuta un tool con entrada cruda (de MCP o de la CLI). Nunca lanza: devuelve error con un
 * mensaje NUESTRO y saneado (un error puede arrastrar texto del objetivo, ej. un host de redirect).
 */
export async function runTool(tool: AnyTool, rawInput: unknown, signal?: AbortSignal): Promise<RunOutcome> {
  const parsed = tool.input.safeParse(rawInput ?? {});
  if (!parsed.success) {
    const issues = parsed.error.issues
      .slice(0, 5)
      .map((i) => `${i.path.join(".") || "(raíz)"}: ${i.message}`)
      .join("; ");
    return { ok: false, error: clean(`entrada inválida · ${issues}`, 1_000) };
  }

  const runId = newRunId(tool.name);
  let run: RunDir | undefined;
  const ctx: ToolContext = {
    runId,
    tool: tool.name,
    signal: signal ?? new AbortController().signal,
    async runDir() {
      run ??= await runDir(runId);
      return run;
    },
    result(target) {
      return new ResultBuilder(tool.name, runId, target);
    },
  };

  try {
    const result = await tool.handler(parsed.data, ctx);
    const check = LensResultSchema.safeParse(result);
    if (!check.success) {
      return { ok: false, error: `el tool devolvió una respuesta fuera de contrato (§3): ${check.error.issues[0]?.message ?? "?"}` };
    }
    return { ok: true, result };
  } catch (err) {
    const msg = err instanceof Error ? `${err.name}: ${err.message}` : "error desconocido";
    return { ok: false, error: clean(msg, 1_000) };
  }
}
