/**
 * Forma común de respuesta (SPEC §3). Todos los tools devuelven exactamente esto.
 *
 * Qué es confiable y qué no:
 *   - `summary`, `findings[].title`, `findings[].id`, `limits_hit`: los redactamos nosotros.
 *   - `findings[].evidence`, `data`: estructurados por nosotros, pero pueden llevar valores cortos
 *     del objetivo ya pasados por `clean()` (versiones, nombres de archivo, hosts).
 *   - `untrusted[]`: texto libre del objetivo, saneado y redactado con `untrusted()`.
 * Por eso TODA respuesta se entrega marcada como dato no confiable (ver `toMcpResult`).
 */
import { z } from "zod";

import { LIMITS } from "./limits.js";
import { clean, cleanText, UNTRUSTED_CLOSE, UNTRUSTED_NOTE, UNTRUSTED_OPEN, type UntrustedBlock } from "./untrusted.js";

export type Severity = "info" | "low" | "medium" | "high";

export interface Finding {
  /** Id estable del tipo de hallazgo, ej. `secret.aws_access_key_id`, `net.redirect_blocked`. */
  id: string;
  severity: Severity;
  title: string;
  evidence: string;
  location?: string;
}

export interface Target {
  kind: string;
  ref: string;
  sha256?: string;
  bytes?: number;
}

export interface LensResult {
  tool: string;
  version: string;
  run_id: string;
  target: Target;
  summary: string;
  findings: Finding[];
  data: Record<string, unknown>;
  untrusted: UntrustedBlock[];
  artifacts: string[];
  limits_hit: string[];
}

/** Schema zod de la respuesta: lo usan los tests y `runTool` para validar lo que sale. */
export const LensResultSchema = z
  .object({
    tool: z.string().regex(/^lens_[a-z0-9]+(?:_[a-z0-9]+)*$/),
    version: z.string(),
    run_id: z.string(),
    target: z.object({
      kind: z.string(),
      ref: z.string(),
      sha256: z.string().regex(/^[0-9a-f]{64}$/).optional(),
      bytes: z.number().int().nonnegative().optional(),
    }),
    summary: z.string(),
    findings: z.array(
      z.object({
        id: z.string(),
        severity: z.enum(["info", "low", "medium", "high"]),
        title: z.string(),
        evidence: z.string(),
        location: z.string().optional(),
      }),
    ),
    data: z.record(z.string(), z.unknown()),
    untrusted: z.array(z.object({ label: z.string(), text: z.string() })),
    artifacts: z.array(z.string()),
    limits_hit: z.array(z.string()),
  })
  .strict();

/** Versión del paquete (se inyecta desde package.json en tiempo de build vía constante). */
export const LENS_VERSION = "0.1.0";

/**
 * Builder que acumula hallazgos, bloques no confiables y artefactos respetando los topes.
 * Uso típico en un handler:
 *
 *   const r = ctx.result({ kind: "file", ref: file.rel, sha256, bytes });
 *   r.finding({ id: "x.y", severity: "info", title: "…", evidence: "…" });
 *   r.addUntrusted(untrusted("strings", texto));
 *   return r.done("Resumen de 2-4 líneas.", { ...data });
 */
export class ResultBuilder {
  private readonly findings: Finding[] = [];
  private readonly blocks: UntrustedBlock[] = [];
  private readonly artifactList: string[] = [];
  private readonly limits = new Set<string>();

  constructor(
    private readonly tool: string,
    private readonly runId: string,
    private target: Target,
  ) {}

  setTarget(target: Target): this {
    this.target = target;
    return this;
  }

  finding(f: Finding): this {
    if (this.findings.length >= LIMITS.output.maxFindings) {
      this.limitHit(`output.maxFindings=${LIMITS.output.maxFindings}`);
      return this;
    }
    this.findings.push(f);
    return this;
  }

  addUntrusted(block: UntrustedBlock): this {
    if (this.blocks.length >= LIMITS.untrusted.maxItems) {
      this.limitHit(`untrusted.maxItems=${LIMITS.untrusted.maxItems}`);
      return this;
    }
    this.blocks.push(block);
    return this;
  }

  artifact(labRelPath: string): this {
    this.artifactList.push(labRelPath);
    return this;
  }

  limitHit(what: string): this {
    this.limits.add(what);
    return this;
  }

  /**
   * Arma la respuesta. GARANTÍA ESTRUCTURAL (§2.6): todo string sale saneado y con secretos
   * redactados, aunque el analizador haya interpolado un nombre del objetivo en `summary`,
   * `title`, `evidence`, `location` o `label`. No depende de la disciplina de cada analizador.
   */
  done(summary: string, data: Record<string, unknown> = {}): LensResult {
    const t = this.target;
    const target: Target = { kind: clean(t.kind, 100), ref: clean(t.ref, 2_048) };
    if (t.sha256 !== undefined) target.sha256 = t.sha256;
    if (t.bytes !== undefined) target.bytes = t.bytes;
    return {
      tool: this.tool,
      version: LENS_VERSION,
      run_id: this.runId,
      target,
      summary: cleanText(summary, 2_000),
      findings: this.findings.map((f) => {
        const out: Finding = {
          id: clean(f.id, 200),
          severity: f.severity,
          title: clean(f.title, 500),
          evidence: cleanText(f.evidence, 4_000),
        };
        if (f.location !== undefined) out.location = clean(f.location, 1_024);
        return out;
      }),
      data: deepClean(data, 0) as Record<string, unknown>,
      untrusted: this.blocks.map((b) => ({
        label: clean(b.label, 300),
        // Idempotente si vino de `untrusted()`; cubre bloques armados a mano. Margen para «…[truncado]».
        text: cleanText(b.text, LIMITS.untrusted.maxChars + 32),
      })),
      artifacts: this.artifactList.map((a) => clean(a, 4_096)),
      limits_hit: [...this.limits].map((l) => clean(l, 300)),
    };
  }
}

/** Sanea todos los strings de `data` (profundidad acotada; más hondo se descarta). */
function deepClean(v: unknown, depth: number): unknown {
  if (typeof v === "string") return cleanText(v, 8_000);
  if (v === null || typeof v !== "object") return v;
  if (depth > 12) return "[recortado: profundidad]";
  if (Array.isArray(v)) return v.map((x) => deepClean(x, depth + 1));
  const out: Record<string, unknown> = {};
  for (const [k, x] of Object.entries(v as Record<string, unknown>)) out[clean(k, 200)] = deepClean(x, depth + 1);
  return out;
}

/** Metadatos MCP que marcan la respuesta como contenido derivado del objetivo. */
export const UNTRUSTED_META = Object.freeze({
  provenance: Object.freeze({ untrusted_content: true, source: "analysis_target", note: UNTRUSTED_NOTE }),
});

export interface McpToolResult {
  [key: string]: unknown;
  content: Array<{ type: "text"; text: string }>;
  structuredContent?: Record<string, unknown>;
  isError?: boolean;
  _meta?: Record<string, unknown>;
}

/**
 * Convierte un `LensResult` en respuesta MCP:
 *   - bloque 1 (confiable): encabezado con tool, run, resumen y conteos;
 *   - bloque 2: el JSON completo envuelto en marcadores de dato no confiable con la nota;
 *   - `structuredContent` = el JSON, `_meta.provenance.untrusted_content = true`.
 * El JSON escapa comillas y saltos, así que un texto del objetivo no puede «cerrar» el bloque.
 */
export function toMcpResult(result: LensResult): McpToolResult {
  const sev = { high: 0, medium: 0, low: 0, info: 0 };
  for (const f of result.findings) sev[f.severity] += 1;
  const header = [
    `${result.tool} · run ${result.run_id}`,
    result.summary,
    `hallazgos: ${result.findings.length} (high ${sev.high}, medium ${sev.medium}, low ${sev.low}, info ${sev.info})` +
      (result.limits_hit.length > 0 ? ` · topes alcanzados: ${result.limits_hit.length} (análisis parcial)` : ""),
  ].join("\n");
  let json = JSON.stringify(result);
  if (json.length > LIMITS.output.maxResultChars) {
    // Último recurso: los analizadores deben recortar antes. Nunca cortamos a la mitad del JSON.
    const slim: LensResult = {
      ...result,
      data: { recortado: true },
      untrusted: [],
      limits_hit: [...result.limits_hit, `output.maxResultChars=${LIMITS.output.maxResultChars}`],
    };
    json = JSON.stringify(slim);
    result = slim;
  }
  return {
    content: [
      { type: "text", text: header },
      { type: "text", text: `${UNTRUSTED_OPEN}\n${UNTRUSTED_NOTE}\n${json}\n${UNTRUSTED_CLOSE}` },
    ],
    structuredContent: result as unknown as Record<string, unknown>,
    _meta: UNTRUSTED_META,
  };
}

/**
 * Respuesta de error. El mensaje lo armamos nosotros pero puede llevar un host o un nombre del
 * objetivo (ej. el destino de una redirección): por eso va dentro del bloque marcado, como JSON, y
 * con `_meta.provenance` igual que un resultado (review WALLS #1, Baja 6). El bloque 1 no lleva
 * nada del objetivo.
 */
export function toMcpError(tool: string, message: string): McpToolResult {
  const safeTool = clean(tool, 80);
  return {
    content: [
      { type: "text", text: `${safeTool}: error. El detalle va en el bloque marcado (puede nombrar hosts o archivos del objetivo).` },
      { type: "text", text: `${UNTRUSTED_OPEN}\n${UNTRUSTED_NOTE}\n${JSON.stringify({ error: clean(message, 1_000) })}\n${UNTRUSTED_CLOSE}` },
    ],
    isError: true,
    _meta: UNTRUSTED_META,
  };
}
