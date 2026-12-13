/**
 * `lens_strings`: strings imprimibles de un archivo del lab (como `strings(1)`, sin ejecutarlo).
 *
 * Patrón que deben seguir los demás analizadores:
 *   - el trabajo pesado es una función PURA y testeable (`extractStrings`), sin E/S;
 *   - el handler solo lee del lab (jail), llama a la función, escribe artefactos en el run y arma
 *     la respuesta: hallazgos con evidencia nuestra, texto del objetivo en `untrusted()`.
 */
import { createHash } from "node:crypto";
import { z } from "zod";

import { readLabFile, writeRunFile } from "../../core/jail.js";
import { LIMITS } from "../../core/limits.js";
import { redactSecrets, scanSecrets } from "../../core/secrets.js";
import { defineTool } from "../../core/tool.js";
import { untrusted } from "../../core/untrusted.js";

export type StringEncoding = "ascii" | "utf16le";

export interface ExtractedString {
  offset: number;
  encoding: StringEncoding;
  text: string;
}

const isPrintable = (b: number) => (b >= 0x20 && b <= 0x7e) || b === 0x09;

/**
 * Extrae corridas de caracteres imprimibles ASCII (1 byte) y UTF-16LE (byte imprimible + 0x00).
 * Pura: no toca disco. `max` acota la cantidad; cada string se trunca a `maxLength`.
 */
export function extractStrings(
  data: Uint8Array,
  opts: { minLength: number; encodings: readonly StringEncoding[]; max: number; maxLength?: number },
): { strings: ExtractedString[]; capped: boolean } {
  const maxLength = opts.maxLength ?? LIMITS.strings.maxStringLength;
  const out: ExtractedString[] = [];
  let capped = false;
  const push = (offset: number, encoding: StringEncoding, chars: number[]) => {
    if (chars.length < opts.minLength) return;
    if (out.length >= opts.max) {
      capped = true;
      return;
    }
    out.push({ offset, encoding, text: String.fromCharCode(...chars.slice(0, maxLength)) });
  };

  if (opts.encodings.includes("ascii")) {
    let start = -1;
    let buf: number[] = [];
    for (let i = 0; i <= data.length && !capped; i++) {
      const b = i < data.length ? data[i]! : -1;
      if (b >= 0 && isPrintable(b)) {
        if (start < 0) start = i;
        if (buf.length <= maxLength) buf.push(b);
      } else if (start >= 0) {
        push(start, "ascii", buf);
        start = -1;
        buf = [];
      }
    }
  }

  if (opts.encodings.includes("utf16le")) {
    // Dos alineaciones posibles (par e impar).
    for (const align of [0, 1]) {
      let start = -1;
      let buf: number[] = [];
      for (let i = align; i <= data.length && !capped; i += 2) {
        const lo = i + 1 < data.length ? data[i]! : -1;
        const hi = i + 1 < data.length ? data[i + 1]! : -1;
        if (lo >= 0 && hi === 0 && isPrintable(lo)) {
          if (start < 0) start = i;
          if (buf.length <= maxLength) buf.push(lo);
        } else if (start >= 0) {
          push(start, "utf16le", buf);
          start = -1;
          buf = [];
        }
      }
    }
  }

  out.sort((a, b) => a.offset - b.offset);
  return { strings: out, capped };
}

/** Agrupa líneas en bloques de hasta `maxChars` para `untrusted[]`. */
function chunkLines(lines: string[], maxChars: number, maxBlocks: number): string[] {
  const blocks: string[] = [];
  let cur = "";
  for (const l of lines) {
    if (cur.length + l.length + 1 > maxChars) {
      blocks.push(cur);
      cur = "";
      if (blocks.length >= maxBlocks) return blocks;
    }
    cur += (cur ? "\n" : "") + l;
  }
  if (cur) blocks.push(cur);
  return blocks;
}

export const strings = defineTool({
  name: "lens_strings",
  description:
    "Extrae strings imprimibles (ASCII y UTF-16LE) de un archivo del lab, como strings(1). Lee bytes; no ejecuta, no carga " +
    "ni interpreta el archivo. Devuelve una muestra inline (dato no confiable, con secretos redactados), hallazgos de secretos " +
    "con tipo y offset, y la lista completa redactada como artefacto en runs/<run-id>/strings.txt. Costo: bajo-medio (proporcional al tamaño del archivo).",
  cost: "medio",
  positional: ["path"],
  input: z
    .object({
      path: z.string().min(1).max(4096).describe("Archivo dentro del lab (relativo al lab)."),
      min_length: z.number().int().min(3).max(LIMITS.strings.maxMinLength).default(LIMITS.strings.defaultMinLength),
      encodings: z.array(z.enum(["ascii", "utf16le"])).min(1).default(["ascii", "utf16le"]),
      max_inline: z
        .number()
        .int()
        .min(0)
        .max(LIMITS.strings.maxInline)
        .default(200)
        .describe("Cuántos strings mostrar inline (el resto queda en el artefacto)."),
    })
    .strict(),

  async handler(input, ctx) {
    const file = await readLabFile(input.path);
    const sha256 = createHash("sha256").update(file.data).digest("hex");
    const { strings: found, capped } = extractStrings(file.data, {
      minLength: input.min_length,
      encodings: input.encodings,
      max: LIMITS.strings.maxArtifact,
    });

    const r = ctx.result({ kind: "file", ref: file.rel, sha256, bytes: file.bytes });
    if (capped) r.limitHit(`strings.maxArtifact=${LIMITS.strings.maxArtifact}`);

    // Secretos: un hallazgo por aparición, con offset; nunca el valor.
    for (const s of found) {
      for (const sec of scanSecrets(s.text)) {
        r.finding({
          id: `secret.${sec.type}`,
          severity: sec.severity,
          title: `Posible secreto (${sec.type})`,
          evidence: `empieza con «${sec.preview}», largo ${sec.length}${sec.note ? `, ${sec.note}` : ""}`,
          location: `${file.rel}@0x${(s.offset + sec.offset).toString(16)}`,
        });
      }
    }

    // Artefacto completo (redactado). El inline es una muestra.
    const lines = found.map((s) => `0x${s.offset.toString(16).padStart(8, "0")} ${s.encoding === "ascii" ? "a" : "w"} ${redactSecrets(s.text)}`);
    const run = await ctx.runDir();
    const artifact = await writeRunFile(run, "strings.txt", lines.join("\n") + "\n");
    r.artifact(artifact);

    const inline = lines.slice(0, input.max_inline);
    if (found.length > input.max_inline) r.limitHit(`max_inline=${input.max_inline}`);
    chunkLines(inline, LIMITS.untrusted.maxChars - 100, 50).forEach((block, i) => {
      r.addUntrusted(untrusted(`strings de ${file.rel} (bloque ${i + 1}; formato: offset, a=ascii/w=utf16le, texto)`, block));
    });

    const ascii = found.filter((s) => s.encoding === "ascii").length;
    return r.done(
      `${found.length} strings (≥ ${input.min_length} caracteres) en ${file.rel} (${file.bytes} bytes): ${ascii} ASCII, ${found.length - ascii} UTF-16LE. ` +
        `Muestra inline: ${inline.length}. Lista completa redactada en ${artifact}.`,
      { total: found.length, ascii, utf16le: found.length - ascii, min_length: input.min_length, inline: inline.length, artifact },
    );
  },
});
