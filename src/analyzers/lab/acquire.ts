/**
 * `lens_acquire`: baja UN recurso público al lab para analizarlo después.
 *
 * Toda la seguridad de red vive en `core/net.ts` (anti-SSRF en cada redirección, GET/HEAD, sin
 * cookies, deadline, tope de bytes). Este tool solo decide el nombre del archivo, lo escribe en
 * `runs/<run-id>/download/` y calcula el sha256.
 */
import { createHash } from "node:crypto";
import { z } from "zod";

import { writeRunFile } from "../../core/jail.js";
import { LIMITS } from "../../core/limits.js";
import { safeFetch } from "../../core/net.js";
import { defineTool } from "../../core/tool.js";
import { clean } from "../../core/untrusted.js";

/** Headers que vale la pena guardar en la ficha de la descarga (el resto se descarta). */
const KEPT_HEADERS = ["content-type", "content-length", "content-encoding", "last-modified", "etag", "server", "cache-control"];

/** Nombre de archivo seguro a partir de la URL o del pedido: solo `[A-Za-z0-9._-]`, ≤ 100. */
export function downloadName(url: URL, requested?: string): string {
  const base = requested ?? decodeURIComponentSafe(url.pathname.split("/").filter(Boolean).pop() ?? "");
  const safe = base.replace(/[^A-Za-z0-9._-]+/g, "_").replace(/^[.]+/, "").slice(0, 100);
  return safe === "" ? "index" : safe;
}

function decodeURIComponentSafe(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

export const acquire = defineTool({
  name: "lens_acquire",
  description:
    "Descarga UN recurso público (http/https) al lab para analizarlo después con otros tools de MBC Lens. " +
    "Solo GET, sin cookies ni credenciales, puertos 80/443/8080/8443, máx. 5 redirecciones; bloquea destinos privados, loopback, metadata de nubes " +
    "y las direcciones propias de esta máquina " +
    "(se resuelve DNS y se valida en cada salto). Guarda el archivo y su sha256 en runs/<run-id>/download/ (ficha en runs/<run-id>/acquire.json). " +
    "No ejecuta ni abre lo descargado. Costo: medio (una petición de red, hasta LENS_MAX_BYTES).",
  cost: "medio",
  network: true,
  positional: ["url"],
  input: z
    .object({
      url: z.url().max(4096).describe("URL pública http(s) del recurso."),
      filename: z
        .string()
        .regex(/^[A-Za-z0-9._-]{1,100}$/)
        .optional()
        .describe("Nombre del archivo en el lab (default: último tramo de la URL)."),
    })
    .strict(),

  async handler(input, ctx) {
    const res = await safeFetch(input.url, { method: "GET", onTooLarge: "error", signal: ctx.signal });
    const finalUrl = new URL(res.url);
    const name = downloadName(finalUrl, input.filename);
    const sha256 = createHash("sha256").update(res.body).digest("hex");

    const run = await ctx.runDir();
    const filePath = await writeRunFile(run, `download/${name}`, res.body);

    const headers: Record<string, string> = {};
    for (const h of KEPT_HEADERS) {
      const v = res.headers[h];
      if (typeof v === "string") headers[h] = clean(v, 300);
    }
    const meta = {
      requested_url: input.url,
      final_url: res.url,
      status: res.status,
      bytes: res.bytes,
      sha256,
      decoded: res.decoded ?? null,
      redirects: res.redirects,
      headers,
      fetched_at: new Date().toISOString(),
    };
    const metaPath = await writeRunFile(run, "acquire.json", JSON.stringify(meta, null, 2));

    const r = ctx.result({ kind: "url", ref: clean(res.url, 2048), sha256, bytes: res.bytes });
    r.artifact(filePath).artifact(metaPath);
    if (res.status >= 400) {
      r.finding({
        id: "acquire.http_error",
        severity: "low",
        title: `El servidor respondió ${res.status}`,
        evidence: "Se guardó igual el cuerpo de la respuesta; probablemente no es el recurso esperado.",
      });
    }
    if (res.redirects.length > 0) {
      r.finding({
        id: "acquire.redirected",
        severity: "info",
        title: `Hubo ${res.redirects.length} redirección(es)`,
        evidence: res.redirects.map((h) => `${h.status} → ${clean(h.to, 300)}`).join(" | "),
      });
    }

    return r.done(
      `Descargado ${res.bytes} bytes (HTTP ${res.status}) a ${filePath}. sha256 ${sha256.slice(0, 16)}…` +
        (res.decoded ? ` Cuerpo decodificado de ${res.decoded}.` : ""),
      {
        file: filePath,
        meta: metaPath,
        status: res.status,
        final_url: clean(res.url, 2048),
        content_type: headers["content-type"] ?? null,
        redirects: res.redirects.map((h) => ({ status: h.status, to: clean(h.to, 2048) })),
        max_bytes: LIMITS.net.maxBytes,
      },
    );
  },
});
