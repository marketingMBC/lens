/**
 * `lens_unity_webgl_inspect`: radiografía estática de un build Unity WebGL (recintos MBC y de
 * terceros). Lee bytes y texto; nunca carga el loader, nunca instancia el wasm.
 */
import { createHash } from "node:crypto";
import { z } from "zod";

import { defineTool } from "../../core/tool.js";
import { clean, untrusted } from "../../core/untrusted.js";
import { type Acquired, acquireFromPath, acquireFromUrl, HUB_PLAY_HINT, isHubPlayUrl } from "./acquire.js";
import { analyzeBuild } from "./analyze.js";
import { UNITY_LIMITS } from "./limits.js";

const MiB = 1024 * 1024;

export const inspect = defineTool({
  name: "lens_unity_webgl_inspect",
  description:
    "Analiza un build Unity WebGL (carpeta Build/ o index.html en el lab, o la URL de la página que lo carga): versión de Unity, " +
    "loader/framework/wasm/data, compresión (.br/.gz/.unityweb, firma y Content-Encoding), contenido de UnityWebData1.0, imports/exports " +
    "y memoria del wasm, señales de Development Build/profiler/símbolos/source maps, y tabla de pesos contra el presupuesto ORBI. " +
    "No ejecuta el loader ni el wasm: la config se lee del HTML con un parser (acorn) sin evaluar nada. " +
    "Con url baja los archivos del build al lab (runs/<run-id>/download/) con tope total configurable (default 200 MiB, máx. 512), " +
    "con cortesía: 1 s entre pedidos al mismo host, respeta robots.txt y tope de pedidos por host. " +
    "Rechaza hub.metabuild.city/…/play (cada GET cuenta una visita): usá el index.html del build en Supabase Storage. " +
    "Si el <base href> o el iframe cruzan de dominio registrable no los sigue salvo allow_cross_origin: true " +
    "(necesario para la página del HUB, cuyo base href apunta a Supabase Storage). " +
    "Costo: alto con url (descarga el build completo, cientos de MB), medio con path.",
  cost: "alto",
  network: true,
  positional: ["path"],
  input: z
    .object({
      path: z.string().min(1).max(4096).optional().describe("Carpeta Build/, raíz del build con index.html, o index.html, dentro del lab."),
      url: z.url().max(4096).optional().describe("URL pública http(s) de la página que carga el build (o de su index.html)."),
      max_total_mb: z
        .number()
        .int()
        .min(1)
        .max(UNITY_LIMITS.maxTotalDownloadBytes / MiB)
        .optional()
        .describe(`Tope total de descarga en MiB (default ${UNITY_LIMITS.defaultTotalDownloadBytes / MiB}). Si se supera, se analiza lo bajado.`),
      follow_iframe: z.boolean().default(true).describe("Si la página no trae la config, seguir un iframe."),
      allow_cross_origin: z
        .boolean()
        .default(false)
        .describe("Seguir un <base href> o iframe que cruza de dominio registrable (ej. HUB → Supabase Storage). Default false."),
    })
    .strict()
    .refine((v) => (v.path === undefined) !== (v.url === undefined), { message: "indicá path o url (uno de los dos)" }),

  async handler(input, ctx) {
    let acq: Acquired;
    if (input.url !== undefined) {
      if (isHubPlayUrl(input.url)) throw new Error(`URL rechazada: ${HUB_PLAY_HINT}`);
      acq = await acquireFromUrl(input.url, {
        maxTotalBytes: (input.max_total_mb ?? UNITY_LIMITS.defaultTotalDownloadBytes / MiB) * MiB,
        followIframe: input.follow_iframe,
        allowCrossOrigin: input.allow_cross_origin,
        signal: ctx.signal,
        runDir: () => ctx.runDir(),
      });
    } else {
      acq = await acquireFromPath(input.path!);
    }

    const hash = createHash("sha256");
    for (const f of acq.files) hash.update(f.body);
    const totalBytes = acq.files.reduce((s, f) => s + f.body.length, 0);
    const r = ctx.result({
      kind: input.url !== undefined ? "url" : "unity-webgl-build",
      ref: input.url !== undefined ? clean(input.url, 2048) : clean(input.path!, 1024),
      ...(acq.files.length > 0 ? { sha256: hash.digest("hex") } : {}),
      bytes: totalBytes,
    });
    for (const l of acq.limits) r.limitHit(l);
    for (const f of acq.findings) r.finding(f);
    for (const a of acq.artifacts) r.artifact(a);

    const ctxA: Parameters<typeof analyzeBuild>[1] = { mode: input.url !== undefined ? "url" : "path" };
    if (acq.legacy?.developmentBuild !== undefined) ctxA.legacyDevelopmentBuild = acq.legacy.developmentBuild;
    if (acq.legacy?.unityVersion !== undefined) ctxA.legacyUnityVersion = acq.legacy.unityVersion;
    if (acq.legacy?.totalMemory !== undefined) ctxA.legacyTotalMemory = acq.legacy.totalMemory;
    const a = await analyzeBuild(acq.files, ctxA);
    for (const f of a.findings) r.finding(f);
    for (const l of a.limits) r.limitHit(l);
    for (const t of a.untrustedTexts) r.addUntrusted(untrusted(t.label, t.text));

    const cfg = acq.config;
    if (cfg === undefined && acq.files.length === 0) {
      r.finding({ id: "unity.not_found", severity: "info", title: "No se encontró un build Unity WebGL", evidence: "Ni config createUnityInstance/UnityLoader ni archivos .loader.js/.framework.js/.wasm/.data." });
    } else if (cfg !== undefined && cfg.flavor === "desconocido" && Object.keys(cfg.values).length === 0 && acq.files.length === 0) {
      r.finding({ id: "unity.not_found", severity: "info", title: "La página no carga un build Unity reconocible", evidence: "Sin createUnityInstance ni UnityLoader en los scripts inline (los scripts externos no se descargan salvo el loader)." });
    }

    const config = cfg
      ? {
          flavor: cfg.flavor,
          via: cfg.via,
          valores: Object.fromEntries(Object.entries(cfg.values).map(([k, v]) => [k, clean(v, 2048)])),
          loader_url: cfg.loaderUrl !== undefined ? clean(cfg.loaderUrl, 2048) : null,
          legacy_json_url: cfg.legacyJsonUrl !== undefined ? clean(cfg.legacyJsonUrl, 2048) : null,
          otras_claves: cfg.extraKeys.map((k) => clean(k, 80)),
          notas: cfg.notes,
        }
      : null;

    const summary = [
      ...a.summaryBits,
      `${acq.files.length} archivo(s) analizados${input.url !== undefined ? `, ${(acq.downloaded / 1_000_000).toFixed(1)} MB bajados al lab` : ""}; ${a.findings.length} hallazgo(s). No se ejecutó nada del build.`,
    ].join("\n");

    return r.done(summary, {
      modo: input.url !== undefined ? "url" : "path",
      pagina: acq.page,
      config,
      ...(acq.legacy ? { unityloader_json: { ...acq.legacy, unityVersion: acq.legacy.unityVersion ? clean(acq.legacy.unityVersion, 40) : undefined, companyName: undefined, productName: undefined, productVersion: undefined } } : {}),
      notas: acq.notes,
      ...a.data,
    });
  },
});
