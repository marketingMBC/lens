# Cómo agregar un analizador

Receta corta para sumar un analizador a MBC Lens (`website`, `javascript`, `electron`, `android`,
`ios`, `binary`, `unity-webgl`…). El ejemplo completo a copiar es `src/analyzers/lab/`.
Antes de empezar, leé `SPEC.md` §2: si tu código rompe una invariante, no se mergea.

## 1. Carpeta

```
src/analyzers/<nombre>/
  index.ts          # exporta `tools`: array de defineTool(...)
  inspect.ts        # un archivo por tool
  <parser>.ts       # parsers propios en TypeScript puro (AXML, plist, Mach-O…), funciones PURAS
  <nombre>.test.ts  # tests con fixtures sintéticos armados en el test
```

`<nombre>` en minúsculas y sin guiones en los nombres de tools (`unity-webgl` → carpeta
`unity-webgl/`, tool `lens_unity_webgl_inspect`).

## 2. El tool, con `defineTool`

```ts
import { createHash } from "node:crypto";
import { z } from "zod";

import { readLabFile } from "../../core/jail.js";
import { defineTool } from "../../core/tool.js";
import { clean, untrusted } from "../../core/untrusted.js";
import { parseManifest } from "./axml.js"; // función pura, testeable sin disco

export const inspect = defineTool({
  name: "lens_android_inspect",                 // lens_<analizador>_<verbo>
  description:
    "Lee el manifiesto, permisos y SDKs de un .apk del lab. No ejecuta ni instala la app. " +
    "Costo: medio (descomprime solo lo necesario, con topes anti zip-bomb).",   // dice qué hace, «no ejecuta» y costo
  cost: "medio",
  positional: ["path"],                          // atajo de CLI: `lens android_inspect <path>`
  input: z.object({ path: z.string().min(1).max(4096) }).strict(),

  async handler(input, ctx) {
    const file = await readLabFile(input.path);            // jaula: nunca fs directo
    const sha256 = createHash("sha256").update(file.data).digest("hex");
    const r = ctx.result({ kind: "apk", ref: file.rel, sha256, bytes: file.bytes });

    const m = parseManifest(/* … */);
    r.finding({ id: "android.exported_component", severity: "medium", title: "Actividad exportada sin permiso",
                evidence: `${clean(m.name)}`, location: "AndroidManifest.xml" });
    r.addUntrusted(untrusted("app_name (strings.xml)", m.appName)); // texto libre del objetivo

    return r.done("Resumen de 2-4 líneas escrito por nosotros.", { package: clean(m.pkg), permissions: m.perms.map((p) => clean(p)) });
  },
});
```

`defineTool` falla al cargar si el nombre no es `lens_*`, o si la descripción no dice «no ejecuta» o
no declara su costo.

## 3. Registro (una línea)

En `src/analyzers/<nombre>/index.ts`:

```ts
import type { AnyTool } from "../../core/tool.js";
import { inspect } from "./inspect.js";
export const tools: readonly AnyTool[] = [inspect];
```

En `src/analyzers/registry.ts`, el ÚNICO archivo compartido: un import y una entrada en `ALL`.

```ts
import { tools as android } from "./android/index.js";
const ALL = [...lab, ...android];
```

Con eso el tool aparece en el MCP (`tools/list`) y en la CLI (`lens android_inspect …`), por el
mismo camino (`runTool`).

## 4. Forma de la respuesta (SPEC §3)

`ctx.result(target)` devuelve un builder; `r.done(summary, data)` arma exactamente lo de abajo y,
**además, sanea y redacta todo string** (summary, title, evidence, location, label, data, artifacts):
si interpolás un nombre del objetivo por descuido, no llega crudo al bloque confiable. Igual seguí las
reglas: es la segunda línea de defensa, no la primera.

| Campo | Quién lo escribe | Regla |
|---|---|---|
| `summary` | nosotros | 2-4 líneas, sin texto crudo del objetivo |
| `findings[]` | nosotros | `id` estable (`android.debuggable`), `severity` info/low/medium/high, `evidence` con valores pasados por `clean()` |
| `data` | nosotros | estructurado; valores cortos del objetivo SIEMPRE con `clean()` |
| `untrusted[]` | objetivo | texto libre del objetivo SIEMPRE con `untrusted(label, texto)` |
| `artifacts[]` | nosotros | rutas que devuelve `writeRunFile` (dentro de `runs/<run-id>/`) |
| `limits_hit[]` | nosotros | `r.limitHit("archive.maxEntries=50000")` cada vez que un tope corta el análisis |

## 5. Lo que nunca va en un analizador

- `child_process`, `eval`, `new Function`, `vm`, `worker_threads`, `import()`/`require()` dinámico,
  navegadores headless (§2.1). El lint y `tests/invariants.test.ts` lo bloquean.
- `fs` directo sobre rutas del usuario: usá `readLabFile`, `walkLab`, `ctx.runDir()` + `writeRunFile`.
- `fetch`/`http` directo: usá `safeFetch` de `core/net.ts` (anti-SSRF en cada redirección).
- Descomprimir con otra cosa que `core/archive.ts` (`listZip`, `readZipEntry`, `extractZip`, `listAsar`).
- Números mágicos de seguridad: los topes van en `core/limits.ts`.
- Dependencias nuevas: solo las de §2.9. Los parsers de formato se escriben acá en TypeScript.
- Imports: solo los de la allowlist de `tests/helpers/ast.ts` (el test de invariantes revisa el AST de
  `dist/`). Si necesitás otro módulo `node:*`, sumalo ahí y justificalo en el PR.
- Rutas para releer archivos: usá `LabFile.abs` / `LabEntry.abs` (internas). `rel`/`path` vienen
  saneadas para mostrar y pueden no existir si el nombre real tenía invisibles. Nunca devuelvas `abs`.
- Red: solo puertos 80/443/8080/8443; las IP propias de la máquina están bloqueadas.
- Fixtures binarios en el repo (§2.10): armalos en el test (ver `tests/helpers/fixtures.ts`).

## 6. Tests

- Funciones puras del parser con entradas sintéticas (bytes armados en el test).
- El tool por `runTool(tool, input)` sobre un lab temporal (`freshLab()` de `tests/helpers/lab.ts`).
- Al menos un caso hostil: nombres con `../`, tamaños que mienten, offsets fuera de rango,
  texto con bidi/zero-width y un secreto sintético (armado por partes) que no debe aparecer entero.
- `npm run check` verde (typecheck + lint + build + tests + invariantes).
- En el PR, una corrida real documentada (ej. `lens website_inspect https://metabuild.city`).
