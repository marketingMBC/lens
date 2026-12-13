/**
 * Dedupe pendiente (review WALLS del PR #6, Media de proceso): `src/analyzers/shared/plist.ts` y
 * `shared/der.ts` son COPIAS de `ios/plist.ts` y `android/der.ts` del PR #3 (feat/analyzer-mobile).
 * Mientras convivan, este test impide que diverjan:
 *   1. el cuerpo de cada copia compartida (sin la cabecera «COMPARTIDO…») tiene el sha256 fijado
 *      del archivo del PR #3: si alguien edita la copia compartida, falla;
 *   2. si el archivo original existe en el árbol (PR #3 ya mergeado), debe ser idéntico al cuerpo
 *      compartido: si el PR #3 cambió su copia, falla al mergear.
 * Cierre del pendiente: `ios`/`android` importan de `../shared/`, se borran sus copias y este test
 * se reduce a verificar que no existan.
 */
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const SRC = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "src", "analyzers");

/**
 * sha256 del cuerpo acordado: idéntico a ios/plist.ts y android/der.ts de feat/analyzer-mobile
 * @ 5c2224d (PR #3, con el fix de WALLS de enteros de 8/16 bytes y sin reflexión prohibida).
 */
const PINNED: Array<{ shared: string; original: string; sha256: string }> = [
  { shared: "shared/plist.ts", original: "ios/plist.ts", sha256: "79b9ec4d0fafe4747529574b0ff4d316f7425cbe5448bed7bda252ead9313fbd" },
  { shared: "shared/der.ts", original: "android/der.ts", sha256: "a5e55d748ad3d0584ecbce8448168e6dd19a51f23246a1719c4e6234b5757f33" },
];

/** Quita la cabecera «COMPARTIDO …» que se agregó al mover el archivo. */
export function sharedBody(code: string): string {
  return code.replace(/^\/\*\*\n \* COMPARTIDO[\s\S]*?\n \*\n/, "/**\n");
}

const sha = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");

describe("dedupe pendiente shared/ ↔ PR #3", () => {
  for (const p of PINNED) {
    it(`${p.shared} no diverge de ${p.original}`, () => {
      const body = sharedBody(readFileSync(path.join(SRC, p.shared), "utf8"));
      expect(body.startsWith("/**\n")).toBe(true);
      expect(sha(body), `${p.shared} cambió: sincronizá ${p.original} del PR #3 (o terminá el dedupe) y actualizá el hash`).toBe(p.sha256);
      const orig = path.join(SRC, p.original);
      if (existsSync(orig)) {
        expect(readFileSync(orig, "utf8"), `${p.original} divergió de ${p.shared}: unificá y pasá a importar de ../shared/`).toBe(body);
      }
    });
  }
});
