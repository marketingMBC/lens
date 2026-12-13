/**
 * Entorno limpio (SPEC §2.2).
 *
 * MBC Lens suele correr en la máquina de un desarrollador cuyo shell exporta tokens y API keys.
 * Ninguno de ellos puede llegar a este proceso. Por eso:
 *   1. Se registra en `.mcp.json` con `env -i` (ver examples/mcp.json).
 *   2. Y además, al arrancar, borramos de `process.env` todo lo que no esté en la allowlist.
 *
 * Este módulo NO tiene efectos al importarse; el efecto vive en `env-init.ts`, que `server.ts` y
 * `cli.ts` importan antes que cualquier otro módulo (ESM evalúa los imports en orden, así que corre antes
 * que el SDK, zod o cualquier analizador).
 */

/** Únicas variables que sobreviven. Cambiar esta lista requiere tocar SPEC §2.2. */
export const ENV_ALLOWLIST: readonly string[] = Object.freeze([
  "LENS_LAB",
  "LENS_MAX_BYTES",
  "NODE_ENV",
  "HOME",
  "TMPDIR",
  // Escape explícito del chequeo de permisos (§2.11, core/sandbox.ts). Solo vale "1"; no es secreto.
  "LENS_ALLOW_NO_PERMISSION",
]);

/**
 * Borra de `env` toda clave fuera de la allowlist. Devuelve los NOMBRES borrados (nunca valores),
 * útil para tests; no se loguea.
 */
export function cleanEnvironment(env: NodeJS.ProcessEnv = process.env): string[] {
  const removed: string[] = [];
  for (const key of Object.keys(env)) {
    if (!ENV_ALLOWLIST.includes(key)) {
      removed.push(key);
      delete env[key];
    }
  }
  return removed;
}

/** true si `env` solo contiene claves permitidas. */
export function isEnvironmentClean(env: NodeJS.ProcessEnv = process.env): boolean {
  return Object.keys(env).every((k) => ENV_ALLOWLIST.includes(k));
}
