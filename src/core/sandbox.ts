/**
 * Chequeo del modelo de permisos de Node (SPEC §2.11).
 *
 * Las capas «Node permission model» y `--disallow-code-generation-from-strings` solo existen si el
 * proceso se lanzó con esos flags. Antes dependían de que quien lo usa copiara la config de
 * `examples/`; ahora el proceso lo verifica al arrancar:
 *
 *   - Servidor MCP: si `process.permission` no está activo, se niega a arrancar.
 *   - CLI: avisa por stderr y sigue (es una herramienta interactiva).
 *
 * Escape explícito y documentado: `LENS_ALLOW_NO_PERMISSION=1` (debe valer exactamente "1").
 * Está en la allowlist de entorno (§2.2) para que sobreviva a la limpieza.
 */

/** Nombre de la variable de escape. */
export const ALLOW_NO_PERMISSION_ENV = "LENS_ALLOW_NO_PERMISSION";

/** Forma mínima de `process` que necesitamos (inyectable en tests). */
export interface ProcessLike {
  readonly permission?: { has: (scope: string, reference?: string) => boolean } | undefined;
  readonly env: NodeJS.ProcessEnv;
}

/** El proceso actual, sin pasar `process` como valor (tests/invariants lo prohíbe: §2.1). */
function current(): ProcessLike {
  return { permission: process.permission, env: process.env };
}

/** true si el proceso corre bajo `--permission` (o `--experimental-permission` en Node 22). */
export function permissionModelActive(proc: ProcessLike = current()): boolean {
  return typeof proc.permission?.has === "function";
}

/** true si el usuario pidió explícitamente correr sin el modelo de permisos. */
export function unsandboxedAllowed(proc: ProcessLike = current()): boolean {
  return proc.env[ALLOW_NO_PERMISSION_ENV] === "1";
}

export type SandboxVerdict =
  | { readonly status: "sandboxed" }
  | { readonly status: "unsandboxed-allowed"; readonly message: string }
  | { readonly status: "unsandboxed-refused"; readonly message: string };

const HOW_TO =
  "Start it with `node --permission --allow-fs-read=<install dir> --allow-fs-read=<lab> --allow-fs-write=<lab>` " +
  "(plus `--allow-net` on Node 25+); see examples/ and README «Configure as an MCP server».";

/**
 * Decide qué hacer según el modo. `server` se niega sin permisos (salvo escape); `cli` solo avisa.
 * Los mensajes no llevan datos del entorno ni rutas.
 */
export function sandboxVerdict(mode: "server" | "cli", proc: ProcessLike = current()): SandboxVerdict {
  if (permissionModelActive(proc)) return { status: "sandboxed" };
  if (unsandboxedAllowed(proc)) {
    return {
      status: "unsandboxed-allowed",
      message: `mbc-lens: warning: running WITHOUT the Node permission model because ${ALLOW_NO_PERMISSION_ENV}=1.`,
    };
  }
  if (mode === "server") {
    return {
      status: "unsandboxed-refused",
      message:
        "mbc-lens: refusing to start: the Node permission model is not active (process.permission is undefined). " +
        `${HOW_TO} To run without it anyway (not recommended), set ${ALLOW_NO_PERMISSION_ENV}=1.`,
    };
  }
  return {
    status: "unsandboxed-allowed",
    message:
      "lens: warning: the Node permission model is not active, so file and process sandboxing is off. " +
      `${HOW_TO} Set ${ALLOW_NO_PERMISSION_ENV}=1 to silence this warning.`,
  };
}
