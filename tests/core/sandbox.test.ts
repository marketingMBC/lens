import { describe, expect, it } from "vitest";

import { ENV_ALLOWLIST } from "../../src/core/env.js";
import {
  ALLOW_NO_PERMISSION_ENV,
  permissionModelActive,
  sandboxVerdict,
  unsandboxedAllowed,
  type ProcessLike,
} from "../../src/core/sandbox.js";

const withPermission: ProcessLike = { permission: { has: () => true }, env: {} };
const without = (env: NodeJS.ProcessEnv = {}): ProcessLike => ({ permission: undefined, env });

describe("core/sandbox (§2.11)", () => {
  it("detecta el modelo de permisos por process.permission", () => {
    expect(permissionModelActive(withPermission)).toBe(true);
    expect(permissionModelActive(without())).toBe(false);
  });

  it("el escape solo vale con el valor exacto \"1\"", () => {
    expect(unsandboxedAllowed(without({ [ALLOW_NO_PERMISSION_ENV]: "1" }))).toBe(true);
    for (const v of ["", "0", "true", "yes", " 1", "1 "]) {
      expect(unsandboxedAllowed(without({ [ALLOW_NO_PERMISSION_ENV]: v })), v).toBe(false);
    }
    expect(unsandboxedAllowed(without())).toBe(false);
  });

  it("el escape sobrevive a la limpieza de entorno (§2.2)", () => {
    expect(ENV_ALLOWLIST).toContain(ALLOW_NO_PERMISSION_ENV);
  });

  it("servidor: con permisos arranca, sin permisos se niega con mensaje claro", () => {
    expect(sandboxVerdict("server", withPermission)).toEqual({ status: "sandboxed" });
    const v = sandboxVerdict("server", without());
    expect(v.status).toBe("unsandboxed-refused");
    if (v.status === "sandboxed") throw new Error("inalcanzable");
    expect(v.message).toMatch(/refusing to start/);
    expect(v.message).toMatch(/--permission/);
    expect(v.message).toMatch(/LENS_ALLOW_NO_PERMISSION=1/);
  });

  it("servidor: con LENS_ALLOW_NO_PERMISSION=1 arranca, pero avisa", () => {
    const v = sandboxVerdict("server", without({ [ALLOW_NO_PERMISSION_ENV]: "1" }));
    expect(v.status).toBe("unsandboxed-allowed");
    if (v.status === "sandboxed") throw new Error("inalcanzable");
    expect(v.message).toMatch(/WITHOUT the Node permission model/);
  });

  it("CLI: sin permisos nunca se niega, solo avisa", () => {
    const v = sandboxVerdict("cli", without());
    expect(v.status).toBe("unsandboxed-allowed");
    if (v.status === "sandboxed") throw new Error("inalcanzable");
    expect(v.message).toMatch(/^lens: warning: the Node permission model is not active/);
    expect(sandboxVerdict("cli", withPermission)).toEqual({ status: "sandboxed" });
  });

  it("los mensajes no llevan valores del entorno", () => {
    const v = sandboxVerdict("server", without({ HOME: "/Users/secreto-de-test", LENS_LAB: "/tmp/lab-secreto" }));
    if (v.status === "sandboxed") throw new Error("inalcanzable");
    expect(v.message).not.toMatch(/secreto/);
  });
});
