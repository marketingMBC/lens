import { describe, expect, it } from "vitest";

import { cleanEnvironment, ENV_ALLOWLIST, isEnvironmentClean } from "../../src/core/env.js";

describe("core/env (§2.2)", () => {
  it("borra todo lo que no está en la allowlist y conserva lo permitido", () => {
    const env: NodeJS.ProcessEnv = {
      LENS_LAB: "/tmp/lab",
      LENS_MAX_BYTES: "1000",
      NODE_ENV: "test",
      HOME: "/Users/x",
      TMPDIR: "/tmp",
      LENS_ALLOW_NO_PERMISSION: "1",
      GITHUB_TOKEN: "ghp_falso",
      NOTION_MBC_TOKEN: "falso",
      PATH: "/usr/bin",
      NODE_OPTIONS: "--require /tmp/evil.js",
      AWS_SECRET_ACCESS_KEY: "falso",
    };
    const removed = cleanEnvironment(env);
    expect(Object.keys(env).sort()).toEqual([...ENV_ALLOWLIST].sort());
    expect(removed.sort()).toEqual(["AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "NODE_OPTIONS", "NOTION_MBC_TOKEN", "PATH"]);
    expect(isEnvironmentClean(env)).toBe(true);
  });

  it("la allowlist es exactamente la de SPEC §2.2", () => {
    expect([...ENV_ALLOWLIST].sort()).toEqual(["HOME", "LENS_ALLOW_NO_PERMISSION", "LENS_LAB", "LENS_MAX_BYTES", "NODE_ENV", "TMPDIR"]);
  });

  it("detecta un entorno sucio", () => {
    expect(isEnvironmentClean({ HOME: "/x", SLACK_TOKEN: "x" })).toBe(false);
  });
});
