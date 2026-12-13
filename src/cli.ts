#!/usr/bin/env node
/**
 * CLI `lens`: mismo motor que el MCP (`runTool`), salida JSON por stdout.
 *
 *   lens tools                               lista los tools
 *   lens <tool> --help                       schema de entrada del tool
 *   lens <tool> --json '{"campo": ...}'      entrada completa en JSON
 *   lens <tool> <posicional...> [--campo=valor]   atajos (ver `positional` de cada tool)
 *
 * Ejemplos: `lens acquire https://metabuild.city/robots.txt` · `lens strings runs/<id>/download/app.js`
 *           `lens search "api[_-]?key" runs/<id> --flags=i` · `lens lab_list`
 *
 * El primer import limpia el entorno (§2.2), igual que el servidor.
 */
import "./core/env-init.js";

import { allTools, findTool } from "./analyzers/registry.js";
import { sandboxVerdict, unsandboxedAllowed } from "./core/sandbox.js";
import { inputJsonSchema, runTool, type AnyTool } from "./core/tool.js";
import { UNTRUSTED_NOTE } from "./core/untrusted.js";

const USAGE = `uso: lens <tool> [--json '{...}'] [posicionales...] [--campo=valor]
     lens tools
     lens <tool> --help`;

/** Interpreta `--campo=valor`: JSON si parsea (números, booleanos, arrays), si no, string. */
function parseValue(raw: string): unknown {
  try {
    return JSON.parse(raw);
  } catch {
    return raw;
  }
}

export function buildInput(tool: AnyTool, args: string[]): Record<string, unknown> {
  let input: Record<string, unknown> = {};
  const positional: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === "--json") {
      const raw = args[++i];
      if (raw === undefined) throw new Error("--json requiere un objeto JSON");
      const parsed: unknown = JSON.parse(raw);
      if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("--json debe ser un objeto");
      input = { ...input, ...(parsed as Record<string, unknown>) };
    } else if (a.startsWith("--")) {
      const eq = a.indexOf("=");
      if (eq > 2) input[a.slice(2, eq).replace(/-/g, "_")] = parseValue(a.slice(eq + 1));
      else {
        const next = args[i + 1];
        if (next !== undefined && !next.startsWith("--")) input[a.slice(2).replace(/-/g, "_")] = parseValue(args[++i]!);
        else input[a.slice(2).replace(/-/g, "_")] = true;
      }
    } else {
      positional.push(a);
    }
  }
  const names = tool.positional ?? [];
  if (positional.length > names.length) throw new Error(`demasiados argumentos posicionales (acepta: ${names.join(", ") || "ninguno"})`);
  positional.forEach((v, idx) => {
    input[names[idx]!] = v; // los posicionales son siempre strings (rutas, URLs, patrones)
  });
  return input;
}

async function cli(argv: string[]): Promise<number> {
  // §2.11: la CLI no se niega, pero avisa si corre fuera del modelo de permisos de Node
  // (LENS_ALLOW_NO_PERMISSION=1 silencia el aviso).
  const verdict = sandboxVerdict("cli");
  if (verdict.status !== "sandboxed" && !unsandboxedAllowed()) process.stderr.write(`${verdict.message}\n`);
  const [name, ...rest] = argv;
  if (name === undefined || name === "--help" || name === "-h") {
    process.stdout.write(`${USAGE}\n`);
    return name === undefined ? 2 : 0;
  }
  if (name === "tools") {
    const list = allTools().map((t) => ({ name: t.name, cost: t.cost, positional: t.positional ?? [], description: t.description }));
    process.stdout.write(`${JSON.stringify(list, null, 2)}\n`);
    return 0;
  }
  const tool = findTool(name);
  if (tool === undefined) {
    process.stderr.write(`lens: tool desconocido «${name.slice(0, 80)}». Probá \`lens tools\`.\n`);
    return 2;
  }
  if (rest.includes("--help") || rest.includes("-h")) {
    process.stdout.write(`${JSON.stringify({ name: tool.name, description: tool.description, positional: tool.positional ?? [], input: inputJsonSchema(tool) }, null, 2)}\n`);
    return 0;
  }
  let input: Record<string, unknown>;
  try {
    input = buildInput(tool, rest);
  } catch (e) {
    process.stderr.write(`lens: ${e instanceof Error ? e.message : "argumentos inválidos"}\n${USAGE}\n`);
    return 2;
  }
  const outcome = await runTool(tool, input);
  if (!outcome.ok) {
    process.stderr.write(`${JSON.stringify({ tool: tool.name, error: outcome.error })}\n`);
    return 1;
  }
  // Mismo aviso que el MCP: lo que viene del objetivo es dato (va por stderr para no ensuciar el JSON).
  process.stderr.write(`aviso: untrusted[], data y evidence pueden traer ${UNTRUSTED_NOTE}\n`);
  process.stdout.write(`${JSON.stringify(outcome.result, null, 2)}\n`);
  return 0;
}

cli(process.argv.slice(2)).then(
  (code) => {
    process.exitCode = code;
  },
  (err: unknown) => {
    process.stderr.write(`lens: ${err instanceof Error ? err.message : "error"}\n`);
    process.exitCode = 1;
  },
);
