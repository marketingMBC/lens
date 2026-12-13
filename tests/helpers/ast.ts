/**
 * Chequeo de §2.1 sobre el AST (acorn) del JavaScript que de verdad corre (`dist/`).
 * Reemplaza al grep como defensa principal: no se engaña con comentarios ni con
 * `globalThis["ev"+"al"]`, `(async()=>{}).constructor(…)`, `Reflect.get(globalThis,"Function")`
 * o `process["bind"+"ing"]` (review WALLS #1, Baja 5).
 */
import { parse } from "acorn";
import { fullAncestor } from "acorn-walk";

/** Módulos que `src/` puede importar. Sumar uno requiere justificar en el PR. */
export const ALLOWED_IMPORTS: ReadonlySet<string> = new Set([
  "node:crypto",
  "node:dns/promises",
  "node:fs",
  "node:fs/promises",
  "node:http",
  "node:https",
  "node:net",
  "node:os",
  "node:path",
  "node:stream",
  "node:url",
  "node:v8",
  "node:zlib",
  "@modelcontextprotocol/sdk/server/index.js",
  "@modelcontextprotocol/sdk/server/stdio.js",
  "@modelcontextprotocol/sdk/types.js",
  "zod",
  "fflate",
  "acorn",
  "acorn-walk",
]);

/** Identificadores que no pueden aparecer como referencia. */
const FORBIDDEN_IDENTIFIERS = new Set(["eval", "Function", "globalThis", "global", "Reflect", "require", "WebAssembly", "Proxy"]);
/** Propiedades que no se pueden leer (ni con punto ni con corchete literal). */
const FORBIDDEN_PROPERTIES = new Set([
  "constructor",
  "binding",
  "_linkedBinding",
  "dlopen",
  "__proto__",
  "mainModule",
  "execArgv",
  // Reflexión que permite llegar a AsyncFunction/Function sin nombrarlos (review WALLS, 2a vuelta).
  "getOwnPropertyDescriptor",
  "getOwnPropertyDescriptors",
  "getPrototypeOf",
  "setPrototypeOf",
  "defineProperty",
  "__lookupGetter__",
]);
/**
 * `process` solo se puede usar como `process.<una de estas>` con punto. Cualquier otro uso
 * (alias `const p = process`, destructuring `{ binding } = process`, pasarlo como argumento,
 * acceso computado) se rechaza: cierra los atajos de alias que esquivaban el chequeo.
 */
const PROCESS_ALLOWED = new Set(["env", "argv", "stdin", "stdout", "stderr", "exit", "exitCode", "permission"]);
/** Strings literales que delatan un intento de cargar módulos prohibidos. */
const FORBIDDEN_STRINGS = /^(node:)?(child_process|vm|worker_threads|cluster|module|inspector|repl)$/;

export interface AstViolation {
  rule: string;
  at: number;
  snippet: string;
}

type AnyNode = { type: string; start: number; end: number; [k: string]: unknown };

export function checkSource(code: string): AstViolation[] {
  const ast = parse(code, { ecmaVersion: "latest", sourceType: "module" });
  const out: AstViolation[] = [];
  const add = (rule: string, n: AnyNode) => out.push({ rule, at: n.start, snippet: code.slice(n.start, Math.min(n.end, n.start + 80)) });

  fullAncestor(ast, (node, _state, ancestors) => {
    const n = node as unknown as AnyNode;
    const parent = ancestors[ancestors.length - 2] as unknown as AnyNode | undefined;
    switch (n.type) {
      case "ImportExpression":
        add("import() dinámico", n);
        break;
      case "ImportDeclaration":
      case "ExportNamedDeclaration":
      case "ExportAllDeclaration": {
        const src = (n.source as { value?: unknown } | null | undefined)?.value;
        if (typeof src === "string" && !src.startsWith("./") && !src.startsWith("../") && !ALLOWED_IMPORTS.has(src)) {
          add(`import no permitido: ${src}`, n);
        }
        break;
      }
      case "Identifier": {
        const name = n.name as string;
        if (name === "process") {
          const isKey =
            (parent?.type === "MemberExpression" && parent.property === node && !parent.computed) ||
            ((parent?.type === "Property" || parent?.type === "MethodDefinition" || parent?.type === "PropertyDefinition") &&
              parent.key === node &&
              !parent.computed);
          if (isKey) break;
          const prop = parent?.type === "MemberExpression" && parent.object === node && !parent.computed ? (parent.property as AnyNode) : undefined;
          if (prop?.type === "Identifier" && PROCESS_ALLOWED.has(prop.name as string)) break;
          add(`uso de process fuera de la lista (${[...PROCESS_ALLOWED].join(", ")})`, n);
          break;
        }
        if (!FORBIDDEN_IDENTIFIERS.has(name)) break;
        // Es nombre de propiedad o clave, no una referencia.
        if (parent?.type === "MemberExpression" && parent.property === node && !parent.computed) break;
        if ((parent?.type === "Property" || parent?.type === "MethodDefinition" || parent?.type === "PropertyDefinition") && parent.key === node && !parent.computed) break;
        add(`identificador prohibido: ${name}`, n);
        break;
      }
      case "MemberExpression": {
        const prop = n.property as AnyNode;
        const obj = n.object as AnyNode;
        if (!n.computed && prop.type === "Identifier" && FORBIDDEN_PROPERTIES.has(prop.name as string)) add(`propiedad prohibida: ${String(prop.name)}`, n);
        if (n.computed && prop.type === "Literal" && FORBIDDEN_PROPERTIES.has(String(prop.value))) add(`propiedad prohibida: ${String(prop.value)}`, n);
        if (n.computed && obj.type === "Identifier" && ["process", "globalThis", "global"].includes(obj.name as string) && prop.type !== "Literal") {
          add(`acceso computado sobre ${String(obj.name)}`, n);
        }
        break;
      }
      case "Literal":
        if (typeof n.value === "string" && FORBIDDEN_STRINGS.test(n.value)) add(`string prohibido: ${n.value}`, n);
        break;
      case "TemplateLiteral":
        for (const q of n.quasis as Array<{ value: { cooked: string } }>) {
          if (FORBIDDEN_STRINGS.test(q.value.cooked)) add(`string prohibido: ${q.value.cooked}`, n);
        }
        break;
    }
  });
  return out;
}
