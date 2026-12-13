/**
 * Extrae la configuración de un build Unity WebGL desde el HTML que lo carga, SIN ejecutar JS.
 *
 * Unity (2020.1+) arma `createUnityInstance(canvas, { dataUrl, frameworkUrl, codeUrl, … })`; las
 * plantillas suelen construir las rutas con concatenaciones (`buildUrl + "/x.data"`). El loader
 * legado (2019 y antes) llama `UnityLoader.instantiate(contenedor, "Build/x.json")` y la ruta de cada
 * archivo vive en ese JSON.
 *
 * Método: parseo con acorn (solo el árbol, nunca se evalúa) + plegado de constantes de strings
 * (literales, templates sin expresiones libres, `+` y variables asignadas una vez a un string).
 * Si el script no parsea, caemos a expresiones regulares acotadas. Puro, sin E/S.
 */
import { parse, type Node } from "acorn";
import { simple } from "acorn-walk";

import { UNITY_LIMITS } from "./limits.js";

export interface HtmlScan {
  inlineScripts: string[];
  scriptSrcs: string[];
  iframeSrcs: string[];
  baseHref?: string;
  truncated: boolean;
}

const CONFIG_KEYS = [
  "dataUrl",
  "frameworkUrl",
  "codeUrl",
  "symbolsUrl",
  "streamingAssetsUrl",
  "companyName",
  "productName",
  "productVersion",
  "memoryUrl",
  "workerUrl",
] as const;
export type ConfigKey = (typeof CONFIG_KEYS)[number];

export interface UnityConfig {
  flavor: "createUnityInstance" | "UnityLoader" | "desconocido";
  /** Cómo se obtuvo: árbol sintáctico (acorn) o regex de respaldo. */
  via: "ast" | "regex" | "ninguno";
  values: Partial<Record<ConfigKey, string>>;
  loaderUrl?: string;
  legacyJsonUrl?: string;
  /** Otras propiedades del objeto de config que no reconocemos (solo nombres). */
  extraKeys: string[];
  /** Avisos nuestros (texto confiable). */
  notes: string[];
}

function attr(attrs: string, name: string): string | undefined {
  const re = new RegExp(`(?:^|\\s)${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, "i");
  const m = re.exec(attrs);
  if (!m) return undefined;
  return decodeEntities((m[1] ?? m[2] ?? m[3] ?? "").trim());
}

function decodeEntities(s: string): string {
  return s.replace(/&amp;/g, "&").replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">");
}

/** Etiquetas `<tag …>` del HTML con búsqueda lineal (sin regex con retroceso sobre todo el documento). */
function* openTags(text: string, lower: string, tag: string): Generator<{ attrs: string; end: number }> {
  let i = 0;
  const needle = `<${tag}`;
  while (i < lower.length) {
    const at = lower.indexOf(needle, i);
    if (at < 0) return;
    const after = lower.charCodeAt(at + needle.length);
    // `<script` seguido de espacio, `>` o `/` (no `<scripts`).
    if (!(after === 0x20 || after === 0x3e || after === 0x2f || after === 0x09 || after === 0x0a || after === 0x0d)) {
      i = at + needle.length;
      continue;
    }
    const gt = lower.indexOf(">", at);
    if (gt < 0) return;
    yield { attrs: text.slice(at + needle.length, Math.min(gt, at + needle.length + 8192)), end: gt + 1 };
    i = gt + 1;
  }
}

/** Recorre el HTML (texto) y separa scripts inline, `<script src>`, `<iframe src>` y `<base href>`. */
export function scanHtml(html: string): HtmlScan {
  const out: HtmlScan = { inlineScripts: [], scriptSrcs: [], iframeSrcs: [], truncated: false };
  const text = html.length > UNITY_LIMITS.maxHtmlBytes ? html.slice(0, UNITY_LIMITS.maxHtmlBytes) : html;
  if (text.length < html.length) out.truncated = true;
  const lower = text.toLowerCase();
  let inlineChars = 0;

  for (const t of openTags(text, lower, "base")) {
    const href = attr(t.attrs, "href");
    if (href) out.baseHref = href;
    break;
  }
  for (const t of openTags(text, lower, "script")) {
    const close = lower.indexOf("</script", t.end);
    const body = close < 0 ? "" : text.slice(t.end, close);
    const src = attr(t.attrs, "src");
    if (src !== undefined && src !== "") {
      if (out.scriptSrcs.length < 500) out.scriptSrcs.push(src);
    } else if (body.trim() !== "") {
      if (out.inlineScripts.length >= UNITY_LIMITS.maxInlineScripts) {
        out.truncated = true;
        break;
      }
      const type = (attr(t.attrs, "type") ?? "").toLowerCase();
      if (type === "" || /javascript|module|ecmascript/.test(type)) {
        const room = UNITY_LIMITS.maxInlineScriptsTotalChars - inlineChars;
        if (room <= 0) {
          out.truncated = true;
          break;
        }
        const piece = body.slice(0, Math.min(UNITY_LIMITS.maxScriptChars, room));
        inlineChars += piece.length;
        out.inlineScripts.push(piece);
      }
    }
    if (close < 0) break;
  }
  for (const t of openTags(text, lower, "iframe")) {
    const src = attr(t.attrs, "src");
    if (src && out.iframeSrcs.length < 50) out.iframeSrcs.push(src);
    if (out.iframeSrcs.length >= 50) break;
  }
  return out;
}

// ---------------------------------------------------------------------------------------------
// Plegado de constantes sobre el AST (acorn). Nunca se evalúa nada: solo se leen literales.
// ---------------------------------------------------------------------------------------------

type AnyNode = Node & Record<string, unknown>;

function fold(n: AnyNode | null | undefined, consts: ReadonlyMap<string, string>, depth = 0): string | undefined {
  if (!n || depth > 50) return undefined;
  switch (n.type) {
    case "Literal":
      return typeof n.value === "string" ? n.value : typeof n.value === "number" ? String(n.value) : undefined;
    case "TemplateLiteral": {
      const quasis = n.quasis as Array<{ value: { cooked?: string | null; raw: string } }>;
      const exprs = n.expressions as AnyNode[];
      let s = "";
      for (let i = 0; i < quasis.length; i++) {
        s += quasis[i]!.value.cooked ?? quasis[i]!.value.raw;
        if (i < exprs.length) {
          const v = fold(exprs[i], consts, depth + 1);
          if (v === undefined) return undefined;
          s += v;
        }
      }
      return s;
    }
    case "BinaryExpression": {
      if (n.operator !== "+") return undefined;
      const l = fold(n.left as AnyNode, consts, depth + 1);
      const r = fold(n.right as AnyNode, consts, depth + 1);
      return l !== undefined && r !== undefined ? l + r : undefined;
    }
    case "Identifier":
      return consts.get(n.name as string);
    default:
      return undefined;
  }
}

function propKey(p: AnyNode): string | undefined {
  if (p.type !== "Property" || p.computed) return undefined;
  const k = p.key as AnyNode;
  if (k.type === "Identifier") return k.name as string;
  if (k.type === "Literal" && typeof k.value === "string") return k.value;
  return undefined;
}

function calleeName(c: AnyNode): string | undefined {
  if (c.type === "Identifier") return c.name as string;
  if (c.type === "MemberExpression" && !c.computed) {
    const obj = c.object as AnyNode;
    const prop = c.property as AnyNode;
    const o = obj.type === "Identifier" ? (obj.name as string) : obj.type === "MemberExpression" ? calleeName(obj) : undefined;
    if (o !== undefined && prop.type === "Identifier") return `${o}.${prop.name as string}`;
  }
  return undefined;
}

/**
 * Solo modo script: las plantillas de Unity no usan módulos ES y el chequeo de AST del repo
 * (tests/helpers/ast.ts) prohíbe el literal del otro modo. Si no parsea, cae a regex.
 */
function parseScript(code: string): Node | undefined {
  try {
    return parse(code, { ecmaVersion: "latest", sourceType: "script", allowHashBang: true, allowReturnOutsideFunction: true });
  } catch {
    return undefined;
  }
}

interface AstFacts {
  consts: Map<string, string>;
  objects: Map<string, AnyNode>;
  configObjects: AnyNode[];
  createCalls: AnyNode[];
  legacyCalls: AnyNode[];
}

function collect(ast: Node): AstFacts {
  const f: AstFacts = { consts: new Map(), objects: new Map(), configObjects: [], createCalls: [], legacyCalls: [] };
  const pendingVars: Array<[string, AnyNode]> = [];
  simple(ast, {
    VariableDeclarator(node) {
      const n = node as unknown as AnyNode;
      const id = n.id as AnyNode;
      const init = n.init as AnyNode | null;
      if (id.type !== "Identifier" || !init) return;
      if (init.type === "ObjectExpression") f.objects.set(id.name as string, init);
      else pendingVars.push([id.name as string, init]);
    },
    AssignmentExpression(node) {
      const n = node as unknown as AnyNode;
      const left = n.left as AnyNode;
      if (n.operator === "=" && left.type === "Identifier") {
        const right = n.right as AnyNode;
        if (right.type === "ObjectExpression") f.objects.set(left.name as string, right);
        else pendingVars.push([left.name as string, right]);
      }
    },
    ObjectExpression(node) {
      const n = node as unknown as AnyNode;
      const keys = (n.properties as AnyNode[]).map(propKey);
      if (keys.some((k) => k === "dataUrl" || k === "codeUrl" || k === "frameworkUrl")) f.configObjects.push(n);
    },
    CallExpression(node) {
      const n = node as unknown as AnyNode;
      const name = calleeName(n.callee as AnyNode);
      if (name === "createUnityInstance") f.createCalls.push(n);
      else if (name === "UnityLoader.instantiate") f.legacyCalls.push(n);
    },
  });
  // Resolver constantes en varias pasadas (buildUrl → loaderUrl → config).
  for (let pass = 0; pass < 4; pass++) {
    let changed = false;
    for (const [name, init] of pendingVars) {
      if (f.consts.has(name)) continue;
      const v = fold(init, f.consts);
      if (v !== undefined && v.length <= 4096) {
        f.consts.set(name, v);
        changed = true;
      }
    }
    if (!changed) break;
  }
  return f;
}

function readConfigObject(obj: AnyNode, consts: ReadonlyMap<string, string>, cfg: UnityConfig): number {
  let hits = 0;
  for (const p of obj.properties as AnyNode[]) {
    const k = propKey(p);
    if (k === undefined) continue;
    if ((CONFIG_KEYS as readonly string[]).includes(k)) {
      const v = fold(p.value as AnyNode, consts);
      if (v !== undefined) {
        cfg.values[k as ConfigKey] = v;
        hits++;
      }
    } else if (cfg.extraKeys.length < 50 && !cfg.extraKeys.includes(k)) {
      cfg.extraKeys.push(k);
    }
  }
  return hits;
}

const LOADER_RE = /\.loader\.js(?:$|[?#])|(?:^|\/)UnityLoader\.js(?:$|[?#])/i;

export function isLoaderPath(s: string): boolean {
  return LOADER_RE.test(s);
}

/** Extrae la config de Unity de los scripts de una página. */
export function extractUnityConfig(scan: HtmlScan): UnityConfig {
  const cfg: UnityConfig = { flavor: "desconocido", via: "ninguno", values: {}, extraKeys: [], notes: [] };
  const loaderSrc = scan.scriptSrcs.find(isLoaderPath);
  if (loaderSrc) cfg.loaderUrl = loaderSrc;

  let astUsed = false;
  for (const code of scan.inlineScripts) {
    const ast = parseScript(code);
    if (!ast) {
      cfg.notes.push("un script inline no parsea como JS: se usó regex de respaldo");
      continue;
    }
    let facts: AstFacts;
    try {
      facts = collect(ast);
    } catch {
      cfg.notes.push("un script inline es demasiado anidado para recorrerlo: se usó regex de respaldo");
      continue;
    }
    // createUnityInstance(canvas, config) con config literal o variable.
    for (const call of facts.createCalls) {
      cfg.flavor = "createUnityInstance";
      const arg = (call.arguments as AnyNode[])[1];
      if (!arg) continue;
      const obj = arg.type === "ObjectExpression" ? arg : arg.type === "Identifier" ? facts.objects.get(arg.name as string) : undefined;
      if (obj && readConfigObject(obj, facts.consts, cfg) > 0) astUsed = true;
    }
    // Cualquier objeto con dataUrl/codeUrl/frameworkUrl (plantillas que pasan la config por otro camino).
    if (Object.keys(cfg.values).length === 0) {
      for (const obj of facts.configObjects) if (readConfigObject(obj, facts.consts, cfg) > 0) astUsed = true;
    }
    for (const call of facts.legacyCalls) {
      cfg.flavor = "UnityLoader";
      const v = fold((call.arguments as AnyNode[])[1], facts.consts);
      if (v !== undefined) {
        cfg.legacyJsonUrl = v;
        astUsed = true;
      }
    }
    if (cfg.loaderUrl === undefined) {
      for (const v of facts.consts.values()) {
        if (isLoaderPath(v)) {
          cfg.loaderUrl = v;
          break;
        }
      }
    }
  }
  if (astUsed) cfg.via = "ast";

  // Respaldo por regex (también completa lo que el AST no pudo plegar).
  // Sin join: cada script se recorre por separado (no duplicamos en memoria lo ya acotado).
  const scripts = scan.inlineScripts;
  const firstMatch = (re: RegExp) => {
    for (const code of scripts) {
      const m = re.exec(code);
      if (m) return m;
    }
    return null;
  };
  const needRegex = Object.keys(cfg.values).length === 0 && cfg.legacyJsonUrl === undefined;
  if (needRegex) {
    for (const k of CONFIG_KEYS) {
      const m = firstMatch(new RegExp(`["']?\\b${k}["']?\\s*:\\s*(["'\`])([^"'\`\\n]{1,2048})\\1`));
      if (m) cfg.values[k] = m[2]!;
    }
    const legacy = firstMatch(/UnityLoader\.instantiate\s*\(\s*[^,]{1,200},\s*(["'`])([^"'`\n]{1,2048})\1/);
    if (legacy) cfg.legacyJsonUrl = legacy[2]!;
    if (Object.keys(cfg.values).length > 0 || cfg.legacyJsonUrl) cfg.via = "regex";
  }
  if (cfg.flavor === "desconocido") {
    if (scripts.some((c) => /\bcreateUnityInstance\s*\(/.test(c))) cfg.flavor = "createUnityInstance";
    else if (scripts.some((c) => /UnityLoader\.instantiate\s*\(/.test(c)) || scan.scriptSrcs.some((s) => /UnityLoader\.js/i.test(s))) cfg.flavor = "UnityLoader";
  }
  if (cfg.loaderUrl === undefined) {
    let found: string | undefined;
    for (const code of scripts) if ((found = quotedPathEndingWith(code, [".loader.js", "UnityLoader.js"])) !== undefined) break;
    if (found !== undefined) cfg.loaderUrl = found;
  }
  return cfg;
}

/**
 * Busca un string entre comillas que termine en alguno de los sufijos, expandiendo hacia atrás hasta
 * la comilla (máx. 1024 caracteres). Lineal: usa indexOf en vez de una regex con retroceso.
 */
export function quotedPathEndingWith(text: string, suffixes: readonly string[]): string | undefined {
  for (const suf of suffixes) {
    let from = 0;
    for (let guard = 0; guard < 10_000; guard++) {
      const at = text.indexOf(suf, from);
      if (at < 0) break;
      from = at + suf.length;
      const q = text[at + suf.length];
      if (q !== '"' && q !== "'" && q !== "`") continue;
      let i = at - 1;
      while (i >= 0 && at - i <= 1024 && text[i] !== q && !/\s/.test(text[i]!)) i--;
      if (i >= 0 && text[i] === q) return text.slice(i + 1, at + suf.length);
    }
  }
  return undefined;
}

/** JSON del loader legado (UnityLoader): rutas relativas al JSON + metadatos útiles. */
export interface LegacyJson {
  dataUrl?: string;
  wasmCodeUrl?: string;
  wasmFrameworkUrl?: string;
  asmCodeUrl?: string;
  asmFrameworkUrl?: string;
  asmMemoryUrl?: string;
  unityVersion?: string;
  developmentBuild?: boolean;
  totalMemory?: number;
  companyName?: string;
  productName?: string;
  productVersion?: string;
}

export function parseLegacyJson(text: string): LegacyJson | undefined {
  let raw: unknown;
  try {
    raw = JSON.parse(text.slice(0, UNITY_LIMITS.maxLegacyJsonBytes));
  } catch {
    return undefined;
  }
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) return undefined;
  const o = raw as Record<string, unknown>;
  const str = (k: string) => (typeof o[k] === "string" ? (o[k] as string).slice(0, 2048) : undefined);
  const out: LegacyJson = {};
  for (const k of ["dataUrl", "wasmCodeUrl", "wasmFrameworkUrl", "asmCodeUrl", "asmFrameworkUrl", "asmMemoryUrl", "unityVersion", "companyName", "productName", "productVersion"] as const) {
    const v = str(k);
    if (v !== undefined) out[k] = v;
  }
  if (typeof o.developmentBuild === "boolean") out.developmentBuild = o.developmentBuild;
  if (typeof o.TOTAL_MEMORY === "number" && Number.isFinite(o.TOTAL_MEMORY)) out.totalMemory = o.TOTAL_MEMORY;
  return out;
}
