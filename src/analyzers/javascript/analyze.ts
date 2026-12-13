/**
 * Análisis estático de JavaScript: acorn PARSEA el texto (nunca lo ejecuta) y recorremos el AST
 * buscando librerías, bundler, endpoints, dominios, feature flags y llamadas peligrosas. Si el
 * archivo es demasiado grande o no parsea, caemos a un escaneo de texto con regex lineales.
 *
 * Función pura: recibe texto, devuelve estructura. Los valores que salen del objetivo vienen
 * crudos acá; el tool los pasa por `clean()`/`untrusted()` antes de responder.
 */
import * as acorn from "acorn";
import * as walk from "acorn-walk";

import { type SecretFinding, scanSecrets } from "../../core/secrets.js";
import { JS_LIMITS } from "./limits.js";
import { findSourceMappingURL } from "./sourcemap.js";

export interface Endpoint {
  kind: "fetch" | "http-method" | "xhr" | "websocket" | "eventsource" | "beacon" | "url" | "api-path";
  method?: string;
  url: string;
  count: number;
}

export interface Library {
  name: string;
  version?: string;
  evidence: string;
}

export interface JsAnalysis {
  bytes: number;
  parsed: boolean;
  /** Usa sintaxis de módulo ES (import/export/import.meta). */
  esm: boolean;
  parseError?: string;
  astNodes: number;
  bundlers: string[];
  webpackChunkGlobal?: string;
  libraries: Library[];
  endpoints: Endpoint[];
  endpointsTotal: number;
  domains: string[];
  domainsTotal: number;
  graphqlOperations: string[];
  envVars: string[];
  featureFlags: string[];
  dangerous: Record<string, number>;
  licenseComments: string[];
  secrets: SecretFinding[];
  sourceMappingURL?: string;
  limitsHit: string[];
}

const HTTP_METHODS = new Set(["get", "post", "put", "patch", "delete", "head", "options"]);
const FLAG_CALLS = new Set([
  "useFeatureFlag",
  "useFeatureFlagEnabled",
  "isFeatureEnabled",
  "getFeatureFlag",
  "featureEnabled",
  "useFlag",
  "getFlag",
  "variation",
  "boolVariation",
  "isEnabled",
  "checkGate",
  "useGate",
  "getExperiment",
  "useExperiment",
  "isOn",
]);
// Sin `PUBLIC_` a secas: en literales sueltos da falsos positivos (códigos de error de Next).
const ENV_NAME = /^(?:NEXT_PUBLIC|VITE|REACT_APP|NUXT_PUBLIC|EXPO_PUBLIC|GATSBY|VUE_APP)_[A-Z0-9_]{1,80}$/;
const FLAG_LITERAL = /^(?:ff|feature|flag|exp|experiment)[_.:-][a-z0-9][a-z0-9_.:-]{1,60}$/i;
const API_PATH = /^\/(?:api|graphql|gql|v\d{1,2}|rest|rpc|trpc|auth|oauth|_next\/data|functions\/v1|storage\/v1|rest\/v1|realtime\/v1|wp-json|admin-ajax\.php)(?:[/?][^\s"'`<>]{0,300})?$/i;
// Acotada: host ≤ 253, puerto ≤ 5 dígitos, ruta ≤ 500. Lineal.
const URL_IN_TEXT = /\b(?:https?|wss?):\/\/[A-Za-z0-9.-]{1,253}(?::\d{1,5})?(?:\/[^\s"'`<>\\)]{0,500})?/g;
const GRAPHQL_OP = /^\s{0,40}(query|mutation|subscription)\s{1,10}([A-Za-z_][A-Za-z0-9_]{0,100})/;

interface CodeSignature {
  name: string;
  /** Presencia (sin versión). */
  presence?: RegExp;
  /** Versión: grupo 1. */
  version?: RegExp;
}

/** Huellas en el código (regex sin cuantificadores anidados, con topes). */
const SIGNATURES: readonly CodeSignature[] = [
  { name: "next", presence: /__NEXT_DATA__|next-router-prefetch|__next_f|webpackChunk_N_E/, version: /\bwindow\.next\s{0,3}=\s{0,3}\{\s{0,3}version\s{0,3}:\s{0,3}["'](\d{1,3}\.\d{1,3}\.\d{1,3}[\w.-]{0,30})["']/ },
  { name: "react-dom", presence: /rendererPackageName\s{0,3}:\s{0,3}["']react-dom["']/, version: /reconcilerVersion\s{0,3}:\s{0,3}["'](\d{1,3}\.\d{1,3}\.\d{1,3}[\w.-]{0,30})["']/ },
  { name: "react", presence: /Symbol\.for\(["']react\.(?:transitional\.)?element["']\)/ },
  { name: "vue", presence: /__VUE_OPTIONS_API__|__VUE_PROD_DEVTOOLS__|__VUE__/ },
  { name: "nuxt", presence: /__NUXT__|\$nuxt|useNuxtApp/ },
  { name: "angular", presence: /ng-version|ɵcmp|ɵfac/, version: /\bnew\s{1,3}[\w$]{1,10}\(["'](1\d\.\d{1,3}\.\d{1,3}[\w.-]{0,20})["']\)[^;]{0,20}VERSION|VERSION\s{0,3}=\s{0,3}new\s{1,3}[\w$]{1,10}\(["'](\d{1,3}\.\d{1,3}\.\d{1,3}[\w.-]{0,20})["']\)/ },
  { name: "svelte", presence: /svelte\/internal|__svelte/ },
  { name: "jquery", presence: /\bjQuery\b/, version: /\bjquery\s{0,3}:\s{0,3}["'](\d{1,2}\.\d{1,3}\.\d{1,3})["']/ },
  { name: "lodash", presence: /__lodash_hash_undefined__/, version: /\bVERSION\s{0,3}=\s{0,3}["'](4\.\d{1,3}\.\d{1,3})["']/ },
  { name: "core-js", version: /version\s{0,3}:\s{0,3}["'](\d{1,2}\.\d{1,3}\.\d{1,3})["']\s{0,3},\s{0,3}mode\s{0,3}:\s{0,3}["'](?:global|pure)["']/ },
  { name: "three", presence: /__THREE__|THREE\.WebGLRenderer|WebGLRenderer/, version: /\bREVISION\s{0,3}[=:]\s{0,3}["'](\d{2,3}[a-z]{0,3})["']/ },
  { name: "@sentry/browser", presence: /sentry\.javascript\.[a-z-]{2,30}/, version: /\bSDK_VERSION\s{0,3}=\s{0,3}["'](\d{1,3}\.\d{1,3}\.\d{1,3}[\w.-]{0,20})["']/ },
  { name: "@supabase/supabase-js", presence: /supabase-js|\.supabase\.co\b/, version: /supabase-js(?:-web)?\/(\d{1,2}\.\d{1,3}\.\d{1,3})/ },
  { name: "firebase", presence: /firebaseapp\.com|@firebase\/app|firebase\.googleapis/, version: /@firebase\/app["']?\s{0,3},\s{0,3}["']?(\d{1,2}\.\d{1,3}\.\d{1,3})/ },
  { name: "axios", presence: /\baxios\b/, version: /\baxios\/(\d{1,2}\.\d{1,3}\.\d{1,3})/ },
  { name: "socket.io-client", presence: /socket\.io\/\?EIO=|engine\.io/ },
  { name: "unity-webgl-loader", presence: /createUnityInstance|UnityLoader/ },
  { name: "stripe-js", presence: /js\.stripe\.com/ },
  { name: "posthog-js", presence: /posthog/i },
  { name: "mapbox-gl", presence: /mapbox-gl|api\.mapbox\.com/ },
];

const BANNER = /^[\s*!]{0,10}(?:@license\s{1,5})?([A-Za-z@][\w.@/-]{1,50})\s{1,5}v?(\d{1,4}\.\d{1,4}\.\d{1,4}(?:-[\w.]{1,30})?)/;

function detectBundlers(text: string): { bundlers: string[]; chunkGlobal?: string } {
  const b: string[] = [];
  let chunkGlobal: string | undefined;
  const chunk = /(?:self|window|globalThis|this)\[?["'.]?(webpackChunk[\w$]{0,80})/.exec(text);
  if (/__webpack_require__|__webpack_modules__|webpackJsonp/.test(text) || chunk) b.push("webpack");
  if (chunk?.[1] !== undefined) chunkGlobal = chunk[1];
  if (/\bTURBOPACK\b|__turbopack_/.test(text)) b.push("turbopack");
  if (/__vitePreload|vite\/preload-helper|\/@vite\/client/.test(text)) b.push("vite");
  if (/\bparcelRequire/.test(text)) b.push("parcel");
  if (/\b__toESM\b|\b__commonJS\b|\b__toCommonJS\b/.test(text)) b.push("esbuild");
  if (/\bSystem\.register\(/.test(text)) b.push("systemjs");
  if (/\bdefine\.amd\b/.test(text) && b.length === 0) b.push("amd/umd");
  const out: { bundlers: string[]; chunkGlobal?: string } = { bundlers: b };
  if (chunkGlobal !== undefined) out.chunkGlobal = chunkGlobal;
  return out;
}

function detectLibraries(text: string, comments: readonly string[]): Library[] {
  const libs = new Map<string, Library>();
  const add = (l: Library) => {
    const prev = libs.get(l.name);
    if (prev === undefined || (prev.version === undefined && l.version !== undefined)) libs.set(l.name, l);
  };
  for (const c of comments) {
    const m = BANNER.exec(c.slice(0, 400));
    if (m?.[1] !== undefined && m[2] !== undefined && !/^(?:v|version|at|line)$/i.test(m[1])) {
      add({ name: m[1].toLowerCase(), version: m[2], evidence: "banner de licencia" });
    }
  }
  for (const s of SIGNATURES) {
    const v = s.version?.exec(text);
    const version = v?.slice(1).find((g) => g !== undefined);
    if (version !== undefined) add({ name: s.name, version, evidence: "constante de versión en el código" });
    else if (s.presence?.test(text)) add({ name: s.name, evidence: "huella en el código" });
  }
  return [...libs.values()].slice(0, JS_LIMITS.maxLibraries);
}

/** Texto de un argumento: literal, template (con `${…}`) o concatenación que empieza con literal. */
function staticString(node: acorn.AnyNode | undefined, depth = 0): string | undefined {
  if (node === undefined || depth > 8) return undefined;
  if (node.type === "Literal" && typeof node.value === "string") return node.value;
  if (node.type === "TemplateLiteral") {
    let s = "";
    node.quasis.forEach((q, i) => {
      s += q.value.cooked ?? q.value.raw;
      if (i < node.expressions.length) s += "${…}";
    });
    return s;
  }
  if (node.type === "BinaryExpression" && node.operator === "+") {
    const left = staticString(node.left as acorn.AnyNode, depth + 1);
    if (left === undefined) return undefined;
    const right = staticString(node.right as acorn.AnyNode, depth + 1);
    return left + (right ?? "…");
  }
  return undefined;
}

function calleeName(node: acorn.AnyNode): { obj?: string; prop?: string } {
  if (node.type === "Identifier") return { prop: node.name };
  if (node.type === "MemberExpression") {
    const prop =
      node.property.type === "Identifier" && !node.computed
        ? node.property.name
        : node.property.type === "Literal" && typeof node.property.value === "string"
          ? node.property.value
          : undefined;
    const obj = node.object.type === "Identifier" ? node.object.name : undefined;
    const out: { obj?: string; prop?: string } = {};
    if (obj !== undefined) out.obj = obj;
    if (prop !== undefined) out.prop = prop;
    return out;
  }
  return {};
}

function looksLikeEndpoint(s: string): boolean {
  return /^(?:https?|wss?):\/\//i.test(s) || /^\/[A-Za-z0-9_$.{}…-]/.test(s);
}

function methodFromOptions(node: acorn.AnyNode | undefined): string | undefined {
  if (node?.type !== "ObjectExpression") return undefined;
  for (const p of node.properties) {
    if (p.type !== "Property") continue;
    const key = p.key.type === "Identifier" ? p.key.name : p.key.type === "Literal" ? String(p.key.value) : "";
    if (key === "method") {
      const v = staticString(p.value as acorn.AnyNode);
      if (v !== undefined && /^[A-Za-z]{3,7}$/.test(v)) return v.toUpperCase();
    }
  }
  return undefined;
}

/** URL con host «de verdad» (con punto y TLD alfabético): descarta restos como `http://n`. */
function hasDottedHost(url: string): boolean {
  const host = /^[a-z]+:\/\/([A-Za-z0-9.-]{1,253})/i.exec(url)?.[1] ?? "";
  return /\.[a-z]{2,24}\.?$/i.test(host);
}

class Collector {
  endpoints = new Map<string, Endpoint>();
  domains = new Set<string>();
  graphql = new Set<string>();
  env = new Set<string>();
  flags = new Set<string>();
  dangerous: Record<string, number> = {};
  stringsSeen = 0;
  limits = new Set<string>();

  endpoint(kind: Endpoint["kind"], url: string, method?: string) {
    const u = url.slice(0, 600);
    const key = `${kind}|${method ?? ""}|${u}`;
    const prev = this.endpoints.get(key);
    if (prev) {
      prev.count++;
      return;
    }
    const e: Endpoint = { kind, url: u, count: 1 };
    if (method !== undefined) e.method = method;
    this.endpoints.set(key, e);
    this.domainOf(u);
  }

  domainOf(url: string) {
    const m = /^(?:https?|wss?):\/\/([A-Za-z0-9.-]{1,253})/i.exec(url);
    const host = m?.[1]?.toLowerCase().replace(/\.$/, "");
    if (host !== undefined && /\.[a-z]{2,24}$/.test(host) && !host.includes("..")) this.domains.add(host);
  }

  bump(what: string) {
    this.dangerous[what] = (this.dangerous[what] ?? 0) + 1;
  }

  string(s: string) {
    if (++this.stringsSeen > JS_LIMITS.maxStringsScanned) {
      this.limits.add(`js.maxStringsScanned=${JS_LIMITS.maxStringsScanned}`);
      return;
    }
    if (s.length < 4 || s.length > JS_LIMITS.maxLiteralChars) return;
    if (API_PATH.test(s)) this.endpoint("api-path", s);
    if (s.includes("://")) {
      URL_IN_TEXT.lastIndex = 0;
      for (const m of s.matchAll(URL_IN_TEXT)) if (hasDottedHost(m[0])) this.endpoint("url", m[0]);
    }
    const g = GRAPHQL_OP.exec(s);
    if (g?.[1] !== undefined && g[2] !== undefined && s.includes("{")) this.graphql.add(`${g[1]} ${g[2]}`);
    if (ENV_NAME.test(s)) this.env.add(s);
    else if (FLAG_LITERAL.test(s)) this.flags.add(s);
  }
}

class NodeCapError extends Error {}

function visit(node: acorn.AnyNode, c: Collector) {
  switch (node.type) {
    case "Literal":
      if (typeof node.value === "string") c.string(node.value);
      break;
    case "TemplateElement":
      if (node.value.cooked != null) c.string(node.value.cooked);
      break;
    case "MemberExpression": {
      // process.env.X / import.meta.env.X
      const o = node.object;
      const prop = node.property.type === "Identifier" ? node.property.name : undefined;
      if (prop !== undefined && o.type === "MemberExpression" && o.property.type === "Identifier" && o.property.name === "env") {
        const base = o.object;
        if ((base.type === "Identifier" && base.name === "process") || base.type === "MetaProperty") {
          if (/^[A-Za-z_][A-Za-z0-9_]{0,80}$/.test(prop)) c.env.add(prop);
        }
      }
      break;
    }
    case "Property": {
      const k = node.key.type === "Identifier" ? node.key.name : node.key.type === "Literal" && typeof node.key.value === "string" ? node.key.value : undefined;
      if (k !== undefined && ENV_NAME.test(k)) c.env.add(k);
      if (k === "dangerouslySetInnerHTML") c.bump("dangerouslySetInnerHTML");
      break;
    }
    case "AssignmentExpression": {
      if (node.left.type === "MemberExpression" && node.left.property.type === "Identifier") {
        const p = node.left.property.name;
        if (p === "innerHTML" || p === "outerHTML") c.bump(`asignación a ${p}`);
      }
      break;
    }
    case "NewExpression": {
      const { prop } = calleeName(node.callee as acorn.AnyNode);
      const arg = staticString(node.arguments[0] as acorn.AnyNode | undefined);
      if (prop === "WebSocket" && arg !== undefined) c.endpoint("websocket", arg);
      else if (prop === "EventSource" && arg !== undefined) c.endpoint("eventsource", arg);
      else if (prop === "Function") c.bump("constructor de funciones con new");
      break;
    }
    case "CallExpression": {
      const { obj, prop } = calleeName(node.callee as acorn.AnyNode);
      if (prop === undefined) break;
      const a0 = node.arguments[0] as acorn.AnyNode | undefined;
      const arg = staticString(a0);
      if (prop === "fetch" && arg !== undefined) {
        c.endpoint("fetch", arg, methodFromOptions(node.arguments[1] as acorn.AnyNode | undefined) ?? "GET");
      } else if (HTTP_METHODS.has(prop) && arg !== undefined && looksLikeEndpoint(arg) && obj !== "Map" && obj !== "headers") {
        c.endpoint("http-method", arg, prop.toUpperCase());
      } else if (prop === "request" && a0?.type === "ObjectExpression") {
        // axios.request({ url, method })
        let url: string | undefined;
        for (const p of a0.properties) {
          if (p.type === "Property" && p.key.type === "Identifier" && p.key.name === "url") url = staticString(p.value as acorn.AnyNode);
        }
        if (url !== undefined) c.endpoint("http-method", url, methodFromOptions(a0) ?? "GET");
      } else if (prop === "open" && arg !== undefined && /^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$/i.test(arg)) {
        const url = staticString(node.arguments[1] as acorn.AnyNode | undefined);
        if (url !== undefined) c.endpoint("xhr", url, arg.toUpperCase());
      } else if (prop === "sendBeacon" && arg !== undefined) {
        c.endpoint("beacon", arg, "POST");
      } else if (prop === "eval" && obj === undefined) {
        c.bump("eval");
      } else if ((prop === "setTimeout" || prop === "setInterval") && a0?.type === "Literal" && typeof a0.value === "string") {
        c.bump(`${prop} con string`);
      } else if (prop === "Function" && obj === undefined) {
        c.bump("constructor de funciones llamado directo");
      } else if (prop === "write" && obj === "document") {
        c.bump("document.write");
      } else if (prop === "postMessage") {
        const target = node.arguments[1] as acorn.AnyNode | undefined;
        if (target?.type === "Literal" && target.value === "*") c.bump('postMessage con destino "*"');
      } else if (FLAG_CALLS.has(prop) && arg !== undefined && arg.length <= 100) {
        c.flags.add(arg);
      }
      break;
    }
    case "TaggedTemplateExpression": {
      const { prop } = calleeName(node.tag as acorn.AnyNode);
      if (prop === "gql" || prop === "graphql") {
        const s = staticString(node.quasi);
        const g = s !== undefined ? GRAPHQL_OP.exec(s) : null;
        if (g?.[1] !== undefined && g[2] !== undefined) c.graphql.add(`${g[1]} ${g[2]}`);
      }
      break;
    }
    default:
      break;
  }
}

/**
 * Un solo parseo en modo script con `allowImportExportEverywhere`: acepta también import/export,
 * `import.meta` y await de nivel superior, y además código sloppy (with, octales). Así no hace
 * falta un segundo intento ni nombrar el modo de módulo.
 */
function parse(text: string, comments: string[]): acorn.Program {
  const onComment = (block: boolean, value: string) => {
    if (comments.length >= 50) return;
    if (block && (value.startsWith("!") || /@license|@preserve|\bv?\d+\.\d+\.\d+/.test(value.slice(0, 300)))) {
      comments.push(value.slice(0, 2_000));
    }
  };
  return acorn.parse(text, {
    ecmaVersion: "latest",
    sourceType: "script",
    allowHashBang: true,
    allowReturnOutsideFunction: true,
    allowAwaitOutsideFunction: true,
    allowImportExportEverywhere: true,
    allowReserved: true,
    onComment,
  });
}

/** Escaneo de texto cuando no hay AST (archivo enorme o que no parsea). Regex lineales. */
function textScan(text: string, c: Collector) {
  const QUOTED_PATH = /["'`](\/(?:api|graphql|gql|v\d{1,2}|rest|rpc|trpc|auth|_next\/data|functions\/v1|rest\/v1|storage\/v1)(?:[/?][^\s"'`<>]{0,300})?)["'`]/gi;
  for (const m of text.matchAll(QUOTED_PATH)) {
    if (m[1] !== undefined) c.endpoint("api-path", m[1]);
    if (c.endpoints.size > JS_LIMITS.maxEndpoints * 4) break;
  }
  URL_IN_TEXT.lastIndex = 0;
  for (const m of text.matchAll(URL_IN_TEXT)) {
    if (hasDottedHost(m[0])) c.endpoint("url", m[0]);
    if (c.endpoints.size > JS_LIMITS.maxEndpoints * 4) break;
  }
  const ENV_IN_TEXT = /\b((?:NEXT_PUBLIC|VITE|REACT_APP|NUXT_PUBLIC|EXPO_PUBLIC)_[A-Z0-9_]{1,80})\b/g;
  for (const m of text.matchAll(ENV_IN_TEXT)) {
    if (m[1] !== undefined) c.env.add(m[1]);
    if (c.env.size > JS_LIMITS.maxFlags) break;
  }
}

export interface AnalyzeOptions {
  /** Ubicación para los hallazgos de secretos (ej. ruta en el lab o URL). */
  location?: string;
}

/** Línea y columna (1-based) de un offset. */
export function lineCol(text: string, offset: number): { line: number; col: number } {
  let line = 1;
  let last = -1;
  const end = Math.min(offset, text.length);
  for (let i = text.indexOf("\n"); i >= 0 && i < end; i = text.indexOf("\n", i + 1)) {
    line++;
    last = i;
  }
  return { line, col: end - last };
}

export function analyzeJavaScript(text: string, opts: AnalyzeOptions = {}): JsAnalysis {
  const c = new Collector();
  const comments: string[] = [];
  const bytes = Buffer.byteLength(text, "utf8");
  let parsed = false;
  let esm = false;
  let parseError: string | undefined;
  let nodes = 0;

  if (text.length > JS_LIMITS.maxParseBytes) {
    c.limits.add(`js.maxParseBytes=${JS_LIMITS.maxParseBytes} (sin AST, solo texto)`);
  } else {
    try {
      const ast = parse(text, comments);
      try {
        walk.full(ast, (node) => {
          if (++nodes > JS_LIMITS.maxAstNodes) throw new NodeCapError();
          if (!esm && /^(?:Import|Export)|^MetaProperty$/.test(node.type)) esm = true;
          visit(node, c);
        });
        parsed = true;
      } catch (e) {
        if (e instanceof NodeCapError) {
          c.limits.add(`js.maxAstNodes=${JS_LIMITS.maxAstNodes}`);
          parsed = true;
        } else if (e instanceof RangeError) {
          c.limits.add("js.ast_demasiado_profundo (pila)");
        } else {
          throw e;
        }
      }
    } catch (e) {
      // Mensaje de acorn: «Unexpected token (línea:col)». No incluye texto del objetivo.
      parseError = e instanceof RangeError ? "AST demasiado profundo" : e instanceof Error ? e.message.slice(0, 200) : "error de parseo";
    }
  }

  const scanText = text.length > JS_LIMITS.maxTextScanBytes ? text.slice(0, JS_LIMITS.maxTextScanBytes) : text;
  if (scanText.length < text.length) c.limits.add(`js.maxTextScanBytes=${JS_LIMITS.maxTextScanBytes}`);
  // Sin AST, o con AST incompleto (tope de nodos): completamos con el escaneo de texto.
  if (!parsed || c.limits.has(`js.maxAstNodes=${JS_LIMITS.maxAstNodes}`)) textScan(scanText, c);

  const { bundlers, chunkGlobal } = detectBundlers(scanText);
  const libraries = detectLibraries(scanText, comments);
  const secrets = scanSecrets(scanText, { maxFindings: JS_LIMITS.maxSecretFindings }).map((s) => {
    const { line, col } = lineCol(scanText, s.offset);
    return { ...s, location: `${opts.location ?? "js"}:${line}:${col}` };
  });
  if (secrets.length >= JS_LIMITS.maxSecretFindings) c.limits.add(`js.maxSecretFindings=${JS_LIMITS.maxSecretFindings}`);

  const allEndpoints = [...c.endpoints.values()].sort((a, b) => b.count - a.count || a.url.localeCompare(b.url));
  if (allEndpoints.length > JS_LIMITS.maxEndpoints) c.limits.add(`js.maxEndpoints=${JS_LIMITS.maxEndpoints}`);
  const domains = [...c.domains].sort();
  if (domains.length > JS_LIMITS.maxDomains) c.limits.add(`js.maxDomains=${JS_LIMITS.maxDomains}`);

  const out: JsAnalysis = {
    bytes,
    parsed,
    esm,
    astNodes: Math.min(nodes, JS_LIMITS.maxAstNodes),
    bundlers,
    libraries,
    endpoints: allEndpoints.slice(0, JS_LIMITS.maxEndpoints),
    endpointsTotal: allEndpoints.length,
    domains: domains.slice(0, JS_LIMITS.maxDomains),
    domainsTotal: domains.length,
    graphqlOperations: [...c.graphql].slice(0, JS_LIMITS.maxFlags),
    envVars: [...c.env].sort().slice(0, JS_LIMITS.maxFlags),
    featureFlags: [...c.flags].sort().slice(0, JS_LIMITS.maxFlags),
    dangerous: c.dangerous,
    licenseComments: comments.slice(0, 20),
    secrets,
    limitsHit: [...c.limits],
  };
  if (parseError !== undefined) out.parseError = parseError;
  if (chunkGlobal !== undefined) out.webpackChunkGlobal = chunkGlobal;
  const smu = findSourceMappingURL(text);
  if (smu !== undefined) out.sourceMappingURL = smu;
  return out;
}
