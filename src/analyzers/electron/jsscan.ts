/**
 * Búsqueda estática de configuración de seguridad de Electron en JS del proceso principal y
 * preload: flags de `webPreferences`, protocolos registrados, feed de auto-update, switches de
 * línea de comandos y `loadURL` con http. Parsea con acorn (solo AST: nunca evalúa) y, si el
 * archivo no parsea, cae a una búsqueda por regex acotada.
 *
 * Los valores se resuelven solo si son literales (`true`, `false`, `!0`, `!1`, `0`, `1`); si no,
 * quedan como «dinámico».
 */
import { parse } from "acorn";
import { full } from "acorn-walk";

/** Flags de `webPreferences` que miramos y el valor que es inseguro. */
export const SECURITY_FLAGS: Record<string, boolean> = {
  nodeIntegration: true,
  nodeIntegrationInWorker: true,
  nodeIntegrationInSubFrames: true,
  contextIsolation: false,
  sandbox: false,
  webSecurity: false,
  allowRunningInsecureContent: true,
  enableRemoteModule: true,
  webviewTag: true,
  experimentalFeatures: true,
};

export type FlagValue = boolean | "dinámico";

export interface FlagHit {
  flag: string;
  value: FlagValue;
  offset: number;
  line: number;
}

export interface JsScan {
  parsed: boolean;
  flags: FlagHit[];
  /** Esquemas de `setAsDefaultProtocolClient` y `registerSchemesAsPrivileged`/`scheme:`. */
  protocols: string[];
  /** URLs pasadas a `setFeedURL` o como `url`/`feedURL` junto a `provider`. */
  feedUrls: string[];
  /** Switches de `appendSwitch` (ej. `remote-debugging-port`, `ignore-certificate-errors`). */
  switches: string[];
  /** `loadURL("http://…")` literal (no https). */
  httpLoads: string[];
  openExternalCalls: number;
  openExternalDynamic: number;
  hasWindowOpenHandler: boolean;
  hasWillNavigate: boolean;
  hasCertificateErrorHandler: boolean;
}

const MAX_HITS = 200;

/** Devuelve `lineOf(offset)` (1-based) con un índice de saltos calculado una vez y búsqueda binaria. */
function lineIndex(code: string): (off: number) => number {
  let nl: number[] | undefined;
  return (off) => {
    if (nl === undefined) {
      nl = [];
      for (let i = code.indexOf("\n"); i >= 0; i = code.indexOf("\n", i + 1)) nl.push(i);
    }
    let lo = 0;
    let hi = nl.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (nl[mid]! < off) lo = mid + 1;
      else hi = mid;
    }
    return lo + 1;
  };
}

interface N {
  type: string;
  start: number;
  [k: string]: unknown;
}

const isNode = (x: unknown): x is N => x !== null && typeof x === "object" && typeof (x as N).type === "string";

function literalBool(v: unknown): FlagValue {
  if (!isNode(v)) return "dinámico";
  if (v.type === "Literal") {
    const val = v.value;
    if (typeof val === "boolean") return val;
    if (typeof val === "number") return val !== 0;
    return "dinámico";
  }
  if (v.type === "UnaryExpression" && v.operator === "!" && isNode(v.argument) && v.argument.type === "Literal") {
    const a = v.argument.value;
    if (typeof a === "number" || typeof a === "boolean") return !a;
  }
  return "dinámico";
}

const keyName = (p: N): string | undefined => {
  const k = p.key;
  if (!isNode(k)) return undefined;
  if (k.type === "Identifier") return k.name as string;
  if (k.type === "Literal" && typeof k.value === "string") return k.value;
  return undefined;
};

const strLit = (x: unknown): string | undefined => {
  if (!isNode(x)) return undefined;
  if (x.type === "Literal" && typeof x.value === "string") return x.value;
  if (x.type === "TemplateLiteral" && Array.isArray(x.quasis) && x.quasis.length === 1) {
    const q = x.quasis[0] as { value?: { cooked?: string } };
    return q.value?.cooked ?? undefined;
  }
  return undefined;
};

/** Nombre de la propiedad llamada: `a.b.setFeedURL(...)` → `setFeedURL`. */
const calleeName = (call: N): string | undefined => {
  const c = call.callee;
  if (!isNode(c)) return undefined;
  if (c.type === "Identifier") return c.name as string;
  if (c.type === "MemberExpression") {
    const p = c.property;
    if (isNode(p)) {
      if (p.type === "Identifier") return p.name as string;
      if (p.type === "Literal" && typeof p.value === "string") return p.value;
    }
  }
  return undefined;
};

const empty = (): JsScan => ({
  parsed: false,
  flags: [],
  protocols: [],
  feedUrls: [],
  switches: [],
  httpLoads: [],
  openExternalCalls: 0,
  openExternalDynamic: 0,
  hasWindowOpenHandler: false,
  hasWillNavigate: false,
  hasCertificateErrorHandler: false,
});

function push<T>(arr: T[], v: T): void {
  if (arr.length < MAX_HITS && !arr.includes(v)) arr.push(v);
}

export function scanElectronJs(code: string): JsScan {
  const out = empty();
  // sourceType "script" + allowImportExportEverywhere acepta también ESM (import/export en cualquier
  // lugar) y es el modo más permisivo (no estricto): parsea main CommonJS y bundles ESM por igual.
  let ast: unknown;
  try {
    ast = parse(code, {
      ecmaVersion: "latest",
      sourceType: "script",
      allowHashBang: true,
      allowReturnOutsideFunction: true,
      allowImportExportEverywhere: true,
      allowAwaitOutsideFunction: true,
    });
  } catch {
    ast = undefined;
  }
  if (ast === undefined) return regexFallback(code);
  out.parsed = true;
  const lineOf = lineIndex(code);
  try {
    full(ast as Parameters<typeof full>[0], (raw) => {
      const node = raw as unknown as N;
      if (node.type === "Property") {
        const k = keyName(node);
        if (k === undefined) return;
        if (Object.hasOwn(SECURITY_FLAGS, k) && out.flags.length < MAX_HITS) {
          out.flags.push({ flag: k, value: literalBool(node.value), offset: node.start, line: lineOf(node.start) });
        } else if (k === "scheme") {
          const s = strLit(node.value);
          if (s) push(out.protocols, s);
        } else if (k === "feedURL" || k === "feedUrl") {
          const s = strLit(node.value);
          if (s) push(out.feedUrls, s);
        }
        return;
      }
      if (node.type === "ObjectExpression" && Array.isArray(node.properties)) {
        // { provider: "generic", url: "https://…" } (electron-updater)
        const props = (node.properties as unknown[]).filter(isNode).filter((p) => p.type === "Property");
        if (props.some((p) => keyName(p) === "provider")) {
          for (const p of props) if (keyName(p) === "url") {
            const s = strLit(p.value);
            if (s) push(out.feedUrls, s);
          }
        }
        return;
      }
      if (node.type === "CallExpression") {
        const name = calleeName(node);
        const args = Array.isArray(node.arguments) ? (node.arguments as unknown[]) : [];
        switch (name) {
          case "setAsDefaultProtocolClient": {
            const s = strLit(args[0]);
            if (s) push(out.protocols, s);
            break;
          }
          case "setFeedURL": {
            const a = args[0];
            const s = strLit(a);
            if (s) push(out.feedUrls, s);
            else if (isNode(a) && a.type === "ObjectExpression" && Array.isArray(a.properties)) {
              for (const p of (a.properties as unknown[]).filter(isNode)) if (keyName(p) === "url") {
                const u = strLit(p.value);
                if (u) push(out.feedUrls, u);
              }
            }
            break;
          }
          case "appendSwitch": {
            const s = strLit(args[0]);
            if (s) push(out.switches, s);
            break;
          }
          case "loadURL": {
            const s = strLit(args[0]);
            if (s && /^http:\/\//i.test(s) && !/^http:\/\/(localhost|127\.0\.0\.1)(:|\/|$)/i.test(s)) push(out.httpLoads, s);
            break;
          }
          case "openExternal":
            out.openExternalCalls++;
            if (strLit(args[0]) === undefined) out.openExternalDynamic++;
            break;
          case "setWindowOpenHandler":
            out.hasWindowOpenHandler = true;
            break;
          case "on":
          case "once": {
            const ev = strLit(args[0]);
            if (ev === "will-navigate") out.hasWillNavigate = true;
            if (ev === "certificate-error") out.hasCertificateErrorHandler = true;
            break;
          }
          default:
            break;
        }
      }
    });
  } catch {
    // Recorrido demasiado profundo (RangeError): lo que alcanzó a juntar sirve; completamos por regex.
    const r = regexFallback(code);
    for (const f of r.flags) if (!out.flags.some((x) => x.offset === f.offset)) out.flags.push(f);
  }
  return out;
}

const FLAG_RE = new RegExp(`["']?\\b(${Object.keys(SECURITY_FLAGS).join("|")})\\b["']?\\s{0,4}:\\s{0,4}(true|false|!0|!1|0|1)?`, "g");

/** Plan B si acorn no parsea: regex lineal sobre el texto (sin anidamiento). */
export function regexFallback(code: string): JsScan {
  const out = empty();
  const lineOf = lineIndex(code);
  FLAG_RE.lastIndex = 0;
  for (let m = FLAG_RE.exec(code); m && out.flags.length < MAX_HITS; m = FLAG_RE.exec(code)) {
    const raw = m[2];
    const value: FlagValue = raw === "true" || raw === "!0" || raw === "1" ? true : raw === "false" || raw === "!1" || raw === "0" ? false : "dinámico";
    out.flags.push({ flag: m[1]!, value, offset: m.index, line: lineOf(m.index) });
  }
  const proto = /setAsDefaultProtocolClient\(\s{0,4}["'`]([a-z][a-z0-9+.-]{0,40})["'`]/gi;
  for (let m = proto.exec(code); m; m = proto.exec(code)) push(out.protocols, m[1]!);
  const feed = /setFeedURL\(\s{0,4}(?:\{[^}]{0,200}?url\s{0,4}:\s{0,4})?["'`](https?:\/\/[^"'`\s]{1,300})["'`]/g;
  for (let m = feed.exec(code); m; m = feed.exec(code)) push(out.feedUrls, m[1]!);
  const sw = /appendSwitch\(\s{0,4}["'`]([a-z0-9-]{1,60})["'`]/g;
  for (let m = sw.exec(code); m; m = sw.exec(code)) push(out.switches, m[1]!);
  out.openExternalCalls = (code.match(/\bopenExternal\(/g) ?? []).length;
  out.hasWindowOpenHandler = code.includes("setWindowOpenHandler");
  out.hasWillNavigate = code.includes("will-navigate");
  out.hasCertificateErrorHandler = code.includes("certificate-error");
  return out;
}

/** Une varios escaneos (todos los archivos del proceso principal). */
export function mergeScans(scans: Array<{ file: string; scan: JsScan }>): {
  flags: Array<FlagHit & { file: string }>;
  protocols: string[];
  feedUrls: string[];
  switches: string[];
  httpLoads: string[];
  openExternalCalls: number;
  openExternalDynamic: number;
  hasWindowOpenHandler: boolean;
  hasWillNavigate: boolean;
  hasCertificateErrorHandler: boolean;
  unparsed: string[];
} {
  const m = {
    flags: [] as Array<FlagHit & { file: string }>,
    protocols: [] as string[],
    feedUrls: [] as string[],
    switches: [] as string[],
    httpLoads: [] as string[],
    openExternalCalls: 0,
    openExternalDynamic: 0,
    hasWindowOpenHandler: false,
    hasWillNavigate: false,
    hasCertificateErrorHandler: false,
    unparsed: [] as string[],
  };
  for (const { file, scan } of scans) {
    if (!scan.parsed) m.unparsed.push(file);
    for (const f of scan.flags) if (m.flags.length < MAX_HITS * 2) m.flags.push({ ...f, file });
    for (const p of scan.protocols) push(m.protocols, p);
    for (const p of scan.feedUrls) push(m.feedUrls, p);
    for (const p of scan.switches) push(m.switches, p);
    for (const p of scan.httpLoads) push(m.httpLoads, p);
    m.openExternalCalls += scan.openExternalCalls;
    m.openExternalDynamic += scan.openExternalDynamic;
    m.hasWindowOpenHandler ||= scan.hasWindowOpenHandler;
    m.hasWillNavigate ||= scan.hasWillNavigate;
    m.hasCertificateErrorHandler ||= scan.hasCertificateErrorHandler;
  }
  return m;
}
