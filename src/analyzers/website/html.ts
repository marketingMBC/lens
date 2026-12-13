/**
 * Tokenizador HTML mínimo, lineal y sin dependencias: solo lo que necesitamos para inspeccionar
 * una página (tags de apertura con atributos, texto de <title>/<h1> y contenido de <script>
 * inline). No construye DOM, no ejecuta nada, no resuelve recursos.
 *
 * Todo lo que devuelve es TEXTO DEL OBJETIVO: quien lo use debe pasarlo por clean()/untrusted().
 */
import { WEB_LIMITS } from "../javascript/limits.js";

export interface HtmlTag {
  name: string;
  attrs: Record<string, string>;
}

export interface InlineScript {
  attrs: Record<string, string>;
  content: string;
}

export interface ParsedHtml {
  tags: HtmlTag[];
  inlineScripts: InlineScript[];
  title?: string;
  h1: string[];
  capped: boolean;
}

const ENTITIES: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " " };

export function decodeEntities(s: string): string {
  if (!s.includes("&")) return s;
  return s.replace(/&(#x[0-9a-f]{1,6}|#\d{1,7}|[a-z]{2,8});/gi, (m, body: string) => {
    if (body[0] === "#") {
      const cp = body[1] === "x" || body[1] === "X" ? parseInt(body.slice(2), 16) : parseInt(body.slice(1), 10);
      return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : "";
    }
    return ENTITIES[body.toLowerCase()] ?? m;
  });
}

const RAW_TEXT = new Set(["script", "style", "textarea", "title", "noscript", "template", "xmp"]);

function isNameChar(c: number): boolean {
  return (c >= 97 && c <= 122) || (c >= 65 && c <= 90) || (c >= 48 && c <= 57) || c === 45 || c === 58 || c === 95;
}
function isSpace(c: number): boolean {
  return c === 32 || c === 9 || c === 10 || c === 13 || c === 12;
}

/** Quita tags de un fragmento (para el texto de <h1>). Lineal. */
function stripTags(s: string): string {
  let out = "";
  let inTag = false;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i]!;
    if (ch === "<") inTag = true;
    else if (ch === ">") inTag = false;
    else if (!inTag) out += ch;
  }
  return decodeEntities(out).replace(/\s+/g, " ").trim();
}

export function parseHtml(html: string, maxTags: number = WEB_LIMITS.maxTags): ParsedHtml {
  const lower = html.toLowerCase();
  const out: ParsedHtml = { tags: [], inlineScripts: [], h1: [], capped: false };
  let i = 0;
  const n = html.length;

  while (i < n) {
    const lt = html.indexOf("<", i);
    if (lt < 0) break;
    i = lt + 1;
    if (html.startsWith("!--", i)) {
      const end = html.indexOf("-->", i + 3);
      i = end < 0 ? n : end + 3;
      continue;
    }
    const c0 = html.charCodeAt(i);
    if (c0 === 33 /* ! */ || c0 === 63 /* ? */) {
      const end = html.indexOf(">", i);
      i = end < 0 ? n : end + 1;
      continue;
    }
    if (c0 === 47 /* / */) {
      const end = html.indexOf(">", i);
      i = end < 0 ? n : end + 1;
      continue;
    }
    if (!((c0 >= 97 && c0 <= 122) || (c0 >= 65 && c0 <= 90))) continue;

    // Nombre del tag
    let j = i;
    while (j < n && isNameChar(html.charCodeAt(j))) j++;
    const name = lower.slice(i, j);
    // Atributos
    const attrs: Record<string, string> = {};
    let attrCount = 0;
    while (j < n) {
      while (j < n && isSpace(html.charCodeAt(j))) j++;
      if (j >= n) break;
      const c = html.charCodeAt(j);
      if (c === 62 /* > */) {
        j++;
        break;
      }
      if (c === 47 /* / */) {
        j++;
        continue;
      }
      const ns = j;
      while (j < n) {
        const cc = html.charCodeAt(j);
        if (isSpace(cc) || cc === 61 || cc === 62 || cc === 47) break;
        j++;
      }
      if (j === ns) {
        j++; // carácter raro: avanzar para no quedar en bucle
        continue;
      }
      const an = lower.slice(ns, j).slice(0, 100);
      while (j < n && isSpace(html.charCodeAt(j))) j++;
      let value = "";
      if (html.charCodeAt(j) === 61 /* = */) {
        j++;
        while (j < n && isSpace(html.charCodeAt(j))) j++;
        const q = html.charCodeAt(j);
        if (q === 34 || q === 39) {
          const end = html.indexOf(q === 34 ? '"' : "'", j + 1);
          const stop = end < 0 ? n : end;
          value = html.slice(j + 1, stop);
          j = stop + 1;
        } else {
          const vs = j;
          while (j < n && !isSpace(html.charCodeAt(j)) && html.charCodeAt(j) !== 62) j++;
          value = html.slice(vs, j);
        }
      }
      if (attrCount++ < 200 && !(an in attrs)) attrs[an] = decodeEntities(value.slice(0, 8_192));
    }
    i = j;

    if (out.tags.length >= maxTags) {
      out.capped = true;
      break;
    }
    out.tags.push({ name, attrs });

    if (name === "h1" && out.h1.length < 20) {
      const end = lower.indexOf("</h1", i);
      if (end >= 0) out.h1.push(stripTags(html.slice(i, Math.min(end, i + 4_000))));
    }
    if (RAW_TEXT.has(name)) {
      const end = lower.indexOf(`</${name}`, i);
      const stop = end < 0 ? n : end;
      const content = html.slice(i, stop);
      if (name === "title" && out.title === undefined) out.title = decodeEntities(content).replace(/\s+/g, " ").trim();
      if (name === "script" && attrs.src === undefined) out.inlineScripts.push({ attrs, content });
      const close = end < 0 ? n : html.indexOf(">", end);
      i = close < 0 ? n : close + 1;
    }
  }
  return out;
}
