/**
 * COMPARTIDO entre analizadores (`binary`, `electron`, `ios`, `android`): copia literal de
 * `src/analyzers/ios/plist.ts` del PR #3 (feat/analyzer-mobile), movida acá para no duplicar parsers. Cuando
 * se mergeen ambos PR, `ios`/`android` importan de `../shared/` y borran su copia (DEDUPE PENDIENTE;
 * `tests/shared-dedupe.test.ts` falla si las copias divergen mientras tanto).
 *
 * Property lists de Apple: XML y binario (`bplist00`). Funciones PURAS, sin dependencias.
 *
 * Archivo hostil por diseño:
 *   - bplist: trailer, tabla de offsets y cada referencia se validan contra el buffer; las
 *     referencias circulares se detectan con la pila de objetos en curso, y los DAG con
 *     referencias compartidas (variante «billion laughs») se cortan con un presupuesto de
 *     objetos decodificados (`maxPlistObjects`), no de objetos distintos.
 *   - XML: parser propio del subconjunto plist (sin DTD, sin entidades externas: XXE imposible),
 *     con tope de profundidad y de nodos.
 * Los diccionarios se crean con prototipo nulo (una clave `__proto__` no contamina nada).
 */
import { LIMITS } from "../../core/limits.js";

export type PlistValue = string | number | boolean | null | Uint8Array | PlistValue[] | PlistDict | { uid: number } | { date: string };
export interface PlistDict {
  [key: string]: PlistValue;
}

export class PlistError extends Error {
  override readonly name = "PlistError";
}

/** Registro de los dicts que creamos (prototipo nulo): así se distinguen de `{ uid }` y `{ date }`. */
const DICTS = new WeakSet<object>();

function newDict(): PlistDict {
  const d = Object.create(null) as PlistDict;
  DICTS.add(d);
  return d;
}

/** Solo los dicts creados por `newDict()` (prototipo nulo); `{ uid }` y `{ date }` no lo son. */
export function isDict(v: PlistValue | undefined): v is PlistDict {
  return v !== null && v !== undefined && typeof v === "object" && DICTS.has(v);
}

export function looksLikeBplist(buf: Uint8Array): boolean {
  return buf.length >= 8 && Buffer.from(buf.subarray(0, 6)).toString("latin1") === "bplist";
}

/** Parsea un plist (binario o XML). Lanza PlistError si es inválido. */
export function parsePlist(buf: Uint8Array): PlistValue {
  if (looksLikeBplist(buf)) return parseBplist(buf);
  let text: string;
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) text = Buffer.from(buf.subarray(2)).swap16().toString("utf16le");
  else if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) text = Buffer.from(buf.subarray(2)).toString("utf16le");
  else text = Buffer.from(buf).toString("utf8");
  return parseXmlPlist(text);
}

// ---------------------------------------------------------------------------------------------
// bplist00
// ---------------------------------------------------------------------------------------------

const APPLE_EPOCH_MS = Date.UTC(2001, 0, 1);

export function parseBplist(buf: Uint8Array): PlistValue {
  if (buf.length < 8 + 32 + 1) throw new PlistError("bplist demasiado corto");
  if (Buffer.from(buf.subarray(0, 8)).toString("latin1") !== "bplist00") throw new PlistError("versión de bplist no soportada");
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const t = buf.length - 32;
  const offSize = buf[t + 6]!;
  const refSize = buf[t + 7]!;
  const numObjects = Number(dv.getBigUint64(t + 8));
  const top = Number(dv.getBigUint64(t + 16));
  const tableOff = Number(dv.getBigUint64(t + 24));
  if (offSize < 1 || offSize > 8 || refSize < 1 || refSize > 8) throw new PlistError("tamaños de offset/referencia inválidos");
  if (!Number.isSafeInteger(numObjects) || numObjects < 1 || numObjects > LIMITS.mobile.maxPlistObjects) throw new PlistError("cantidad de objetos inválida");
  if (!Number.isSafeInteger(tableOff) || tableOff < 8 || tableOff + numObjects * offSize > t) throw new PlistError("tabla de offsets fuera del archivo");
  if (!Number.isSafeInteger(top) || top >= numObjects) throw new PlistError("objeto raíz fuera de rango");

  const readUInt = (off: number, size: number): number => {
    if (off < 0 || off + size > buf.length) throw new PlistError("entero fuera del archivo");
    let v = 0;
    for (let i = 0; i < size; i++) v = v * 256 + buf[off + i]!;
    if (!Number.isSafeInteger(v)) throw new PlistError("entero fuera de rango");
    return v;
  };
  const objOffset = (i: number): number => {
    const o = readUInt(tableOff + i * offSize, offSize);
    if (o < 8 || o >= tableOff) throw new PlistError("offset de objeto fuera de rango");
    return o;
  };

  let budget = LIMITS.mobile.maxPlistObjects;
  const inProgress = new Set<number>();

  // Largo de colección/string: nibble, o 0xF + entero que sigue.
  const lenAt = (off: number, nib: number): [number, number] => {
    if (nib !== 0xf) return [nib, off + 1];
    const m = buf[off + 1];
    if (m === undefined || m >> 4 !== 0x1) throw new PlistError("largo extendido inválido");
    const sz = 1 << (m & 0xf);
    if (sz > 8) throw new PlistError("largo extendido demasiado grande");
    return [readUInt(off + 2, sz), off + 2 + sz];
  };

  const decode = (idx: number, depth: number): PlistValue => {
    if (--budget < 0) throw new PlistError("demasiados objetos decodificados (posible bomba de referencias)");
    if (depth > LIMITS.mobile.maxPlistDepth) throw new PlistError("plist demasiado profundo");
    if (inProgress.has(idx)) throw new PlistError("referencia circular");
    const off = objOffset(idx);
    const marker = buf[off]!;
    const type = marker >> 4;
    const nib = marker & 0xf;
    switch (type) {
      case 0x0:
        if (marker === 0x08) return false;
        if (marker === 0x09) return true;
        return null;
      case 0x1: {
        const sz = 1 << nib;
        // Acotado a la zona de objetos (antes de la tabla de offsets), no al fin del archivo.
        if (sz > 16 || off + 1 + sz > tableOff) throw new PlistError("entero truncado o inválido");
        if (sz === 16 || sz === 8) {
          // 16 bytes = entero de 128 bits con signo (alto + bajo); 8 bytes = int64 con signo.
          // Fuera del rango seguro de Number se devuelve como string decimal exacto (sin truncar).
          const v = sz === 16 ? (dv.getBigInt64(off + 1) << 64n) | dv.getBigUint64(off + 9) : dv.getBigInt64(off + 1);
          return v >= BigInt(Number.MIN_SAFE_INTEGER) && v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : v.toString();
        }
        return readUInt(off + 1, sz);
      }
      case 0x2: {
        if (nib === 2 && off + 5 <= tableOff) return dv.getFloat32(off + 1);
        if (nib === 3 && off + 9 <= tableOff) return dv.getFloat64(off + 1);
        throw new PlistError("real inválido");
      }
      case 0x3: {
        if (off + 9 > tableOff) throw new PlistError("fecha inválida");
        const ms = APPLE_EPOCH_MS + dv.getFloat64(off + 1) * 1000;
        return { date: Number.isFinite(ms) && Math.abs(ms) < 8.64e15 ? new Date(ms).toISOString() : "fecha-invalida" };
      }
      case 0x4: {
        const [len, start] = lenAt(off, nib);
        if (start + len > tableOff) throw new PlistError("data fuera del archivo");
        return buf.subarray(start, start + len);
      }
      case 0x5: {
        const [len, start] = lenAt(off, nib);
        if (start + len > tableOff) throw new PlistError("string fuera del archivo");
        return Buffer.from(buf.subarray(start, start + Math.min(len, LIMITS.mobile.maxStringChars))).toString("latin1");
      }
      case 0x6: {
        const [len, start] = lenAt(off, nib);
        if (start + len * 2 > tableOff) throw new PlistError("string UTF-16 fuera del archivo");
        const b = Buffer.from(buf.subarray(start, start + Math.min(len, LIMITS.mobile.maxStringChars) * 2));
        return b.swap16().toString("utf16le");
      }
      case 0x7: {
        const [len, start] = lenAt(off, nib);
        if (start + len > tableOff) throw new PlistError("string UTF-8 fuera del archivo");
        return Buffer.from(buf.subarray(start, start + Math.min(len, LIMITS.mobile.maxStringChars * 4))).toString("utf8");
      }
      case 0x8:
        return { uid: readUInt(off + 1, nib + 1) };
      case 0xa:
      case 0xb:
      case 0xc:
      case 0xd: {
        const [len, start] = lenAt(off, nib);
        if (len > LIMITS.mobile.maxPlistCollection) throw new PlistError("colección demasiado grande");
        const n = type === 0xd ? len * 2 : len;
        if (start + n * refSize > tableOff) throw new PlistError("referencias fuera del archivo");
        const ref = (i: number) => {
          const r = readUInt(start + i * refSize, refSize);
          if (r >= numObjects) throw new PlistError("referencia fuera de rango");
          return r;
        };
        inProgress.add(idx);
        try {
          if (type !== 0xd) {
            const arr: PlistValue[] = [];
            for (let i = 0; i < len; i++) arr.push(decode(ref(i), depth + 1));
            return arr;
          }
          const d = newDict();
          for (let i = 0; i < len; i++) {
            const k = decode(ref(i), depth + 1);
            if (typeof k !== "string") throw new PlistError("clave de dict no es string");
            d[k] = decode(ref(len + i), depth + 1);
          }
          return d;
        } finally {
          inProgress.delete(idx);
        }
      }
      default:
        throw new PlistError(`tipo de objeto desconocido 0x${type.toString(16)}`);
    }
  };
  return decode(top, 0);
}

// ---------------------------------------------------------------------------------------------
// XML
// ---------------------------------------------------------------------------------------------

const ENTITIES: Record<string, string> = { lt: "<", gt: ">", amp: "&", quot: '"', apos: "'" };

function unescapeXml(s: string): string {
  return s.replace(/&(#x[0-9a-fA-F]{1,6}|#\d{1,7}|[a-z]{2,4});/g, (m, e: string) => {
    if (e.startsWith("#x")) {
      const cp = parseInt(e.slice(2), 16);
      return cp <= 0x10ffff ? String.fromCodePoint(cp) : "�";
    }
    if (e.startsWith("#")) {
      const cp = parseInt(e.slice(1), 10);
      return cp <= 0x10ffff ? String.fromCodePoint(cp) : "�";
    }
    return ENTITIES[e] ?? m;
  });
}

export function parseXmlPlist(xml: string): PlistValue {
  let p = 0;
  let nodes = 0;
  const n = xml.length;

  const skipMisc = () => {
    for (;;) {
      while (p < n && /\s/.test(xml[p]!)) p++;
      if (xml.startsWith("<?", p)) {
        const e = xml.indexOf("?>", p);
        if (e < 0) throw new PlistError("<? sin cerrar");
        p = e + 2;
      } else if (xml.startsWith("<!--", p)) {
        const e = xml.indexOf("-->", p);
        if (e < 0) throw new PlistError("comentario sin cerrar");
        p = e + 3;
      } else if (xml.startsWith("<!", p)) {
        // DOCTYPE: se salta sin procesar subconjuntos internos (no hay entidades definidas por el archivo).
        const e = xml.indexOf(">", p);
        if (e < 0) throw new PlistError("<! sin cerrar");
        p = e + 1;
      } else return;
    }
  };

  /** Lee `<name attrs>` o `<name/>`; devuelve [name, selfClosing]. */
  const openTag = (): [string, boolean] => {
    skipMisc();
    if (xml[p] !== "<") throw new PlistError("se esperaba una etiqueta");
    const e = xml.indexOf(">", p);
    if (e < 0) throw new PlistError("etiqueta sin cerrar");
    const inner = xml.slice(p + 1, e);
    p = e + 1;
    const self = inner.endsWith("/");
    const name = /^([A-Za-z][\w.-]*)/.exec(inner)?.[1];
    if (name === undefined) throw new PlistError("nombre de etiqueta inválido");
    return [name, self];
  };

  const textUntilClose = (name: string): string => {
    const close = `</${name}>`;
    const e = xml.indexOf(close, p);
    if (e < 0) throw new PlistError(`falta ${close}`);
    let raw = xml.slice(p, e);
    p = e + close.length;
    if (raw.includes("<![CDATA[")) raw = raw.replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, (_m, c: string) => c.replace(/&/g, "&amp;").replace(/</g, "&lt;"));
    return unescapeXml(raw.length > LIMITS.mobile.maxStringChars * 4 ? raw.slice(0, LIMITS.mobile.maxStringChars * 4) : raw);
  };

  const isClose = (name: string): boolean => {
    skipMisc();
    if (xml.startsWith(`</${name}`, p)) {
      const e = xml.indexOf(">", p);
      if (e < 0) throw new PlistError("cierre sin >");
      p = e + 1;
      return true;
    }
    return false;
  };

  const value = (depth: number): PlistValue => {
    if (depth > LIMITS.mobile.maxPlistDepth) throw new PlistError("plist demasiado profundo");
    if (++nodes > LIMITS.mobile.maxPlistObjects) throw new PlistError("demasiados nodos");
    const [name, self] = openTag();
    switch (name) {
      case "true":
        if (!self) textUntilClose(name);
        return true;
      case "false":
        if (!self) textUntilClose(name);
        return false;
      case "string":
        return self ? "" : textUntilClose(name).slice(0, LIMITS.mobile.maxStringChars);
      case "integer": {
        const t = self ? "" : textUntilClose(name).trim();
        const v = /^0x[0-9a-f]+$/i.test(t) ? parseInt(t, 16) : Number(t);
        if (!Number.isFinite(v)) throw new PlistError("entero inválido");
        return v;
      }
      case "real": {
        const v = Number(self ? "" : textUntilClose(name).trim());
        return Number.isFinite(v) ? v : 0;
      }
      case "date":
        return { date: self ? "" : textUntilClose(name).trim().slice(0, 40) };
      case "data": {
        const t = self ? "" : textUntilClose(name).replace(/\s+/g, "");
        return new Uint8Array(Buffer.from(t, "base64"));
      }
      case "array": {
        const arr: PlistValue[] = [];
        if (self) return arr;
        while (!isClose("array")) {
          if (arr.length >= LIMITS.mobile.maxPlistCollection) throw new PlistError("array demasiado grande");
          arr.push(value(depth + 1));
        }
        return arr;
      }
      case "dict": {
        const d = newDict();
        if (self) return d;
        let count = 0;
        while (!isClose("dict")) {
          if (++count > LIMITS.mobile.maxPlistCollection) throw new PlistError("dict demasiado grande");
          const [k, kSelf] = openTag();
          if (k !== "key") throw new PlistError("se esperaba <key>");
          const key = kSelf ? "" : textUntilClose("key");
          d[key] = value(depth + 1);
        }
        return d;
      }
      default:
        throw new PlistError(`etiqueta plist desconocida <${name.slice(0, 20)}>`);
    }
  };

  const [root, self] = openTag();
  if (root !== "plist") {
    // Algunos generadores omiten <plist>: retrocedemos y leemos el valor directo.
    p = 0;
    return value(0);
  }
  if (self) return null;
  const v = value(0);
  return v;
}

// ---------------------------------------------------------------------------------------------
// Accesos tipados
// ---------------------------------------------------------------------------------------------

export function str(d: PlistDict | undefined, k: string): string | undefined {
  const v = d?.[k];
  return typeof v === "string" ? v : typeof v === "number" ? String(v) : undefined;
}

export function bool(d: PlistDict | undefined, k: string): boolean | undefined {
  const v = d?.[k];
  if (typeof v === "boolean") return v;
  if (v === "YES" || v === "true") return true;
  if (v === "NO" || v === "false") return false;
  return undefined;
}

export function arr(d: PlistDict | undefined, k: string): PlistValue[] {
  const v = d?.[k];
  return Array.isArray(v) ? v : [];
}

export function dict(d: PlistDict | undefined, k: string): PlistDict | undefined {
  const v = d?.[k];
  return isDict(v) ? v : undefined;
}

/** Vista JSON segura (sin Uint8Array crudos, sin recursión infinita) para poner en `data`. */
export function toJsonSafe(v: PlistValue, map: (s: string) => string, depth = 0, budget = { n: 5_000 }): unknown {
  if (--budget.n < 0 || depth > 16) return "…";
  if (v === null || typeof v === "boolean" || typeof v === "number") return v;
  if (typeof v === "string") return map(v);
  if (v instanceof Uint8Array) return `<data ${v.length} bytes>`;
  if (Array.isArray(v)) return v.slice(0, 200).map((x) => toJsonSafe(x, map, depth + 1, budget));
  if (!isDict(v)) {
    const x = v as { uid?: number; date?: string };
    return x.uid !== undefined ? { uid: x.uid } : (x.date ?? null);
  }
  const d: PlistDict = v;
  // Prototipo nulo: una clave «__proto__» queda como propiedad propia, no cambia el prototipo.
  const out = Object.create(null) as Record<string, unknown>;
  for (const k of Object.keys(d).slice(0, 300)) out[map(k)] = toJsonSafe(d[k]!, map, depth + 1, budget);
  return out;
}
