/**
 * Decodificador de XML binario de Android (AXML: AndroidManifest.xml y res/*.xml compilados) y
 * del manifiesto en protobuf de un .aab (formato aapt2). Funciones PURAS, sin dependencias.
 *
 * AXML = secuencia de chunks `ResChunk_header { u16 type, u16 headerSize, u32 size }`:
 *   0x0003 XML (contenedor) · 0x0001 string pool (UTF-8 o UTF-16) · 0x0180 resource map ·
 *   0x0100/0x0101 namespace · 0x0102/0x0103 start/end element · 0x0104 CDATA.
 *
 * Archivo hostil por diseño: todo offset y largo se valida; un chunk con tamaño falso corta el
 * recorrido y queda anotado en `warnings` (análisis parcial), nunca lanza fuera de `decodeAxml`.
 * Si el nombre de un atributo está vacío u ofuscado, se recupera por su id de recurso
 * (`android:exported` = 0x01010010, etc.) con la tabla `ANDROID_ATTR_IDS`.
 */
import { LIMITS } from "../../core/limits.js";

export type XmlValue = string | number | boolean | null;

export interface XmlAttr {
  /** Nombre local (`exported`), recuperado por id de recurso si venía vacío. */
  name: string;
  /** URI del namespace (`http://schemas.android.com/apk/res/android`) o "". */
  ns: string;
  /** Id de recurso del atributo (0x0101xxxx para los de Android), si se conoce. */
  resId?: number;
  /** Valor tipado; las referencias se representan como `@0x7f…`. */
  value: XmlValue;
}

export interface XmlElement {
  name: string;
  attrs: XmlAttr[];
  children: XmlElement[];
  /** Texto (CDATA) directo del elemento, si tiene. */
  text?: string;
}

export interface XmlDoc {
  root: XmlElement | null;
  /** Problemas encontrados (archivo truncado, offsets fuera, etc.). Mensajes nuestros. */
  warnings: string[];
  /** true si se cortó por un tope (cantidad de elementos, profundidad, etc.). */
  capped: boolean;
}

export const ANDROID_NS = "http://schemas.android.com/apk/res/android";

/** Ids de recurso de atributos `android:` que nos importan (framework, estables entre versiones). */
export const ANDROID_ATTR_IDS: Readonly<Record<number, string>> = Object.freeze({
  0x01010001: "label",
  0x01010002: "icon",
  0x01010003: "name",
  0x01010006: "permission",
  0x01010007: "readPermission",
  0x01010008: "writePermission",
  0x01010009: "protectionLevel",
  0x0101000e: "enabled",
  0x0101000f: "debuggable",
  0x01010010: "exported",
  0x01010011: "process",
  0x01010018: "authorities",
  0x0101001b: "grantUriPermissions",
  0x0101001c: "priority",
  0x01010026: "mimeType",
  0x01010027: "scheme",
  0x01010028: "host",
  0x01010029: "port",
  0x0101002a: "path",
  0x0101002b: "pathPrefix",
  0x0101002c: "pathPattern",
  0x01010202: "targetActivity",
  0x0101020c: "minSdkVersion",
  0x0101021b: "versionCode",
  0x0101021c: "versionName",
  0x01010270: "targetSdkVersion",
  0x01010271: "maxSdkVersion",
  0x01010280: "allowBackup",
  0x010104ea: "extractNativeLibs",
  0x010104ec: "usesCleartextTraffic",
  0x010104ee: "autoVerify",
  0x01010527: "networkSecurityConfig",
});

const hex8 = (n: number) => `0x${(n >>> 0).toString(16).padStart(8, "0")}`;

// ---------------------------------------------------------------------------------------------
// String pool
// ---------------------------------------------------------------------------------------------

export class StringPool {
  private readonly cache = new Map<number, string>();
  bad = 0;

  constructor(
    private readonly buf: Uint8Array,
    /** Offsets absolutos de cada string (ya validados contra el chunk). */
    private readonly offsets: Int32Array,
    private readonly utf8: boolean,
    private readonly end: number,
  ) {}

  get size(): number {
    return this.offsets.length;
  }

  /** String `i`, o "" si el índice/offset es inválido (se cuenta en `bad`). */
  get(i: number): string {
    if (!Number.isInteger(i) || i < 0 || i >= this.offsets.length) return "";
    const hit = this.cache.get(i);
    if (hit !== undefined) return hit;
    const s = this.decode(this.offsets[i]!);
    if (this.cache.size < 50_000) this.cache.set(i, s);
    return s;
  }

  private decode(off: number): string {
    const b = this.buf;
    const max = LIMITS.mobile.maxStringChars;
    if (off < 0 || off >= this.end) {
      this.bad++;
      return "";
    }
    if (this.utf8) {
      let p = off;
      // largo en UTF-16 (se ignora) y luego largo en bytes, cada uno 1 o 2 bytes.
      const skip = (): number => {
        if (p >= this.end) return -1;
        const a = b[p++]!;
        if ((a & 0x80) === 0) return a;
        if (p >= this.end) return -1;
        return ((a & 0x7f) << 8) | b[p++]!;
      };
      if (skip() < 0) return this.fail();
      const len = skip();
      if (len < 0 || p + len > this.end) return this.fail();
      return Buffer.from(b.subarray(p, p + Math.min(len, max * 4))).toString("utf8").slice(0, max);
    }
    let p = off;
    if (p + 2 > this.end) return this.fail();
    let len = b[p]! | (b[p + 1]! << 8);
    p += 2;
    if (len & 0x8000) {
      if (p + 2 > this.end) return this.fail();
      len = ((len & 0x7fff) << 16) | (b[p]! | (b[p + 1]! << 8));
      p += 2;
    }
    if (p + len * 2 > this.end) return this.fail();
    const n = Math.min(len, max);
    let s = "";
    for (let i = 0; i < n; i++) s += String.fromCharCode(b[p + i * 2]! | (b[p + i * 2 + 1]! << 8));
    return s;
  }

  private fail(): string {
    this.bad++;
    return "";
  }
}

/** Parsea un chunk de string pool que empieza en `start` (tipo 0x0001). Lanza si el encabezado miente. */
export function parseStringPool(buf: Uint8Array, start: number, chunkSize: number, headerSize: number): StringPool {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const end = start + chunkSize;
  if (headerSize < 28 || start + headerSize > end) throw new Error("string pool: encabezado inválido");
  const count = dv.getUint32(start + 8, true);
  const flags = dv.getUint32(start + 16, true);
  const stringsStart = dv.getUint32(start + 20, true);
  if (count > LIMITS.mobile.maxPoolStrings) throw new Error("string pool: demasiados strings");
  const offTable = start + headerSize;
  if (offTable + count * 4 > end) throw new Error("string pool: tabla de offsets fuera del chunk");
  const base = start + stringsStart;
  if (count > 0 && (stringsStart === 0 || base > end)) throw new Error("string pool: inicio de strings fuera del chunk");
  const offsets = new Int32Array(count);
  for (let i = 0; i < count; i++) {
    const o = dv.getUint32(offTable + i * 4, true);
    offsets[i] = base + o < end ? base + o : -1;
  }
  return new StringPool(buf, offsets, (flags & 0x100) !== 0, end);
}

// ---------------------------------------------------------------------------------------------
// AXML
// ---------------------------------------------------------------------------------------------

function typedValue(pool: StringPool, dataType: number, data: number, rawIdx: number): XmlValue {
  switch (dataType) {
    case 0x00:
      return rawIdx !== 0xffffffff ? pool.get(rawIdx) : null;
    case 0x01:
      return `@${hex8(data)}`;
    case 0x02:
      return `?${hex8(data)}`;
    case 0x03:
      return pool.get(data);
    case 0x04: {
      const f = new DataView(new ArrayBuffer(4));
      f.setUint32(0, data >>> 0);
      return f.getFloat32(0);
    }
    case 0x10:
      return data | 0;
    case 0x11:
      return data >>> 0;
    case 0x12:
      return data !== 0;
    default:
      if (dataType >= 0x1c && dataType <= 0x1f) return `#${(data >>> 0).toString(16).padStart(8, "0")}`;
      if (rawIdx !== 0xffffffff) return pool.get(rawIdx);
      return `${dataType}:${hex8(data)}`;
  }
}

/** Primeros bytes de un AXML: `03 00 08 00`. */
export function looksLikeAxml(buf: Uint8Array): boolean {
  return buf.length >= 8 && buf[0] === 0x03 && buf[1] === 0x00 && buf[2] === 0x08 && buf[3] === 0x00;
}

/**
 * Decodifica un AXML. Nunca lanza: lo que no se pudo leer queda en `warnings`.
 * Devuelve el primer elemento raíz (Android solo admite uno).
 */
export function decodeAxml(buf: Uint8Array): XmlDoc {
  const warnings: string[] = [];
  const warn = (w: string) => {
    if (warnings.length < 50) warnings.push(w);
  };
  const doc: XmlDoc = { root: null, warnings, capped: false };
  if (buf.length < 8) {
    warn("AXML demasiado corto");
    return doc;
  }
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const fileType = dv.getUint16(0, true);
  const fileHeader = dv.getUint16(2, true);
  const fileSize = dv.getUint32(4, true);
  if (fileType !== 0x0003) warn(`tipo de archivo inesperado 0x${fileType.toString(16)} (se intenta igual)`);
  if (fileSize > buf.length) warn("el encabezado declara más bytes que el archivo (truncado)");
  const limit = Math.min(Math.max(fileSize, 8), buf.length);

  let pool: StringPool | null = null;
  let resMap: Uint32Array = new Uint32Array(0);
  const stack: XmlElement[] = [];
  let elements = 0;
  let chunks = 0;
  let p = fileHeader >= 8 && fileHeader <= limit ? fileHeader : 8;

  while (p + 8 <= limit) {
    if (++chunks > LIMITS.mobile.maxXmlChunks) {
      doc.capped = true;
      warn("demasiados chunks");
      break;
    }
    const type = dv.getUint16(p, true);
    const headerSize = dv.getUint16(p + 2, true);
    const size = dv.getUint32(p + 4, true);
    if (size < 8 || headerSize < 8 || headerSize > size || p + size > limit) {
      warn(`chunk 0x${type.toString(16)} con tamaño inválido en offset ${p}: se corta el análisis`);
      break;
    }
    try {
      if (type === 0x0001) {
        if (pool === null) pool = parseStringPool(buf, p, size, headerSize);
      } else if (type === 0x0180) {
        const n = Math.min((size - headerSize) >>> 2, LIMITS.mobile.maxPoolStrings);
        resMap = new Uint32Array(n);
        for (let i = 0; i < n; i++) resMap[i] = dv.getUint32(p + headerSize + i * 4, true);
      } else if (type === 0x0102) {
        if (pool === null) throw new Error("elemento antes del string pool");
        const ext = p + headerSize;
        if (ext + 20 > p + size) throw new Error("start element truncado");
        const nameIdx = dv.getUint32(ext + 4, true);
        const attrStart = dv.getUint16(ext + 8, true);
        const attrSize = dv.getUint16(ext + 10, true);
        const attrCount = dv.getUint16(ext + 12, true);
        const el: XmlElement = { name: pool.get(nameIdx), attrs: [], children: [] };
        if (attrSize < 20 && attrCount > 0) throw new Error("tamaño de atributo inválido");
        const n = Math.min(attrCount, LIMITS.mobile.maxXmlAttributes);
        if (attrCount > n) doc.capped = true;
        for (let i = 0; i < n; i++) {
          const a = ext + attrStart + i * attrSize;
          if (a + 20 > p + size) {
            warn("atributos fuera del chunk");
            break;
          }
          const nsIdx = dv.getUint32(a, true);
          const aName = dv.getUint32(a + 4, true);
          const raw = dv.getUint32(a + 8, true);
          const dataType = buf[a + 15]!;
          const data = dv.getUint32(a + 16, true);
          const resId = aName < resMap.length ? resMap[aName] : undefined;
          let name = pool.get(aName);
          const known = resId !== undefined ? ANDROID_ATTR_IDS[resId] : undefined;
          // Nombre vacío u ofuscado (no identificador) → se recupera por id de recurso.
          if (known !== undefined && (name === "" || !/^[A-Za-z_][\w.-]*$/.test(name))) name = known;
          const attr: XmlAttr = { name, ns: nsIdx === 0xffffffff ? "" : pool.get(nsIdx), value: typedValue(pool, dataType, data, raw) };
          if (resId !== undefined && resId !== 0) attr.resId = resId;
          el.attrs.push(attr);
        }
        if (++elements > LIMITS.mobile.maxXmlElements) {
          doc.capped = true;
          warn("demasiados elementos");
          break;
        }
        const parent = stack[stack.length - 1];
        if (parent !== undefined) parent.children.push(el);
        else if (doc.root === null) doc.root = el;
        if (stack.length >= LIMITS.mobile.maxXmlDepth) {
          doc.capped = true;
          warn("XML demasiado profundo");
          break;
        }
        stack.push(el);
      } else if (type === 0x0103) {
        stack.pop();
      } else if (type === 0x0104 && pool !== null) {
        const top = stack[stack.length - 1];
        if (top !== undefined && p + headerSize + 4 <= p + size) {
          const t = pool.get(dv.getUint32(p + headerSize, true));
          top.text = ((top.text ?? "") + t).slice(0, LIMITS.mobile.maxStringChars);
        }
      }
      // 0x0100/0x0101 (namespaces), 0x0104 (CDATA) y desconocidos: se saltan por su tamaño.
    } catch (err) {
      warn(err instanceof Error ? err.message : "chunk ilegible");
      if (type === 0x0001) break;
    }
    p += size;
  }
  if (pool !== null && pool.bad > 0) warn(`${pool.bad} strings con offset inválido`);
  if (doc.root === null) warn("sin elemento raíz");
  return doc;
}

// ---------------------------------------------------------------------------------------------
// Protobuf (aapt2, manifiesto de .aab)
// ---------------------------------------------------------------------------------------------

interface PField {
  no: number;
  wire: number;
  /** Para wire 0/1/5: valor numérico. */
  num: number;
  /** Para wire 2: rango del contenido. */
  start: number;
  end: number;
}

function* fields(buf: Uint8Array, start: number, end: number): Generator<PField> {
  let p = start;
  const varint = (): number => {
    let v = 0;
    let mul = 1;
    for (let i = 0; i < 10; i++) {
      if (p >= end) throw new Error("varint truncado");
      const b = buf[p++]!;
      v += (b & 0x7f) * mul;
      if ((b & 0x80) === 0) return v;
      mul *= 128;
    }
    throw new Error("varint demasiado largo");
  };
  while (p < end) {
    const key = varint();
    const no = Math.floor(key / 8);
    const wire = key % 8;
    if (wire === 0) yield { no, wire, num: varint(), start: 0, end: 0 };
    else if (wire === 1) {
      if (p + 8 > end) throw new Error("fixed64 truncado");
      p += 8;
      yield { no, wire, num: 0, start: p - 8, end: p };
    } else if (wire === 5) {
      if (p + 4 > end) throw new Error("fixed32 truncado");
      const v = buf[p]! | (buf[p + 1]! << 8) | (buf[p + 2]! << 16) | (buf[p + 3]! << 24);
      p += 4;
      yield { no, wire, num: v >>> 0, start: p - 4, end: p };
    } else if (wire === 2) {
      const len = varint();
      if (p + len > end) throw new Error("campo fuera del mensaje");
      p += len;
      yield { no, wire, num: len, start: p - len, end: p };
    } else throw new Error(`wire type ${wire} no soportado`);
  }
}

function pstr(buf: Uint8Array, f: PField): string {
  return Buffer.from(buf.subarray(f.start, Math.min(f.end, f.start + LIMITS.mobile.maxStringChars * 4))).toString("utf8").slice(0, LIMITS.mobile.maxStringChars);
}

function protoItem(buf: Uint8Array, start: number, end: number): XmlValue | undefined {
  for (const f of fields(buf, start, end)) {
    if (f.no === 1 && f.wire === 2) {
      for (const r of fields(buf, f.start, f.end)) if (r.no === 2 && r.wire === 0) return `@${hex8(r.num)}`;
      return "@ref";
    }
    if ((f.no === 2 || f.no === 3) && f.wire === 2) {
      for (const s of fields(buf, f.start, f.end)) if (s.no === 1 && s.wire === 2) return pstr(buf, s);
    }
    if (f.no === 7 && f.wire === 2) {
      for (const pr of fields(buf, f.start, f.end)) {
        if (pr.no === 8 && pr.wire === 0) return pr.num !== 0;
        if (pr.no === 6 && pr.wire === 0) return pr.num | 0;
        if (pr.no === 7 && pr.wire === 0) return pr.num >>> 0;
        if (pr.no === 1 || pr.no === 2) return null;
      }
    }
  }
  return undefined;
}

/**
 * Decodifica el manifiesto protobuf de un .aab (`base/manifest/AndroidManifest.xml`) al mismo
 * árbol que `decodeAxml`. Nunca lanza.
 */
export function decodeProtoXml(buf: Uint8Array): XmlDoc {
  const warnings: string[] = [];
  const doc: XmlDoc = { root: null, warnings, capped: false };
  let elements = 0;
  const node = (start: number, end: number, depth: number): XmlElement | null => {
    if (depth > LIMITS.mobile.maxXmlDepth || ++elements > LIMITS.mobile.maxXmlElements) {
      doc.capped = true;
      return null;
    }
    for (const f of fields(buf, start, end)) {
      if (f.no === 1 && f.wire === 2) return element(f.start, f.end, depth);
    }
    return null;
  };
  const element = (start: number, end: number, depth: number): XmlElement => {
    const el: XmlElement = { name: "", attrs: [], children: [] };
    for (const f of fields(buf, start, end)) {
      if (f.wire !== 2) continue;
      if (f.no === 3) el.name = pstr(buf, f);
      else if (f.no === 4 && el.attrs.length < LIMITS.mobile.maxXmlAttributes) {
        const a: XmlAttr = { name: "", ns: "", value: null };
        let str: string | undefined;
        let typed: XmlValue | undefined;
        for (const af of fields(buf, f.start, f.end)) {
          if (af.no === 1 && af.wire === 2) a.ns = pstr(buf, af);
          else if (af.no === 2 && af.wire === 2) a.name = pstr(buf, af);
          else if (af.no === 3 && af.wire === 2) str = pstr(buf, af);
          else if (af.no === 5 && af.wire === 0) a.resId = af.num >>> 0;
          else if (af.no === 6 && af.wire === 2) typed = protoItem(buf, af.start, af.end);
        }
        const known = a.resId !== undefined ? ANDROID_ATTR_IDS[a.resId] : undefined;
        if (known !== undefined && (a.name === "" || !/^[A-Za-z_][\w.-]*$/.test(a.name))) a.name = known;
        a.value = typed !== undefined ? typed : (str ?? null);
        el.attrs.push(a);
      } else if (f.no === 5) {
        let isText = false;
        for (const nf of fields(buf, f.start, f.end)) {
          if (nf.no === 2 && nf.wire === 2) {
            el.text = ((el.text ?? "") + pstr(buf, nf)).slice(0, LIMITS.mobile.maxStringChars);
            isText = true;
          }
        }
        if (isText) continue;
        const c = node(f.start, f.end, depth + 1);
        if (c !== null) el.children.push(c);
      }
    }
    return el;
  };
  try {
    doc.root = node(0, buf.length, 0);
  } catch (err) {
    warnings.push(err instanceof Error ? `protobuf: ${err.message}` : "protobuf ilegible");
  }
  if (doc.root === null && warnings.length === 0) warnings.push("sin elemento raíz");
  return doc;
}

// ---------------------------------------------------------------------------------------------
// Utilidades sobre el árbol
// ---------------------------------------------------------------------------------------------

/** Valor del atributo `name` (cualquier namespace, prioriza `android:`). */
export function attr(el: XmlElement, name: string): XmlValue | undefined {
  let fallback: XmlAttr | undefined;
  for (const a of el.attrs) {
    if (a.name !== name) continue;
    if (a.ns === ANDROID_NS) return a.value;
    fallback ??= a;
  }
  return fallback?.value;
}

export function attrStr(el: XmlElement, name: string): string | undefined {
  const v = attr(el, name);
  if (v === undefined || v === null) return undefined;
  return String(v);
}

/** Booleano tolerante: typed bool, "true"/"false", o undefined si no está / es referencia. */
export function attrBool(el: XmlElement, name: string): boolean | undefined {
  const v = attr(el, name);
  if (typeof v === "boolean") return v;
  if (v === "true") return true;
  if (v === "false") return false;
  if (typeof v === "number") return v !== 0;
  return undefined;
}

export function attrInt(el: XmlElement, name: string): number | undefined {
  const v = attr(el, name);
  if (typeof v === "number" && Number.isFinite(v)) return Math.trunc(v);
  if (typeof v === "string" && /^-?\d{1,10}$/.test(v)) return Number(v);
  return undefined;
}

export function* walkElements(root: XmlElement, maxDepth = LIMITS.mobile.maxXmlDepth): Generator<XmlElement> {
  const stack: Array<[XmlElement, number]> = [[root, 0]];
  while (stack.length > 0) {
    const [el, d] = stack.pop()!;
    yield el;
    if (d >= maxDepth) continue;
    for (let i = el.children.length - 1; i >= 0; i--) stack.push([el.children[i]!, d + 1]);
  }
}
