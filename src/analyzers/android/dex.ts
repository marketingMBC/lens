/**
 * Lectura mínima de un .dex: encabezado, tabla de strings y tabla de tipos. NO desensambla
 * bytecode ni recorre métodos. Función PURA; todo offset se valida contra el buffer.
 *
 * Con los descriptores de tipos (`Lcom/google/firebase/FirebaseApp;`) detectamos SDKs de
 * terceros por prefijo de paquete, y con los strings buscamos endpoints y claves.
 */
import { LIMITS } from "../../core/limits.js";

export interface DexInfo {
  version: string;
  fileSize: number;
  stringCount: number;
  typeCount: number;
  classDefCount: number;
  /** Strings leídos (puede ser menos que `stringCount` si se alcanzó el tope). */
  strings: string[];
  /** Descriptores de tipo `L…;` (solo clases, sin arrays ni primitivos). */
  classTypes: string[];
  capped: boolean;
  warnings: string[];
}

export function looksLikeDex(buf: Uint8Array): boolean {
  return buf.length >= 0x70 && buf[0] === 0x64 && buf[1] === 0x65 && buf[2] === 0x78 && buf[3] === 0x0a && buf[7] === 0x00;
}

/** MUTF-8 → string (acotado). Devuelve null si el byte de inicio está fuera. */
function readMutf8(buf: Uint8Array, off: number, maxChars: number): string | null {
  if (off < 0 || off >= buf.length) return null;
  let p = off;
  // uleb128 utf16_size (se ignora; nos guiamos por el 0 final)
  for (let i = 0; i < 5; i++) {
    if (p >= buf.length) return null;
    if ((buf[p++]! & 0x80) === 0) break;
  }
  const units: number[] = [];
  let s = "";
  while (p < buf.length) {
    const a = buf[p]!;
    if (a === 0) break;
    let cu: number;
    if (a < 0x80) {
      cu = a;
      p += 1;
    } else if ((a & 0xe0) === 0xc0 && p + 1 < buf.length) {
      cu = ((a & 0x1f) << 6) | (buf[p + 1]! & 0x3f);
      p += 2;
    } else if ((a & 0xf0) === 0xe0 && p + 2 < buf.length) {
      cu = ((a & 0x0f) << 12) | ((buf[p + 1]! & 0x3f) << 6) | (buf[p + 2]! & 0x3f);
      p += 3;
    } else {
      cu = 0xfffd;
      p += 1;
    }
    if (units.length < maxChars) units.push(cu);
    if (units.length >= 4096) {
      s += String.fromCharCode(...units);
      units.length = 0;
      if (s.length >= maxChars) break;
    }
  }
  s += String.fromCharCode(...units);
  return s.slice(0, maxChars).toWellFormed();
}

/** Parsea encabezado + strings + tipos. Nunca lanza: los problemas van a `warnings`. */
export function parseDex(buf: Uint8Array): DexInfo {
  const info: DexInfo = { version: "", fileSize: 0, stringCount: 0, typeCount: 0, classDefCount: 0, strings: [], classTypes: [], capped: false, warnings: [] };
  if (!looksLikeDex(buf)) {
    info.warnings.push("no es un DEX (magic inválido)");
    return info;
  }
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  info.version = String.fromCharCode(buf[4]!, buf[5]!, buf[6]!);
  info.fileSize = dv.getUint32(32, true);
  const endian = dv.getUint32(40, true);
  if (endian !== 0x12345678) {
    info.warnings.push("endian_tag no estándar: no se lee");
    return info;
  }
  info.stringCount = dv.getUint32(56, true);
  const stringIdsOff = dv.getUint32(60, true);
  info.typeCount = dv.getUint32(64, true);
  const typeIdsOff = dv.getUint32(68, true);
  info.classDefCount = dv.getUint32(96, true);
  if (info.fileSize !== buf.length) info.warnings.push("file_size del encabezado no coincide con el archivo");

  const nStrings = Math.min(info.stringCount, LIMITS.mobile.maxDexStrings);
  if (nStrings < info.stringCount) info.capped = true;
  if (stringIdsOff + nStrings * 4 > buf.length) {
    info.warnings.push("tabla string_ids fuera del archivo");
    return info;
  }
  let bad = 0;
  const strings: string[] = Array.from({ length: nStrings }, () => "");
  for (let i = 0; i < nStrings; i++) {
    const s = readMutf8(buf, dv.getUint32(stringIdsOff + i * 4, true), LIMITS.mobile.maxStringChars);
    if (s === null) bad++;
    strings[i] = s ?? "";
  }
  info.strings = strings;
  if (bad > 0) info.warnings.push(`${bad} strings con offset fuera del archivo`);

  const nTypes = Math.min(info.typeCount, LIMITS.mobile.maxDexTypes);
  if (nTypes < info.typeCount) info.capped = true;
  if (typeIdsOff + nTypes * 4 > buf.length) {
    info.warnings.push("tabla type_ids fuera del archivo");
    return info;
  }
  for (let i = 0; i < nTypes; i++) {
    const idx = dv.getUint32(typeIdsOff + i * 4, true);
    const d = idx < strings.length ? strings[idx]! : "";
    if (d.startsWith("L") && d.endsWith(";")) info.classTypes.push(d);
  }
  return info;
}

/** `Lcom/foo/Bar;` → `com.foo.Bar`. */
export function descriptorToClass(d: string): string {
  return d.slice(1, -1).replace(/\//g, ".");
}
