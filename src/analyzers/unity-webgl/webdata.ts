/**
 * Parser de `UnityWebData1.0` (el contenedor del `.data` de un build Unity WebGL). Puro, sin E/S.
 *
 * Formato (little endian):
 *   "UnityWebData1.0\0"           16 bytes de firma
 *   u32 headerSize                 offset donde termina el índice (y empieza el primer archivo)
 *   repetido hasta headerSize:
 *     u32 offset · u32 size · u32 nameLength · nameLength bytes UTF-8
 *
 * Todo dato del índice es del objetivo: offsets y tamaños se validan contra el buffer, los nombres
 * se marcan si son peligrosos (`..`, absolutos) aunque NUNCA escribimos archivos con ellos.
 */
import { safeEntryName } from "../../core/archive.js";
import { UNITY_LIMITS } from "./limits.js";

export const WEBDATA_MAGIC = "UnityWebData1.0\0";

export interface WebDataEntry {
  /** Nombre crudo del objetivo (NO confiable: pasar por clean() antes de mostrar). */
  rawName: string;
  offset: number;
  size: number;
  /** true si [offset, offset+size) cae dentro del buffer analizado. */
  inBounds: boolean;
  /** Motivo si el nombre es peligroso (zip-slip y afines). */
  unsafeName?: string;
}

export interface WebDataListing {
  ok: boolean;
  /** Motivo si no se pudo leer (firma, header corrupto). */
  error?: string;
  headerSize: number;
  entries: WebDataEntry[];
  /** El índice se cortó por algún tope o porque el buffer termina antes del header. */
  truncated: boolean;
  /** Avisos nuestros (texto confiable). */
  warnings: string[];
}

export function isUnityWebData(buf: Uint8Array): boolean {
  return buf.length >= 16 && Buffer.from(buf.buffer, buf.byteOffset, 16).toString("latin1") === WEBDATA_MAGIC;
}

/**
 * `input` puede ser el archivo entero o solo su comienzo (el índice); `totalLength` es el largo real
 * del `.data` (para validar offsets aunque no tengamos los bytes en memoria).
 */
export function parseUnityWebData(input: Uint8Array, totalLength: number = input.byteLength): WebDataListing {
  const buf = Buffer.from(input.buffer, input.byteOffset, input.byteLength);
  const out: WebDataListing = { ok: false, headerSize: 0, entries: [], truncated: false, warnings: [] };
  if (!isUnityWebData(buf)) {
    out.error = "sin firma UnityWebData1.0";
    return out;
  }
  if (buf.length < 20) {
    out.error = "header incompleto";
    return out;
  }
  const headerSize = buf.readUInt32LE(16);
  out.headerSize = headerSize;
  if (headerSize < 20) {
    out.error = `headerSize ${headerSize} menor que el mínimo (20)`;
    return out;
  }
  let end = headerSize;
  if (headerSize > buf.length) {
    out.warnings.push(
      headerSize > totalLength
        ? `headerSize ${headerSize} supera los ${totalLength} bytes del archivo: índice leído hasta donde alcanza`
        : `índice de ${headerSize} bytes más largo que lo leído (${buf.length}): índice cortado`,
    );
    out.truncated = true;
    end = buf.length;
  }

  let p = 20;
  while (p < end) {
    if (out.entries.length >= UNITY_LIMITS.maxWebDataEntries) {
      out.truncated = true;
      out.warnings.push(`más de ${UNITY_LIMITS.maxWebDataEntries} entradas: índice cortado`);
      break;
    }
    if (p + 12 > end) {
      out.warnings.push(`registro incompleto en el offset ${p}`);
      out.truncated = true;
      break;
    }
    const offset = buf.readUInt32LE(p);
    const size = buf.readUInt32LE(p + 4);
    const nameLen = buf.readUInt32LE(p + 8);
    p += 12;
    if (nameLen > UNITY_LIMITS.maxWebDataNameLength) {
      out.warnings.push(`nombre de ${nameLen} bytes (tope ${UNITY_LIMITS.maxWebDataNameLength}) en el offset ${p - 12}: índice cortado`);
      out.truncated = true;
      break;
    }
    if (p + nameLen > end) {
      out.warnings.push(`nombre fuera del índice en el offset ${p - 12}`);
      out.truncated = true;
      break;
    }
    const rawName = buf.toString("utf8", p, p + nameLen);
    p += nameLen;
    const inBounds = offset >= headerSize && size <= totalLength && offset <= totalLength - size;
    const e: WebDataEntry = { rawName, offset, size, inBounds };
    const safe = safeEntryName(rawName);
    if (safe.name === null) e.unsafeName = safe.reason;
    out.entries.push(e);
  }
  out.ok = true;
  return out;
}

/** Bytes de una entrada (solo si está dentro del buffer). */
export function webDataSlice(input: Uint8Array, e: WebDataEntry): Uint8Array | undefined {
  if (!e.inBounds) return undefined;
  return input.subarray(e.offset, e.offset + e.size);
}

/** Categoría de una entrada conocida del contenedor (para el resumen). */
export function webDataKind(name: string): string {
  if (name === "data.unity3d") return "escenas y assets (UnityFS)";
  if (name.endsWith("global-metadata.dat")) return "metadata IL2CPP";
  if (name.startsWith("Resources/")) return "resources";
  if (name.startsWith("StreamingAssets/")) return "StreamingAssets";
  if (name === "boot.config") return "boot.config";
  if (name.endsWith(".json")) return "json de arranque";
  if (/\.resource$|\.resS$/.test(name)) return "recurso binario";
  return "otro";
}

/** Lee la cabecera UnityFS (`UnityFS\0` u32 formato, versión de bundle, versión de Unity). */
export function parseUnityFsHeader(input: Uint8Array): { format: number; bundleVersion: string; unityVersion: string } | undefined {
  const buf = Buffer.from(input.buffer, input.byteOffset, Math.min(input.byteLength, 256));
  if (buf.length < 16 || buf.toString("latin1", 0, 8) !== "UnityFS\0") return undefined;
  const format = buf.readUInt32BE(8);
  const readZ = (from: number): [string, number] | undefined => {
    const z = buf.indexOf(0, from);
    if (z < 0 || z - from > 64) return undefined;
    return [buf.toString("latin1", from, z), z + 1];
  };
  const a = readZ(12);
  if (!a) return undefined;
  const b = readZ(a[1]);
  if (!b) return undefined;
  if (!/^[\w.]{1,40}$/.test(a[0]) || !/^[\w.]{1,40}$/.test(b[0])) return undefined;
  return { format, bundleVersion: a[0], unityVersion: b[0] };
}

/** `boot.config` → pares clave=valor (texto del objetivo: limpiar antes de mostrar). */
export function parseBootConfig(input: Uint8Array): Array<[string, string]> {
  const text = Buffer.from(input.buffer, input.byteOffset, Math.min(input.byteLength, 64 * 1024)).toString("utf8");
  const out: Array<[string, string]> = [];
  for (const line of text.split(/\r?\n/)) {
    if (out.length >= 200) break;
    const i = line.indexOf("=");
    if (i <= 0) continue;
    out.push([line.slice(0, i).trim(), line.slice(i + 1).trim()]);
  }
  return out;
}
