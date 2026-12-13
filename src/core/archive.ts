/**
 * Lectura segura de archivos comprimidos: zip (y por extensión apk, aab, ipa, jar) y asar
 * (SPEC §2.4).
 *
 * Zip: leemos el directorio central NOSOTROS (no confiamos en `unzipSync`, que descomprime todo
 * en memoria y cree en los tamaños declarados) y descomprimimos cada entrada con el inflador en
 * streaming de fflate, empujando trozos de 4 KiB y contando bytes REALES de salida. Cortamos si:
 *   - la entrada supera su tamaño declarado (miente) o `maxEntryBytes`;
 *   - el total supera `maxTotalBytes`;
 *   - la razón AGREGADA (inflado acumulado / comprimido acumulado) supera `maxRatio`;
 *   - lo inflado en total supera `maxRatio × tamaño del zip` (cota absoluta);
 *   - dos entradas comparten bytes (entradas solapadas). Para que estas dos reglas valgan entre
 *     entradas, compartí UN presupuesto (`newBudget()`) en todas las lecturas del mismo zip.
 *   - la razón descomprimido/comprimido supera `maxRatio` (zip bomb).
 * Los nombres se validan contra zip-slip (`..`, absolutos, `\`, unidad `C:`, nulos) y los
 * symlinks NUNCA se extraen.
 *
 * Asar (Electron): header pickle + JSON propio, parser escrito acá (sin dependencias). Mismos
 * límites de nombres, cantidad, profundidad y offsets dentro del archivo.
 */
import { Inflate } from "fflate";
import * as zlib from "node:zlib";

import { type RunDir, writeRunFile } from "./jail.js";
import { LIMITS } from "./limits.js";

export class ArchiveError extends Error {
  override readonly name = "ArchiveError";
  /** `budget`: tope GLOBAL alcanzado (total o razón agregada): no tiene sentido seguir con más entradas. */
  constructor(
    message: string,
    readonly scope: "entry" | "budget" = "entry",
  ) {
    super(message);
  }
}

// ---------------------------------------------------------------------------------------------
// Nombres seguros (anti zip-slip)
// ---------------------------------------------------------------------------------------------

/**
 * Normaliza el nombre de una entrada. Devuelve `null` (con motivo) si es peligroso:
 * absoluto, con `..`, con unidad de Windows, con byte nulo, vacío o demasiado largo.
 */
export function safeEntryName(raw: string): { name: string } | { name: null; reason: string } {
  if (raw.length === 0) return { name: null, reason: "nombre vacío" };
  if (raw.length > LIMITS.archive.maxNameLength) return { name: null, reason: "nombre demasiado largo" };
  if (raw.includes("\0")) return { name: null, reason: "byte nulo en el nombre" };
  const s = raw.replace(/\\/g, "/");
  if (s.startsWith("/")) return { name: null, reason: "ruta absoluta" };
  if (/^[a-zA-Z]:/.test(s)) return { name: null, reason: "unidad de Windows" };
  const parts = s.split("/").filter((p) => p !== "" && p !== ".");
  if (parts.some((p) => p === "..")) return { name: null, reason: "contiene .." };
  if (parts.length === 0) return { name: null, reason: "nombre vacío" };
  return { name: parts.join("/") + (s.endsWith("/") ? "/" : "") };
}

// ---------------------------------------------------------------------------------------------
// ZIP
// ---------------------------------------------------------------------------------------------

export interface ZipEntry {
  /** Nombre tal como viene en el zip (del objetivo: NO confiable). */
  rawName: string;
  /** Nombre normalizado y seguro, o null si se rechazó. */
  name: string | null;
  rejectReason?: string;
  isDir: boolean;
  isSymlink: boolean;
  encrypted: boolean;
  /** 0 = stored, 8 = deflate; otros no se soportan. */
  method: number;
  compressedSize: number;
  /** Tamaño DECLARADO (puede mentir). */
  size: number;
  crc32: number;
  localHeaderOffset: number;
}

export interface ZipListing {
  entries: ZipEntry[];
  limitsHit: string[];
  /** Entradas rechazadas por nombre (zip-slip) o tipo. */
  rejected: number;
}

const SIG_EOCD = 0x06054b50;
const SIG_EOCD64 = 0x06064b50;
const SIG_EOCD64_LOC = 0x07064b50;
const SIG_CEN = 0x02014b50;
const SIG_LOC = 0x04034b50;

function u64(buf: Buffer, off: number): number {
  const v = buf.readBigUInt64LE(off);
  if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new ArchiveError("valor zip64 fuera de rango");
  return Number(v);
}

function findEocd(buf: Buffer): number {
  // El EOCD mide 22 bytes + comentario (≤ 65535). Buscamos hacia atrás.
  const min = Math.max(0, buf.length - 22 - 0xffff);
  for (let i = buf.length - 22; i >= min; i--) {
    if (buf.readUInt32LE(i) === SIG_EOCD) return i;
  }
  throw new ArchiveError("no es un zip (sin fin de directorio central)");
}

/** Lista las entradas de un zip sin descomprimir nada. */
export function listZip(buf: Buffer): ZipListing {
  if (buf.length < 22) throw new ArchiveError("zip demasiado corto");
  const eocd = findEocd(buf);
  let total = buf.readUInt16LE(eocd + 10);
  let cdSize = buf.readUInt32LE(eocd + 12);
  let cdOffset = buf.readUInt32LE(eocd + 16);

  if (total === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
    const loc = eocd - 20;
    if (loc < 0 || buf.readUInt32LE(loc) !== SIG_EOCD64_LOC) throw new ArchiveError("zip64 sin localizador");
    const e64 = u64(buf, loc + 8);
    if (e64 + 56 > buf.length || buf.readUInt32LE(e64) !== SIG_EOCD64) throw new ArchiveError("zip64 EOCD inválido");
    total = u64(buf, e64 + 32);
    cdSize = u64(buf, e64 + 40);
    cdOffset = u64(buf, e64 + 48);
  }
  if (cdOffset + cdSize > buf.length) throw new ArchiveError("directorio central fuera del archivo");

  const limitsHit: string[] = [];
  const entries: ZipEntry[] = [];
  let rejected = 0;
  let p = cdOffset;
  const end = cdOffset + cdSize;
  for (let i = 0; i < total && p + 46 <= end; i++) {
    if (entries.length >= LIMITS.archive.maxEntries) {
      limitsHit.push(`archive.maxEntries=${LIMITS.archive.maxEntries}`);
      break;
    }
    if (buf.readUInt32LE(p) !== SIG_CEN) throw new ArchiveError("entrada de directorio central corrupta");
    const madeBy = buf.readUInt16LE(p + 4) >> 8;
    const flags = buf.readUInt16LE(p + 8);
    const method = buf.readUInt16LE(p + 10);
    const crc = buf.readUInt32LE(p + 16);
    let compressedSize = buf.readUInt32LE(p + 20);
    let size = buf.readUInt32LE(p + 24);
    const nameLen = buf.readUInt16LE(p + 28);
    const extraLen = buf.readUInt16LE(p + 30);
    const commentLen = buf.readUInt16LE(p + 32);
    const extAttr = buf.readUInt32LE(p + 38);
    let localHeaderOffset = buf.readUInt32LE(p + 42);
    const nameStart = p + 46;
    if (nameStart + nameLen + extraLen + commentLen > end) throw new ArchiveError("entrada fuera del directorio central");
    const rawName = buf.toString(flags & 0x800 ? "utf8" : "latin1", nameStart, nameStart + nameLen);

    // Campo extra zip64 (id 0x0001): solo trae los valores que en la cabecera son 0xFFFFFFFF.
    let x = nameStart + nameLen;
    const xEnd = x + extraLen;
    while (x + 4 <= xEnd) {
      const id = buf.readUInt16LE(x);
      const len = buf.readUInt16LE(x + 2);
      if (id === 0x0001) {
        let q = x + 4;
        const qEnd = Math.min(q + len, xEnd);
        if (size === 0xffffffff && q + 8 <= qEnd) {
          size = u64(buf, q);
          q += 8;
        }
        if (compressedSize === 0xffffffff && q + 8 <= qEnd) {
          compressedSize = u64(buf, q);
          q += 8;
        }
        if (localHeaderOffset === 0xffffffff && q + 8 <= qEnd) localHeaderOffset = u64(buf, q);
      }
      x += 4 + len;
    }

    const unixMode = madeBy === 3 ? extAttr >>> 16 : 0;
    const isSymlink = (unixMode & 0o170000) === 0o120000;
    const safe = safeEntryName(rawName);
    const entry: ZipEntry = {
      rawName,
      name: safe.name,
      isDir: rawName.endsWith("/") || rawName.endsWith("\\"),
      isSymlink,
      encrypted: (flags & 0x1) !== 0,
      method,
      compressedSize,
      size,
      crc32: crc,
      localHeaderOffset,
    };
    if (safe.name === null) {
      entry.rejectReason = safe.reason;
      rejected++;
    }
    entries.push(entry);
    p = nameStart + nameLen + extraLen + commentLen;
  }
  return { entries, limitsHit, rejected };
}

/** Presupuesto compartido entre varias lecturas (tope total y razón agregada). */
export interface InflateBudget {
  /** Bytes descomprimidos acumulados. */
  totalBytes: number;
  /** Bytes comprimidos acumulados de las entradas ya leídas. */
  compressedBytes: number;
  /**
   * Rangos [inicio, fin) del archivo ya leídos (cabecera local + datos), ordenados por inicio.
   * Opcional para no romper presupuestos armados a mano; `readZipEntry` lo crea si falta.
   */
  ranges?: Array<[number, number]>;
}

export const newBudget = (): InflateBudget => ({ totalBytes: 0, compressedBytes: 0, ranges: [] });

/**
 * Registra [start, end) y lanza si se solapa con un rango ya leído. Un zip legítimo nunca tiene
 * dos entradas que compartan bytes; uno hostil apunta N entradas del directorio central al mismo
 * `localHeaderOffset` para inflar N veces la misma región (review WALLS #1, segunda vuelta:
 * 512 entradas → zip de 38.629 B que inflaba 512 MiB).
 */
function claimRange(budget: InflateBudget, start: number, end: number): void {
  const r = (budget.ranges ??= []);
  // Búsqueda binaria del primer rango con inicio >= start.
  let lo = 0;
  let hi = r.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (r[mid]![0] < start) lo = mid + 1;
    else hi = mid;
  }
  const prev = r[lo - 1];
  const next = r[lo];
  if ((prev !== undefined && prev[1] > start) || (next !== undefined && next[0] < end)) {
    throw new ArchiveError("entradas del zip solapadas (comparten bytes): posible zip bomb", "budget");
  }
  r.splice(lo, 0, [start, end]);
}

/**
 * Cota ABSOLUTA contra el tamaño real del archivo: lo inflado en total no puede pasar
 * `maxRatio × bytes del zip`. No depende de `compressedSize` (que el zip puede inflar declarando
 * más de lo que usa: fflate ignora los bytes que siguen al bloque final del deflate).
 */
export function checkArchiveRatio(budget: InflateBudget, size: number, archiveBytes: number): void {
  const total = budget.totalBytes + size;
  if (total <= LIMITS.archive.ratioFloorBytes) return;
  if (total > LIMITS.archive.maxRatio * Math.max(archiveBytes, 1)) {
    throw new ArchiveError(
      `lo inflado (${total} B) supera ${LIMITS.archive.maxRatio} × el tamaño del archivo (${archiveBytes} B): posible zip bomb`,
      "budget",
    );
  }
}

/**
 * Razón AGREGADA: (inflados acumulados + esta entrada) / (comprimidos acumulados + esta entrada).
 * Cierra el hueco de muchas entradas de ≤ 1 MiB muy comprimidas (PoC: 64 × 1 MiB de ceros en un
 * zip de 71.810 B, 1016:1 cada una, pasaban el chequeo por entrada).
 */
export function checkAggregateRatio(budget: InflateBudget, size: number, compressed: number): void {
  const total = budget.totalBytes + size;
  if (total <= LIMITS.archive.ratioFloorBytes) return;
  const ratio = total / Math.max(budget.compressedBytes + compressed, 1);
  if (ratio > LIMITS.archive.maxRatio) {
    throw new ArchiveError(
      `razón de compresión agregada ${ratio.toFixed(0)}:1 supera ${LIMITS.archive.maxRatio}:1 (posible zip bomb)`,
      "budget",
    );
  }
}

/**
 * Descomprime UNA entrada con todos los topes. Lanza ArchiveError si la entrada es peligrosa.
 * `budget` acumula bytes entre llamadas (para `maxTotalBytes`).
 */
export function readZipEntry(
  buf: Buffer,
  entry: ZipEntry,
  opts: { maxBytes?: number; budget?: InflateBudget } = {},
): Uint8Array {
  const maxEntry = Math.min(opts.maxBytes ?? LIMITS.archive.maxEntryBytes, LIMITS.archive.maxEntryBytes);
  const budget = opts.budget ?? newBudget();
  // Defensa: un presupuesto armado a mano como `{ totalBytes: 0 }` (forma anterior) dejaba
  // compressedBytes en undefined → razón NaN → el chequeo agregado nunca disparaba (PoC re-corrido).
  if (!Number.isFinite(budget.compressedBytes)) budget.compressedBytes = 0;
  if (!Number.isFinite(budget.totalBytes)) budget.totalBytes = 0;
  if (entry.name === null) throw new ArchiveError(`entrada rechazada: ${entry.rejectReason ?? "nombre inseguro"}`);
  if (entry.isSymlink) throw new ArchiveError("las entradas symlink no se leen");
  if (entry.encrypted) throw new ArchiveError("entrada cifrada");
  if (entry.method !== 0 && entry.method !== 8) throw new ArchiveError(`método de compresión no soportado: ${entry.method}`);
  if (entry.size > maxEntry) throw new ArchiveError(`la entrada declara ${entry.size} bytes (tope ${maxEntry})`);
  if (budget.totalBytes + entry.size > LIMITS.archive.maxTotalBytes) {
    throw new ArchiveError("se superaría el tope total descomprimido", "budget");
  }
  checkRatio(entry.size, entry.compressedSize);
  checkAggregateRatio(budget, entry.size, entry.compressedSize);

  const lo = entry.localHeaderOffset;
  if (lo + 30 > buf.length || buf.readUInt32LE(lo) !== SIG_LOC) throw new ArchiveError("cabecera local inválida");
  const dataStart = lo + 30 + buf.readUInt16LE(lo + 26) + buf.readUInt16LE(lo + 28);
  const dataEnd = dataStart + entry.compressedSize;
  if (dataEnd > buf.length) throw new ArchiveError("datos de la entrada fuera del archivo");
  checkArchiveRatio(budget, entry.size, buf.length);
  claimRange(budget, lo, Math.max(dataEnd, lo + 30));
  const compressed = buf.subarray(dataStart, dataEnd);

  let out: Uint8Array;
  if (entry.method === 0) {
    if (entry.compressedSize !== entry.size) throw new ArchiveError("entrada stored con tamaños inconsistentes");
    out = new Uint8Array(compressed);
  } else {
    const chunks: Uint8Array[] = [];
    let produced = 0;
    const limit = Math.min(entry.size, maxEntry);
    const inflater = new Inflate((chunk) => {
      produced += chunk.length;
      // Cortamos en cuanto la salida real pasa lo declarado: un zip que miente es hostil.
      if (produced > limit) throw new ArchiveError("la entrada descomprime más de lo declarado (posible zip bomb)");
      chunks.push(chunk);
    });
    const step = LIMITS.archive.inflateChunkBytes;
    for (let i = 0; i < compressed.length; i += step) {
      const end = Math.min(i + step, compressed.length);
      inflater.push(compressed.subarray(i, end), end === compressed.length);
    }
    if (compressed.length === 0) inflater.push(new Uint8Array(0), true);
    out = concat(chunks, produced);
  }
  if (out.length !== entry.size) throw new ArchiveError("tamaño descomprimido distinto al declarado");
  if (zlib.crc32(out) >>> 0 !== entry.crc32 >>> 0) throw new ArchiveError("CRC32 no coincide");
  budget.totalBytes += out.length;
  budget.compressedBytes += entry.compressedSize;
  return out;
}

function checkRatio(size: number, compressed: number): void {
  if (size <= LIMITS.archive.ratioFloorBytes) return;
  const ratio = size / Math.max(compressed, 1);
  if (ratio > LIMITS.archive.maxRatio) {
    throw new ArchiveError(`razón de compresión ${ratio.toFixed(0)}:1 supera ${LIMITS.archive.maxRatio}:1 (posible zip bomb)`);
  }
}

function concat(chunks: Uint8Array[], total: number): Uint8Array {
  const out = new Uint8Array(total);
  let o = 0;
  for (const c of chunks) {
    out.set(c, o);
    o += c.length;
  }
  return out;
}

export interface ExtractReport {
  /** Rutas relativas al lab de los archivos escritos. */
  written: string[];
  /** Entradas omitidas con motivo (el nombre viene del objetivo: mostrar con `clean()`). */
  skipped: Array<{ rawName: string; reason: string }>;
  limitsHit: string[];
  totalBytes: number;
}

/**
 * Extrae un zip dentro de `run/<subdir>/`. Nunca escribe fuera del run (jail.writeRunFile),
 * nunca crea symlinks, se detiene al primer tope global y omite entradas peligrosas.
 * `filter` permite extraer solo lo que el analizador necesita (ej. AndroidManifest.xml).
 */
export async function extractZip(
  buf: Buffer,
  run: RunDir,
  subdir: string,
  filter: (name: string) => boolean = () => true,
): Promise<ExtractReport> {
  const listing = listZip(buf);
  const report: ExtractReport = { written: [], skipped: [], limitsHit: [...listing.limitsHit], totalBytes: 0 };
  const budget = newBudget();
  for (const e of listing.entries) {
    if (e.name === null) {
      report.skipped.push({ rawName: e.rawName, reason: e.rejectReason ?? "nombre inseguro" });
      continue;
    }
    if (e.isDir || !filter(e.name)) continue;
    if (e.isSymlink) {
      report.skipped.push({ rawName: e.rawName, reason: "symlink (no se extrae)" });
      continue;
    }
    if (budget.totalBytes + e.size > LIMITS.archive.maxTotalBytes) {
      report.limitsHit.push(`archive.maxTotalBytes=${LIMITS.archive.maxTotalBytes}`);
      break;
    }
    try {
      const data = readZipEntry(buf, e, { budget });
      report.written.push(await writeRunFile(run, `${subdir}/${e.name}`, data));
    } catch (err) {
      report.skipped.push({ rawName: e.rawName, reason: err instanceof Error ? err.message : "error" });
      if (err instanceof ArchiveError && err.scope === "budget") {
        report.limitsHit.push(`archive.maxRatio(agregada)=${LIMITS.archive.maxRatio} o archive.maxTotalBytes=${LIMITS.archive.maxTotalBytes}`);
        break; // tope global: las entradas que siguen tampoco entrarían
      }
    }
  }
  report.totalBytes = budget.totalBytes;
  return report;
}

// ---------------------------------------------------------------------------------------------
// ASAR (Electron)
// ---------------------------------------------------------------------------------------------

export interface AsarEntry {
  /** Ruta dentro del asar, separador `/` (validada). */
  path: string;
  kind: "file" | "dir" | "link";
  size?: number;
  /** Offset absoluto dentro del buffer del asar (solo archivos empaquetados). */
  offset?: number;
  /** El archivo vive en `app.asar.unpacked/` (no está en este buffer). */
  unpacked?: boolean;
  executable?: boolean;
  /** Destino del link (del objetivo: NO confiable, nunca se sigue). */
  link?: string;
}

export interface AsarListing {
  entries: AsarEntry[];
  headerBytes: number;
  dataOffset: number;
  limitsHit: string[];
  rejected: Array<{ rawName: string; reason: string }>;
}

/**
 * Formato asar: [u32 = 4][u32 tamaño del pickle del header][pickle: u32 payload, u32 len, JSON].
 * Los datos empiezan en 8 + tamaño del pickle; cada archivo trae `offset` (string) relativo a eso.
 */
export function listAsar(buf: Buffer): AsarListing {
  if (buf.length < 16) throw new ArchiveError("asar demasiado corto");
  if (buf.readUInt32LE(0) !== 4) throw new ArchiveError("no es un asar (pickle de tamaño inválido)");
  const headerPickleSize = buf.readUInt32LE(4);
  if (headerPickleSize > LIMITS.archive.maxAsarHeaderBytes || 8 + headerPickleSize > buf.length) {
    throw new ArchiveError("header asar fuera de rango");
  }
  const jsonLen = buf.readUInt32LE(12);
  if (16 + jsonLen > 8 + headerPickleSize) throw new ArchiveError("JSON del header asar fuera del pickle");
  let header: unknown;
  try {
    header = JSON.parse(buf.toString("utf8", 16, 16 + jsonLen));
  } catch {
    throw new ArchiveError("JSON del header asar inválido");
  }
  const dataOffset = 8 + headerPickleSize;
  const out: AsarListing = { entries: [], headerBytes: jsonLen, dataOffset, limitsHit: [], rejected: [] };

  const walk = (node: unknown, prefix: string, depth: number): boolean => {
    if (depth > LIMITS.archive.maxDepth) {
      out.limitsHit.push(`archive.maxDepth=${LIMITS.archive.maxDepth}`);
      return false;
    }
    const files = (node as { files?: unknown } | null)?.files;
    if (files === null || typeof files !== "object") return true;
    for (const [rawName, child] of Object.entries(files as Record<string, unknown>)) {
      if (out.entries.length >= LIMITS.archive.maxEntries) {
        out.limitsHit.push(`archive.maxEntries=${LIMITS.archive.maxEntries}`);
        return false;
      }
      // En asar cada clave es UN segmento: no puede traer separadores ni ser . / ..
      if (rawName === "" || rawName === "." || rawName === ".." || /[/\\\0]/.test(rawName) || rawName.length > 255) {
        out.rejected.push({ rawName: rawName.slice(0, 200), reason: "segmento inválido" });
        continue;
      }
      const path = prefix === "" ? rawName : `${prefix}/${rawName}`;
      if (path.length > LIMITS.archive.maxNameLength) {
        out.rejected.push({ rawName: rawName.slice(0, 200), reason: "ruta demasiado larga" });
        continue;
      }
      const c = (child ?? {}) as Record<string, unknown>;
      if (c.files !== undefined) {
        out.entries.push({ path, kind: "dir" });
        if (!walk(c, path, depth + 1)) return false;
      } else if (typeof c.link === "string") {
        out.entries.push({ path, kind: "link", link: c.link.slice(0, 1024) });
      } else {
        const size = Number(c.size);
        if (!Number.isSafeInteger(size) || size < 0) {
          out.rejected.push({ rawName: rawName.slice(0, 200), reason: "tamaño inválido" });
          continue;
        }
        const e: AsarEntry = { path, kind: "file", size };
        if (c.unpacked === true) e.unpacked = true;
        else {
          const rel = Number(c.offset);
          if (!Number.isSafeInteger(rel) || rel < 0 || dataOffset + rel + size > buf.length) {
            out.rejected.push({ rawName: rawName.slice(0, 200), reason: "offset fuera del archivo" });
            continue;
          }
          e.offset = dataOffset + rel;
        }
        if (c.executable === true) e.executable = true;
        out.entries.push(e);
      }
    }
    return true;
  };
  walk(header, "", 0);
  return out;
}

/** Bytes de un archivo empaquetado del asar (vista, sin copiar). */
export function readAsarFile(buf: Buffer, entry: AsarEntry, maxBytes: number = LIMITS.archive.maxEntryBytes): Buffer {
  if (entry.kind !== "file" || entry.offset === undefined || entry.size === undefined) {
    throw new ArchiveError("no es un archivo empaquetado en el asar");
  }
  if (entry.size > maxBytes) throw new ArchiveError(`el archivo supera el tope de ${maxBytes} bytes`);
  return buf.subarray(entry.offset, entry.offset + entry.size);
}
