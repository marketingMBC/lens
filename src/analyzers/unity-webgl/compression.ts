/**
 * Compresión de archivos de un build Unity WebGL: detección (extensión + bytes mágicos) y
 * descompresión con node:zlib bajo topes (anti bomba de descompresión).
 *
 * Unity comprime con gzip (`.gz`) o Brotli (`.br`); con «Decompression Fallback» los nombra
 * `.unityweb` y el loader los descomprime en JS. gzip tiene firma (1f 8b); Brotli no, pero Unity
 * escribe un bloque de metadatos con «UnityWeb Compressed Content (brotli)» al inicio.
 */
import { Readable } from "node:stream";
import * as zlib from "node:zlib";

import { type InflateBudget, newBudget } from "../../core/archive.js";
import { LIMITS } from "../../core/limits.js";
import { isUnityWebData } from "./webdata.js";
import { isWasm } from "./wasm.js";

export type Compression = "gzip" | "br" | "none" | "unknown";

const UNITY_BR_MARK = "UnityWeb Compressed Content (brotli)";
const UNITY_GZ_MARK = "UnityWeb Compressed Content (gzip)";

export interface CompressionGuess {
  /** Lo que dice la extensión del archivo. */
  byExtension: Compression;
  /** Lo que dicen los bytes. `unknown` = no hay firma reconocible (Brotli sin marca o binario raro). */
  byMagic: Compression;
  /** Unity dejó su marca en el encabezado comprimido. */
  unityMark: boolean;
  /** Extensión `.unityweb` (build con Decompression Fallback). */
  unityweb: boolean;
}

export function compressionByExtension(name: string): { compression: Compression; unityweb: boolean } {
  const n = name.toLowerCase().replace(/[?#].*$/, "");
  if (n.endsWith(".br")) return { compression: "br", unityweb: false };
  if (n.endsWith(".gz")) return { compression: "gzip", unityweb: false };
  if (n.endsWith(".unityweb")) return { compression: "unknown", unityweb: true };
  return { compression: "none", unityweb: false };
}

/** Parece texto JS/JSON (para el loader y el framework sin comprimir). */
function looksLikeText(buf: Uint8Array): boolean {
  const n = Math.min(buf.length, 512);
  if (n === 0) return false;
  let printable = 0;
  for (let i = 0; i < n; i++) {
    const b = buf[i]!;
    if (b === 9 || b === 10 || b === 13 || (b >= 0x20 && b < 0x7f) || b >= 0xc2) printable++;
  }
  return printable / n > 0.95;
}

export function guessCompression(name: string, buf: Uint8Array): CompressionGuess {
  const ext = compressionByExtension(name);
  const head = Buffer.from(buf.buffer, buf.byteOffset, Math.min(buf.length, 128)).toString("latin1");
  let byMagic: Compression;
  let unityMark = false;
  if (buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b) {
    byMagic = "gzip";
    unityMark = head.includes(UNITY_GZ_MARK);
  } else if (head.includes(UNITY_BR_MARK)) {
    byMagic = "br";
    unityMark = true;
  } else if (isWasm(buf) || isUnityWebData(buf) || looksLikeText(buf)) {
    byMagic = "none";
  } else {
    byMagic = "unknown";
  }
  return { byExtension: ext.compression, byMagic, unityMark, unityweb: ext.unityweb };
}

export interface DecompressResult {
  data: Buffer;
  /** Se cortó por tope de bytes o de razón (la salida es parcial). */
  capped: boolean;
  /** Qué tope cortó (texto nuestro). */
  cap?: string;
  /** El flujo comprimido estaba incompleto o corrupto (la salida es lo que alcanzó a salir). */
  error?: string;
}

interface StreamOutcome {
  total: number;
  capped: boolean;
  cap?: string;
  error?: string;
}

/**
 * Infla `buf` en streaming con los topes del núcleo (`LIMITS.archive`): por archivo `maxEntryBytes`,
 * total `maxTotalBytes` y razón AGREGADA `maxRatio` sobre todo lo inflado con el mismo `budget` (un
 * build = un presupuesto, como un zip). Cada trozo de salida se entrega a `sink` con su posición; el
 * llamador decide qué guarda. Se cuenta la salida REAL, así una bomba se corta al cruzar el tope.
 * Nunca lanza.
 */
async function inflateStream(
  buf: Uint8Array,
  kind: "gzip" | "br",
  budget: InflateBudget,
  maxBytes: number | undefined,
  sink: (chunk: Buffer, pos: number) => void,
): Promise<StreamOutcome> {
  const A = LIMITS.archive;
  if (!Number.isFinite(budget.totalBytes)) budget.totalBytes = 0;
  if (!Number.isFinite(budget.compressedBytes)) budget.compressedBytes = 0;
  const perFile = Math.min(maxBytes ?? A.maxEntryBytes, A.maxEntryBytes);
  const totalRoom = Math.max(0, A.maxTotalBytes - budget.totalBytes);
  const ratioRoom = Math.max(0, Math.max(A.ratioFloorBytes, (budget.compressedBytes + buf.length) * A.maxRatio) - budget.totalBytes);
  const limit = Math.min(perFile, totalRoom, ratioRoom);
  const capLabel =
    limit === ratioRoom ? `archive.maxRatio=${A.maxRatio} (agregada)` : limit === totalRoom ? `archive.maxTotalBytes=${A.maxTotalBytes}` : `archive.maxEntryBytes=${perFile}`;

  const decoder =
    kind === "gzip"
      ? zlib.createGunzip({ finishFlush: zlib.constants.Z_SYNC_FLUSH })
      : zlib.createBrotliDecompress({ finishFlush: zlib.constants.BROTLI_OPERATION_FLUSH });
  const out: StreamOutcome = { total: 0, capped: false };

  // Entrada en trozos de 64 KiB: el inflador no ve todo de golpe.
  const CHUNK = 64 * 1024;
  const source = Readable.from(
    (function* () {
      for (let i = 0; i < buf.length; i += CHUNK) yield Buffer.from(buf.buffer, buf.byteOffset + i, Math.min(CHUNK, buf.length - i));
    })(),
  );
  source.on("error", () => undefined);
  source.pipe(decoder);
  try {
    for await (const chunk of decoder as AsyncIterable<Buffer>) {
      const room = limit - out.total;
      if (chunk.length > room) {
        if (room > 0) sink(chunk.subarray(0, room), out.total);
        out.total += Math.max(room, 0);
        out.capped = true;
        out.cap = capLabel;
        break;
      }
      sink(chunk, out.total);
      out.total += chunk.length;
    }
  } catch (e) {
    out.error = e instanceof Error ? (e as NodeJS.ErrnoException).code ?? e.message : "error de descompresión";
  } finally {
    source.unpipe(decoder);
    source.destroy();
    decoder.destroy();
  }
  budget.totalBytes += out.total;
  budget.compressedBytes += buf.length;
  return out;
}

/** Descomprime `buf` entero (bajo los topes de `inflateStream`). Para loader, framework y wasm. */
export async function decompressCapped(
  buf: Uint8Array,
  kind: "gzip" | "br",
  opts: { budget?: InflateBudget; maxBytes?: number } = {},
): Promise<DecompressResult> {
  const chunks: Buffer[] = [];
  const r = await inflateStream(buf, kind, opts.budget ?? newBudget(), opts.maxBytes, (c) => chunks.push(c));
  const out: DecompressResult = { data: Buffer.concat(chunks, r.total), capped: r.capped };
  if (r.cap !== undefined) out.cap = r.cap;
  if (r.error !== undefined) out.error = r.error;
  return out;
}

/** Lo que guardamos de un `.data` comprimido: índice y rebanadas, nunca el archivo entero. */
export interface SelectiveWebData {
  /** Primeros bytes (firma + índice UnityWebData), hasta `UNITY_LIMITS.maxWebDataIndexBytes`. */
  index: Buffer;
  /** Rebanadas pedidas por nombre de entrada (boot.config, cabecera de data.unity3d). */
  slices: Map<string, Buffer>;
  /** Bytes inflados en total (el tamaño descomprimido, aunque no se guarden). */
  total: number;
  capped: boolean;
  cap?: string;
  error?: string;
}

/**
 * Infla un `.data` comprimido guardando SOLO el índice UnityWebData y las rebanadas que pide
 * `wanted` (calculadas a partir del índice). El resto se cuenta y se descarta: un `.data` de 200 MB
 * no vive entero en memoria.
 */
export async function inflateWebDataSelective(
  buf: Uint8Array,
  kind: "gzip" | "br",
  opts: {
    budget?: InflateBudget;
    maxIndexBytes: number;
    /** Dado el índice completo, qué rangos [start, start+len) guardar y con qué nombre. */
    wanted: (index: Buffer) => Array<{ key: string; start: number; len: number }>;
  },
): Promise<SelectiveWebData> {
  const head: Buffer[] = [];
  let headLen = 0;
  let headNeed = 20; // firma (16) + headerSize (4); luego, headerSize
  let headDone = false;
  let index = Buffer.alloc(0);
  const ranges: Array<{ key: string; start: number; len: number; buf: Buffer; filled: number }> = [];

  const feedRanges = (chunk: Buffer, pos: number) => {
    for (const r of ranges) {
      const a = Math.max(r.start, pos);
      const b = Math.min(r.start + r.len, pos + chunk.length);
      if (a < b) {
        chunk.copy(r.buf, a - r.start, a - pos, b - pos);
        r.filled += b - a;
      }
    }
  };
  const closeHead = () => {
    headDone = true;
    index = Buffer.concat(head, headLen).subarray(0, headNeed);
    for (const w of opts.wanted(index)) {
      if (w.len > 0 && w.len <= 1024 * 1024 && w.start >= 0) ranges.push({ ...w, buf: Buffer.alloc(w.len), filled: 0 });
    }
    // Lo que ya entró al buffer del índice y cae en algún rango.
    feedRanges(Buffer.concat(head, headLen), 0);
    head.length = 0;
  };

  const r = await inflateStream(buf, kind, opts.budget ?? newBudget(), undefined, (chunk, pos) => {
    if (headDone) {
      feedRanges(chunk, pos);
      return;
    }
    head.push(chunk);
    headLen += chunk.length;
    if (headNeed === 20 && headLen >= 20) {
      const h = Buffer.concat(head, headLen);
      const declared = h.toString("latin1", 0, 16) === "UnityWebData1.0\0" ? h.readUInt32LE(16) : 20;
      headNeed = Math.max(20, Math.min(declared, opts.maxIndexBytes));
    }
    if (headLen >= headNeed) closeHead();
  });
  if (!headDone) {
    index = Buffer.concat(head, headLen);
    headDone = true;
  }
  const slices = new Map<string, Buffer>();
  for (const rg of ranges) slices.set(rg.key, rg.filled >= rg.len ? rg.buf : rg.buf.subarray(0, rg.filled));
  const out: SelectiveWebData = { index, slices, total: r.total, capped: r.capped };
  if (r.cap !== undefined) out.cap = r.cap;
  if (r.error !== undefined) out.error = r.error;
  return out;
}
