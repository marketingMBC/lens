/**
 * Lectura acotada de bytes para los parsers de formato (Mach-O, ELF, PE, WASM, plist).
 *
 * Todo offset y todo tamaño que declara el objetivo se valida contra el buffer ANTES de leer.
 * Si no calza, `Bytes` lanza `FormatError` (nuestro, con mensaje nuestro); cada parser lo captura
 * por estructura y lo convierte en una «anomalía» del resultado, así un archivo hostil nunca
 * produce una excepción no controlada ni lecturas fuera de rango.
 */

export class FormatError extends Error {
  override readonly name = "FormatError";
}

/** Vista con verificación de límites sobre un `Uint8Array` (sin copiar). */
export class Bytes {
  readonly length: number;
  private readonly dv: DataView;

  constructor(readonly buf: Uint8Array) {
    this.length = buf.length;
    this.dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  }

  /** true si [off, off+len) cae entero dentro del buffer (con enteros seguros). */
  has(off: number, len: number): boolean {
    return Number.isSafeInteger(off) && Number.isSafeInteger(len) && off >= 0 && len >= 0 && off + len <= this.length;
  }

  need(off: number, len: number, what: string): void {
    if (!this.has(off, len)) throw new FormatError(`${what} fuera del archivo`);
  }

  u8(off: number): number {
    this.need(off, 1, "u8");
    return this.buf[off]!;
  }

  u16(off: number, le: boolean): number {
    this.need(off, 2, "u16");
    return this.dv.getUint16(off, le);
  }

  u32(off: number, le: boolean): number {
    this.need(off, 4, "u32");
    return this.dv.getUint32(off, le);
  }

  i32(off: number, le: boolean): number {
    this.need(off, 4, "i32");
    return this.dv.getInt32(off, le);
  }

  /** u64 como number; si no es entero seguro, lanza (ningún offset real lo necesita). */
  u64(off: number, le: boolean): number {
    this.need(off, 8, "u64");
    const v = this.dv.getBigUint64(off, le);
    if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new FormatError("u64 fuera de rango");
    return Number(v);
  }

  /** u64 tolerante: devuelve `null` si no cabe en un entero seguro (direcciones virtuales). */
  u64OrNull(off: number, le: boolean): number | null {
    this.need(off, 8, "u64");
    const v = this.dv.getBigUint64(off, le);
    return v > BigInt(Number.MAX_SAFE_INTEGER) ? null : Number(v);
  }

  /** Palabra de 32 o 64 bits. */
  word(off: number, is64: boolean, le: boolean): number {
    return is64 ? this.u64(off, le) : this.u32(off, le);
  }

  slice(off: number, len: number, what = "bloque"): Uint8Array {
    this.need(off, len, what);
    return this.buf.subarray(off, off + len);
  }

  /** String C (terminada en 0) desde `off`, sin pasar de `end` ni de `max` bytes. Latin-1. */
  cstr(off: number, end: number = this.length, max = 4_096): string {
    if (!Number.isSafeInteger(off) || off < 0 || off >= this.length) throw new FormatError("string fuera del archivo");
    const stop = Math.min(end, this.length, off + max);
    let i = off;
    while (i < stop && this.buf[i] !== 0) i++;
    return latin1(this.buf.subarray(off, i));
  }

  /** Campo de nombre de ancho fijo (ej. `segname[16]`), cortado en el primer 0. */
  fixed(off: number, len: number): string {
    const b = this.slice(off, len, "nombre");
    const z = b.indexOf(0);
    return latin1(z >= 0 ? b.subarray(0, z) : b);
  }
}

/** Bytes → string 1:1 (nunca falla; los no imprimibles los limpia `clean()` después). */
export function latin1(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i += 8_192) s += String.fromCharCode(...b.subarray(i, i + 8_192));
  return s;
}

/** Bytes UTF-8 → string, reemplazando secuencias inválidas. */
export function utf8(b: Uint8Array): string {
  return new TextDecoder("utf-8", { fatal: false }).decode(b);
}

/** Entropía de Shannon en bits por byte (0..8). */
export function entropy(b: Uint8Array): number {
  if (b.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < b.length; i++) counts[b[i]!]! += 1;
  let h = 0;
  for (let i = 0; i < 256; i++) {
    const c = counts[i]!;
    if (c === 0) continue;
    const p = c / b.length;
    h -= p * Math.log2(p);
  }
  return Math.round(h * 1000) / 1000;
}

/** Busca todas las apariciones de `needle` (hasta `max`). Lineal: usa `indexOf` nativo. */
export function findAll(hay: Uint8Array, needle: Uint8Array, max = 64): number[] {
  const out: number[] = [];
  const h = Buffer.from(hay.buffer, hay.byteOffset, hay.byteLength);
  let from = 0;
  while (out.length < max) {
    const i = h.indexOf(needle, from);
    if (i < 0) break;
    out.push(i);
    from = i + 1;
  }
  return out;
}

/** Hex de 0x… para direcciones y tamaños en `data`. */
export const hex = (n: number): string => `0x${n.toString(16)}`;
