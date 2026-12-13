/**
 * Lector mínimo de módulos WebAssembly (binario, MVP + extensiones comunes). Puro, sin E/S.
 *
 * Solo LEE la estructura (secciones, imports, exports, memoria, nombres de secciones custom); nunca
 * compila ni instancia el módulo. Todo largo/offset leído se valida contra el buffer y los conteos
 * se acotan con `UNITY_LIMITS`. Ante bytes inválidos devuelve lo leído hasta ahí + un error nuestro.
 */
import { UNITY_LIMITS } from "./limits.js";

export const WASM_MAGIC = [0x00, 0x61, 0x73, 0x6d] as const;

const SECTION_NAMES: Record<number, string> = {
  0: "custom",
  1: "type",
  2: "import",
  3: "function",
  4: "table",
  5: "memory",
  6: "global",
  7: "export",
  8: "start",
  9: "element",
  10: "code",
  11: "data",
  12: "datacount",
  13: "tag",
};

const KIND = ["func", "table", "memory", "global", "tag"] as const;
export type ExternKind = (typeof KIND)[number] | "unknown";

export interface WasmSection {
  id: number;
  name: string;
  /** Nombre de la sección custom (dato del objetivo). */
  customName?: string;
  offset: number;
  size: number;
}

export interface WasmImport {
  module: string;
  name: string;
  kind: ExternKind;
}

export interface WasmExport {
  name: string;
  kind: ExternKind;
}

export interface WasmMemory {
  /** Páginas de 64 KiB. */
  initialPages: number;
  maxPages?: number;
  shared: boolean;
  memory64: boolean;
  imported: boolean;
}

export interface WasmInfo {
  ok: boolean;
  error?: string;
  version?: number;
  bytes: number;
  sections: WasmSection[];
  imports: WasmImport[];
  exports: WasmExport[];
  memories: WasmMemory[];
  functionCount?: number;
  codeBodies?: number;
  truncated: boolean;
}

class Reader {
  constructor(
    readonly b: Uint8Array,
    public p: number,
    readonly end: number,
  ) {}
  u8(): number {
    if (this.p >= this.end) throw new RangeError("fin inesperado");
    return this.b[this.p++]!;
  }
  /** LEB128 sin signo de hasta 32 bits (rechaza codificaciones más largas). */
  u32(): number {
    let result = 0;
    let shift = 0;
    for (let i = 0; i < 5; i++) {
      const byte = this.u8();
      result += (byte & 0x7f) * 2 ** shift;
      if ((byte & 0x80) === 0) {
        if (result > 0xffffffff) throw new RangeError("LEB128 fuera de rango");
        return result;
      }
      shift += 7;
    }
    throw new RangeError("LEB128 demasiado largo");
  }
  /** LEB128 sin signo de hasta 64 bits (memory64); devuelve number (puede perder precisión > 2^53). */
  u64(): number {
    let result = 0;
    let shift = 0;
    for (let i = 0; i < 10; i++) {
      const byte = this.u8();
      result += (byte & 0x7f) * 2 ** shift;
      if ((byte & 0x80) === 0) return result;
      shift += 7;
    }
    throw new RangeError("LEB128 demasiado largo");
  }
  name(): string {
    const len = this.u32();
    if (len > 100_000 || this.p + len > this.end) throw new RangeError("nombre fuera de rango");
    const s = Buffer.from(this.b.buffer, this.b.byteOffset + this.p, len).toString("utf8");
    this.p += len;
    return s;
  }
  skip(n: number): void {
    if (this.p + n > this.end) throw new RangeError("salto fuera de rango");
    this.p += n;
  }
}

export function isWasm(buf: Uint8Array): boolean {
  return buf.length >= 8 && WASM_MAGIC.every((m, i) => buf[i] === m);
}

function readLimits(r: Reader): { flags: number; min: number; max?: number } {
  const flags = r.u8();
  const is64 = (flags & 0x04) !== 0;
  const min = is64 ? r.u64() : r.u32();
  const out: { flags: number; min: number; max?: number } = { flags, min };
  if (flags & 0x01) out.max = is64 ? r.u64() : r.u32();
  return out;
}

function memFromLimits(l: { flags: number; min: number; max?: number }, imported: boolean): WasmMemory {
  const m: WasmMemory = { initialPages: l.min, shared: (l.flags & 0x02) !== 0, memory64: (l.flags & 0x04) !== 0, imported };
  if (l.max !== undefined) m.maxPages = l.max;
  return m;
}

function readTableType(r: Reader): void {
  r.u8(); // reftype
  readLimits(r);
}

function readGlobalType(r: Reader): void {
  r.u8(); // valtype
  r.u8(); // mut
}

export function parseWasm(buf: Uint8Array): WasmInfo {
  const info: WasmInfo = { ok: false, bytes: buf.length, sections: [], imports: [], exports: [], memories: [], truncated: false };
  if (!isWasm(buf)) {
    info.error = "sin firma \\0asm";
    return info;
  }
  info.version = Buffer.from(buf.buffer, buf.byteOffset + 4, 4).readUInt32LE(0);
  const top = new Reader(buf, 8, buf.length);
  try {
    while (top.p < buf.length) {
      if (info.sections.length >= UNITY_LIMITS.maxWasmSections) {
        info.truncated = true;
        break;
      }
      const id = top.u8();
      const size = top.u32();
      const start = top.p;
      if (start + size > buf.length) {
        info.sections.push({ id, name: SECTION_NAMES[id] ?? `desconocida(${id})`, offset: start, size });
        info.truncated = true;
        info.error = `sección ${SECTION_NAMES[id] ?? id} declara ${size} bytes y el archivo termina antes`;
        break;
      }
      const sec: WasmSection = { id, name: SECTION_NAMES[id] ?? `desconocida(${id})`, offset: start, size };
      const r = new Reader(buf, start, start + size);
      try {
        if (id === 0) {
          sec.customName = r.name();
        } else if (id === 2) {
          const n = r.u32();
          for (let i = 0; i < n; i++) {
            if (info.imports.length >= UNITY_LIMITS.maxWasmImports) {
              info.truncated = true;
              break;
            }
            const module = r.name();
            const name = r.name();
            const k = r.u8();
            const kind: ExternKind = KIND[k] ?? "unknown";
            if (k === 0) r.u32();
            else if (k === 1) readTableType(r);
            else if (k === 2) info.memories.push(memFromLimits(readLimits(r), true));
            else if (k === 3) readGlobalType(r);
            else if (k === 4) {
              r.u8();
              r.u32();
            } else throw new RangeError("tipo de import desconocido");
            info.imports.push({ module, name, kind });
          }
        } else if (id === 3) {
          info.functionCount = r.u32();
        } else if (id === 5) {
          const n = r.u32();
          for (let i = 0; i < n && i < 100; i++) info.memories.push(memFromLimits(readLimits(r), false));
        } else if (id === 7) {
          const n = r.u32();
          for (let i = 0; i < n; i++) {
            if (info.exports.length >= UNITY_LIMITS.maxWasmExports) {
              info.truncated = true;
              break;
            }
            const name = r.name();
            const k = r.u8();
            r.u32();
            info.exports.push({ name, kind: KIND[k] ?? "unknown" });
          }
        } else if (id === 10) {
          info.codeBodies = r.u32();
        }
      } catch (e) {
        // Sección malformada: la registramos y seguimos con la siguiente (el tamaño externo es válido).
        info.error ??= `sección ${sec.name} malformada: ${e instanceof Error ? e.message : "?"}`;
      }
      info.sections.push(sec);
      top.p = start + size;
    }
    info.ok = true;
  } catch (e) {
    info.error ??= `estructura inválida: ${e instanceof Error ? e.message : "?"}`;
    info.truncated = true;
    info.ok = info.sections.length > 0;
  }
  return info;
}

/** Resumen de imports por módulo (env, wasi_snapshot_preview1, GOT.mem…). */
export function importsByModule(imports: readonly WasmImport[]): Array<{ module: string; count: number }> {
  // Map y no objeto: el nombre del módulo es del objetivo (`__proto__` no debe tocar prototipos).
  const m = new Map<string, number>();
  for (const i of imports) m.set(i.module, (m.get(i.module) ?? 0) + 1);
  return [...m].map(([module, count]) => ({ module, count })).sort((a, b) => b.count - a.count);
}
