/**
 * Parser WebAssembly (binario, versión 1) en TypeScript puro: secciones, imports, exports,
 * secciones custom (incluida `name` y `producers`), conteos de funciones, memoria y datos.
 * Nunca instancia ni compila el módulo (no usa `WebAssembly.*`).
 *
 * Todo LEB128 tiene tope de bytes y todo vector se valida contra el fin de su sección.
 *
 * Referencia de formato: WebAssembly Core Specification §5 (binary format), W3C.
 */
import { LIMITS } from "../../core/limits.js";
import { entropy, FormatError } from "./bytes.js";
import { anomaly, limit, newIssues, type ParseIssues, type SectionInfo } from "./types.js";

export function isWasm(data: Uint8Array): boolean {
  return data.length >= 8 && data[0] === 0 && data[1] === 0x61 && data[2] === 0x73 && data[3] === 0x6d;
}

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

const KINDS = ["func", "table", "memory", "global", "tag"] as const;

export interface WasmImport {
  module: string;
  name: string;
  kind: string;
}

export interface WasmFile extends ParseIssues {
  version: number;
  sections: SectionInfo[];
  customSections: string[];
  imports: WasmImport[];
  exports: Array<{ name: string; kind: string }>;
  functionCount: number;
  codeCount: number;
  dataSegments: number;
  memory?: { min: number; max?: number; shared: boolean; memory64: boolean };
  hasStart: boolean;
  moduleName?: string;
  functionNames: string[];
  functionNamesTotal: number;
  /** Sección `producers`: lenguaje, herramientas y SDK que generaron el módulo. */
  producers: Array<{ field: string; values: string[] }>;
}

/** Cursor con lectura LEB128 acotada. */
class Cur {
  constructor(
    readonly d: Uint8Array,
    public pos: number,
    public end: number,
  ) {}

  byte(): number {
    if (this.pos >= this.end) throw new FormatError("lectura fuera de la sección");
    return this.d[this.pos++]!;
  }

  /** u32 LEB128 (máx. 5 bytes). */
  u32(): number {
    let result = 0;
    let shift = 0;
    for (let i = 0; i < 5; i++) {
      const b = this.byte();
      result += (b & 0x7f) * 2 ** shift;
      if ((b & 0x80) === 0) {
        if (result > 0xffffffff) throw new FormatError("LEB128 u32 fuera de rango");
        return result;
      }
      shift += 7;
    }
    throw new FormatError("LEB128 u32 demasiado largo");
  }

  /** u64 LEB128 como number (máx. 10 bytes); si no es entero seguro, lanza. */
  u64(): number {
    let result = 0n;
    let shift = 0n;
    for (let i = 0; i < 10; i++) {
      const b = this.byte();
      result |= BigInt(b & 0x7f) << shift;
      if ((b & 0x80) === 0) {
        if (result > BigInt(Number.MAX_SAFE_INTEGER)) throw new FormatError("LEB128 u64 fuera de rango");
        return Number(result);
      }
      shift += 7n;
    }
    throw new FormatError("LEB128 u64 demasiado largo");
  }

  /** Nombre UTF-8 con largo prefijado, validado contra el fin. */
  name(max = 1_024): string {
    const len = this.u32();
    if (this.pos + len > this.end) throw new FormatError("nombre fuera de la sección");
    const s = Buffer.from(this.d.buffer, this.d.byteOffset + this.pos, Math.min(len, max)).toString("utf8");
    this.pos += len;
    return s;
  }

  skip(n: number): void {
    if (this.pos + n > this.end) throw new FormatError("salto fuera de la sección");
    this.pos += n;
  }
}

function limits64(c: Cur, memory: boolean): { min: number; max?: number; shared: boolean; memory64: boolean } {
  const flag = c.byte();
  const is64 = memory && (flag & 0x4) !== 0;
  const min = is64 ? c.u64() : c.u32();
  const max = flag & 0x1 ? (is64 ? c.u64() : c.u32()) : undefined;
  return max === undefined ? { min, shared: (flag & 0x2) !== 0, memory64: is64 } : { min, max, shared: (flag & 0x2) !== 0, memory64: is64 };
}

export function parseWasm(data: Uint8Array): WasmFile {
  const out: WasmFile = {
    version: 0,
    sections: [],
    customSections: [],
    imports: [],
    exports: [],
    functionCount: 0,
    codeCount: 0,
    dataSegments: 0,
    hasStart: false,
    functionNames: [],
    functionNamesTotal: 0,
    producers: [],
    ...newIssues(),
  };
  if (data.length < 8) {
    anomaly(out, "módulo WASM truncado");
    return out;
  }
  out.version = new DataView(data.buffer, data.byteOffset, 8).getUint32(4, true);
  if (out.version !== 1) anomaly(out, `versión WASM ${out.version} (se esperaba 1)`);

  const c = new Cur(data, 8, data.length);
  let items = 0;
  const budget = (n: number): number => {
    const left = LIMITS.binary.maxWasmItems - items;
    if (n > left) limit(out, `binary.maxWasmItems=${LIMITS.binary.maxWasmItems}`);
    const take = Math.max(0, Math.min(n, left));
    items += take;
    return take;
  };

  while (c.pos < data.length) {
    if (out.sections.length >= LIMITS.binary.maxSections) {
      limit(out, `binary.maxSections=${LIMITS.binary.maxSections}`);
      break;
    }
    let id: number;
    let size: number;
    const at = c.pos;
    try {
      id = c.byte();
      size = c.u32();
    } catch {
      anomaly(out, `cabecera de sección truncada en 0x${at.toString(16)}`);
      break;
    }
    const start = c.pos;
    if (start + size > data.length) {
      anomaly(out, `sección ${SECTION_NAMES[id] ?? id} declara ${size} bytes y el archivo termina antes (truncado o tamaño falso)`);
      break;
    }
    const s = new Cur(data, start, start + size);
    let name = SECTION_NAMES[id] ?? `unknown_${id}`;
    try {
      switch (id) {
        case 0: {
          const cname = s.name(256);
          name = `custom:${cname}`;
          if (out.customSections.length < 500) out.customSections.push(cname);
          if (cname === "name") readNames(s, out, budget);
          else if (cname === "producers") readProducers(s, out, budget);
          break;
        }
        case 2: {
          const n = s.u32();
          const take = budget(n);
          for (let i = 0; i < take; i++) {
            const module = s.name(256);
            const field = s.name(512);
            const kind = s.byte();
            out.imports.push({ module, name: field, kind: KINDS[kind] ?? `kind_${kind}` });
            if (kind === 0) s.u32();
            else if (kind === 1) {
              s.byte();
              limits64(s, false);
            } else if (kind === 2) out.memory = limits64(s, true);
            else if (kind === 3) s.skip(2);
            else if (kind === 4) {
              s.byte();
              s.u32();
            } else throw new FormatError("tipo de import desconocido");
          }
          break;
        }
        case 3:
          out.functionCount = s.u32();
          break;
        case 5: {
          const n = s.u32();
          if (n > 0) out.memory = limits64(s, true);
          break;
        }
        case 7: {
          const n = s.u32();
          const take = budget(n);
          for (let i = 0; i < take; i++) {
            const ename = s.name(512);
            const kind = s.byte();
            s.u32();
            out.exports.push({ name: ename, kind: KINDS[kind] ?? `kind_${kind}` });
          }
          break;
        }
        case 8:
          out.hasStart = true;
          break;
        case 10:
          out.codeCount = s.u32();
          break;
        case 11:
          out.dataSegments = s.u32();
          break;
        default:
          break;
      }
    } catch (e) {
      anomaly(out, `sección ${name} inválida: ${e instanceof FormatError ? e.message : "error"}`);
    }
    out.sections.push({ name, offset: start, size, entropy: size > 0 ? entropy(data.subarray(start, start + size)) : 0 });
    c.pos = start + size;
  }
  if (out.functionCount !== out.codeCount && out.codeCount !== 0) anomaly(out, `function (${out.functionCount}) y code (${out.codeCount}) no coinciden`);
  return out;
}

/** Sección custom `name`: subsección 0 = nombre del módulo, 1 = nombres de funciones. */
function readNames(s: Cur, out: WasmFile, budget: (n: number) => number): void {
  while (s.pos < s.end) {
    const sub = s.byte();
    const size = s.u32();
    const end = s.pos + size;
    if (end > s.end) throw new FormatError("subsección name fuera de rango");
    const ss = new Cur(s.d, s.pos, end);
    if (sub === 0) out.moduleName = ss.name(256);
    else if (sub === 1) {
      const n = ss.u32();
      out.functionNamesTotal = n;
      const take = Math.min(budget(n), LIMITS.binary.maxSymbolsInline * 4);
      for (let i = 0; i < take; i++) {
        ss.u32();
        out.functionNames.push(ss.name(256));
      }
    }
    s.pos = end;
  }
}

/** Sección custom `producers`: campos (language, processed-by, sdk) con pares nombre/versión. */
function readProducers(s: Cur, out: WasmFile, budget: (n: number) => number): void {
  const fields = budget(s.u32());
  for (let i = 0; i < fields; i++) {
    const field = s.name(64);
    const n = budget(s.u32());
    const vals: string[] = [];
    for (let k = 0; k < n; k++) {
      const name = s.name(128);
      const version = s.name(128);
      if (vals.length < 20) vals.push(version ? `${name} ${version}` : name);
    }
    if (out.producers.length < 20) out.producers.push({ field, values: vals });
  }
}
