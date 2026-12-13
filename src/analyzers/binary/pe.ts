/**
 * Parser PE/COFF (Windows .exe/.dll/.sys) en TypeScript puro: PE32 y PE32+, secciones, imports
 * por DLL (por nombre y por ordinal), exports, timestamp, subsystem, características de seguridad
 * (ASLR, NX, CFG), presencia de firma Authenticode y cabecera CLR (.NET).
 *
 * Toda RVA se traduce a offset de archivo validando que caiga dentro de una sección con bytes en
 * disco. La firma Authenticode NO se valida criptográficamente: solo se informa si existe.
 *
 * Referencia de formato: «PE Format» (Microsoft Learn, pública).
 */
import { LIMITS } from "../../core/limits.js";
import { Bytes, entropy, FormatError, hex } from "./bytes.js";
import { anomaly, type ImportedSymbol, limit, newIssues, type ParseIssues, type SectionInfo } from "./types.js";

export function isPe(data: Uint8Array): boolean {
  if (data.length < 0x40 || data[0] !== 0x4d || data[1] !== 0x5a) return false;
  const lfanew = new DataView(data.buffer, data.byteOffset, data.length).getUint32(0x3c, true);
  return lfanew + 4 <= data.length && data[lfanew] === 0x50 && data[lfanew + 1] === 0x45 && data[lfanew + 2] === 0 && data[lfanew + 3] === 0;
}

const MACHINES: Record<number, string> = {
  0x14c: "i386",
  0x8664: "x86_64",
  0x1c0: "arm",
  0x1c4: "armnt",
  0xaa64: "arm64",
  0xa641: "arm64ec",
  0x200: "ia64",
  0x5064: "riscv64",
  0xebc: "efi_bytecode",
};

const SUBSYSTEMS: Record<number, string> = {
  1: "native",
  2: "windows_gui",
  3: "windows_console",
  5: "os2_console",
  7: "posix_console",
  9: "windows_ce",
  10: "efi_application",
  11: "efi_boot_driver",
  12: "efi_runtime_driver",
  13: "efi_rom",
  14: "xbox",
  16: "windows_boot_application",
};

export interface PeFile extends ParseIssues {
  bits: 32 | 64;
  machine: string;
  /** TimeDateStamp como ISO (en builds reproducibles es un hash, no una fecha). */
  timestamp: string;
  timestampRaw: number;
  isDll: boolean;
  subsystem: string;
  security: { aslr: boolean; highEntropyVa: boolean; nx: boolean; cfg: boolean; noSeh: boolean; forceIntegrity: boolean };
  sections: SectionInfo[];
  /** DLLs importadas (en orden) y funciones (con tope). */
  dlls: string[];
  delayDlls: string[];
  imports: ImportedSymbol[];
  exportName?: string;
  exports: string[];
  /** Firma Authenticode presente (directorio de seguridad no vacío). No se valida. */
  authenticode: { present: boolean; bytes: number };
  /** Cabecera CLR presente → ensamblado .NET. */
  dotnet: boolean;
  /** Datos tras la última sección (overlay): instaladores y empaquetadores la usan. */
  overlayBytes: number;
}

interface Sec {
  va: number;
  vsize: number;
  raw: number;
  rawSize: number;
}

export function parsePe(data: Uint8Array): PeFile {
  const b = new Bytes(data);
  const out: PeFile = {
    bits: 32,
    machine: "?",
    timestamp: "",
    timestampRaw: 0,
    isDll: false,
    subsystem: "?",
    security: { aslr: false, highEntropyVa: false, nx: false, cfg: false, noSeh: false, forceIntegrity: false },
    sections: [],
    dlls: [],
    delayDlls: [],
    imports: [],
    exports: [],
    authenticode: { present: false, bytes: 0 },
    dotnet: false,
    overlayBytes: 0,
    ...newIssues(),
  };
  try {
    const pe = b.u32(0x3c, true);
    if (b.u32(pe, true) !== 0x00004550) {
      anomaly(out, "firma PE ausente");
      return out;
    }
    const coff = pe + 4;
    const machine = b.u16(coff, true);
    out.machine = MACHINES[machine] ?? `machine_${hex(machine)}`;
    const nsec = b.u16(coff + 2, true);
    out.timestampRaw = b.u32(coff + 4, true);
    out.timestamp = new Date(out.timestampRaw * 1000).toISOString();
    const optSize = b.u16(coff + 16, true);
    const chars = b.u16(coff + 18, true);
    out.isDll = (chars & 0x2000) !== 0;
    const opt = coff + 20;
    const optMagic = optSize >= 2 ? b.u16(opt, true) : 0;
    const is64 = optMagic === 0x20b;
    if (optMagic !== 0x10b && optMagic !== 0x20b) anomaly(out, `optional header con magic desconocido ${hex(optMagic)}`);
    out.bits = is64 ? 64 : 32;

    const dirs: Array<{ rva: number; size: number }> = [];
    if (optMagic === 0x10b || optMagic === 0x20b) {
      const sub = b.u16(opt + 68, true);
      out.subsystem = SUBSYSTEMS[sub] ?? `subsystem_${sub}`;
      const dllc = b.u16(opt + 70, true);
      out.security = {
        highEntropyVa: (dllc & 0x20) !== 0,
        aslr: (dllc & 0x40) !== 0,
        forceIntegrity: (dllc & 0x80) !== 0,
        nx: (dllc & 0x100) !== 0,
        noSeh: (dllc & 0x400) !== 0,
        cfg: (dllc & 0x4000) !== 0,
      };
      const nrva = b.u32(opt + (is64 ? 108 : 92), true);
      const dirBase = opt + (is64 ? 112 : 96);
      const ndirs = Math.min(nrva, 16, Math.max(0, Math.floor((optSize - (dirBase - opt)) / 8)));
      if (nrva > 16) anomaly(out, `NumberOfRvaAndSizes = ${nrva} (> 16)`);
      for (let i = 0; i < ndirs; i++) dirs.push({ rva: b.u32(dirBase + i * 8, true), size: b.u32(dirBase + i * 8 + 4, true) });
    }

    // --- Secciones ---
    const secs: Sec[] = [];
    const secTable = opt + optSize;
    const n = Math.min(nsec, LIMITS.binary.maxSections);
    if (nsec > LIMITS.binary.maxSections) limit(out, `binary.maxSections=${LIMITS.binary.maxSections}`);
    if (!b.has(secTable, n * 40)) anomaly(out, `tabla de secciones (${nsec}) fuera del archivo`);
    let lastRawEnd = 0;
    for (let i = 0; i < n && b.has(secTable + i * 40, 40); i++) {
      const o = secTable + i * 40;
      const name = b.fixed(o, 8);
      const vsize = b.u32(o + 8, true);
      const va = b.u32(o + 12, true);
      const rawSize = b.u32(o + 16, true);
      const raw = b.u32(o + 20, true);
      const c = b.u32(o + 36, true);
      const attrs: string[] = [];
      if (c & 0x20000000) attrs.push("exec");
      if (c & 0x80000000) attrs.push("write");
      if (c & 0x40000000) attrs.push("read");
      if (c & 0x00000080) attrs.push("uninitialized");
      const sec: SectionInfo = { name, offset: raw, size: rawSize, attrs };
      if (rawSize > 0) {
        if (b.has(raw, rawSize)) {
          sec.entropy = entropy(b.slice(raw, rawSize));
          lastRawEnd = Math.max(lastRawEnd, raw + rawSize);
        } else anomaly(out, `sección ${name || i} apunta fuera del archivo`);
      }
      out.sections.push(sec);
      secs.push({ va, vsize, raw, rawSize });
    }
    const rva2off = (rva: number): number | undefined => {
      for (const s of secs) {
        const span = Math.max(s.vsize, s.rawSize);
        if (rva >= s.va && rva < s.va + span) {
          const off = rva - s.va + s.raw;
          return off < s.raw + s.rawSize && off < data.length ? off : undefined;
        }
      }
      return undefined;
    };
    const rvaStr = (rva: number, max = 512): string | undefined => {
      const off = rva2off(rva);
      return off === undefined ? undefined : b.cstr(off, data.length, max);
    };

    // --- Firma (directorio 4: offset de ARCHIVO, no RVA) ---
    const sec = dirs[4];
    let certEnd = 0;
    if (sec && sec.size > 0) {
      out.authenticode = { present: true, bytes: sec.size };
      if (!b.has(sec.rva, sec.size)) anomaly(out, "directorio de firma Authenticode fuera del archivo");
      else certEnd = sec.rva + sec.size;
    }
    if (lastRawEnd > 0 && data.length > lastRawEnd) {
      // La firma vive al final, fuera de las secciones: no cuenta como overlay.
      let extra = data.length - lastRawEnd;
      if (sec && certEnd > lastRawEnd) extra -= sec.size;
      out.overlayBytes = Math.max(0, extra);
    }

    // --- .NET ---
    const clr = dirs[14];
    if (clr && clr.rva !== 0 && clr.size !== 0) out.dotnet = true;

    // --- Imports ---
    const imp = dirs[1];
    let symbols = 0;
    const readThunks = (thunkRva: number, dll: string) => {
      let to = rva2off(thunkRva);
      if (to === undefined) return;
      const step = is64 ? 8 : 4;
      for (let k = 0; k < 65_536; k++, to += step) {
        if (symbols >= LIMITS.binary.maxSymbols) {
          limit(out, `binary.maxSymbols=${LIMITS.binary.maxSymbols}`);
          return;
        }
        if (!b.has(to, step)) {
          anomaly(out, `thunks de ${dll} se salen del archivo`);
          return;
        }
        const lo = b.u32(to, true);
        const hi = is64 ? b.u32(to + 4, true) : 0;
        if (lo === 0 && hi === 0) return;
        const byOrdinal = is64 ? (hi & 0x80000000) !== 0 : (lo & 0x80000000) !== 0;
        symbols++;
        if (byOrdinal) out.imports.push({ library: dll, name: `#${lo & 0xffff}` });
        else {
          const name = rvaStr(lo + 2, 512);
          out.imports.push({ library: dll, name: name ?? "?" });
        }
      }
    };
    if (imp && imp.rva !== 0) {
      let d = rva2off(imp.rva);
      if (d === undefined) anomaly(out, "directorio de imports fuera de las secciones");
      for (let i = 0; d !== undefined && i < LIMITS.binary.maxLibraries; i++, d += 20) {
        if (!b.has(d, 20)) {
          anomaly(out, "descriptores de import se salen del archivo");
          break;
        }
        const oft = b.u32(d, true);
        const nameRva = b.u32(d + 12, true);
        const ft = b.u32(d + 16, true);
        if (oft === 0 && nameRva === 0 && ft === 0) break;
        const dll = rvaStr(nameRva, 256);
        if (dll === undefined) {
          anomaly(out, `nombre de DLL importada ${i} fuera de las secciones`);
          continue;
        }
        out.dlls.push(dll);
        readThunks(oft !== 0 ? oft : ft, dll);
        if (i + 1 === LIMITS.binary.maxLibraries) limit(out, `binary.maxLibraries=${LIMITS.binary.maxLibraries}`);
      }
    }
    // --- Delay imports (directorio 13) ---
    const delay = dirs[13];
    if (delay && delay.rva !== 0) {
      let d = rva2off(delay.rva);
      for (let i = 0; d !== undefined && i < LIMITS.binary.maxLibraries && b.has(d, 32); i++, d += 32) {
        const nameRva = b.u32(d + 4, true);
        if (nameRva === 0) break;
        const dll = rvaStr(nameRva, 256);
        if (dll !== undefined) out.delayDlls.push(dll);
      }
    }

    // --- Exports ---
    const exp = dirs[0];
    if (exp && exp.rva !== 0) {
      const e = rva2off(exp.rva);
      if (e === undefined || !b.has(e, 40)) anomaly(out, "directorio de exports fuera de las secciones");
      else {
        out.exportName = rvaStr(b.u32(e + 12, true), 256);
        const nNames = b.u32(e + 24, true);
        const namesOff = rva2off(b.u32(e + 32, true));
        const m = Math.min(nNames, LIMITS.binary.maxSymbols);
        if (nNames > LIMITS.binary.maxSymbols) limit(out, `binary.maxSymbols=${LIMITS.binary.maxSymbols}`);
        if (namesOff === undefined || !b.has(namesOff, m * 4)) {
          if (nNames > 0) anomaly(out, "tabla de nombres exportados fuera del archivo");
        } else {
          for (let i = 0; i < m; i++) {
            const s = rvaStr(b.u32(namesOff + i * 4, true), 512);
            if (s) out.exports.push(s);
          }
        }
      }
    }
  } catch (e) {
    anomaly(out, `PE inválido: ${e instanceof FormatError ? e.message : "error"}`);
  }
  return out;
}
