/**
 * Parser ELF (Linux, Android .so, BSD) en TypeScript puro: clase 32/64, ambos órdenes de bytes,
 * secciones con nombres, program headers (intérprete, NX, RELRO), dinámica (DT_NEEDED, RPATH,
 * RUNPATH, SONAME) y símbolos dinámicos (.dynsym), todo con offsets validados.
 *
 * Referencia de formato: System V ABI / `elf.h` (públicos).
 */
import { LIMITS } from "../../core/limits.js";
import { Bytes, entropy, FormatError, hex } from "./bytes.js";
import { anomaly, type ImportedSymbol, limit, newIssues, type ParseIssues, type SectionInfo } from "./types.js";

export function isElf(data: Uint8Array): boolean {
  return data.length >= 16 && data[0] === 0x7f && data[1] === 0x45 && data[2] === 0x4c && data[3] === 0x46;
}

const MACHINES: Record<number, string> = {
  2: "sparc",
  3: "x86",
  8: "mips",
  20: "ppc",
  21: "ppc64",
  22: "s390",
  40: "arm",
  43: "sparcv9",
  50: "ia64",
  62: "x86_64",
  183: "aarch64",
  243: "riscv",
  247: "bpf",
  258: "loongarch",
};

const TYPES: Record<number, string> = { 0: "none", 1: "rel", 2: "exec", 3: "dyn", 4: "core" };
const OSABI: Record<number, string> = { 0: "sysv", 3: "linux", 6: "solaris", 9: "freebsd", 12: "openbsd", 97: "arm", 255: "standalone" };

export interface ElfFile extends ParseIssues {
  bits: 32 | 64;
  endian: "le" | "be";
  osabi: string;
  type: string;
  machine: string;
  entry: string;
  interpreter?: string;
  sections: SectionInfo[];
  needed: string[];
  soname?: string;
  rpath: string[];
  runpath: string[];
  imports: ImportedSymbol[];
  exports: string[];
  /** Postura: NX (pila no ejecutable), PIE, RELRO (parcial/completo). */
  security: { nx: boolean | null; pie: boolean; relro: "none" | "partial" | "full"; bindNow: boolean };
}

interface Sh {
  name: number;
  type: number;
  flags: number;
  offset: number;
  size: number;
  link: number;
  entsize: number;
}

export function parseElf(data: Uint8Array): ElfFile {
  const b = new Bytes(data);
  const out: ElfFile = {
    bits: 64,
    endian: "le",
    osabi: "?",
    type: "?",
    machine: "?",
    entry: "0x0",
    sections: [],
    needed: [],
    rpath: [],
    runpath: [],
    imports: [],
    exports: [],
    security: { nx: null, pie: false, relro: "none", bindNow: false },
    ...newIssues(),
  };
  try {
    const cls = b.u8(4);
    const enc = b.u8(5);
    if ((cls !== 1 && cls !== 2) || (enc !== 1 && enc !== 2)) {
      anomaly(out, `e_ident inválido (clase ${cls}, codificación ${enc})`);
      return out;
    }
    const is64 = cls === 2;
    const le = enc === 1;
    out.bits = is64 ? 64 : 32;
    out.endian = le ? "le" : "be";
    const abi = b.u8(7);
    out.osabi = OSABI[abi] ?? `abi_${abi}`;
    const type = b.u16(16, le);
    out.type = TYPES[type] ?? `tipo_${hex(type)}`;
    const machine = b.u16(18, le);
    out.machine = MACHINES[machine] ?? `machine_${machine}`;
    const W = is64 ? 8 : 4;
    out.entry = hex(is64 ? (b.u64OrNull(24, le) ?? 0) : b.u32(24, le));
    const phoff = b.word(24 + W, is64, le);
    const shoff = b.word(24 + 2 * W, is64, le);
    const base = 24 + 3 * W + 4; // tras e_flags
    const phentsize = b.u16(base + 2, le);
    const phnum = b.u16(base + 4, le);
    const shentsize = b.u16(base + 6, le);
    const shnum = b.u16(base + 8, le);
    const shstrndx = b.u16(base + 10, le);

    // --- Program headers ---
    let hasInterp = false;
    let dynFromPh: { offset: number; size: number } | undefined;
    if (phnum > 0) {
      const minPh = is64 ? 56 : 32;
      if (phentsize < minPh || !b.has(phoff, phnum * phentsize)) anomaly(out, `program headers fuera del archivo o con tamaño falso (${phnum} × ${phentsize})`);
      else {
        const n = Math.min(phnum, LIMITS.binary.maxLoadCommands);
        for (let i = 0; i < n; i++) {
          const o = phoff + i * phentsize;
          const ptype = b.u32(o, le);
          const pflags = is64 ? b.u32(o + 4, le) : b.u32(o + 24, le);
          const poffset = is64 ? b.u64(o + 8, le) : b.u32(o + 4, le);
          const pfilesz = is64 ? b.u64(o + 32, le) : b.u32(o + 16, le);
          if (ptype === 3) {
            hasInterp = true;
            if (b.has(poffset, pfilesz)) out.interpreter = b.cstr(poffset, poffset + pfilesz, 512);
            else anomaly(out, "PT_INTERP fuera del archivo");
          } else if (ptype === 0x6474e551) {
            out.security.nx = (pflags & 1) === 0;
          } else if (ptype === 0x6474e552) {
            out.security.relro = "partial";
          } else if (ptype === 2) {
            dynFromPh = { offset: poffset, size: pfilesz };
          }
        }
      }
    }

    // --- Secciones ---
    const shs: Sh[] = [];
    if (shnum > 0 && shoff > 0) {
      const minSh = is64 ? 64 : 40;
      if (shentsize < minSh || !b.has(shoff, shnum * shentsize)) anomaly(out, `tabla de secciones fuera del archivo o con tamaño falso (${shnum} × ${shentsize})`);
      else {
        const n = Math.min(shnum, LIMITS.binary.maxSections);
        if (shnum > LIMITS.binary.maxSections) limit(out, `binary.maxSections=${LIMITS.binary.maxSections}`);
        for (let i = 0; i < n; i++) {
          const o = shoff + i * shentsize;
          shs.push({
            name: b.u32(o, le),
            type: b.u32(o + 4, le),
            flags: is64 ? (b.u64OrNull(o + 8, le) ?? 0) : b.u32(o + 8, le),
            offset: is64 ? b.u64(o + 24, le) : b.u32(o + 16, le),
            size: is64 ? b.u64(o + 32, le) : b.u32(o + 20, le),
            link: is64 ? b.u32(o + 40, le) : b.u32(o + 24, le),
            entsize: is64 ? b.u64(o + 56, le) : b.u32(o + 36, le),
          });
        }
      }
    }
    const shstr = shs[shstrndx];
    const secName = (sh: Sh): string => {
      if (!shstr || shstr.type === 8 || !b.has(shstr.offset, shstr.size) || sh.name >= shstr.size) return "";
      return b.cstr(shstr.offset + sh.name, shstr.offset + shstr.size, 256);
    };
    for (const sh of shs) {
      if (sh.type === 0) continue;
      const nobits = sh.type === 8;
      const attrs: string[] = [];
      if (sh.flags & 0x1) attrs.push("write");
      if (sh.flags & 0x2) attrs.push("alloc");
      if (sh.flags & 0x4) attrs.push("exec");
      if (nobits) attrs.push("nobits");
      const sec: SectionInfo = { name: secName(sh), offset: sh.offset, size: sh.size, attrs };
      if (!nobits && sh.size > 0) {
        if (b.has(sh.offset, sh.size)) sec.entropy = entropy(b.slice(sh.offset, sh.size));
        else anomaly(out, `sección ${sec.name || "?"} apunta fuera del archivo`);
      }
      out.sections.push(sec);
    }

    // --- Dinámica ---
    const dynSh = shs.find((s) => s.type === 6);
    const dyn = dynSh ? { offset: dynSh.offset, size: dynSh.size, link: dynSh.link } : dynFromPh ? { ...dynFromPh, link: -1 } : undefined;
    let flags1 = 0;
    if (dyn) {
      const strSh = dyn.link >= 0 ? shs[dyn.link] : shs.find((s) => s.type === 3 && secName(s) === ".dynstr");
      const strOk = strSh !== undefined && b.has(strSh.offset, strSh.size);
      const dstr = (v: number): string | undefined => (strOk && v < strSh!.size ? b.cstr(strSh!.offset + v, strSh!.offset + strSh!.size, 1_024) : undefined);
      const ent = is64 ? 16 : 8;
      if (!b.has(dyn.offset, dyn.size)) anomaly(out, "sección .dynamic fuera del archivo");
      else {
        const n = Math.min(Math.floor(dyn.size / ent), LIMITS.binary.maxLoadCommands);
        for (let i = 0; i < n; i++) {
          const o = dyn.offset + i * ent;
          const tag = is64 ? b.u64OrNull(o, le) : b.u32(o, le);
          const val = is64 ? (b.u64OrNull(o + 8, le) ?? 0) : b.u32(o + 4, le);
          if (tag === 0) break;
          if (tag === 1) {
            const s = dstr(val);
            if (s !== undefined) {
              if (out.needed.length < LIMITS.binary.maxLibraries) out.needed.push(s);
              else limit(out, `binary.maxLibraries=${LIMITS.binary.maxLibraries}`);
            }
          } else if (tag === 14) out.soname = dstr(val);
          else if (tag === 15) out.rpath.push(...(dstr(val)?.split(":") ?? []));
          else if (tag === 29) out.runpath.push(...(dstr(val)?.split(":") ?? []));
          else if (tag === 24) out.security.bindNow = true;
          else if (tag === 30 && (val & 0x8) !== 0) out.security.bindNow = true;
          else if (tag === 0x6ffffffb) flags1 = val;
        }
        if (!strOk && dyn.size > 0) anomaly(out, "sin tabla de strings dinámica válida: nombres de librerías no disponibles");
      }
    }
    if ((flags1 & 0x8) !== 0) out.security.bindNow = true;
    if (out.security.relro === "partial" && out.security.bindNow) out.security.relro = "full";
    out.security.pie = type === 3 && (hasInterp || (flags1 & 0x08000000) !== 0);

    // --- Símbolos dinámicos ---
    const dynsym = shs.find((s) => s.type === 11);
    if (dynsym) {
      const strSh = shs[dynsym.link];
      const ent = is64 ? 24 : 16;
      if (!strSh || !b.has(strSh.offset, strSh.size) || !b.has(dynsym.offset, dynsym.size)) anomaly(out, ".dynsym o su tabla de strings fuera del archivo");
      else {
        const n = Math.floor(dynsym.size / ent);
        let read = 0;
        for (let i = 1; i < n; i++) {
          if (read >= LIMITS.binary.maxSymbols) {
            limit(out, `binary.maxSymbols=${LIMITS.binary.maxSymbols}`);
            break;
          }
          const o = dynsym.offset + i * ent;
          const nameOff = b.u32(o, le);
          const info = is64 ? b.u8(o + 4) : b.u8(o + 12);
          const shndx = is64 ? b.u16(o + 6, le) : b.u16(o + 14, le);
          const bind = info >> 4;
          if (nameOff === 0 || nameOff >= strSh.size || (bind !== 1 && bind !== 2)) continue;
          const name = b.cstr(strSh.offset + nameOff, strSh.offset + strSh.size, 1_024);
          if (!name) continue;
          read++;
          if (shndx === 0) out.imports.push({ name });
          else out.exports.push(name);
        }
      }
    }
  } catch (e) {
    anomaly(out, `ELF inválido: ${e instanceof FormatError ? e.message : "error"}`);
  }
  return out;
}
