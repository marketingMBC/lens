/**
 * Parser Mach-O (macOS / iOS) en TypeScript puro: universal (fat 32/64), imágenes 32/64 bits en
 * ambos órdenes de bytes, load commands, dylibs, rpaths, símbolos (LC_SYMTAB), firma de código
 * (SuperBlob: CodeDirectory, entitlements XML y DER, CMS) y cifrado (LC_ENCRYPTION_INFO).
 *
 * Nunca descifra: si `cryptid != 0` lo informa y marca el rango cifrado como no representativo.
 * Cada load command se valida (tamaño ≥ 8, dentro de `sizeofcmds` y del archivo); uno inválido
 * corta el recorrido con una anomalía, no con una excepción.
 *
 * Referencia de formato: <mach-o/loader.h>, <mach-o/fat.h>, <kern/cs_blobs.h> (Apple, públicos).
 */
import { LIMITS } from "../../core/limits.js";
import { Bytes, entropy, FormatError, hex } from "./bytes.js";
import { type CertInfo, parsePkcs7 } from "../shared/der.js";
import { isDict, parsePlist, type PlistDict } from "../shared/plist.js";
import { anomaly, type ImportedSymbol, limit, newIssues, type ParseIssues, type SectionInfo } from "./types.js";

const FAT_MAGIC = 0xcafebabe;
const FAT_MAGIC_64 = 0xcafebabf;
const MH_MAGIC = 0xfeedface;
const MH_MAGIC_64 = 0xfeedfacf;
const MH_CIGAM = 0xcefaedfe;
const MH_CIGAM_64 = 0xcffaedfe;

/** Primeros 4 bytes → ¿Mach-O? (thin o fat). El fat se confirma en `parseMachO` (choca con .class de Java). */
export function isMachO(data: Uint8Array): boolean {
  if (data.length < 8) return false;
  const be = new DataView(data.buffer, data.byteOffset, 4).getUint32(0, false);
  return [FAT_MAGIC, FAT_MAGIC_64, MH_MAGIC, MH_MAGIC_64, MH_CIGAM, MH_CIGAM_64].includes(be);
}

/** ¿Es un fat real? Un .class de Java empieza igual (0xCAFEBABE) pero su «nfat» es la versión (≥ 45). */
export function looksLikeFat(data: Uint8Array): boolean {
  if (data.length < 8) return false;
  const dv = new DataView(data.buffer, data.byteOffset, 8);
  const m = dv.getUint32(0, false);
  if (m !== FAT_MAGIC && m !== FAT_MAGIC_64) return false;
  const n = dv.getUint32(4, false);
  return n > 0 && n <= LIMITS.binary.maxFatArchs;
}

const LC = {
  SEGMENT: 0x1,
  SYMTAB: 0x2,
  LOAD_DYLIB: 0xc,
  ID_DYLIB: 0xd,
  LOAD_DYLINKER: 0xe,
  SEGMENT_64: 0x19,
  UUID: 0x1b,
  CODE_SIGNATURE: 0x1d,
  LAZY_LOAD_DYLIB: 0x20,
  ENCRYPTION_INFO: 0x21,
  VERSION_MIN_MACOSX: 0x24,
  VERSION_MIN_IPHONEOS: 0x25,
  ENCRYPTION_INFO_64: 0x2c,
  BUILD_VERSION: 0x32,
  LOAD_WEAK_DYLIB: 0x80000018,
  RPATH: 0x8000001c,
  REEXPORT_DYLIB: 0x8000001f,
  LOAD_UPWARD_DYLIB: 0x80000023,
  MAIN: 0x80000028,
} as const;

const FILETYPES: Record<number, string> = {
  1: "object",
  2: "execute",
  3: "fvmlib",
  4: "core",
  5: "preload",
  6: "dylib",
  7: "dylinker",
  8: "bundle",
  9: "dylib_stub",
  10: "dsym",
  11: "kext_bundle",
  12: "fileset",
};

const PLATFORMS: Record<number, string> = {
  1: "macos",
  2: "ios",
  3: "tvos",
  4: "watchos",
  5: "bridgeos",
  6: "maccatalyst",
  7: "ios-simulator",
  8: "tvos-simulator",
  9: "watchos-simulator",
  10: "driverkit",
  11: "visionos",
  12: "visionos-simulator",
};

const HEADER_FLAGS: Array<[number, string]> = [
  [0x1, "NOUNDEFS"],
  [0x4, "DYLDLINK"],
  [0x80, "TWOLEVEL"],
  [0x20000, "ALLOW_STACK_EXECUTION"],
  [0x200000, "PIE"],
  [0x1000000, "NO_HEAP_EXECUTION"],
  [0x2000000, "APP_EXTENSION_SAFE"],
];

/** Nombre de arquitectura a partir de cputype/cpusubtype. */
export function machoArch(cputype: number, cpusubtype: number): string {
  const sub = cpusubtype & 0xffffff;
  switch (cputype >>> 0) {
    case 7:
      return "i386";
    case 0x01000007:
      return sub === 8 ? "x86_64h" : "x86_64";
    case 12:
      return sub === 9 ? "armv7" : sub === 11 ? "armv7s" : "arm";
    case 0x0100000c:
      return (sub & 0xff) === 2 ? "arm64e" : "arm64";
    case 0x0200000c:
      return "arm64_32";
    case 18:
      return "ppc";
    case 0x01000012:
      return "ppc64";
    default:
      return `cpu_${hex(cputype >>> 0)}`;
  }
}

const ver = (v: number): string => `${v >>> 16}.${(v >>> 8) & 0xff}.${v & 0xff}`;

export interface MachODylib {
  name: string;
  kind: "load" | "weak" | "reexport" | "lazy" | "upward";
  currentVersion: string;
}

export interface CodeSignatureInfo {
  offset: number;
  size: number;
  /** Tipos de blobs presentes (`code_directory`, `requirements`, `entitlements`, `der_entitlements`, `cms`…). */
  blobs: string[];
  identifier?: string;
  teamId?: string;
  /** Flags del CodeDirectory (hex) y nombres conocidos. */
  cdFlags?: string;
  cdFlagNames: string[];
  adhoc: boolean;
  hardenedRuntime: boolean;
  /** Bytes del blob CMS (firma con certificado). 0 o ≤ 8 = sin certificado (ad-hoc/linker-signed). */
  cmsBytes: number;
  /** Entitlements XML (texto del objetivo) y su parseo. */
  entitlementsXml?: string;
  entitlements?: PlistDict;
  /** Certificados del blob CMS (descritos, NO validados). */
  certificates: CertInfo[];
  derEntitlements: boolean;
}

export interface MachOImage extends ParseIssues {
  /** Offset de la imagen dentro del archivo (0 si es thin). */
  offset: number;
  size: number;
  arch: string;
  bits: 32 | 64;
  endian: "le" | "be";
  filetype: string;
  flags: string[];
  ncmds: number;
  segments: Array<{ name: string; fileoff: number; filesize: number; vmsize: number | null; initprot: string }>;
  sections: SectionInfo[];
  dylibs: MachODylib[];
  idDylib?: string;
  dylinker?: string;
  rpaths: string[];
  uuid?: string;
  platform?: string;
  minos?: string;
  sdk?: string;
  hasMain: boolean;
  imports: ImportedSymbol[];
  exports: string[];
  codeSignature?: CodeSignatureInfo;
  encryption?: { cryptoff: number; cryptsize: number; cryptid: number; encrypted: boolean };
}

export interface MachOFile extends ParseIssues {
  fat: boolean;
  images: MachOImage[];
}

/** Parsea un Mach-O thin o universal. No lanza: los errores quedan en `anomalies`. */
export function parseMachO(data: Uint8Array): MachOFile {
  const out: MachOFile = { fat: false, images: [], ...newIssues() };
  const b = new Bytes(data);
  let magic: number;
  try {
    magic = b.u32(0, false);
  } catch {
    anomaly(out, "archivo demasiado corto para Mach-O");
    return out;
  }
  if (magic === FAT_MAGIC || magic === FAT_MAGIC_64) {
    out.fat = true;
    const is64 = magic === FAT_MAGIC_64;
    let n: number;
    try {
      n = b.u32(4, false);
    } catch {
      anomaly(out, "cabecera fat truncada");
      return out;
    }
    if (n === 0 || n > LIMITS.binary.maxFatArchs) {
      anomaly(out, `cabecera fat declara ${n} arquitecturas (tope ${LIMITS.binary.maxFatArchs})`);
      limit(out, `binary.maxFatArchs=${LIMITS.binary.maxFatArchs}`);
      return out;
    }
    const entry = is64 ? 32 : 20;
    for (let i = 0; i < n; i++) {
      const at = 8 + i * entry;
      try {
        const cputype = b.u32(at, false);
        const cpusub = b.u32(at + 4, false);
        const off = is64 ? b.u64(at + 8, false) : b.u32(at + 8, false);
        const size = is64 ? b.u64(at + 16, false) : b.u32(at + 12, false);
        if (!b.has(off, size) || size < 28) {
          anomaly(out, `arquitectura ${i} (${machoArch(cputype, cpusub)}) apunta fuera del archivo (offset ${hex(off)}, ${size} bytes)`);
          continue;
        }
        if (out.images.some((im) => off < im.offset + im.size && im.offset < off + size)) {
          anomaly(out, `arquitectura ${i} se solapa con otra`);
          continue;
        }
        out.images.push(parseThin(data, off, size));
      } catch (e) {
        anomaly(out, `entrada fat ${i} inválida: ${e instanceof FormatError ? e.message : "error"}`);
      }
    }
    return out;
  }
  out.images.push(parseThin(data, 0, data.length));
  return out;
}

function parseThin(file: Uint8Array, base: number, size: number): MachOImage {
  const data = file.subarray(base, base + size);
  const b = new Bytes(data);
  const img: MachOImage = {
    offset: base,
    size,
    arch: "?",
    bits: 64,
    endian: "le",
    filetype: "?",
    flags: [],
    ncmds: 0,
    segments: [],
    sections: [],
    dylibs: [],
    rpaths: [],
    hasMain: false,
    imports: [],
    exports: [],
    ...newIssues(),
  };
  let le: boolean;
  let is64: boolean;
  try {
    const m = b.u32(0, false);
    if (m === MH_MAGIC || m === MH_MAGIC_64) le = false;
    else if (m === MH_CIGAM || m === MH_CIGAM_64) le = true;
    else {
      anomaly(img, "magic Mach-O inválido en la imagen");
      return img;
    }
    is64 = m === MH_MAGIC_64 || m === MH_CIGAM_64;
    img.bits = is64 ? 64 : 32;
    img.endian = le ? "le" : "be";
    img.arch = machoArch(b.u32(4, le), b.u32(8, le));
    const ft = b.u32(12, le);
    img.filetype = FILETYPES[ft] ?? `tipo_${ft}`;
    img.ncmds = b.u32(16, le);
    const sizeofcmds = b.u32(20, le);
    const flags = b.u32(24, le);
    img.flags = HEADER_FLAGS.filter(([bit]) => (flags & bit) !== 0).map(([, n]) => n);
    const hdr = is64 ? 32 : 28;
    if (!b.has(hdr, sizeofcmds)) anomaly(img, `sizeofcmds (${sizeofcmds}) excede el archivo`);
    const cmdsEnd = Math.min(hdr + sizeofcmds, data.length);
    let off = hdr;
    let symtab: { symoff: number; nsyms: number; stroff: number; strsize: number } | undefined;
    const ncmds = Math.min(img.ncmds, LIMITS.binary.maxLoadCommands);
    if (img.ncmds > LIMITS.binary.maxLoadCommands) limit(img, `binary.maxLoadCommands=${LIMITS.binary.maxLoadCommands}`);
    for (let i = 0; i < ncmds; i++) {
      if (off + 8 > cmdsEnd) {
        anomaly(img, `load command ${i} empieza fuera de sizeofcmds`);
        break;
      }
      const cmd = b.u32(off, le);
      const cmdsize = b.u32(off + 4, le);
      if (cmdsize < 8 || off + cmdsize > cmdsEnd) {
        anomaly(img, `load command ${i} (${hex(cmd)}) con tamaño falso ${cmdsize}`);
        break;
      }
      try {
        readCommand(b, img, cmd, off, cmdsize, le, is64, (s) => (symtab = s));
      } catch (e) {
        anomaly(img, `load command ${i} (${hex(cmd)}) inválido: ${e instanceof FormatError ? e.message : "error"}`);
      }
      off += cmdsize;
    }
    if (symtab) readSymtab(b, img, symtab, le, is64);
    if (img.codeSignature) readCodeSignature(b, img);
  } catch (e) {
    anomaly(img, `cabecera Mach-O inválida: ${e instanceof FormatError ? e.message : "error"}`);
  }
  // Offsets de secciones relativos al archivo completo (no a la imagen).
  for (const s of img.sections) s.offset += base;
  if (img.codeSignature) img.codeSignature.offset += base;
  return img;
}

function lcStr(b: Bytes, cmdOff: number, cmdsize: number, strOffField: number, le: boolean): string {
  const rel = b.u32(cmdOff + strOffField, le);
  if (rel < 8 || rel >= cmdsize) throw new FormatError("lc_str fuera del comando");
  return b.cstr(cmdOff + rel, cmdOff + cmdsize, 2_048);
}

function readCommand(
  b: Bytes,
  img: MachOImage,
  cmd: number,
  off: number,
  cmdsize: number,
  le: boolean,
  is64: boolean,
  setSymtab: (s: { symoff: number; nsyms: number; stroff: number; strsize: number }) => void,
): void {
  switch (cmd) {
    case LC.SEGMENT:
    case LC.SEGMENT_64: {
      const s64 = cmd === LC.SEGMENT_64;
      const name = b.fixed(off + 8, 16);
      const vmsize = s64 ? b.u64OrNull(off + 32, le) : b.u32(off + 28, le);
      const fileoff = s64 ? b.u64(off + 40, le) : b.u32(off + 32, le);
      const filesize = s64 ? b.u64(off + 48, le) : b.u32(off + 36, le);
      const initprot = b.u32(off + (s64 ? 60 : 44), le);
      const nsects = b.u32(off + (s64 ? 64 : 48), le);
      const prot = `${initprot & 1 ? "r" : "-"}${initprot & 2 ? "w" : "-"}${initprot & 4 ? "x" : "-"}`;
      img.segments.push({ name, fileoff, filesize, vmsize, initprot: prot });
      if (filesize > 0 && !b.has(fileoff, filesize)) anomaly(img, `segmento ${name} apunta fuera del archivo`);
      const hdr = s64 ? 72 : 56;
      const sz = s64 ? 80 : 68;
      if (hdr + nsects * sz > cmdsize) {
        anomaly(img, `segmento ${name} declara ${nsects} secciones que no caben en el comando`);
        return;
      }
      for (let k = 0; k < nsects; k++) {
        if (img.sections.length >= LIMITS.binary.maxSections) {
          limit(img, `binary.maxSections=${LIMITS.binary.maxSections}`);
          return;
        }
        const so = off + hdr + k * sz;
        const sectname = b.fixed(so, 16);
        const segname = b.fixed(so + 16, 16);
        const size = s64 ? b.u64OrNull(so + 40, le) ?? 0 : b.u32(so + 36, le);
        const offset = b.u32(so + (s64 ? 48 : 40), le);
        const flags = b.u32(so + (s64 ? 64 : 56), le);
        const type = flags & 0xff;
        const zerofill = type === 0x1 || type === 0xc || type === 0x12;
        const attrs: string[] = [];
        if (zerofill) attrs.push("zerofill");
        if (flags & 0x80000000) attrs.push("pure_instructions");
        if (prot.includes("x")) attrs.push("exec");
        if (prot.includes("w")) attrs.push("write");
        const sec: SectionInfo = { name: sectname, segment: segname, offset, size, attrs };
        if (!zerofill && offset !== 0 && size > 0) {
          if (b.has(offset, size)) sec.entropy = entropy(b.slice(offset, size));
          else anomaly(img, `sección ${segname},${sectname} apunta fuera del archivo`);
        }
        img.sections.push(sec);
      }
      return;
    }
    case LC.LOAD_DYLIB:
    case LC.LOAD_WEAK_DYLIB:
    case LC.REEXPORT_DYLIB:
    case LC.LAZY_LOAD_DYLIB:
    case LC.LOAD_UPWARD_DYLIB: {
      if (img.dylibs.length >= LIMITS.binary.maxLibraries) {
        limit(img, `binary.maxLibraries=${LIMITS.binary.maxLibraries}`);
        return;
      }
      const kind: MachODylib["kind"] =
        cmd === LC.LOAD_WEAK_DYLIB ? "weak" : cmd === LC.REEXPORT_DYLIB ? "reexport" : cmd === LC.LAZY_LOAD_DYLIB ? "lazy" : cmd === LC.LOAD_UPWARD_DYLIB ? "upward" : "load";
      img.dylibs.push({ name: lcStr(b, off, cmdsize, 8, le), kind, currentVersion: ver(b.u32(off + 16, le)) });
      return;
    }
    case LC.ID_DYLIB:
      img.idDylib = lcStr(b, off, cmdsize, 8, le);
      return;
    case LC.LOAD_DYLINKER:
      img.dylinker = lcStr(b, off, cmdsize, 8, le);
      return;
    case LC.RPATH:
      if (img.rpaths.length < LIMITS.binary.maxLibraries) img.rpaths.push(lcStr(b, off, cmdsize, 8, le));
      return;
    case LC.UUID: {
      const u = Buffer.from(b.slice(off + 8, 16)).toString("hex");
      img.uuid = `${u.slice(0, 8)}-${u.slice(8, 12)}-${u.slice(12, 16)}-${u.slice(16, 20)}-${u.slice(20)}`.toUpperCase();
      return;
    }
    case LC.BUILD_VERSION: {
      const p = b.u32(off + 8, le);
      img.platform = PLATFORMS[p] ?? `platform_${p}`;
      img.minos = ver(b.u32(off + 12, le));
      img.sdk = ver(b.u32(off + 16, le));
      return;
    }
    case LC.VERSION_MIN_MACOSX:
    case LC.VERSION_MIN_IPHONEOS:
      img.platform ??= cmd === LC.VERSION_MIN_MACOSX ? "macos" : "ios";
      img.minos ??= ver(b.u32(off + 8, le));
      img.sdk ??= ver(b.u32(off + 12, le));
      return;
    case LC.MAIN:
      img.hasMain = true;
      return;
    case LC.CODE_SIGNATURE: {
      const dataoff = b.u32(off + 8, le);
      const datasize = b.u32(off + 12, le);
      img.codeSignature = { offset: dataoff, size: datasize, blobs: [], cdFlagNames: [], adhoc: false, hardenedRuntime: false, cmsBytes: 0, derEntitlements: false, certificates: [] };
      return;
    }
    case LC.ENCRYPTION_INFO:
    case LC.ENCRYPTION_INFO_64: {
      const cryptoff = b.u32(off + 8, le);
      const cryptsize = b.u32(off + 12, le);
      const cryptid = b.u32(off + 16, le);
      img.encryption = { cryptoff, cryptsize, cryptid, encrypted: cryptid !== 0 };
      return;
    }
    case LC.SYMTAB:
      setSymtab({ symoff: b.u32(off + 8, le), nsyms: b.u32(off + 12, le), stroff: b.u32(off + 16, le), strsize: b.u32(off + 20, le) });
      return;
    default:
      void is64;
      return;
  }
}

/** Símbolos externos de LC_SYMTAB: indefinidos (importados, con su dylib) y definidos (exportados). */
function readSymtab(b: Bytes, img: MachOImage, s: { symoff: number; nsyms: number; stroff: number; strsize: number }, le: boolean, is64: boolean): void {
  const entry = is64 ? 16 : 12;
  if (!b.has(s.stroff, s.strsize)) {
    anomaly(img, "tabla de strings de LC_SYMTAB fuera del archivo");
    return;
  }
  if (!b.has(s.symoff, s.nsyms * entry)) {
    anomaly(img, `LC_SYMTAB declara ${s.nsyms} símbolos fuera del archivo`);
    return;
  }
  const strEnd = s.stroff + s.strsize;
  let read = 0;
  for (let i = 0; i < s.nsyms; i++) {
    if (read >= LIMITS.binary.maxSymbols) {
      limit(img, `binary.maxSymbols=${LIMITS.binary.maxSymbols}`);
      return;
    }
    const o = s.symoff + i * entry;
    const strx = b.u32(o, le);
    const type = b.u8(o + 4);
    if ((type & 0xe0) !== 0 || (type & 0x01) === 0) continue; // stab o no externo
    if (strx === 0 || s.stroff + strx >= strEnd) continue;
    const name = b.cstr(s.stroff + strx, strEnd, 1_024);
    if (name === "") continue;
    read++;
    const ntype = type & 0x0e;
    if (ntype === 0x0) {
      const ordinal = (b.u16(o + 6, le) >> 8) & 0xff;
      const lib = ordinal > 0 && ordinal <= img.dylibs.length ? img.dylibs[ordinal - 1]!.name : undefined;
      img.imports.push(lib ? { library: lib, name } : { name });
    } else if (ntype === 0xe) {
      img.exports.push(name);
    }
  }
}

const CSMAGIC_EMBEDDED_SIGNATURE = 0xfade0cc0;
const CSMAGIC_CODEDIRECTORY = 0xfade0c02;
const CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xfade7171;
const CSMAGIC_EMBEDDED_DER_ENTITLEMENTS = 0xfade7172;
const CSMAGIC_BLOBWRAPPER = 0xfade0b01;

const SLOT_NAMES: Record<number, string> = {
  0: "code_directory",
  1: "info_slot",
  2: "requirements",
  3: "resource_dir",
  4: "application",
  5: "entitlements",
  7: "der_entitlements",
  0x1000: "alternate_code_directory",
  0x10000: "cms",
};

const CD_FLAGS: Array<[number, string]> = [
  [0x2, "adhoc"],
  [0x100, "hard"],
  [0x200, "kill"],
  [0x800, "restrict"],
  [0x1000, "enforcement"],
  [0x2000, "library_validation"],
  [0x10000, "runtime"],
  [0x20000, "linker_signed"],
];

/** Interpreta el SuperBlob de LC_CODE_SIGNATURE (big-endian siempre). */
function readCodeSignature(b: Bytes, img: MachOImage): void {
  const cs = img.codeSignature!;
  if (cs.size > LIMITS.binary.maxCodeSignatureBytes) {
    limit(img, `binary.maxCodeSignatureBytes=${LIMITS.binary.maxCodeSignatureBytes}`);
    return;
  }
  if (!b.has(cs.offset, cs.size) || cs.size < 12) {
    anomaly(img, "LC_CODE_SIGNATURE apunta fuera del archivo");
    return;
  }
  try {
    const sb = new Bytes(b.slice(cs.offset, cs.size));
    if (sb.u32(0, false) !== CSMAGIC_EMBEDDED_SIGNATURE) {
      anomaly(img, "firma de código sin magic de SuperBlob");
      return;
    }
    const len = Math.min(sb.u32(4, false), sb.length);
    const count = sb.u32(8, false);
    if (12 + count * 8 > len) {
      anomaly(img, `SuperBlob declara ${count} blobs que no caben`);
      return;
    }
    for (let i = 0; i < count; i++) {
      const type = sb.u32(12 + i * 8, false);
      const boff = sb.u32(16 + i * 8, false);
      cs.blobs.push(SLOT_NAMES[type] ?? `slot_${hex(type)}`);
      if (boff + 8 > len) {
        anomaly(img, `blob de firma ${hex(type)} fuera del SuperBlob`);
        continue;
      }
      const magic = sb.u32(boff, false);
      const blen = sb.u32(boff + 4, false);
      if (blen < 8 || boff + blen > len) {
        anomaly(img, `blob de firma ${hex(type)} con tamaño falso`);
        continue;
      }
      if (magic === CSMAGIC_CODEDIRECTORY && type === 0) {
        const version = sb.u32(boff + 8, false);
        const flags = sb.u32(boff + 12, false);
        const identOffset = sb.u32(boff + 20, false);
        cs.cdFlags = hex(flags);
        cs.cdFlagNames = CD_FLAGS.filter(([bit]) => (flags & bit) !== 0).map(([, n]) => n);
        cs.adhoc = (flags & 0x2) !== 0;
        cs.hardenedRuntime = (flags & 0x10000) !== 0;
        if (identOffset > 0 && identOffset < blen) cs.identifier = sb.cstr(boff + identOffset, boff + blen, 512);
        if (version >= 0x20200 && blen >= 52) {
          const teamOffset = sb.u32(boff + 48, false);
          if (teamOffset > 0 && teamOffset < blen) cs.teamId = sb.cstr(boff + teamOffset, boff + blen, 64);
        }
      } else if (magic === CSMAGIC_EMBEDDED_ENTITLEMENTS) {
        if (blen - 8 > LIMITS.binary.maxEntitlementsBytes) {
          limit(img, `binary.maxEntitlementsBytes=${LIMITS.binary.maxEntitlementsBytes}`);
          continue;
        }
        const raw = sb.slice(boff + 8, blen - 8);
        cs.entitlementsXml = Buffer.from(raw).toString("utf8");
        try {
          const v = parsePlist(raw);
          if (isDict(v)) cs.entitlements = v;
          else anomaly(img, "entitlements no son un diccionario");
        } catch {
          anomaly(img, "entitlements no parsean como plist");
        }
      } else if (magic === CSMAGIC_EMBEDDED_DER_ENTITLEMENTS) {
        cs.derEntitlements = true;
      } else if (magic === CSMAGIC_BLOBWRAPPER) {
        cs.cmsBytes = blen - 8;
        if (blen > 16) {
          try {
            cs.certificates = parsePkcs7(sb.slice(boff + 8, blen - 8)).certificates;
          } catch {
            anomaly(img, "blob CMS de la firma no parsea como PKCS#7");
          }
        }
      }
    }
  } catch (e) {
    anomaly(img, `firma de código inválida: ${e instanceof FormatError ? e.message : "error"}`);
  }
}
