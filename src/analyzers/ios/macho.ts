/**
 * Mach-O mínimo para el ejecutable de una app iOS/macOS: arquitecturas (thin y fat), librerías
 * enlazadas, versión mínima del SO, cifrado FairPlay (LC_ENCRYPTION_INFO) y firma de código
 * (CodeDirectory: identificador y team; entitlements embebidos; certificados del blob CMS).
 * Función PURA. NO descifra nada: si `cryptid=1` lo reporta y ahí termina (línea roja legal).
 * El analizador `binary` hace el análisis general de Mach-O; esto es solo lo que necesita `ios`.
 */
import { type CertInfo, parsePkcs7 } from "../android/der.js";
import { LIMITS } from "../../core/limits.js";
import { isDict, parsePlist, type PlistDict } from "./plist.js";

export interface MachoSlice {
  arch: string;
  fileType: number;
  dylibs: string[];
  rpaths: string[];
  /** Plataforma y versión mínima (LC_BUILD_VERSION o LC_VERSION_MIN_*). */
  platform?: string;
  minOs?: string;
  sdk?: string;
  encryption?: { cryptoff: number; cryptsize: number; cryptid: number };
  codeSignature?: CodeSignature;
  /** Offset y tamaño del slice dentro del archivo. */
  offset: number;
  size: number;
}

export interface CodeSignature {
  identifier?: string;
  teamId?: string;
  /** Entitlements XML embebidos en la firma, ya parseados. */
  entitlements?: PlistDict;
  hasDerEntitlements: boolean;
  certificates: CertInfo[];
  /** Firma ad-hoc (sin CMS). */
  adhoc: boolean;
  warnings: string[];
}

export interface MachoInfo {
  fat: boolean;
  slices: MachoSlice[];
  warnings: string[];
}

const CPU: Record<number, string> = {
  7: "i386",
  0x01000007: "x86_64",
  12: "arm",
  0x0100000c: "arm64",
  0x0200000c: "arm64_32",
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

const ver = (v: number) => `${v >>> 16}.${(v >> 8) & 0xff}.${v & 0xff}`;

export function looksLikeMacho(buf: Uint8Array): boolean {
  if (buf.length < 4) return false;
  const be = (buf[0]! << 24) | (buf[1]! << 16) | (buf[2]! << 8) | buf[3]!;
  const m = be >>> 0;
  return m === 0xcefaedfe || m === 0xcffaedfe || m === 0xcafebabe || m === 0xcafebabf || m === 0xfeedface || m === 0xfeedfacf;
}

/** Parsea un Mach-O (thin o fat). Nunca lanza: los problemas van a `warnings`. */
export function parseMacho(buf: Uint8Array): MachoInfo {
  const info: MachoInfo = { fat: false, slices: [], warnings: [] };
  if (buf.length < 32) {
    info.warnings.push("demasiado corto para Mach-O");
    return info;
  }
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const magicBE = dv.getUint32(0, false);
  if (magicBE === 0xcafebabe || magicBE === 0xcafebabf) {
    info.fat = true;
    const is64 = magicBE === 0xcafebabf;
    const n = dv.getUint32(4, false);
    // 0xcafebabe también es el magic de .class de Java: ahí `n` (versión) es grande.
    if (n === 0 || n > LIMITS.mobile.maxFatArches) {
      info.warnings.push("fat header con cantidad de arquitecturas inválida");
      return info;
    }
    const step = is64 ? 32 : 20;
    for (let i = 0; i < n; i++) {
      const a = 8 + i * step;
      if (a + step > buf.length) {
        info.warnings.push("fat_arch fuera del archivo");
        break;
      }
      const off = is64 ? Number(dv.getBigUint64(a + 8, false)) : dv.getUint32(a + 8, false);
      const size = is64 ? Number(dv.getBigUint64(a + 16, false)) : dv.getUint32(a + 12, false);
      if (!Number.isSafeInteger(off) || !Number.isSafeInteger(size) || off + size > buf.length || size < 28) {
        info.warnings.push(`slice ${i} fuera del archivo`);
        continue;
      }
      const s = parseSlice(buf, off, size, info.warnings);
      if (s !== null) info.slices.push(s);
    }
    return info;
  }
  const s = parseSlice(buf, 0, buf.length, info.warnings);
  if (s !== null) info.slices.push(s);
  return info;
}

function cstr(buf: Uint8Array, start: number, end: number): string {
  let e = start;
  while (e < end && buf[e] !== 0) e++;
  return Buffer.from(buf.subarray(start, Math.min(e, start + 1024))).toString("utf8");
}

function parseSlice(buf: Uint8Array, off: number, size: number, warnings: string[]): MachoSlice | null {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const magicLE = dv.getUint32(off, true);
  let is64: boolean;
  if (magicLE === 0xfeedface) is64 = false;
  else if (magicLE === 0xfeedfacf) is64 = true;
  else {
    warnings.push(magicLE === 0xcefaedfe || magicLE === 0xcffaedfe ? "Mach-O big-endian no soportado" : "magic Mach-O inválido");
    return null;
  }
  const end = off + size;
  const cputype = dv.getUint32(off + 4, true);
  const cpusub = dv.getUint32(off + 8, true) & 0xffffff;
  const slice: MachoSlice = {
    arch: cputype === 0x0100000c && cpusub === 2 ? "arm64e" : (CPU[cputype] ?? `cpu 0x${cputype.toString(16)}`),
    fileType: dv.getUint32(off + 12, true),
    dylibs: [],
    rpaths: [],
    offset: off,
    size,
  };
  const ncmds = dv.getUint32(off + 16, true);
  const sizeofcmds = dv.getUint32(off + 20, true);
  let p = off + (is64 ? 32 : 28);
  const cmdsEnd = Math.min(p + sizeofcmds, end);
  if (ncmds > LIMITS.mobile.maxLoadCommands) warnings.push("demasiados load commands: se leen los primeros");
  for (let i = 0; i < Math.min(ncmds, LIMITS.mobile.maxLoadCommands); i++) {
    if (p + 8 > cmdsEnd) {
      warnings.push("load commands truncados");
      break;
    }
    const cmd = dv.getUint32(p, true);
    const cmdsize = dv.getUint32(p + 4, true);
    if (cmdsize < 8 || p + cmdsize > cmdsEnd) {
      warnings.push(`load command 0x${cmd.toString(16)} con tamaño inválido`);
      break;
    }
    const base = cmd & 0x7fffffff;
    if ((base === 0xc || base === 0x18 || base === 0x1f || base === 0x20 || base === 0x23) && cmdsize >= 12) {
      const so = dv.getUint32(p + 8, true);
      if (so < cmdsize && slice.dylibs.length < 1_000) slice.dylibs.push(cstr(buf, p + so, p + cmdsize));
    } else if (base === 0x1c && cmdsize >= 12) {
      const so = dv.getUint32(p + 8, true);
      if (so < cmdsize && slice.rpaths.length < 100) slice.rpaths.push(cstr(buf, p + so, p + cmdsize));
    } else if ((cmd === 0x21 || cmd === 0x2c) && cmdsize >= 20) {
      slice.encryption = { cryptoff: dv.getUint32(p + 8, true), cryptsize: dv.getUint32(p + 12, true), cryptid: dv.getUint32(p + 16, true) };
    } else if (cmd === 0x32 && cmdsize >= 24) {
      slice.platform = PLATFORMS[dv.getUint32(p + 8, true)] ?? `plataforma ${dv.getUint32(p + 8, true)}`;
      slice.minOs = ver(dv.getUint32(p + 12, true));
      slice.sdk = ver(dv.getUint32(p + 16, true));
    } else if ((cmd === 0x24 || cmd === 0x25 || cmd === 0x2f || cmd === 0x30) && cmdsize >= 16 && slice.minOs === undefined) {
      slice.platform = { 0x24: "macos", 0x25: "ios", 0x2f: "tvos", 0x30: "watchos" }[cmd];
      slice.minOs = ver(dv.getUint32(p + 8, true));
      slice.sdk = ver(dv.getUint32(p + 12, true));
    } else if (cmd === 0x1d && cmdsize >= 16) {
      const dataoff = dv.getUint32(p + 8, true);
      const datasize = dv.getUint32(p + 12, true);
      if (off + dataoff + datasize <= end && datasize <= LIMITS.mobile.maxCodeSigBytes) {
        slice.codeSignature = parseCodeSignature(buf.subarray(off + dataoff, off + dataoff + datasize));
      } else warnings.push("LC_CODE_SIGNATURE fuera del slice o demasiado grande");
    }
    p += cmdsize;
  }
  return slice;
}

/** SuperBlob de firma de código (big-endian). Nunca lanza. */
export function parseCodeSignature(b: Uint8Array): CodeSignature {
  const cs: CodeSignature = { hasDerEntitlements: false, certificates: [], adhoc: true, warnings: [] };
  if (b.length < 12) {
    cs.warnings.push("firma demasiado corta");
    return cs;
  }
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  if (dv.getUint32(0, false) !== 0xfade0cc0) {
    cs.warnings.push("SuperBlob con magic inválido");
    return cs;
  }
  const len = Math.min(dv.getUint32(4, false), b.length);
  const count = dv.getUint32(8, false);
  if (12 + count * 8 > len || count > 64) {
    cs.warnings.push("índice de blobs inválido");
    return cs;
  }
  for (let i = 0; i < count; i++) {
    const off = dv.getUint32(12 + i * 8 + 4, false);
    if (off + 8 > len) {
      cs.warnings.push("blob fuera de la firma");
      continue;
    }
    const magic = dv.getUint32(off, false);
    const blen = dv.getUint32(off + 4, false);
    if (blen < 8 || off + blen > len) {
      cs.warnings.push("blob con largo inválido");
      continue;
    }
    const blob = b.subarray(off, off + blen);
    try {
      if (magic === 0xfade0c02 && blen >= 44) {
        const bdv = new DataView(blob.buffer, blob.byteOffset, blob.byteLength);
        const version = bdv.getUint32(8, false);
        const identOff = bdv.getUint32(20, false);
        if (identOff > 0 && identOff < blen) cs.identifier ??= cstr(blob, identOff, blen);
        if (version >= 0x20200 && blen >= 52) {
          const teamOff = bdv.getUint32(48, false);
          if (teamOff > 0 && teamOff < blen) cs.teamId ??= cstr(blob, teamOff, blen);
        }
      } else if (magic === 0xfade7171) {
        const v = parsePlist(blob.subarray(8));
        if (isDict(v)) cs.entitlements = v;
      } else if (magic === 0xfade7172) {
        cs.hasDerEntitlements = true;
      } else if (magic === 0xfade0b01) {
        if (blen > 8) {
          cs.adhoc = false;
          cs.certificates = parsePkcs7(blob.subarray(8)).certificates;
        }
      }
    } catch (err) {
      cs.warnings.push(`blob 0x${magic.toString(16)}: ${err instanceof Error ? err.message : "ilegible"}`);
    }
  }
  return cs;
}
