/**
 * Lectura de los «fuses» de Electron desde los bytes del binario (Electron Framework en macOS,
 * el .exe/ejecutable en Windows/Linux). Sin ejecutar nada: se busca el sentinel público del
 * cable de fuses y se leen los bytes que siguen.
 *
 * Formato (documentación de Electron, «Fuses», y el paquete @electron/fuses, MIT):
 *   sentinel ASCII `dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX` · u8 versión del cable · u8 cantidad ·
 *   un byte por fuse: '0' (0x30) deshabilitado, '1' (0x31) habilitado, 'r' (0x72) removido.
 * El orden de la versión 1 es el de `FuseV1Options`. La ausencia del sentinel significa estado
 * DESCONOCIDO, no «todos deshabilitados».
 */
import { findAll } from "../binary/bytes.js";

export const FUSE_SENTINEL = "dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX";

/** Orden de `FuseV1Options` (Electron). Índices fuera de la tabla quedan sin nombre. */
export const FUSE_V1_NAMES = [
  "RunAsNode",
  "EnableCookieEncryption",
  "EnableNodeOptionsEnvironmentVariable",
  "EnableNodeCliInspectArguments",
  "EnableEmbeddedAsarIntegrityValidation",
  "OnlyLoadAppFromAsar",
  "LoadBrowserProcessSpecificV8Snapshot",
  "GrantFileProtocolExtraPrivileges",
  "WasmTrapHandlers",
] as const;

export type FuseState = "enabled" | "disabled" | "removed" | "unknown";

export interface FuseWire {
  offset: number;
  version: number;
  declared: number;
  /** La cantidad declarada excede el archivo o el tope de 64 fuses. */
  truncated: boolean;
  fuses: Array<{ index: number; name: string | null; state: FuseState }>;
}

export interface FuseReport {
  found: boolean;
  wires: FuseWire[];
  /** Hay más de un cable y no coinciden (universal con slices distintos o binario manipulado). */
  inconsistent: boolean;
}

const MAX_FUSES = 64;

const state = (b: number): FuseState => (b === 0x31 ? "enabled" : b === 0x30 ? "disabled" : b === 0x72 ? "removed" : "unknown");

export function readFuses(data: Uint8Array): FuseReport {
  const sentinel = Buffer.from(FUSE_SENTINEL, "ascii");
  const hits = findAll(data, sentinel, 8);
  const wires: FuseWire[] = [];
  for (const at of hits) {
    const v = at + sentinel.length;
    if (v + 2 > data.length) {
      wires.push({ offset: at, version: -1, declared: 0, truncated: true, fuses: [] });
      continue;
    }
    const version = data[v]!;
    const declared = data[v + 1]!;
    const avail = Math.min(declared, MAX_FUSES, data.length - (v + 2));
    const fuses: FuseWire["fuses"] = [];
    for (let i = 0; i < avail; i++) {
      fuses.push({ index: i, name: version === 1 ? (FUSE_V1_NAMES[i] ?? null) : null, state: state(data[v + 2 + i]!) });
    }
    wires.push({ offset: at, version, declared, truncated: avail < declared, fuses });
  }
  const sig = (w: FuseWire) => `${w.version}:${w.fuses.map((f) => f.state[0]).join("")}`;
  const inconsistent = wires.length > 1 && new Set(wires.map(sig)).size > 1;
  return { found: wires.length > 0, wires, inconsistent };
}
