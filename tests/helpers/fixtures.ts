/**
 * Fixtures SINTÉTICOS (SPEC §2.10): zips y asar se arman en memoria en cada test.
 * Nada binario de terceros entra al repo.
 */
import * as zlib from "node:zlib";
import { deflateSync } from "fflate";

export interface FakeZipEntry {
  name: string;
  data: Uint8Array;
  /** 0 = stored, 8 = deflate (default 8). */
  method?: 0 | 8;
  /** Tamaño descomprimido que DECLARA el zip (para simular uno que miente). */
  declaredSize?: number;
  /** Modo Unix (ej. 0o120777 para symlink). */
  unixMode?: number;
}

/** Arma un zip mínimo válido (sin zip64) con control total de nombres y tamaños declarados. */
export function buildZip(entries: FakeZipEntry[]): Buffer {
  const locals: Buffer[] = [];
  const centrals: Buffer[] = [];
  let offset = 0;
  for (const e of entries) {
    const method = e.method ?? 8;
    const name = Buffer.from(e.name, "utf8");
    const payload = method === 8 ? Buffer.from(deflateSync(e.data)) : Buffer.from(e.data);
    const crc = zlib.crc32(e.data) >>> 0;
    const usize = e.declaredSize ?? e.data.length;

    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(0x800, 6);
    lh.writeUInt16LE(method, 8);
    lh.writeUInt32LE(crc, 14);
    lh.writeUInt32LE(payload.length, 18);
    lh.writeUInt32LE(usize, 22);
    lh.writeUInt16LE(name.length, 26);
    locals.push(lh, name, payload);

    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt16LE(e.unixMode !== undefined ? (3 << 8) | 20 : 20, 4);
    ch.writeUInt16LE(20, 6);
    ch.writeUInt16LE(0x800, 8);
    ch.writeUInt16LE(method, 10);
    ch.writeUInt32LE(crc, 16);
    ch.writeUInt32LE(payload.length, 20);
    ch.writeUInt32LE(usize, 24);
    ch.writeUInt16LE(name.length, 28);
    ch.writeUInt32LE(e.unixMode !== undefined ? (e.unixMode << 16) >>> 0 : 0, 38);
    ch.writeUInt32LE(offset, 42);
    centrals.push(ch, name);

    offset += 30 + name.length + payload.length;
  }
  const cd = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cd.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cd, eocd]);
}

/** Arma un asar: header pickle + JSON + datos. `header` es el árbol `{ files: {...} }`. */
export function buildAsar(header: unknown, data: Buffer): Buffer {
  const json = Buffer.from(JSON.stringify(header), "utf8");
  const aligned = Math.ceil(json.length / 4) * 4;
  const headerPickleSize = 4 + 4 + aligned;
  const out = Buffer.alloc(8 + headerPickleSize);
  out.writeUInt32LE(4, 0);
  out.writeUInt32LE(headerPickleSize, 4);
  out.writeUInt32LE(4 + aligned, 8);
  out.writeUInt32LE(json.length, 12);
  json.copy(out, 16);
  return Buffer.concat([out, data]);
}

/**
 * Zip HOSTIL con entradas solapadas: un solo local header + datos, y `n` entradas del directorio
 * central que apuntan todas al offset 0 (PoC poc-overlap.mjs de WALLS, segunda vuelta).
 */
export function buildOverlappingZip(n: number, data: Uint8Array): Buffer {
  const one = buildZip([{ name: "a0.bin", data }]);
  // Separar: [local+datos][CD de 1 entrada][EOCD]
  const eocdAt = one.length - 22;
  const cdSize = one.readUInt32LE(eocdAt + 12);
  const cdOffset = one.readUInt32LE(eocdAt + 16);
  const local = one.subarray(0, cdOffset);
  const cen = one.subarray(cdOffset, cdOffset + cdSize);
  const cens: Buffer[] = [];
  for (let i = 0; i < n; i++) {
    const c = Buffer.from(cen);
    // Mismo nombre de largo fijo con un dígito distinto no hace falta: los nombres repetidos no
    // importan para leer; se cambia el último byte del nombre para que sean distintos.
    c[c.length - 5] = 0x30 + (i % 10);
    cens.push(c);
  }
  const cd = Buffer.concat(cens);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(n, 8);
  eocd.writeUInt16LE(n, 10);
  eocd.writeUInt32LE(cd.length, 12);
  eocd.writeUInt32LE(local.length, 16);
  return Buffer.concat([local, cd, eocd]);
}
