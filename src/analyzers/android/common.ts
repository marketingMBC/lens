/**
 * Piezas comunes de los analizadores móviles (`android`, `ios`): endpoints, secretos y una
 * vista uniforme de «paquete» (zip en memoria o carpeta del lab). Funciones puras salvo la
 * fuente de carpeta, que solo usa la jaula (`walkLab`, `readLabFile`).
 */
import * as path from "node:path";

import { ArchiveError, listZip, newBudget, readZipEntry, type ZipEntry } from "../../core/archive.js";
import { readLabFile, walkLab } from "../../core/jail.js";
import { type SecretFinding, scanSecrets } from "../../core/secrets.js";
import { LIMITS } from "../../core/limits.js";

// ---------------------------------------------------------------------------------------------
// Endpoints
// ---------------------------------------------------------------------------------------------

/** URL http(s)/ws(s) acotada (sin cuantificadores anidados). */
const URL_RE = /\b(?:https?|wss?):\/\/[A-Za-z0-9.-]{1,253}(?::\d{1,5})?(?:\/[A-Za-z0-9\-._~%!$&'()*+,;=:@/?#[\]]{0,300})?/g;

/** Hosts de esquemas/documentación que no aportan (ruido de librerías y del propio formato). */
const NOISE_HOSTS = [
  /(^|\.)schemas\.android\.com$/, /(^|\.)w3\.org$/, /(^|\.)apple\.com$/, /^ns\.adobe\.com$/, /(^|\.)xmlpull\.org$/,
  /(^|\.)purl\.org$/, /(^|\.)xml\.org$/, /(^|\.)example\.(com|org|net)$/, /^localhost$/, /(^|\.)openxmlformats\.org$/,
  /(^|\.)json-schema\.org$/, /(^|\.)ietf\.org$/, /(^|\.)unicode\.org$/, /(^|\.)mozilla\.org$/, /^xmlns\./,
];

export interface EndpointReport {
  urls: string[];
  domains: Array<{ domain: string; count: number }>;
  /** Total de URLs distintas vistas (antes del tope). */
  totalUrls: number;
  /** URLs http:// (sin TLS) a hosts que no son locales. */
  cleartextUrls: string[];
}

export class EndpointCollector {
  private readonly urls = new Set<string>();
  private readonly domains = new Map<string, number>();
  private readonly cleartext = new Set<string>();
  private total = 0;

  add(text: string): void {
    URL_RE.lastIndex = 0;
    for (const m of text.matchAll(URL_RE)) {
      let url = m[0].replace(/[.,;:)\]'"]+$/, "");
      const host = /^[a-z]+:\/\/([^/:?#]+)/i.exec(url)?.[1]?.toLowerCase() ?? "";
      if (host === "" || !host.includes(".") || NOISE_HOSTS.some((r) => r.test(host))) continue;
      // Identificadores de features/propiedades XML (Apache, SAX): parecen URLs pero no son endpoints.
      if (/^https?:\/\/(?:xml\.)?apache\.org\/xml\/(?:features|properties)\//.test(url) || /^https?:\/\/javax\.xml\.XMLConstants\//.test(url)) continue;
      if (/^\d+\.\d+\.\d+\.\d+$/.test(host) && /^(10|127|192\.168|172\.(1[6-9]|2\d|3[01]))\./.test(host)) continue;
      if (url.length > 300) url = url.slice(0, 300);
      if (!this.urls.has(url)) {
        this.total++;
        if (this.urls.size < LIMITS.mobile.maxEndpoints) this.urls.add(url);
        if (url.startsWith("http://") && this.cleartext.size < 100) this.cleartext.add(url);
      }
      this.domains.set(host, (this.domains.get(host) ?? 0) + 1);
    }
  }

  report(): EndpointReport {
    return {
      urls: [...this.urls].sort(),
      domains: [...this.domains.entries()]
        .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
        .slice(0, LIMITS.mobile.maxDomains)
        .map(([domain, count]) => ({ domain, count })),
      totalUrls: this.total,
      cleartextUrls: [...this.cleartext].sort(),
    };
  }
}

// ---------------------------------------------------------------------------------------------
// Secretos
// ---------------------------------------------------------------------------------------------

export class SecretCollector {
  readonly found: SecretFinding[] = [];
  private readonly seen = new Set<string>();
  capped = false;

  add(text: string, location: string): void {
    if (this.found.length >= LIMITS.mobile.maxSecretFindings) {
      this.capped = true;
      return;
    }
    for (const f of scanSecrets(text, { location, maxFindings: LIMITS.mobile.maxSecretFindings })) {
      // Dedup por tipo + preview + largo (el valor nunca se guarda).
      const key = `${f.type}|${f.preview}|${f.length}`;
      if (this.seen.has(key)) continue;
      this.seen.add(key);
      this.found.push(f);
      if (this.found.length >= LIMITS.mobile.maxSecretFindings) {
        this.capped = true;
        return;
      }
    }
  }
}

/** Strings ASCII imprimibles de largo ≥ min (para binarios nativos y ejecutables). Acotado. */
export function asciiRuns(data: Uint8Array, minLen: number, maxChars: number): string {
  const parts: string[] = [];
  let total = 0;
  let start = -1;
  for (let i = 0; i <= data.length; i++) {
    const b = i < data.length ? data[i]! : 0;
    const printable = b >= 0x20 && b <= 0x7e;
    if (printable) {
      if (start < 0) start = i;
    } else if (start >= 0) {
      const len = i - start;
      if (len >= minLen) {
        const s = Buffer.from(data.subarray(start, Math.min(i, start + 2048))).toString("latin1");
        parts.push(s);
        total += s.length + 1;
        if (total >= maxChars) break;
      }
      start = -1;
    }
  }
  return parts.join("\n");
}

// ---------------------------------------------------------------------------------------------
// Fuente de paquete: zip en memoria o carpeta del lab
// ---------------------------------------------------------------------------------------------

export interface PackageSource {
  /** Nombres (relativos a la raíz del paquete, separador `/`) de archivos regulares legibles. */
  readonly files: readonly string[];
  /** Tamaño declarado/real de un archivo, o undefined si no existe. */
  size(name: string): number | undefined;
  /** Lee un archivo con tope; lanza si supera el tope o es inválido. */
  read(name: string, maxBytes: number): Promise<Uint8Array>;
  readonly limitsHit: string[];
  /** Entradas rechazadas (zip-slip, symlinks…), con nombre crudo del objetivo. */
  readonly rejected: Array<{ rawName: string; reason: string }>;
}

/** Vista de un zip (apk, ipa…). `prefix` restringe a una subcarpeta (ej. `Payload/X.app/`). */
export function zipSource(buf: Buffer, prefix = ""): PackageSource {
  const listing = listZip(buf);
  const byName = new Map<string, ZipEntry>();
  const rejected: Array<{ rawName: string; reason: string }> = [];
  for (const e of listing.entries) {
    if (e.name === null) {
      if (rejected.length < 50) rejected.push({ rawName: e.rawName, reason: e.rejectReason ?? "nombre inseguro" });
      continue;
    }
    if (e.isSymlink) {
      if (rejected.length < 50) rejected.push({ rawName: e.rawName, reason: "symlink (no se lee)" });
      continue;
    }
    if (e.isDir || !e.name.startsWith(prefix)) continue;
    const rel = e.name.slice(prefix.length);
    if (rel !== "" && !byName.has(rel)) byName.set(rel, e);
  }
  const budget = newBudget();
  return {
    files: [...byName.keys()],
    limitsHit: [...listing.limitsHit],
    rejected,
    size: (n) => byName.get(n)?.size,
    async read(n, maxBytes) {
      const e = byName.get(n);
      if (e === undefined) throw new ArchiveError("no existe en el paquete");
      return readZipEntry(buf, e, { maxBytes, budget });
    },
  };
}

/**
 * Vista de una carpeta del lab (ej. `X.app/`). No sigue symlinks (walkLab los reporta aparte).
 * `labDir` es la ruta que pidió el agente; `rootAbs`, su ruta absoluta real. Para releer usamos
 * `LabEntry.abs` (los `path` vienen saneados para mostrar y pueden no existir si el nombre real
 * tenía invisibles). Las rutas absolutas nunca salen en la respuesta.
 */
export async function dirSource(labDir: string, rootAbs: string): Promise<PackageSource> {
  const walked = await walkLab(labDir);
  const files = new Map<string, { abs: string; size: number }>();
  const rejected: Array<{ rawName: string; reason: string }> = [];
  for (const e of walked.entries) {
    const rel = path.relative(rootAbs, e.abs);
    if (rel === "" || rel.startsWith("..") || path.isAbsolute(rel)) continue;
    const name = rel.split(path.sep).join("/");
    if (e.kind === "file") files.set(name, { abs: e.abs, size: e.bytes ?? 0 });
    else if (e.kind === "symlink" && rejected.length < 50) rejected.push({ rawName: name, reason: "symlink (no se sigue)" });
  }
  return {
    files: [...files.keys()],
    limitsHit: [...walked.limitsHit],
    rejected,
    size: (n) => files.get(n)?.size,
    async read(n, maxBytes) {
      const f = files.get(n);
      if (f === undefined) throw new ArchiveError("no existe en la carpeta");
      return (await readLabFile(f.abs, maxBytes)).data;
    },
  };
}

/** Vista de una subcarpeta (`Payload/X.app/`) de otra fuente. */
export function subSource(src: PackageSource, prefix: string): PackageSource {
  if (prefix === "") return src;
  const files = src.files.filter((f) => f.startsWith(prefix)).map((f) => f.slice(prefix.length)).filter((f) => f !== "");
  return {
    files,
    limitsHit: src.limitsHit,
    rejected: src.rejected,
    size: (n) => src.size(prefix + n),
    read: (n, maxBytes) => src.read(prefix + n, maxBytes),
  };
}

/** Lee un archivo del paquete sin lanzar: devuelve null y anota el motivo. */
export async function tryRead(src: PackageSource, name: string, maxBytes: number, onError: (msg: string, budget?: boolean) => void): Promise<Uint8Array | null> {
  const size = src.size(name);
  if (size === undefined) return null;
  if (size > maxBytes) {
    onError(`${name}: ${size} bytes supera el tope de ${maxBytes}`);
    return null;
  }
  try {
    return await src.read(name, maxBytes);
  } catch (err) {
    // scope "budget": se agotó el presupuesto GLOBAL de descompresión (total o razón agregada).
    onError(`${name}: ${err instanceof Error ? err.message : "ilegible"}`, err instanceof ArchiveError && err.scope === "budget");
    return null;
  }
}

/** Último tramo de una ruta con `/`. */
export function basename(p: string): string {
  const i = p.lastIndexOf("/");
  return i < 0 ? p : p.slice(i + 1);
}
