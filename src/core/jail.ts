/**
 * Jaula de archivos (SPEC §2.3).
 *
 * MBC Lens solo lee y escribe dentro de `LENS_LAB` (default `~/.mbc-lens/lab`). Toda ruta que
 * llega de un tool pasa por `resolveInLab()`:
 *   - se rechazan bytes nulos y rutas vacías;
 *   - se resuelve contra la raíz del lab (las absolutas deben caer dentro);
 *   - se aplica `realpath` y se vuelve a comprobar que siga dentro (atrapa symlinks hacia afuera);
 *   - al abrir se usa `O_NOFOLLOW` para cerrar la carrera entre comprobar y abrir el último tramo.
 *
 * Las salidas van a `LENS_LAB/runs/<run-id>/` y se escriben con `wx` (nunca sobrescriben).
 */
import { randomBytes } from "node:crypto";
import { constants as fsc, realpathSync, type Stats } from "node:fs";
import * as fs from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import * as path from "node:path";

import { LIMITS } from "./limits.js";
import { clean } from "./untrusted.js";

/** Error de jaula: el mensaje es nuestro (confiable) y nunca incluye contenido del objetivo. */
export class JailError extends Error {
  override readonly name = "JailError";
}

let cachedRoot: string | undefined;

function realOrNormal(p: string): string {
  try {
    return realpathSync(p);
  } catch {
    return path.normalize(p);
  }
}

/**
 * Valida la raíz del lab (review WALLS #1, Baja 8 y su segunda vuelta). Una lista de carpetas
 * «amplias» por igualdad exacta dejaba pasar una carpeta de código (todos los repos con sus
 * `.env.local`). Regla cerrada: el lab vive ESTRICTAMENTE dentro de `~/.mbc-lens/` o de una
 * carpeta temporal (`os.tmpdir()`, `/tmp`, `/private/tmp`), y en ningún otro lado.
 * Se aplica a la ruta configurada y de nuevo a su `realpath`.
 */
export function assertSafeLabRoot(lab: string): void {
  const home = realOrNormal(homedir());
  // Cada base en su forma escrita y real (/var/folders… y /private/var/folders… en macOS).
  // /private/tmp va explícito: bajo `node --permission` el realpath de /tmp puede estar denegado.
  const bases = [path.join(homedir(), ".mbc-lens"), tmpdir(), "/tmp", "/private/tmp"].flatMap((b) => [
    path.normalize(b),
    realOrNormal(b),
  ]);
  const forms = [path.normalize(lab), realOrNormal(lab)];
  for (const p of forms) {
    if (p === path.parse(p).root) throw new JailError("LENS_LAB no puede ser la raíz del disco");
    if (isInside(p, home) || isInside(p, path.normalize(homedir()))) {
      throw new JailError("LENS_LAB no puede ser $HOME ni un ancestro de $HOME");
    }
    if (!bases.some((b) => isInside(b, p) && p !== b)) {
      throw new JailError("LENS_LAB debe estar dentro de ~/.mbc-lens/ o de una carpeta temporal");
    }
  }
}

/** Ruta configurada del lab (sin crear), ya validada. */
export function configuredLabPath(): string {
  const fromEnv = process.env.LENS_LAB;
  let lab: string;
  if (fromEnv !== undefined && fromEnv.trim() !== "") {
    if (!path.isAbsolute(fromEnv)) throw new JailError("LENS_LAB debe ser una ruta absoluta");
    lab = path.normalize(fromEnv);
  } else {
    lab = path.join(homedir(), ".mbc-lens", "lab");
  }
  assertSafeLabRoot(lab);
  return lab;
}

/** Raíz real del lab (la crea con permisos 0700 si no existe). */
export async function labRoot(): Promise<string> {
  if (cachedRoot !== undefined) return cachedRoot;
  const configured = configuredLabPath();
  await fs.mkdir(configured, { recursive: true, mode: 0o700 });
  const real = await fs.realpath(configured);
  assertSafeLabRoot(real); // por si un symlink en el camino apunta a otro lado
  cachedRoot = real;
  return cachedRoot;
}

/** Solo para tests: olvida la raíz cacheada (cuando cambian LENS_LAB). */
export function resetLabRootCache(): void {
  cachedRoot = undefined;
}

/** true si `candidate` es `root` o está debajo de `root` (ambas rutas absolutas y normalizadas). */
export function isInside(root: string, candidate: string): boolean {
  const rel = path.relative(root, candidate);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

/**
 * Ruta relativa al lab, con `/` como separador, YA SANEADA para mostrar en respuestas: los nombres
 * de archivo pueden venir del objetivo (zip extraído) y traer bidi, zero-width o texto libre.
 * Si el nombre real tenía invisibles, esta ruta no sirve para volver a abrirlo: para eso está
 * `abs` (en LabFile y LabEntry), que nunca se devuelve al agente.
 */
export function labRelative(root: string, abs: string): string {
  const rel = path.relative(root, abs);
  return rel === "" ? "." : clean(rel.split(path.sep).join("/"), 4_096);
}

export interface ResolveOptions {
  /** Si la ruta debe existir (lectura). Si es false, se valida el directorio padre (escritura). */
  mustExist?: boolean;
}

/**
 * Resuelve `userPath` dentro del lab y devuelve la ruta absoluta REAL.
 * Lanza `JailError` si escapa (por `..`, ruta absoluta ajena o symlink).
 */
export async function resolveInLab(userPath: string, opts: ResolveOptions = {}): Promise<string> {
  const mustExist = opts.mustExist ?? true;
  if (typeof userPath !== "string" || userPath.length === 0) throw new JailError("ruta vacía");
  if (userPath.includes("\0")) throw new JailError("ruta con byte nulo");
  if (userPath.length > 4_096) throw new JailError("ruta demasiado larga");

  const root = await labRoot();
  const lexical = path.resolve(root, userPath);
  if (!isInside(root, lexical)) throw new JailError("la ruta sale del lab");

  if (mustExist) {
    let real: string;
    try {
      real = await fs.realpath(lexical);
    } catch {
      throw new JailError("la ruta no existe en el lab");
    }
    if (!isInside(root, real)) throw new JailError("la ruta (symlink) sale del lab");
    return real;
  }

  // Escritura: el padre debe existir y estar dentro; el archivo final no puede ser un symlink.
  const parentReal = await fs.realpath(path.dirname(lexical)).catch(() => {
    throw new JailError("el directorio padre no existe en el lab");
  });
  if (!isInside(root, parentReal)) throw new JailError("el directorio padre sale del lab");
  return path.join(parentReal, path.basename(lexical));
}

export interface LabFile {
  /** Ruta absoluta real (uso interno; no devolverla al agente: revela el usuario del Mac). */
  abs: string;
  /** Ruta relativa al lab, saneada para mostrar (ver `labRelative`). */
  rel: string;
  bytes: number;
  data: Buffer;
}

/**
 * Lee un archivo regular del lab con tope de bytes. No sigue un symlink en el último tramo
 * (O_NOFOLLOW) y comprueba con fstat que sea archivo regular.
 */
export async function readLabFile(userPath: string, maxBytes: number = LIMITS.maxFileBytes): Promise<LabFile> {
  const abs = await resolveInLab(userPath, { mustExist: true });
  const root = await labRoot();
  const fh = await fs.open(abs, fsc.O_RDONLY | fsc.O_NOFOLLOW).catch(() => {
    throw new JailError("no se pudo abrir el archivo del lab");
  });
  try {
    const st = await fh.stat();
    if (!st.isFile()) throw new JailError("no es un archivo regular");
    if (st.size > maxBytes) throw new JailError(`el archivo supera el tope de ${maxBytes} bytes`);
    const data = Buffer.alloc(st.size);
    let off = 0;
    while (off < st.size) {
      const { bytesRead } = await fh.read(data, off, st.size - off, off);
      if (bytesRead === 0) break;
      off += bytesRead;
    }
    return { abs, rel: labRelative(root, abs), bytes: off, data: off === st.size ? data : data.subarray(0, off) };
  } finally {
    await fh.close();
  }
}

/** Directorio de una corrida: `LENS_LAB/runs/<run-id>/`. */
export interface RunDir {
  runId: string;
  /** Ruta absoluta real del directorio de la corrida. */
  dir: string;
}

/** Id de corrida: fecha UTC + nombre del tool + 6 bytes aleatorios. Solo `[A-Za-z0-9_-]`. */
export function newRunId(tool: string): string {
  const ts = new Date().toISOString().replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z");
  const safeTool = tool.replace(/[^a-z0-9_]/gi, "").slice(0, 40) || "tool";
  return `${ts}-${safeTool}-${randomBytes(6).toString("hex")}`;
}

/**
 * Crea (si no existe) `LENS_LAB/runs/<runId>/` y devuelve su ruta real.
 * Es el ÚNICO lugar donde un analizador escribe sus salidas.
 */
export async function runDir(runId: string): Promise<RunDir> {
  if (!/^[A-Za-z0-9_-]{1,120}$/.test(runId)) throw new JailError("run id inválido");
  const root = await labRoot();
  const runs = path.join(root, "runs");
  await fs.mkdir(runs, { recursive: true, mode: 0o700 });
  const runsReal = await fs.realpath(runs);
  if (!isInside(root, runsReal)) throw new JailError("runs/ sale del lab");
  const dir = path.join(runsReal, runId);
  await fs.mkdir(dir, { recursive: true, mode: 0o700 });
  const real = await fs.realpath(dir);
  if (!isInside(runsReal, real)) throw new JailError("el run sale de runs/");
  return { runId, dir: real };
}

/**
 * Escribe un archivo NUEVO dentro de un run. `relName` puede tener subcarpetas (se crean).
 * Nunca sobrescribe (`wx`) ni sigue symlinks. Devuelve la ruta relativa al lab.
 */
export async function writeRunFile(run: RunDir, relName: string, data: Uint8Array | string): Promise<string> {
  if (relName.includes("\0") || relName.length === 0 || relName.length > LIMITS.archive.maxNameLength) {
    throw new JailError("nombre de salida inválido");
  }
  const target = path.resolve(run.dir, relName);
  if (!isInside(run.dir, target) || target === run.dir) throw new JailError("la salida sale del run");
  const parent = path.dirname(target);
  await fs.mkdir(parent, { recursive: true, mode: 0o700 });
  const parentReal = await fs.realpath(parent);
  if (!isInside(run.dir, parentReal)) throw new JailError("la carpeta de salida sale del run");
  const finalPath = path.join(parentReal, path.basename(target));
  const fh = await fs.open(finalPath, fsc.O_WRONLY | fsc.O_CREAT | fsc.O_EXCL | fsc.O_NOFOLLOW, 0o600);
  try {
    await fh.writeFile(data);
  } finally {
    await fh.close();
  }
  return labRelative(await labRoot(), finalPath);
}

export interface LabEntry {
  /** Ruta relativa al lab para mostrar (saneada: ver `labRelative`). */
  path: string;
  /** Ruta absoluta real, SOLO para uso interno (releer el archivo). No devolverla al agente. */
  abs: string;
  kind: "file" | "dir" | "symlink" | "other";
  bytes?: number;
  mtime?: string;
}

/**
 * Recorre un directorio del lab SIN seguir symlinks (los reporta como `symlink`).
 * Devuelve también si se alcanzó algún tope.
 */
export async function walkLab(
  userPath: string,
  opts: { maxDepth?: number; maxEntries?: number } = {},
): Promise<{ entries: LabEntry[]; limitsHit: string[] }> {
  const maxDepth = Math.min(opts.maxDepth ?? LIMITS.lab.maxDepth, LIMITS.lab.maxDepth);
  const maxEntries = Math.min(opts.maxEntries ?? LIMITS.lab.maxListEntries, LIMITS.lab.maxListEntries);
  const root = await labRoot();
  const start = await resolveInLab(userPath, { mustExist: true });
  const entries: LabEntry[] = [];
  const limitsHit = new Set<string>();

  const startStat = await fs.lstat(start);
  if (!startStat.isDirectory()) {
    entries.push(toEntry(root, start, startStat));
    return { entries, limitsHit: [] };
  }

  const queue: Array<{ dir: string; depth: number }> = [{ dir: start, depth: 0 }];
  while (queue.length > 0) {
    const { dir, depth } = queue.shift()!;
    let names: string[];
    try {
      names = (await fs.readdir(dir)).sort();
    } catch {
      continue;
    }
    for (const name of names) {
      if (entries.length >= maxEntries) {
        limitsHit.add(`lab.maxListEntries=${maxEntries}`);
        return { entries, limitsHit: [...limitsHit] };
      }
      const abs = path.join(dir, name);
      const st = await fs.lstat(abs).catch(() => undefined);
      if (st === undefined) continue;
      entries.push(toEntry(root, abs, st));
      if (st.isDirectory()) {
        if (depth + 1 < maxDepth) queue.push({ dir: abs, depth: depth + 1 });
        else limitsHit.add(`lab.maxDepth=${maxDepth}`);
      }
    }
  }
  return { entries, limitsHit: [...limitsHit] };
}

function toEntry(root: string, abs: string, st: Stats): LabEntry {
  const kind: LabEntry["kind"] = st.isSymbolicLink()
    ? "symlink"
    : st.isDirectory()
      ? "dir"
      : st.isFile()
        ? "file"
        : "other";
  const e: LabEntry = { path: labRelative(root, abs), abs, kind, mtime: st.mtime.toISOString() };
  if (kind === "file") e.bytes = st.size;
  return e;
}

/** Forma exacta de un run id (ver `newRunId`): solo eso se purga. */
const RUN_ID_RE = /^\d{8}T\d{6}Z-[A-Za-z0-9_]{1,40}-[0-9a-f]{12}$/;

export interface PurgeReport {
  /** Run ids borrados (o que se borrarían, en dry run). */
  removed: string[];
  kept: number;
  /** Entradas de runs/ que no son un run nuestro (symlinks, nombres ajenos): no se tocan. */
  ignored: number;
}

/**
 * Purga corridas viejas de `LENS_LAB/runs/`. Solo toca directorios reales (no symlinks) cuyo nombre
 * es un run id de MBC Lens y cuya fecha de modificación es anterior a `olderThanMs`.
 * `fs.rm` recursivo no sigue symlinks internos: los borra como enlaces.
 */
export async function purgeRuns(opts: { olderThanMs: number; dryRun?: boolean; now?: number }): Promise<PurgeReport> {
  const root = await labRoot();
  const runs = path.join(root, "runs");
  const report: PurgeReport = { removed: [], kept: 0, ignored: 0 };
  let names: string[];
  try {
    names = await fs.readdir(runs);
  } catch {
    return report; // no hay runs/ todavía
  }
  const runsReal = await fs.realpath(runs);
  if (!isInside(root, runsReal)) throw new JailError("runs/ sale del lab");
  const limit = (opts.now ?? Date.now()) - opts.olderThanMs;
  for (const name of names.sort()) {
    const abs = path.join(runsReal, name);
    const st = await fs.lstat(abs).catch(() => undefined);
    if (st === undefined || !st.isDirectory() || st.isSymbolicLink() || !RUN_ID_RE.test(name)) {
      report.ignored++;
      continue;
    }
    if (st.mtimeMs >= limit) {
      report.kept++;
      continue;
    }
    if (!opts.dryRun) await fs.rm(abs, { recursive: true, force: false });
    report.removed.push(name);
  }
  return report;
}
