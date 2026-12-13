/**
 * Indicios de lenguaje, runtime y empaquetador a partir de marcas conocidas en los bytes
 * (Go buildinfo, rutas de rustc y crates, metadatos Swift, IL2CPP de Unity, .NET, PyInstaller,
 * Node SEA, UPX…) y clasificación de strings relevantes (URLs, rutas, versiones).
 *
 * Son INDICIOS: una marca puede venir de una librería enlazada. Cada uno trae su evidencia.
 * Todo es lineal en el tamaño del archivo (`indexOf` nativo y regex sin anidamiento).
 */
import { LIMITS } from "../../core/limits.js";
import { findAll, latin1 } from "./bytes.js";

export interface LangHint {
  /** Lenguaje/runtime/empaquetador (nombre NUESTRO). */
  name: string;
  /** Qué vimos (texto nuestro; los valores del objetivo se limpian en inspect.ts). */
  evidence: string;
  version?: string;
  /** Datos extra (módulo Go, crates Rust…). Valores del objetivo, se limpian en inspect.ts. */
  details?: string[];
}

const enc = (s: string): Buffer => Buffer.from(s, "latin1");

const has = (data: Uint8Array, s: string): boolean => Buffer.from(data.buffer, data.byteOffset, data.byteLength).indexOf(enc(s)) >= 0;

/** Lee un uvarint (Go `binary.Uvarint`) con tope de 5 bytes. */
function uvarint(data: Uint8Array, off: number): [number, number] | undefined {
  let x = 0;
  let s = 0;
  for (let i = 0; i < 5; i++) {
    if (off + i >= data.length) return undefined;
    const b = data[off + i]!;
    x += (b & 0x7f) * 2 ** s;
    if ((b & 0x80) === 0) return [x, off + i + 1];
    s += 7;
  }
  return undefined;
}

/** Go ≥ 1.18 guarda versión y módulo inline tras la marca `\xff Go buildinf:`. */
export function goBuildInfo(data: Uint8Array): LangHint | undefined {
  const at = findAll(data, enc("\xff Go buildinf:"), 1)[0];
  if (at === undefined) return undefined;
  const flags = data[at + 15] ?? 0;
  if ((flags & 2) === 0) {
    const m = /go1\.\d{1,2}(?:\.\d{1,3})?/.exec(latin1(data.subarray(at, Math.min(data.length, at + 4_096))));
    return { name: "go", evidence: "marca Go buildinfo (formato con punteros, Go < 1.18)", ...(m ? { version: m[0] } : {}) };
  }
  const v = uvarint(data, at + 32);
  if (!v || v[1] + v[0] > data.length || v[0] > 256) return { name: "go", evidence: "marca Go buildinfo (versión ilegible)" };
  const version = latin1(data.subarray(v[1], v[1] + v[0]));
  const details: string[] = [];
  const m = uvarint(data, v[1] + v[0]);
  if (m && m[0] >= 33 && m[0] <= 1024 * 1024 && m[1] + m[0] <= data.length) {
    const mod = Buffer.from(data.subarray(m[1] + 16, m[1] + m[0] - 16)).toString("utf8");
    for (const line of mod.split("\n")) {
      const [kind, path, ver] = line.split("\t");
      if ((kind === "path" || kind === "mod" || kind === "dep") && path) {
        if (details.length < LIMITS.binary.maxRelevantStrings) details.push(`${kind} ${path}${ver ? `@${ver}` : ""}`);
      }
    }
  }
  return { name: "go", evidence: "Go buildinfo (≥ 1.18)", version, details };
}

/** Rust: commit de rustc en rutas `/rustc/<hash>/` y crates de `.cargo/registry/src/…/<crate>-<ver>/`. */
export function rustHint(text: string): LangHint | undefined {
  const commit = /\/rustc\/([0-9a-f]{40})\//.exec(text)?.[1];
  const panics = text.includes("panicked at") || text.includes("called `Option::unwrap()`");
  if (!commit && !panics) return undefined;
  const crates = new Set<string>();
  const re = /\.cargo\/registry\/src\/[^/\s]{1,80}\/([A-Za-z0-9_-]{1,64}-\d{1,4}\.\d{1,4}\.\d{1,4}[A-Za-z0-9.+-]{0,40})\//g;
  for (let m = re.exec(text); m && crates.size < LIMITS.binary.maxRelevantStrings; m = re.exec(text)) crates.add(m[1]!);
  return {
    name: "rust",
    evidence: commit ? "ruta /rustc/<commit>/ en los strings" : "mensajes de panic de Rust",
    ...(commit ? { version: `rustc commit ${commit.slice(0, 12)}` } : {}),
    details: [...crates].sort(),
  };
}

export interface HintInput {
  data: Uint8Array;
  /** Texto con todos los strings ASCII (unidos por \n) para buscar con regex. */
  text: string;
  sectionNames: string[];
  libraries: string[];
  /** Imports de WASM `module.name`, si aplica. */
  wasmImports?: string[];
  dotnet?: boolean;
}

export function languageHints(i: HintInput): LangHint[] {
  const out: LangHint[] = [];
  const libs = i.libraries.map((l) => l.toLowerCase());
  const secs = i.sectionNames;
  const go = goBuildInfo(i.data);
  if (go) out.push(go);
  else if (secs.some((s) => s === ".gopclntab" || s === "__gopclntab" || s === ".go.buildinfo")) out.push({ name: "go", evidence: "sección gopclntab/go.buildinfo" });

  const rust = rustHint(i.text);
  if (rust) out.push(rust);

  if (secs.some((s) => s.startsWith("__swift5_")) || libs.some((l) => l.includes("libswiftcore"))) {
    out.push({ name: "swift", evidence: secs.some((s) => s.startsWith("__swift5_")) ? "secciones __swift5_*" : "enlaza libswiftCore" });
  }
  if (secs.some((s) => s.startsWith("__objc_")) || libs.some((l) => l.endsWith("/libobjc.a.dylib"))) out.push({ name: "objective-c", evidence: "secciones __objc_* o libobjc" });
  if (libs.some((l) => /libc\+\+|libstdc\+\+|msvcp\d/.test(l))) out.push({ name: "c++", evidence: "enlaza la librería estándar de C++" });
  if (i.dotnet) out.push({ name: ".net", evidence: "cabecera CLR en el PE" });
  else if (i.text.includes("System.Private.CoreLib")) out.push({ name: ".net", evidence: "referencias a System.Private.CoreLib (posible single-file)" });

  const il2cpp = i.text.includes("il2cpp") || i.text.includes("IL2CPP") || libs.some((l) => l.includes("gameassembly"));
  if (il2cpp) out.push({ name: "unity-il2cpp", evidence: i.text.includes("global-metadata.dat") ? "strings il2cpp + global-metadata.dat" : "strings/imports il2cpp" });
  else if (i.text.includes("UnityEngine") && i.text.includes("mono_")) out.push({ name: "unity-mono", evidence: "UnityEngine + API mono_" });
  if (libs.some((l) => l.includes("unityplayer"))) out.push({ name: "unity-player", evidence: "enlaza UnityPlayer" });

  if (has(i.data, "MEI\x0c\x0b\x0a\x0b\x0e") || i.text.includes("pyi-runtime-tmpdir")) out.push({ name: "python-pyinstaller", evidence: "cookie/strings de PyInstaller" });
  if (has(i.data, "NODE_SEA_FUSE_")) out.push({ name: "node-sea", evidence: "fusible NODE_SEA_FUSE (Node single executable)" });
  if (secs.includes("UPX0") || secs.includes("UPX1") || has(i.data, "UPX!")) out.push({ name: "upx", evidence: "secciones UPX0/UPX1 o marca UPX!" });

  const wi = i.wasmImports ?? [];
  if (wi.some((n) => n.startsWith("wasi_snapshot_preview1.") || n.startsWith("wasi_unstable."))) out.push({ name: "wasi", evidence: "imports wasi_snapshot_preview1" });
  if (wi.some((n) => /^(env|a)\.(emscripten_|_emscripten|__syscall|invoke_)/.test(n)) || i.text.includes("emscripten")) out.push({ name: "emscripten", evidence: "imports/strings de Emscripten" });
  const electron = /Electron\/\d+\.\d+\.\d+/.exec(i.text);
  if (electron) out.push({ name: "electron", evidence: "user agent Electron en los strings", version: electron[0].slice(9) });
  return out;
}

export interface RelevantStrings {
  urls: string[];
  paths: string[];
  versions: string[];
}

const URL_RE = /\b(?:https?|wss?|ftp):\/\/[^\s"'<>\\^`{|}]{3,300}/g;
const PATH_RE = /(?:\/Users\/[^\s/"']{1,64}\/|\/home\/[^\s/"']{1,64}\/|[A-Za-z]:\\(?:Users|build|src|jenkins|a\\_work)\\|\/private\/var\/|\/rustc\/[0-9a-f]{8}|\/go\/pkg\/mod\/|\/\.cargo\/registry\/|\.pdb$)/;
const VERSION_RE =
  /\b(?:OpenSSL|LibreSSL|BoringSSL|zlib|libpng|libjpeg|SQLite|libcurl|curl|GCC|Apple clang|clang|Go|go|Electron|Chrome|Unity|Mono|Qt|Python|node|V8|FFmpeg|Lavf|Lavc|protobuf|ICU)[ /:_-]?(?:version )?v?\d{1,4}\.\d{1,4}(?:\.\d{1,6}){0,2}[a-z]?\b/;

/** Clasifica strings en URLs, rutas de compilación y versiones de librerías (dedupe, con tope). */
export function relevantStrings(strings: readonly string[], max: number = LIMITS.binary.maxRelevantStrings): RelevantStrings & { capped: boolean } {
  const urls = new Set<string>();
  const paths = new Set<string>();
  const versions = new Set<string>();
  let capped = false;
  for (const s of strings) {
    URL_RE.lastIndex = 0;
    for (let m = URL_RE.exec(s); m; m = URL_RE.exec(s)) {
      const u = m[0].replace(/[).,;:]+$/, "");
      if (urls.size < max) urls.add(u);
      else capped = true;
    }
    if (PATH_RE.test(s)) {
      if (paths.size < max) paths.add(s.slice(0, 300));
      else capped = true;
    }
    const v = VERSION_RE.exec(s);
    if (v) {
      if (versions.size < max) versions.add(v[0]);
      else capped = true;
    }
  }
  return { urls: [...urls], paths: [...paths], versions: [...versions], capped };
}
