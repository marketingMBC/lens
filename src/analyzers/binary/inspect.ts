/**
 * `lens_binary_inspect`: análisis estático de un ejecutable del lab (Mach-O, ELF, PE, WASM).
 *
 * Lee bytes y parsea estructuras con los parsers propios de esta carpeta. NUNCA carga, enlaza,
 * instancia ni ejecuta el binario (ni `WebAssembly.compile`). Si un Mach-O está cifrado
 * (FairPlay, `cryptid != 0`) lo informa y no intenta descifrarlo.
 *
 * Patrón: `analyzeBinary()` es pura (bytes → reporte) y el handler solo hace E/S en la jaula.
 */
import { createHash } from "node:crypto";
import * as zlib from "node:zlib";
import { z } from "zod";

import { readLabFile, writeRunFile } from "../../core/jail.js";
import { LIMITS } from "../../core/limits.js";
import type { Finding, Severity } from "../../core/result.js";
import { redactSecrets, scanSecrets } from "../../core/secrets.js";
import { defineTool } from "../../core/tool.js";
import { clean, untrusted, type UntrustedBlock } from "../../core/untrusted.js";
import { extractStrings } from "../lab/strings.js";
import { hex } from "./bytes.js";
import { isElf, parseElf } from "./elf.js";
import { languageHints, type LangHint, relevantStrings } from "./hints.js";
import { isMachO, looksLikeFat, type MachOImage, parseMachO } from "./macho.js";
import { isPe, parsePe } from "./pe.js";
import { type PlistDict, toJsonSafe } from "../shared/plist.js";
import type { ImportedSymbol, SectionInfo } from "./types.js";
import { isWasm, parseWasm } from "./wasm.js";

/** Entropía desde la que una sección se marca como posible empaquetado/cifrado (heurística, no tope). */
const HIGH_ENTROPY = 7.2;
const HIGH_ENTROPY_MIN_BYTES = 4_096;

export type BinaryFormat = "macho" | "elf" | "pe" | "wasm" | "unknown";

export function detectFormat(data: Uint8Array): BinaryFormat {
  if (isWasm(data)) return "wasm";
  if (isElf(data)) return "elf";
  if (isPe(data)) return "pe";
  if (isMachO(data)) {
    const be = data.length >= 4 ? new DataView(data.buffer, data.byteOffset, 4).getUint32(0, false) : 0;
    if ((be === 0xcafebabe || be === 0xcafebabf) && !looksLikeFat(data)) return "unknown";
    return "macho";
  }
  return "unknown";
}

/** Entitlements que relajan protecciones del sistema (macOS/iOS). */
const RISKY_ENTITLEMENTS: Record<string, Severity> = {
  "com.apple.security.get-task-allow": "medium",
  "com.apple.security.cs.disable-library-validation": "medium",
  "com.apple.security.cs.allow-dyld-environment-variables": "medium",
  "com.apple.security.cs.allow-unsigned-executable-memory": "medium",
  "com.apple.security.cs.disable-executable-page-protection": "medium",
  "com.apple.security.cs.debugger": "medium",
  "com.apple.security.cs.allow-jit": "low",
  "com.apple.security.temporary-exception.files.absolute-path.read-write": "low",
};

export interface BinaryReport {
  format: BinaryFormat;
  summary: string;
  findings: Finding[];
  data: Record<string, unknown>;
  untrusted: UntrustedBlock[];
  limits: string[];
  /** Texto completo (redactado) de símbolos y strings relevantes para el artefacto. */
  artifactText: string;
}

const c = (s: string, n = 256): string => clean(s, n);
const cl = (xs: readonly string[], n: number = LIMITS.binary.maxSymbolsInline): string[] => xs.slice(0, n).map((x) => c(x));

function sectionsData(secs: SectionInfo[]): Array<Record<string, unknown>> {
  return secs.slice(0, 200).map((s) => ({
    name: c(s.segment ? `${s.segment},${s.name}` : s.name, 64),
    offset: hex(s.offset),
    size: s.size,
    ...(s.entropy !== undefined ? { entropy: s.entropy } : {}),
    ...(s.attrs && s.attrs.length > 0 ? { attrs: s.attrs } : {}),
  }));
}

function importsByLibrary(imports: ImportedSymbol[]): Record<string, number> {
  const m = new Map<string, number>();
  for (const i of imports) m.set(i.library ?? "(sin librería)", (m.get(i.library ?? "(sin librería)") ?? 0) + 1);
  // fromEntries crea propiedades propias: una clave «__proto__» del objetivo no toca el prototipo.
  return Object.fromEntries([...m.entries()].slice(0, 300).map(([k, v]) => [c(k, 200), v]));
}

/** Análisis puro: bytes → reporte (hallazgos con evidencia limpia, `data` limpio, bloques no confiables). */
export function analyzeBinary(data: Uint8Array, label: string): BinaryReport {
  const findings: Finding[] = [];
  const limits: string[] = [];
  const untrustedBlocks: UntrustedBlock[] = [];
  const add = (f: Finding) => findings.push(f);
  const format = detectFormat(data);
  const out: Record<string, unknown> = { format };
  let summaryCore = "";
  const sectionNames: string[] = [];
  const libraries: string[] = [];
  const allSections: SectionInfo[] = [];
  const symbolLines: string[] = [];
  let anomalies: string[] = [];
  let dotnet = false;
  let wasmImports: string[] | undefined;
  /** Rangos cifrados (no representativos para strings/entropía). */
  const encrypted: Array<[number, number]> = [];

  if (format === "macho") {
    const m = parseMachO(data);
    limits.push(...m.limits);
    anomalies.push(...m.anomalies);
    out.fat = m.fat;
    out.images = m.images.map((img) => machoImageData(img, add, symbolLines, encrypted));
    for (const img of m.images) {
      limits.push(...img.limits);
      anomalies.push(...img.anomalies.map((a) => `${img.arch}: ${a}`));
      sectionNames.push(...img.sections.map((s) => s.name));
      libraries.push(...img.dylibs.map((d) => d.name));
      allSections.push(...img.sections.map((s) => ({ ...s, name: `${img.arch}:${s.segment},${s.name}` })));
      if (img.codeSignature?.entitlementsXml) untrustedBlocks.push(untrusted(`entitlements (${img.arch}, plist XML de la firma)`, img.codeSignature.entitlementsXml));
    }
    const archs = m.images.map((i) => i.arch).join(", ") || "ninguna legible";
    const first = m.images[0];
    summaryCore = `Mach-O ${m.fat ? "universal" : "thin"} (${archs}), ${first ? `${first.filetype}, ${first.dylibs.length} dylibs` : "sin imágenes legibles"}` +
      (first?.codeSignature ? `, firmado${first.codeSignature.adhoc ? " ad-hoc" : ""}${first.codeSignature.teamId ? ` (team ${c(first.codeSignature.teamId, 20)})` : ""}` : ", sin firma") +
      (m.images.some((i) => i.encryption?.encrypted) ? ", CIFRADO (no se descifra)" : "");
  } else if (format === "elf") {
    const e = parseElf(data);
    limits.push(...e.limits);
    anomalies = e.anomalies;
    Object.assign(out, {
      bits: e.bits,
      endian: e.endian,
      osabi: e.osabi,
      type: e.type,
      machine: e.machine,
      entry: e.entry,
      ...(e.interpreter ? { interpreter: c(e.interpreter) } : {}),
      ...(e.soname ? { soname: c(e.soname) } : {}),
      needed: cl(e.needed),
      rpath: cl(e.rpath),
      runpath: cl(e.runpath),
      security: e.security,
      sections: sectionsData(e.sections),
      imports_total: e.imports.length,
      imports: cl(e.imports.map((i) => i.name)),
      exports_total: e.exports.length,
      exports: cl(e.exports),
    });
    sectionNames.push(...e.sections.map((s) => s.name));
    libraries.push(...e.needed);
    allSections.push(...e.sections);
    symbolLines.push(...e.needed.map((n) => `needed ${n}`), ...e.imports.map((i) => `import ${i.name}`), ...e.exports.map((x) => `export ${x}`));
    if (e.security.nx === false) add({ id: "binary.elf_exec_stack", severity: "medium", title: "Pila ejecutable (PT_GNU_STACK con X)", evidence: "PT_GNU_STACK marca la pila como ejecutable: sin NX" });
    if (e.type === "exec") add({ id: "binary.elf_no_pie", severity: "low", title: "Ejecutable sin PIE", evidence: "e_type = EXEC: carga en dirección fija, ASLR parcial" });
    if ((e.type === "exec" || e.type === "dyn") && e.security.relro === "none") add({ id: "binary.elf_no_relro", severity: "low", title: "Sin RELRO", evidence: "no hay PT_GNU_RELRO: la GOT queda escribible" });
    unsafeSearchPaths([...e.rpath, ...e.runpath], "ELF RPATH/RUNPATH", add);
    summaryCore = `ELF ${e.bits}-bit ${e.endian.toUpperCase()} ${e.machine} (${e.type}, ${e.osabi}), ${e.needed.length} librerías, ${e.imports.length} imports dinámicos, NX ${e.security.nx === null ? "?" : e.security.nx ? "sí" : "no"}, PIE ${e.security.pie ? "sí" : "no"}, RELRO ${e.security.relro}`;
  } else if (format === "pe") {
    const p = parsePe(data);
    limits.push(...p.limits);
    anomalies = p.anomalies;
    dotnet = p.dotnet;
    const byDll = new Map<string, string[]>();
    for (const imp of p.imports) {
      const k = c(imp.library ?? "?", 128);
      const list = byDll.get(k) ?? [];
      if (list.length < 50) list.push(c(imp.name, 128));
      byDll.set(k, list);
    }
    const dllTable = Object.fromEntries([...byDll.entries()].slice(0, 300));
    Object.assign(out, {
      bits: p.bits,
      machine: p.machine,
      kind: p.isDll ? "dll" : "exe",
      subsystem: p.subsystem,
      timestamp: p.timestamp,
      timestamp_note: "en builds reproducibles es un hash, no una fecha",
      security: p.security,
      authenticode: { ...p.authenticode, validated: false },
      dotnet: p.dotnet,
      overlay_bytes: p.overlayBytes,
      sections: sectionsData(p.sections),
      dlls: cl(p.dlls),
      delay_dlls: cl(p.delayDlls),
      imports_total: p.imports.length,
      imports_by_dll: dllTable,
      ...(p.exportName ? { export_name: c(p.exportName) } : {}),
      exports_total: p.exports.length,
      exports: cl(p.exports),
    });
    sectionNames.push(...p.sections.map((s) => s.name));
    libraries.push(...p.dlls, ...p.delayDlls);
    allSections.push(...p.sections);
    symbolLines.push(...p.imports.map((i) => `import ${i.library ?? "?"}!${i.name}`), ...p.exports.map((x) => `export ${x}`));
    if (!p.authenticode.present) add({ id: "binary.unsigned", severity: "low", title: "PE sin firma Authenticode", evidence: "directorio de seguridad vacío" });
    if (!p.security.aslr) add({ id: "binary.pe_no_aslr", severity: "low", title: "Sin ASLR (DYNAMIC_BASE)", evidence: "DllCharacteristics sin 0x0040" });
    if (!p.security.nx) add({ id: "binary.pe_no_nx", severity: "low", title: "Sin DEP/NX (NX_COMPAT)", evidence: "DllCharacteristics sin 0x0100" });
    if (p.dotnet) add({ id: "binary.dotnet", severity: "info", title: "Ensamblado .NET", evidence: "cabecera CLR presente: el código es IL decompilable" });
    if (p.overlayBytes > 0) add({ id: "binary.pe_overlay", severity: "info", title: "Datos tras la última sección (overlay)", evidence: `${p.overlayBytes} bytes: típico de instaladores, autoextraíbles o empaquetadores` });
    summaryCore = `PE ${p.bits === 64 ? "PE32+" : "PE32"} ${p.machine} ${p.isDll ? "DLL" : "EXE"} (${p.subsystem}), ${p.dlls.length} DLLs, ${p.imports.length} funciones importadas, Authenticode ${p.authenticode.present ? "presente (no validada)" : "ausente"}${p.dotnet ? ", .NET" : ""}`;
  } else if (format === "wasm") {
    const w = parseWasm(data);
    limits.push(...w.limits);
    anomalies = w.anomalies;
    wasmImports = w.imports.map((i) => `${i.module}.${i.name}`);
    const modMap = new Map<string, number>();
    for (const i of w.imports) modMap.set(c(i.module, 64), (modMap.get(c(i.module, 64)) ?? 0) + 1);
    const modules = Object.fromEntries([...modMap.entries()].slice(0, 200));
    Object.assign(out, {
      version: w.version,
      sections: sectionsData(w.sections),
      custom_sections: cl(w.customSections, 100),
      import_modules: modules,
      imports_total: w.imports.length,
      imports: w.imports.slice(0, LIMITS.binary.maxSymbolsInline).map((i) => `${c(i.module, 64)}.${c(i.name, 128)} (${i.kind})`),
      exports_total: w.exports.length,
      exports: w.exports.slice(0, LIMITS.binary.maxSymbolsInline).map((e) => `${c(e.name, 128)} (${e.kind})`),
      functions: w.functionCount,
      data_segments: w.dataSegments,
      ...(w.memory ? { memory: w.memory } : {}),
      has_start: w.hasStart,
      ...(w.moduleName ? { module_name: c(w.moduleName) } : {}),
      function_names_total: w.functionNamesTotal,
      function_names_sample: cl(w.functionNames, 100),
      producers: w.producers.map((p) => ({ field: c(p.field, 32), values: cl(p.values, 20) })),
    });
    sectionNames.push(...w.sections.map((s) => s.name));
    allSections.push(...w.sections);
    symbolLines.push(...w.imports.map((i) => `import ${i.module}.${i.name} ${i.kind}`), ...w.exports.map((e) => `export ${e.name} ${e.kind}`), ...w.functionNames.map((n) => `name ${n}`));
    summaryCore = `WebAssembly v${w.version}: ${w.sections.length} secciones, ${w.imports.length} imports, ${w.exports.length} exports, ${w.functionCount} funciones${w.functionNamesTotal ? `, ${w.functionNamesTotal} nombres de función` : ""}`;
  } else {
    add({ id: "binary.format_unknown", severity: "info", title: "Formato no reconocido", evidence: `primeros bytes ${Buffer.from(data.subarray(0, 8)).toString("hex")}: no es Mach-O, ELF, PE ni WASM` });
    summaryCore = `formato no reconocido (${data.length} bytes)`;
  }

  // --- Anomalías estructurales ---
  if (anomalies.length > 0) {
    out.anomalies = anomalies.slice(0, 50);
    add({
      id: "binary.malformed",
      severity: "low",
      title: "Estructuras inválidas o sospechosas",
      evidence: `${anomalies.length}: ${anomalies.slice(0, 3).join(" · ")}`.slice(0, 600),
    });
  }

  // --- Entropía ---
  const hot = allSections.filter((s) => (s.entropy ?? 0) >= HIGH_ENTROPY && s.size >= HIGH_ENTROPY_MIN_BYTES && !encrypted.some(([a, b]) => s.offset >= a && s.offset < b));
  for (const s of hot.slice(0, 10)) {
    add({ id: "binary.high_entropy", severity: "low", title: "Sección con entropía alta (posible empaquetado, cifrado o datos comprimidos)", evidence: `${c(s.name, 64)}: ${s.entropy} bits/byte, ${s.size} bytes`, location: `${label}@${hex(s.offset)}` });
  }

  // --- Strings relevantes y secretos ---
  const { strings: found, capped } = extractStrings(data, { minLength: 6, encodings: format === "pe" ? ["ascii", "utf16le"] : ["ascii"], max: LIMITS.strings.maxArtifact });
  if (capped) limits.push(`strings.maxArtifact=${LIMITS.strings.maxArtifact}`);
  const visible = found.filter((s) => !encrypted.some(([a, b]) => s.offset >= a && s.offset < b));
  let secrets = 0;
  for (const s of visible) {
    for (const sec of scanSecrets(s.text)) {
      if (secrets++ >= 100) break;
      add({
        id: `secret.${sec.type}`,
        severity: sec.severity,
        title: `Posible secreto (${sec.type})`,
        evidence: `empieza con «${sec.preview}», largo ${sec.length}${sec.note ? `, ${sec.note}` : ""}`,
        location: `${label}@${hex(s.offset + sec.offset)}`,
      });
    }
  }
  const texts = visible.map((s) => s.text);
  const rel = relevantStrings(texts);
  if (rel.capped) limits.push(`binary.maxRelevantStrings=${LIMITS.binary.maxRelevantStrings}`);
  out.strings = { total: found.length, urls: rel.urls.length, paths: rel.paths.length, versions: rel.versions.length };
  if (rel.urls.length) untrustedBlocks.push(untrusted(`URLs en los strings de ${label}`, rel.urls.join("\n")));
  if (rel.paths.length) untrustedBlocks.push(untrusted(`rutas de compilación/sistema en los strings de ${label}`, rel.paths.join("\n")));
  if (rel.versions.length) untrustedBlocks.push(untrusted(`versiones de librerías/herramientas en los strings de ${label}`, rel.versions.join("\n")));
  const userPath = rel.paths.find((p) => /\/Users\/[^/]+\/|\/home\/[^/]+\/|[A-Za-z]:\\Users\\/.test(p));
  if (userPath) add({ id: "binary.build_path_user", severity: "info", title: "Ruta de compilación con nombre de usuario", evidence: c(userPath, 160) });

  // --- Lenguaje / runtime ---
  const hints: LangHint[] = languageHints({ data, text: texts.join("\n"), sectionNames, libraries, wasmImports, dotnet });
  out.language_hints = hints.map((h) => ({ name: h.name, evidence: h.evidence, ...(h.version ? { version: c(h.version, 80) } : {}), ...(h.details?.length ? { details: cl(h.details, 100) } : {}) }));
  if (hints.some((h) => h.name === "upx")) add({ id: "binary.packer_upx", severity: "medium", title: "Empaquetado con UPX", evidence: "el código real está comprimido: imports y strings no son representativos" });

  const artifactText = [
    `# ${format} · símbolos y librerías`,
    ...symbolLines.map((l) => redactSecrets(l)),
    "",
    "# strings relevantes",
    ...rel.urls.map((u) => `url ${redactSecrets(u)}`),
    ...rel.paths.map((p) => `path ${redactSecrets(p)}`),
    ...rel.versions.map((v) => `version ${v}`),
  ].join("\n");

  const langs = hints.map((h) => h.name).join(", ");
  const summary = `${summaryCore}.${langs ? ` Indicios: ${langs}.` : ""} ${findings.length} hallazgos; ${rel.urls.length} URLs en strings.`;
  return { format, summary, findings, data: out, untrusted: untrustedBlocks, limits: [...new Set(limits)], artifactText };
}

function unsafeSearchPaths(paths: string[], what: string, add: (f: Finding) => void): void {
  for (const p of paths.slice(0, 50)) {
    const t = p.trim();
    const bad =
      t === "" || t === "." || (!t.startsWith("/") && !t.startsWith("$ORIGIN") && !t.startsWith("@")) || /^\/(tmp|var\/tmp|dev\/shm|Users|home)\b/.test(t);
    if (bad) add({ id: "binary.unsafe_search_path", severity: "medium", title: `${what} inseguro (secuestro de librerías)`, evidence: `«${c(t, 200)}»: vacío, relativo o en un directorio escribible por usuarios` });
  }
}

function machoImageData(img: MachOImage, add: (f: Finding) => void, symbolLines: string[], encrypted: Array<[number, number]>): Record<string, unknown> {
  const cs = img.codeSignature;
  const ent: PlistDict | undefined = cs?.entitlements;
  const entKeys = ent ? Object.keys(ent) : [];
  symbolLines.push(...img.dylibs.map((d) => `${img.arch} dylib ${d.kind} ${d.name}`), ...img.imports.map((i) => `${img.arch} import ${i.library ?? "?"}!${i.name}`), ...img.exports.map((x) => `${img.arch} export ${x}`));
  const loc = `${img.arch}`;
  if (img.encryption?.encrypted) {
    encrypted.push([img.offset + img.encryption.cryptoff, img.offset + img.encryption.cryptoff + img.encryption.cryptsize]);
    add({ id: "binary.encrypted", severity: "info", title: "Binario cifrado (FairPlay): no se descifra", evidence: `cryptid=${img.encryption.cryptid}, ${img.encryption.cryptsize} bytes cifrados desde ${hex(img.encryption.cryptoff)}: strings y entropía de ese rango no son representativos`, location: loc });
  }
  const executable = img.filetype === "execute";
  if (!cs) {
    if (executable || img.filetype === "dylib" || img.filetype === "bundle") add({ id: "binary.unsigned", severity: "low", title: "Mach-O sin firma de código", evidence: "no hay LC_CODE_SIGNATURE", location: loc });
  } else {
    if (cs.adhoc) add({ id: "binary.adhoc_signature", severity: "info", title: "Firma ad-hoc (sin certificado)", evidence: `flags ${cs.cdFlagNames.join(",") || "?"}`, location: loc });
    // Binarios de plataforma de Apple (firmados «Software Signing») tienen el runtime implícito.
    else if (executable && !cs.hardenedRuntime && img.platform === "macos" && !cs.certificates.some((x) => /O=Apple Inc\..*CN=Software Signing/.test(x.subject))) {
      add({ id: "binary.no_hardened_runtime", severity: "low", title: "Ejecutable macOS sin hardened runtime", evidence: `flags del CodeDirectory ${cs.cdFlags ?? "?"} sin 0x10000 (runtime)`, location: loc });
    }
    for (const k of entKeys) {
      const sev = RISKY_ENTITLEMENTS[k];
      if (sev && ent?.[k] === true) add({ id: "binary.risky_entitlement", severity: sev, title: "Entitlement que relaja protecciones", evidence: c(k, 120), location: loc });
    }
  }
  if (img.flags.includes("ALLOW_STACK_EXECUTION")) add({ id: "binary.macho_exec_stack", severity: "medium", title: "Pila ejecutable (MH_ALLOW_STACK_EXECUTION)", evidence: "flag de cabecera", location: loc });
  if (executable && !img.flags.includes("PIE")) add({ id: "binary.macho_no_pie", severity: "low", title: "Ejecutable Mach-O sin PIE", evidence: "flag MH_PIE ausente", location: loc });
  for (const r of img.rpaths) {
    const t = r.trim();
    if (!t.startsWith("@") && !/^\/(usr\/lib|System|Library\/Frameworks)\b/.test(t)) {
      add({ id: "binary.unsafe_search_path", severity: "medium", title: "LC_RPATH fuera de la app y del sistema (secuestro de dylibs)", evidence: `«${c(t, 200)}»`, location: loc });
    }
  }
  for (const d of img.dylibs) {
    if (d.kind === "weak" && d.name.startsWith("@rpath/")) {
      add({ id: "binary.weak_rpath_dylib", severity: "low", title: "Dylib débil por @rpath (puede faltar y ser plantada)", evidence: c(d.name, 200), location: loc });
    }
  }
  return {
    arch: img.arch,
    bits: img.bits,
    offset: hex(img.offset),
    size: img.size,
    filetype: img.filetype,
    flags: img.flags,
    ncmds: img.ncmds,
    ...(img.platform ? { platform: img.platform, minos: img.minos, sdk: img.sdk } : {}),
    ...(img.uuid ? { uuid: img.uuid } : {}),
    ...(img.idDylib ? { id_dylib: c(img.idDylib) } : {}),
    segments: img.segments.slice(0, 64).map((s) => ({ ...s, name: c(s.name, 32), fileoff: hex(s.fileoff) })),
    sections: sectionsData(img.sections),
    dylibs: img.dylibs.slice(0, LIMITS.binary.maxSymbolsInline).map((d) => ({ name: c(d.name), kind: d.kind, version: d.currentVersion })),
    rpaths: cl(img.rpaths),
    imports_total: img.imports.length,
    imports_by_library: importsByLibrary(img.imports),
    exports_total: img.exports.length,
    exports_sample: cl(img.exports, 100),
    code_signature: cs
      ? {
          offset: hex(cs.offset),
          size: cs.size,
          blobs: cs.blobs,
          ...(cs.identifier ? { identifier: c(cs.identifier) } : {}),
          ...(cs.teamId ? { team_id: c(cs.teamId, 20) } : {}),
          flags: cs.cdFlagNames,
          adhoc: cs.adhoc,
          hardened_runtime: cs.hardenedRuntime,
          certificate_chain: cs.cmsBytes > 8,
          entitlements: entKeys.slice(0, 200).map((k) => c(k, 160)),
          entitlements_values: ent ? toJsonSafe(ent, (s) => c(s, 200)) : undefined,
          certificates: cs.certificates.map((x) => ({ subject: c(x.subject, 300), issuer: c(x.issuer, 300), not_after: x.notAfter, sha256: x.sha256, self_signed: x.selfSigned })),
          der_entitlements: cs.derEntitlements,
          validated: false,
        }
      : null,
    encryption: img.encryption ?? null,
  };
}

/** Desenvuelve gzip/brotli (builds Unity WebGL `.wasm.gz` / `.wasm.br`) con tope de salida. */
export function unwrap(data: Buffer, name: string): { data: Buffer; container?: "gzip" | "brotli"; limit?: string; error?: string } {
  const max = LIMITS.binary.maxDecompressedBytes;
  try {
    if (data.length > 2 && data[0] === 0x1f && data[1] === 0x8b) return { data: zlib.gunzipSync(data, { maxOutputLength: max }), container: "gzip" };
    if (/\.br$/i.test(name) || /\.unityweb$/i.test(name)) {
      try {
        return { data: zlib.brotliDecompressSync(data, { maxOutputLength: max }), container: "brotli" };
      } catch (e) {
        if (/\.unityweb$/i.test(name)) return { data };
        throw e;
      }
    }
  } catch (e) {
    const code = (e as { code?: string }).code;
    if (code === "ERR_BUFFER_TOO_LARGE" || /larger than|too large/i.test(e instanceof Error ? e.message : "")) {
      return { data, limit: `binary.maxDecompressedBytes=${max}` };
    }
    return { data, error: "el envoltorio comprimido no se pudo descomprimir (corrupto o truncado)" };
  }
  return { data };
}

export const inspect = defineTool({
  name: "lens_binary_inspect",
  description:
    "Analiza un ejecutable del lab sin ejecutarlo: detecta Mach-O (universal/thin), ELF, PE (incl. .NET) y WebAssembly por su magic; " +
    "lista arquitecturas, librerías enlazadas, imports/exports, secciones con entropía, firma de código y entitlements (Mach-O), " +
    "Authenticode presente sí/no (PE), postura NX/PIE/RELRO/ASLR, cifrado FairPlay (lo informa, no descifra), strings relevantes " +
    "(URLs, rutas, versiones) como dato no confiable e indicios de lenguaje (Go, Rust, Swift, .NET, Unity IL2CPP, Emscripten). " +
    "Desenvuelve .gz/.br (Unity WebGL) con tope. No ejecuta, no carga ni instancia nada. Costo: medio (lineal en el tamaño del archivo).",
  cost: "medio",
  positional: ["path"],
  input: z
    .object({
      path: z.string().min(1).max(4096).describe("Archivo dentro del lab (relativo al lab)."),
    })
    .strict(),

  async handler(input, ctx) {
    const file = await readLabFile(input.path);
    const sha256 = createHash("sha256").update(file.data).digest("hex");
    const r = ctx.result({ kind: "binary", ref: file.rel, sha256, bytes: file.bytes });
    const u = unwrap(file.data, file.rel);
    if (u.limit) r.limitHit(u.limit);
    if (u.error) r.finding({ id: "binary.container_corrupt", severity: "low", title: "Envoltorio comprimido inválido", evidence: u.error, location: file.rel });
    const rep = analyzeBinary(u.data, file.rel);
    for (const f of rep.findings) r.finding(f);
    for (const b of rep.untrusted) r.addUntrusted(b);
    for (const l of rep.limits) r.limitHit(l);
    const run = await ctx.runDir();
    const artifact = await writeRunFile(run, "binary-symbols.txt", rep.artifactText + "\n");
    r.artifact(artifact);
    const data: Record<string, unknown> = { ...rep.data, artifact };
    if (u.container) data.container = { kind: u.container, decompressed_bytes: u.data.length };
    return r.done(`${u.container ? `[${u.container}] ` : ""}${rep.summary} Símbolos y strings completos (redactados) en ${artifact}.`, data);
  },
});
