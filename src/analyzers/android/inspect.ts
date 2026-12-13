/**
 * `lens_android_inspect`: describe un .apk / .aab / .xapk del lab SIN ejecutarlo ni instalarlo.
 *
 * Manifiesto (AXML o protobuf de aapt2), permisos, componentes exportados y deep links,
 * network security config, DEX (solo encabezado + tablas de strings y tipos) para SDKs,
 * endpoints y claves (redactadas), librerías nativas por ABI, framework (Flutter, React Native,
 * Unity, Xamarin, Cordova/Capacitor) y certificado de firma (v1 PKCS#7 y APK Signing Block).
 * Todo el trabajo pesado está en funciones puras (`axml.ts`, `manifest.ts`, `dex.ts`,
 * `signing.ts`, `der.ts`); acá solo se arma la respuesta.
 */
import { createHash } from "node:crypto";
import { z } from "zod";

import { ArchiveError, listZip } from "../../core/archive.js";
import { readLabFile } from "../../core/jail.js";
import type { ResultBuilder } from "../../core/result.js";
import { defineTool } from "../../core/tool.js";
import { clean, untrusted } from "../../core/untrusted.js";
import { decodeAxml, decodeProtoXml, looksLikeAxml, parseStringPool, type XmlDoc } from "./axml.js";
import { asciiRuns, basename, EndpointCollector, type PackageSource, SecretCollector, tryRead, zipSource } from "./common.js";
import type { CertInfo } from "./der.js";
import { descriptorToClass, parseDex } from "./dex.js";
import { LIMITS } from "../../core/limits.js";
import { type Manifest, type NetworkSecurityConfig, readManifest, readNetworkSecurityConfig } from "./manifest.js";
import { matchAndroidSdks } from "./sdks.js";
import { isDebugCert, readSigningBlock, readV1Signature, type SigningBlock } from "./signing.js";

type Format = "apk" | "aab" | "xapk";

interface Layout {
  format: Format;
  /** Fuente con las rutas del módulo base (apk: raíz; aab: `base/`). */
  src: PackageSource;
  /** Fuente con la raíz del archivo (META-INF del aab, splits del xapk). */
  rootSrc: PackageSource;
  manifestPath: string;
  dexFiles: string[];
  /** Buffer del APK base (para el signing block). */
  apkBuf: Buffer | null;
  splits: string[];
}

const HBC_MAGIC = Buffer.from([0xc6, 0x1f, 0xbc, 0x03, 0xc1, 0x03, 0x19, 0x1f]);

function dexOrder(a: string, b: string): number {
  const n = (s: string) => Number(/classes(\d*)\.dex$/.exec(s)?.[1] || "1");
  return n(a) - n(b) || a.localeCompare(b);
}

async function openLayout(buf: Buffer, warn: (m: string) => void): Promise<Layout> {
  const root = zipSource(buf);
  const has = (n: string) => root.size(n) !== undefined;
  if (has("base/manifest/AndroidManifest.xml")) {
    const src = zipSource(buf, "base/");
    return {
      format: "aab",
      src,
      rootSrc: root,
      manifestPath: "manifest/AndroidManifest.xml",
      dexFiles: src.files.filter((f) => /^dex\/[^/]+\.dex$/.test(f)).sort(dexOrder),
      apkBuf: null,
      splits: root.files.filter((f) => /^[^/]+\/manifest\/AndroidManifest\.xml$/.test(f) && !f.startsWith("base/")).map((f) => f.split("/")[0]!),
    };
  }
  if (!has("AndroidManifest.xml")) {
    const apks = root.files.filter((f) => /^[^/]+\.apk$/i.test(f));
    if (apks.length === 0) throw new ArchiveError("el zip no trae AndroidManifest.xml ni APKs (¿es un APK/AAB/XAPK?)");
    let pkgHint = "";
    if (has("manifest.json")) {
      const mj = await tryRead(root, "manifest.json", 1024 * 1024, warn);
      if (mj !== null) {
        try {
          const j: unknown = JSON.parse(Buffer.from(mj).toString("utf8"));
          if (j !== null && typeof j === "object" && typeof (j as Record<string, unknown>).package_name === "string") pkgHint = (j as Record<string, string>).package_name!;
        } catch {
          warn("manifest.json del XAPK no es JSON válido");
        }
      }
    }
    const base =
      apks.find((a) => a === `${pkgHint}.apk`) ??
      apks.find((a) => a === "base.apk") ??
      [...apks].sort((a, b) => (root.size(b) ?? 0) - (root.size(a) ?? 0))[0]!;
    const inner = await tryRead(root, base, LIMITS.mobile.maxNestedApkBytes, warn);
    if (inner === null) throw new ArchiveError("no se pudo leer el APK base del XAPK");
    const innerBuf = Buffer.from(inner.buffer, inner.byteOffset, inner.byteLength);
    const src = zipSource(innerBuf);
    return {
      format: "xapk",
      src,
      rootSrc: root,
      manifestPath: "AndroidManifest.xml",
      dexFiles: src.files.filter((f) => /^classes\d*\.dex$/.test(f)).sort(dexOrder),
      apkBuf: innerBuf,
      splits: apks.filter((a) => a !== base).slice(0, LIMITS.mobile.maxNestedApks),
    };
  }
  return {
    format: "apk",
    src: root,
    rootSrc: root,
    manifestPath: "AndroidManifest.xml",
    dexFiles: root.files.filter((f) => /^classes\d*\.dex$/.test(f)).sort(dexOrder),
    apkBuf: buf,
    splits: [],
  };
}

function decodeXml(data: Uint8Array): XmlDoc {
  return looksLikeAxml(data) ? decodeAxml(data) : decodeProtoXml(data);
}

function certView(c: CertInfo & { scheme?: string }) {
  return {
    scheme: c.scheme ?? "v1",
    subject: clean(c.subject),
    issuer: clean(c.issuer),
    serial: c.serial,
    not_before: c.notBefore,
    not_after: c.notAfter,
    signature_algorithm: c.signatureAlgorithm,
    public_key: c.publicKeyBits !== undefined ? `${c.publicKeyAlgorithm} ${c.publicKeyBits} bits` : c.publicKeyAlgorithm,
    sha256: c.sha256,
    self_signed: c.selfSigned,
  };
}

export const inspect = defineTool({
  name: "lens_android_inspect",
  description:
    "Describe un .apk, .aab o .xapk del lab: manifiesto decodificado (paquete, versiones, min/target SDK), permisos " +
    "(marca los peligrosos), componentes exportados, deep links, cleartext/debuggable/allowBackup, network security config, " +
    "SDKs de terceros (por paquetes del DEX), endpoints y claves (redactadas), librerías nativas por ABI, framework " +
    "(Flutter, React Native, Unity, Xamarin, Cordova/Capacitor) y certificado de firma (v1 y APK Signing Block v2/v3). " +
    "No ejecuta, no instala ni desensambla la app: solo lee el zip con topes anti zip-bomb. Costo: medio (lee el manifiesto, " +
    "las tablas de strings de cada .dex y algunos assets; un APK grande puede tardar unos segundos).",
  cost: "medio",
  positional: ["path"],
  input: z.object({ path: z.string().min(1).max(4096) }).strict(),

  async handler(input, ctx) {
    const file = await readLabFile(input.path);
    const sha256 = createHash("sha256").update(file.data).digest("hex");
    const ext = /\.([a-z0-9]+)$/i.exec(file.rel)?.[1]?.toLowerCase() ?? "";
    const r = ctx.result({ kind: ["apk", "aab", "xapk"].includes(ext) ? ext : "android-package", ref: file.rel, sha256, bytes: file.bytes });
    const warnings: string[] = [];
    let budgetHit = false;
    const warn = (m: string, budget?: boolean) => {
      if (budget === true) budgetHit = true;
      if (warnings.length < 100) warnings.push(clean(m, 300));
    };

    let layout: Layout;
    try {
      layout = await openLayout(file.data, warn);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "zip ilegible";
      r.finding({ id: "android.not_a_package", severity: "info", title: "No es un paquete Android legible", evidence: clean(msg, 300) });
      return r.done("El archivo no se pudo leer como APK, AAB ni XAPK; no se analizó nada más.", { warnings });
    }
    r.setTarget({ kind: layout.format, ref: file.rel, sha256, bytes: file.bytes });
    const { src } = layout;
    for (const l of [...layout.rootSrc.limitsHit, ...src.limitsHit]) r.limitHit(l);
    const rejected = [...layout.rootSrc.rejected, ...(src === layout.rootSrc ? [] : src.rejected)];
    if (rejected.length > 0) {
      r.finding({
        id: "android.archive_rejected_entries",
        severity: "medium",
        title: "El paquete trae entradas con nombres peligrosos o symlinks (no se leyeron)",
        evidence: rejected.slice(0, 10).map((x) => `${clean(x.rawName, 120)} (${x.reason})`).join("; "),
      });
    }

    // ---- Manifiesto ----------------------------------------------------------------------
    let manifest: Manifest | null = null;
    const mdata = await tryRead(src, layout.manifestPath, LIMITS.mobile.maxXmlBytes, warn);
    if (mdata === null) warn("sin AndroidManifest.xml legible");
    else {
      const doc = decodeXml(mdata);
      for (const w of doc.warnings) warn(`manifiesto: ${w}`);
      if (doc.capped) r.limitHit("mobile.maxXml*");
      if (doc.root !== null && doc.root.name === "manifest") manifest = readManifest(doc.root);
      else warn("el manifiesto no tiene raíz <manifest>");
    }

    // ---- Network security config ---------------------------------------------------------
    let nsc: NetworkSecurityConfig | null = null;
    if (manifest?.application.networkSecurityConfig !== undefined) {
      const candidates = src.files
        .filter((f) => /^res\/[^/]+\/[^/]+\.xml$/.test(f) && (src.size(f) ?? 0) <= 256 * 1024)
        .sort((a, b) => Number(!/network|security/i.test(a)) - Number(!/network|security/i.test(b)))
        .slice(0, LIMITS.mobile.maxResXmlFiles);
      for (const f of candidates) {
        const d = await tryRead(src, f, 256 * 1024, warn);
        if (d === null) continue;
        const doc = decodeXml(d);
        if (doc.root?.name === "network-security-config") {
          nsc = readNetworkSecurityConfig(doc.root);
          break;
        }
      }
    }

    // ---- DEX: SDKs, endpoints, secretos --------------------------------------------------
    const endpoints = new EndpointCollector();
    const secrets = new SecretCollector();
    let scanBudget = LIMITS.mobile.maxScanChars;
    const scan = (text: string, location: string) => {
      if (scanBudget <= 0) {
        r.limitHit(`mobile.maxScanChars=${LIMITS.mobile.maxScanChars}`);
        return;
      }
      const t = text.length > scanBudget ? text.slice(0, scanBudget) : text;
      scanBudget -= t.length;
      endpoints.add(t);
      secrets.add(t, location);
    };

    const classes = new Set<string>();
    const dexSummary: Array<Record<string, unknown>> = [];
    const dexFiles = layout.dexFiles.slice(0, LIMITS.mobile.maxDexFiles);
    if (layout.dexFiles.length > dexFiles.length) r.limitHit(`mobile.maxDexFiles=${LIMITS.mobile.maxDexFiles}`);
    for (const d of dexFiles) {
      const data = await tryRead(src, d, LIMITS.mobile.maxDexBytes, warn);
      if (data === null) continue;
      const dex = parseDex(data);
      for (const w of dex.warnings) warn(`${d}: ${w}`);
      if (dex.capped) r.limitHit(`mobile.maxDexStrings=${LIMITS.mobile.maxDexStrings}`);
      for (const t of dex.classTypes) classes.add(descriptorToClass(t));
      dexSummary.push({ file: d, version: dex.version, strings: dex.stringCount, types: dex.typeCount, class_defs: dex.classDefCount });
      // Solo strings «de datos» (no descriptores ni firmas de método) para endpoints/secretos.
      scan(dex.strings.filter((s) => s.length >= 8 && !s.startsWith("L") && !s.startsWith("(")).join("\n"), d);
    }
    const sdks = matchAndroidSdks(classes);

    // ---- resources.arsc (strings de recursos: google_api_key, URLs de config) ---------------
    const arsc = await tryRead(src, "resources.arsc", 64 * 1024 * 1024, warn);
    if (arsc !== null && arsc.length >= 12 + 28) {
      try {
        const dv = new DataView(arsc.buffer, arsc.byteOffset, arsc.byteLength);
        const hdr = dv.getUint16(2, true);
        const pStart = hdr;
        if (dv.getUint16(pStart, true) === 0x0001) {
          const size = dv.getUint32(pStart + 4, true);
          if (pStart + size <= arsc.length) {
            const pool = parseStringPool(arsc, pStart, size, dv.getUint16(pStart + 2, true));
            const parts: string[] = [];
            for (let i = 0; i < pool.size && i < LIMITS.mobile.maxPoolStrings; i++) parts.push(pool.get(i));
            scan(parts.join("\n"), "resources.arsc");
          }
        }
      } catch (err) {
        warn(`resources.arsc: ${err instanceof Error ? err.message : "ilegible"}`);
      }
    }

    // ---- Librerías nativas y framework ---------------------------------------------------
    const nativeLibs: Record<string, string[]> = {};
    let nativeCount = 0;
    const libFiles: string[] = [];
    const collectLibs = (names: readonly string[], origin: string) => {
      for (const f of names) {
        const m = /^lib\/([^/]+)\/([^/]+\.so)$/.exec(f);
        if (m === null) continue;
        libFiles.push(f);
        if (nativeCount++ >= LIMITS.mobile.maxNativeLibs) continue;
        const abi = clean(m[1]!, 40);
        (nativeLibs[abi] ??= []).push(clean(m[2]!, 120) + (origin === "" ? "" : ` (${origin})`));
      }
    };
    collectLibs(src.files, "");
    const splitInfo: string[] = [];
    if (layout.format === "xapk") {
      for (const s of layout.splits) {
        splitInfo.push(clean(s, 160));
        const inner = await tryRead(layout.rootSrc, s, LIMITS.mobile.maxNestedApkBytes, warn);
        if (inner === null) continue;
        try {
          const names = listZip(Buffer.from(inner.buffer, inner.byteOffset, inner.byteLength)).entries.flatMap((e) => (e.name !== null && !e.isDir ? [e.name] : []));
          collectLibs(names, basename(s));
        } catch (err) {
          warn(`${s}: ${err instanceof Error ? err.message : "split ilegible"}`);
        }
      }
    } else if (layout.format === "aab") {
      for (const s of layout.splits) splitInfo.push(`${clean(s, 80)} (módulo)`);
    }
    if (nativeCount > LIMITS.mobile.maxNativeLibs) r.limitHit(`mobile.maxNativeLibs=${LIMITS.mobile.maxNativeLibs}`);
    const libNames = new Set(libFiles.map((f) => basename(f)));
    const hasFile = (n: string) => src.size(n) !== undefined;
    const frameworks: Array<{ name: string; evidence: string; detail?: string }> = [];

    if (libNames.has("libflutter.so") || libNames.has("libapp.so") || src.files.some((f) => f.startsWith("assets/flutter_assets/"))) {
      frameworks.push({ name: "Flutter", evidence: [...["libflutter.so", "libapp.so"].filter((x) => libNames.has(x)), src.files.some((f) => f.startsWith("assets/flutter_assets/")) ? "assets/flutter_assets/" : ""].filter(Boolean).join(", ") });
      const appSo = libFiles.find((f) => f.endsWith("/libapp.so") && /arm64|armeabi|x86/.test(f));
      if (appSo !== undefined) {
        const d = await tryRead(src, appSo, LIMITS.mobile.maxBinaryBytes, warn);
        if (d !== null) scan(asciiRuns(d, 8, 8 * 1024 * 1024), appSo);
      }
    }
    const rnBundle = hasFile("assets/index.android.bundle") ? "assets/index.android.bundle" : undefined;
    if (rnBundle !== undefined || libNames.has("libreactnativejni.so") || libNames.has("libreactnative.so") || sdks.some((s) => s.sdk === "React Native")) {
      let detail: string | undefined;
      if (rnBundle !== undefined) {
        const d = await tryRead(src, rnBundle, 64 * 1024 * 1024, warn);
        if (d !== null) {
          const hermes = d.length >= 8 && Buffer.from(d.subarray(0, 8)).equals(HBC_MAGIC);
          detail = hermes ? `bundle Hermes bytecode v${d.length >= 12 ? new DataView(d.buffer, d.byteOffset).getUint32(8, true) : "?"}` : "bundle JavaScript plano";
          scan(hermes ? asciiRuns(d, 8, 8 * 1024 * 1024) : Buffer.from(d.subarray(0, 16 * 1024 * 1024)).toString("utf8"), rnBundle);
        }
      }
      const fw: { name: string; evidence: string; detail?: string } = { name: "React Native", evidence: [rnBundle, ...["libreactnativejni.so", "libreactnative.so", "libhermes.so"].filter((x) => libNames.has(x))].filter(Boolean).join(", ") || "clases com.facebook.react" };
      if (detail !== undefined) fw.detail = detail;
      frameworks.push(fw);
    }
    if (libNames.has("libunity.so") || libNames.has("libil2cpp.so") || src.files.some((f) => f.startsWith("assets/bin/Data/"))) {
      const meta = "assets/bin/Data/Managed/Metadata/global-metadata.dat";
      const il2cpp = libNames.has("libil2cpp.so") || hasFile(meta);
      let detail = il2cpp ? "backend IL2CPP" : "backend Mono";
      if (hasFile(meta)) {
        const d = await tryRead(src, meta, 128 * 1024 * 1024, warn);
        if (d !== null && d.length >= 8) {
          const dv = new DataView(d.buffer, d.byteOffset, d.byteLength);
          if (dv.getUint32(0, true) === 0xfab11baf) detail += `, global-metadata v${dv.getUint32(4, true)}`;
          else detail += ", global-metadata con magic no estándar (¿cifrado/ofuscado?)";
          scan(asciiRuns(d, 8, 8 * 1024 * 1024), meta);
        }
      }
      frameworks.push({ name: "Unity", evidence: ["libunity.so", "libil2cpp.so"].filter((x) => libNames.has(x)).join(", ") || "assets/bin/Data/", detail });
    }
    if (libNames.has("libmonodroid.so") || libNames.has("libmonosgen-2.0.so") || src.files.some((f) => f.startsWith("assemblies/")) || [...libNames].some((n) => /^libassemblies\..*\.blob\.so$/.test(n))) {
      frameworks.push({ name: "Xamarin / .NET MAUI", evidence: [...libNames].filter((n) => /mono|assemblies/.test(n)).slice(0, 4).join(", ") || "assemblies/" });
    }
    if (hasFile("assets/www/cordova.js") || hasFile("assets/www/index.html")) frameworks.push({ name: "Cordova", evidence: hasFile("assets/www/cordova.js") ? "assets/www/cordova.js" : "assets/www/" });
    if (hasFile("assets/capacitor.config.json") || src.files.some((f) => f.startsWith("assets/public/") && f.endsWith("index.html"))) frameworks.push({ name: "Capacitor", evidence: "assets/capacitor.config.json / assets/public/" });

    // Assets de texto (config, JSON, JS de apps híbridas): endpoints y claves.
    const textAssets = src.files
      .filter((f) => /^assets\/.+\.(json|js|properties|txt|xml|html|cfg|conf|ini|yaml|yml|plist)$/i.test(f) && f !== rnBundle)
      .slice(0, LIMITS.mobile.maxTextFiles);
    for (const f of textAssets) {
      const d = await tryRead(src, f, LIMITS.mobile.maxTextFileBytes, warn);
      if (d !== null) scan(Buffer.from(d).toString("utf8"), f);
    }

    // ---- Firma ---------------------------------------------------------------------------
    const metaSrc = layout.format === "aab" ? layout.rootSrc : src;
    const v1Certs: CertInfo[] = [];
    const v1Files = metaSrc.files.filter((f) => /^META-INF\/[^/]+\.(RSA|DSA|EC)$/i.test(f)).slice(0, 8);
    for (const f of v1Files) {
      const d = await tryRead(metaSrc, f, 1024 * 1024, warn);
      if (d === null) continue;
      try {
        v1Certs.push(...readV1Signature(d));
      } catch (err) {
        warn(`${f}: ${err instanceof Error ? err.message : "PKCS#7 ilegible"}`);
      }
    }
    const block: SigningBlock = layout.apkBuf !== null ? readSigningBlock(layout.apkBuf) : { present: false, schemes: [], certificates: [], warnings: [] };
    for (const w of block.warnings) warn(`signing block: ${w}`);
    const allCerts: Array<CertInfo & { scheme?: string }> = [...v1Certs.map((c) => ({ ...c, scheme: "v1" })), ...block.certificates];
    const uniqueCerts = [...new Map(allCerts.map((c) => [`${c.scheme}|${c.sha256}`, c])).values()];

    // ---- Hallazgos ---------------------------------------------------------------------
    addFindings(r, manifest, nsc, uniqueCerts, block, v1Files.length, layout.format);
    const ep = endpoints.report();
    for (const s of secrets.found) {
      r.finding({
        id: `android.secret.${s.type}`,
        severity: s.severity,
        title: `Posible secreto embebido (${s.type})`,
        evidence: `${s.preview} (largo ${s.length})${s.note !== undefined ? ` · ${clean(s.note, 80)}` : ""}`,
        location: clean(s.location ?? "", 200),
      });
    }
    if (secrets.capped) r.limitHit(`mobile.maxSecretFindings=${LIMITS.mobile.maxSecretFindings}`);
    if (ep.cleartextUrls.length > 0) {
      r.finding({
        id: "android.cleartext_urls",
        severity: "low",
        title: `${ep.cleartextUrls.length} URL(s) http:// sin TLS en el código o recursos`,
        evidence: ep.cleartextUrls.slice(0, 5).map((u) => clean(u, 200)).join(" · "),
      });
    }
    if (sdks.length > 0) {
      r.finding({
        id: "android.third_party_sdks",
        severity: "info",
        title: `${sdks.length} SDK(s) de terceros detectados por paquetes del DEX`,
        evidence: sdks.slice(0, 15).map((s) => `${s.sdk} (${s.classes})`).join(", "),
      });
    }
    if (frameworks.length > 0) {
      r.finding({ id: "android.framework", severity: "info", title: `Framework: ${frameworks.map((f) => f.name).join(", ")}`, evidence: frameworks.map((f) => `${f.name}: ${clean(f.evidence, 200)}${f.detail ? ` (${f.detail})` : ""}`).join(" · ") });
    }

    if (manifest?.application.label !== undefined && !manifest.application.label.startsWith("@")) {
      r.addUntrusted(untrusted("android:label de <application> (manifiesto)", manifest.application.label, 500));
    }

    // ---- Respuesta ---------------------------------------------------------------------
    const m = manifest;
    const exported = (m?.components ?? []).filter((c) => c.exported);
    const kinds = ["activity", "activity-alias", "service", "receiver", "provider"] as const;
    const data: Record<string, unknown> = {
      format: layout.format,
      package: m ? clean(m.package, 200) : null,
      version_name: m?.versionName !== undefined ? clean(m.versionName, 100) : null,
      version_code: m?.versionCode ?? null,
      min_sdk: m?.minSdk ?? null,
      target_sdk: m?.targetSdk ?? null,
      compile_sdk: m?.compileSdk ?? null,
      application: m
        ? {
            class: m.application.name !== undefined ? clean(m.application.name, 200) : null,
            debuggable: m.application.debuggable ?? null,
            allow_backup: m.application.allowBackup ?? null,
            uses_cleartext_traffic: m.application.usesCleartextTraffic ?? null,
            network_security_config: m.application.networkSecurityConfig !== undefined ? clean(m.application.networkSecurityConfig, 100) : null,
            extract_native_libs: m.application.extractNativeLibs ?? null,
          }
        : null,
      permissions: (m?.permissions ?? []).map((p) => ({ name: clean(p.name, 200), class: p.cls, ...(p.maxSdk !== undefined ? { max_sdk: p.maxSdk } : {}) })),
      declared_permissions: (m?.declaredPermissions ?? []).map((p) => ({ name: clean(p.name, 200), protection_level: p.protectionLevel !== undefined ? clean(p.protectionLevel, 60) : null })),
      components: {
        total: m?.componentsTotal ?? 0,
        by_kind: Object.fromEntries(kinds.map((k) => [k, (m?.components ?? []).filter((c) => c.kind === k).length])),
        exported: exported.map((c) => ({
          kind: c.kind,
          name: clean(c.name, 300),
          explicit: c.exportedExplicit,
          launcher: c.launcher,
          permission: c.permission !== undefined ? clean(c.permission, 200) : null,
          ...(c.authorities !== undefined ? { authorities: clean(c.authorities, 200) } : {}),
          actions: [...new Set(c.intentFilters.flatMap((f) => f.actions))].slice(0, 10).map((a) => clean(a, 200)),
        })),
      },
      deep_links: (m?.deepLinks ?? []).map((d) => ({ url: clean(d.url, 300), component: clean(d.component, 300), browsable: d.browsable, auto_verify: d.autoVerify })),
      queries_packages: (m?.queriesPackages ?? []).slice(0, 100).map((q) => clean(q, 200)),
      network_security_config: nsc
        ? {
            base_cleartext_permitted: nsc.baseCleartextPermitted ?? null,
            cleartext_domains: nsc.cleartextDomains.map((d) => clean(d, 200)),
            trusts_user_certs: nsc.trustsUserCerts,
            debug_overrides_user_certs: nsc.debugOverridesUserCerts,
            pinned_domains: nsc.pinnedDomains.map((d) => clean(d, 200)),
          }
        : null,
      sdks: sdks.map((s) => ({ sdk: s.sdk, category: s.category, classes: s.classes })),
      frameworks: frameworks.map((f) => ({ name: f.name, evidence: clean(f.evidence, 300), ...(f.detail ? { detail: clean(f.detail, 200) } : {}) })),
      native_libs: nativeLibs,
      dex: dexSummary,
      classes_seen: classes.size,
      endpoints: { urls: ep.urls.map((u) => clean(u, 300)), domains: ep.domains.map((d) => ({ domain: clean(d.domain, 253), count: d.count })), total_urls: ep.totalUrls },
      secrets: secrets.found.map((s) => ({ type: s.type, severity: s.severity, preview: s.preview, length: s.length, location: clean(s.location ?? "", 200) })),
      signing: {
        v1_files: v1Files.map((f) => clean(f, 200)),
        signing_block: { present: block.present, schemes: block.schemes },
        certificates: uniqueCerts.map(certView),
      },
      splits: splitInfo,
      warnings,
    };

    const dangerous = (m?.permissions ?? []).filter((p) => p.cls === "dangerous").length;
    const exportedNoPerm = exported.filter((c) => !c.launcher && c.permission === undefined).length;
    const summary = m
      ? `${layout.format.toUpperCase()} ${clean(m.package, 120)} ${m.versionName !== undefined ? `v${clean(m.versionName, 40)}` : ""} (minSdk ${m.minSdk ?? "?"}, targetSdk ${m.targetSdk ?? "?"}).\n` +
        `${m.permissions.length} permisos (${dangerous} peligrosos), ${exported.length} componentes exportados (${exportedNoPerm} sin permiso, sin contar el launcher), ${m.deepLinks.length} deep links.\n` +
        `${sdks.length} SDKs de terceros, framework: ${frameworks.map((f) => f.name).join(", ") || "nativo/no detectado"}; ${ep.totalUrls} URLs, ${secrets.found.length} posibles secretos (redactados).\n` +
        `Firma: ${[v1Files.length > 0 ? "v1" : "", ...block.schemes.filter((s) => s.startsWith("v"))].filter(Boolean).join("+") || "sin firma detectada"}; ${uniqueCerts.length} certificado(s).`
      : `Paquete ${layout.format.toUpperCase()} sin manifiesto legible; se revisaron DEX, librerías y firma.`;
    if (budgetHit) r.limitHit(`archive.maxTotalBytes=${LIMITS.archive.maxTotalBytes} o archive.maxRatio(agregada)=${LIMITS.archive.maxRatio}`);
    return r.done(summary, data);
  },
});

function addFindings(
  r: ResultBuilder,
  m: Manifest | null,
  nsc: NetworkSecurityConfig | null,
  certs: Array<CertInfo & { scheme?: string }>,
  block: SigningBlock,
  v1Count: number,
  format: Format,
): void {
  if (m !== null) {
    const a = m.application;
    if (a.debuggable === true) {
      r.finding({ id: "android.debuggable", severity: "high", title: "La app es depurable (android:debuggable=true)", evidence: "android:debuggable=\"true\" en <application>", location: "AndroidManifest.xml" });
    }
    if (a.allowBackup !== false) {
      r.finding({
        id: "android.allow_backup",
        severity: "low",
        title: "Respaldo de datos permitido (allowBackup)",
        evidence: a.allowBackup === true ? "android:allowBackup=\"true\"" : "allowBackup no declarado (por defecto true)",
        location: "AndroidManifest.xml",
      });
    }
    const target = m.targetSdk ?? m.minSdk ?? 1;
    if (a.usesCleartextTraffic === true) {
      r.finding({ id: "android.cleartext_traffic", severity: "medium", title: "Tráfico HTTP sin cifrar permitido", evidence: "android:usesCleartextTraffic=\"true\"", location: "AndroidManifest.xml" });
    } else if (a.usesCleartextTraffic === undefined && nsc === null && target < 28) {
      r.finding({ id: "android.cleartext_traffic", severity: "low", title: "Tráfico HTTP sin cifrar permitido por defecto (targetSdk < 28)", evidence: `targetSdk ${target}, sin usesCleartextTraffic ni network security config`, location: "AndroidManifest.xml" });
    }
    if (nsc !== null) {
      if (nsc.baseCleartextPermitted === true || nsc.cleartextDomains.length > 0) {
        r.finding({
          id: "android.nsc_cleartext",
          severity: nsc.baseCleartextPermitted === true ? "medium" : "low",
          title: "La network security config permite HTTP sin cifrar",
          evidence: nsc.baseCleartextPermitted === true ? "base-config cleartextTrafficPermitted=true" : `dominios: ${nsc.cleartextDomains.slice(0, 10).map((d) => clean(d, 100)).join(", ")}`,
          location: "res/xml (network-security-config)",
        });
      }
      if (nsc.trustsUserCerts) {
        r.finding({ id: "android.nsc_user_certs", severity: "medium", title: "Confía en certificados instalados por el usuario (facilita interceptar TLS)", evidence: "<certificates src=\"user\"/> fuera de debug-overrides", location: "res/xml (network-security-config)" });
      }
    }
    const dangerous = m.permissions.filter((p) => p.cls === "dangerous");
    const special = m.permissions.filter((p) => p.cls === "special");
    if (dangerous.length > 0 || special.length > 0) {
      r.finding({
        id: "android.dangerous_permissions",
        severity: "info",
        title: `${dangerous.length} permisos peligrosos y ${special.length} especiales`,
        evidence: [...dangerous, ...special].map((p) => clean(p.name.replace(/^android\.permission\./, ""), 80)).join(", "),
        location: "AndroidManifest.xml",
      });
    }
    let n = 0;
    const extra: string[] = [];
    for (const c of m.components) {
      if (!c.exported || c.launcher || c.permission !== undefined || c.enabled === false) continue;
      if (c.kind === "provider" && c.readPermission !== undefined && c.writePermission !== undefined) continue;
      if (n++ < LIMITS.mobile.maxExportedFindings) {
        r.finding({
          id: `android.exported_${c.kind.replace("-", "_")}`,
          severity: c.kind === "provider" ? "high" : c.exportedExplicit ? "medium" : "low",
          title: `${c.kind} exportado sin permiso`,
          evidence: `${clean(c.name, 200)}${c.exportedExplicit ? " (exported=true)" : " (exportado implícito por intent-filter)"}`,
          location: "AndroidManifest.xml",
        });
      } else extra.push(c.name);
    }
    if (extra.length > 0) {
      r.finding({ id: "android.exported_more", severity: "low", title: `${extra.length} componentes exportados más sin permiso (agrupados)`, evidence: extra.slice(0, 20).map((x) => clean(x, 120)).join(", ") });
    }
    if (m.deepLinks.length > 0) {
      const unverified = m.deepLinks.filter((d) => /^https?:/.test(d.url) && !d.autoVerify).length;
      r.finding({
        id: "android.deep_links",
        severity: "info",
        title: `${m.deepLinks.length} deep links${unverified > 0 ? ` (${unverified} http(s) sin autoVerify)` : ""}`,
        evidence: m.deepLinks.slice(0, 10).map((d) => clean(d.url, 160)).join(" · "),
        location: "AndroidManifest.xml",
      });
    }
    if (m.targetSdk !== undefined && m.targetSdk < 30) {
      r.finding({ id: "android.target_sdk_old", severity: "low", title: `targetSdk ${m.targetSdk} antiguo (comportamientos de seguridad heredados)`, evidence: `targetSdkVersion=${m.targetSdk}`, location: "AndroidManifest.xml" });
    }
  }

  // El mismo certificado suele venir en v1, v2 y v3: un hallazgo por certificado, con sus esquemas.
  const bySha = new Map<string, CertInfo & { scheme?: string }>();
  for (const c of certs) {
    const prev = bySha.get(c.sha256);
    bySha.set(c.sha256, prev === undefined ? { ...c } : { ...prev, scheme: `${prev.scheme ?? "v1"}+${c.scheme ?? "v1"}` });
  }
  for (const c of bySha.values()) {
    if (isDebugCert(c)) {
      r.finding({ id: "android.debug_certificate", severity: "high", title: "Firmado con el certificado de depuración de Android", evidence: clean(c.subject, 200), location: `firma ${c.scheme ?? "v1"}` });
    }
    if (/md5|sha1/i.test(c.signatureAlgorithm)) {
      r.finding({ id: "android.weak_cert_algorithm", severity: "low", title: "Certificado de firma con algoritmo débil", evidence: `${c.signatureAlgorithm} · ${clean(c.subject, 120)}`, location: `firma ${c.scheme ?? "v1"}` });
    }
  }
  if (format !== "aab") {
    if (!block.present && v1Count > 0) {
      const minSdk = m?.minSdk ?? 1;
      r.finding({
        id: "android.v1_only_signature",
        severity: minSdk < 24 ? "medium" : "low",
        title: "Solo firma v1 (JAR), sin APK Signing Block v2/v3",
        evidence: `minSdk ${minSdk}; la firma v1 no protege el zip completo (ej. Janus, CVE-2017-13156)`,
      });
    }
    if (!block.present && v1Count === 0) r.finding({ id: "android.unsigned", severity: "medium", title: "No se encontró firma (ni v1 ni signing block)", evidence: "sin META-INF/*.RSA|DSA|EC ni APK Sig Block 42" });
  }
}
