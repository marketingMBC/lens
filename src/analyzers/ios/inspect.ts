/**
 * `lens_ios_inspect`: describe un .ipa (zip con `Payload/*.app`) o una carpeta `.app` del lab
 * SIN ejecutarla: Info.plist (XML o binario), bundle id, versiones, iOS mínimo, URL schemes,
 * LSApplicationQueriesSchemes, App Transport Security, permisos de privacidad (con su texto como
 * dato no confiable), frameworks embebidos → SDKs, entitlements (firma del ejecutable y
 * embedded.mobileprovision), cifrado FairPlay, framework (Flutter, React Native, Unity…),
 * endpoints y claves (redactadas).
 *
 * Si el ejecutable está cifrado (LC_ENCRYPTION_INFO cryptid=1) se informa y NO se intenta
 * descifrar: es una línea roja legal (SPEC §5).
 */
import { createHash } from "node:crypto";
import { z } from "zod";

import { labRelative, labRoot, readLabFile, resolveInLab } from "../../core/jail.js";
import { defineTool } from "../../core/tool.js";
import { clean, untrusted } from "../../core/untrusted.js";
import { asciiRuns, dirSource, EndpointCollector, type PackageSource, SecretCollector, subSource, tryRead, zipSource } from "../android/common.js";
import type { CertInfo } from "../android/der.js";
import { LIMITS } from "../../core/limits.js";
import { IOS_CLASS_MARKERS, matchIosFramework } from "../android/sdks.js";
import { looksLikeMacho, type MachoInfo, parseMacho } from "./macho.js";
import { arr, bool, dict, isDict, parsePlist, type PlistDict, type PlistValue, str, toJsonSafe } from "./plist.js";
import { parseProvision, type ProvisionInfo } from "./provision.js";

interface Bundle {
  src: PackageSource;
  /** Prefijo del bundle dentro del archivo/carpeta (para mostrar). */
  prefix: string;
  layout: "ios" | "macos";
  info: string;
  exeDir: string;
  frameworksDir: string;
  resourcesDir: string;
  provision: string;
  extraBundles: number;
}

function findBundle(src: PackageSource): Bundle | null {
  const mk = (prefix: string, layout: "ios" | "macos", extra: number): Bundle => {
    const s = subSource(src, prefix);
    return layout === "macos"
      ? { src: s, prefix, layout, info: "Contents/Info.plist", exeDir: "Contents/MacOS/", frameworksDir: "Contents/Frameworks/", resourcesDir: "Contents/Resources/", provision: "Contents/embedded.provisionprofile", extraBundles: extra }
      : { src: s, prefix, layout, info: "Info.plist", exeDir: "", frameworksDir: "Frameworks/", resourcesDir: "", provision: "embedded.mobileprovision", extraBundles: extra };
  };
  const payload = src.files.filter((f) => /^Payload\/[^/]+\.app\/Info\.plist$/.test(f));
  if (payload.length > 0) return mk(payload[0]!.slice(0, -"Info.plist".length), "ios", payload.length - 1);
  if (src.files.includes("Info.plist")) return mk("", "ios", 0);
  const wrapper = src.files.filter((f) => /^Wrapper\/[^/]+\.app\/Info\.plist$/.test(f));
  if (wrapper.length > 0) return mk(wrapper[0]!.slice(0, -"Info.plist".length), "ios", wrapper.length - 1);
  if (src.files.includes("Contents/Info.plist")) return mk("", "macos", 0);
  const nested = src.files.filter((f) => /^[^/]+\.app\/Info\.plist$/.test(f));
  if (nested.length > 0) return mk(nested[0]!.slice(0, -"Info.plist".length), "ios", nested.length - 1);
  const nestedMac = src.files.filter((f) => /^[^/]+\.app\/Contents\/Info\.plist$/.test(f));
  if (nestedMac.length > 0) return mk(nestedMac[0]!.slice(0, -"Contents/Info.plist".length), "macos", nestedMac.length - 1);
  return null;
}

const HBC_MAGIC = Buffer.from([0xc6, 0x1f, 0xbc, 0x03, 0xc1, 0x03, 0x19, 0x1f]);

/** Claves de entitlements que vale la pena destacar. */
const NOTABLE_ENTITLEMENTS = [
  "get-task-allow", "aps-environment", "com.apple.developer.associated-domains", "com.apple.security.application-groups",
  "keychain-access-groups", "com.apple.developer.icloud-container-identifiers", "com.apple.developer.healthkit",
  "com.apple.developer.in-app-payments", "com.apple.developer.applesignin", "com.apple.developer.networking.vpn.api",
  "com.apple.developer.networking.networkextension", "com.apple.developer.nfc.readersession.formats", "com.apple.developer.team-identifier",
  "application-identifier", "com.apple.security.app-sandbox", "com.apple.security.cs.disable-library-validation",
  "com.apple.security.cs.allow-unsigned-executable-memory", "com.apple.security.cs.allow-jit", "com.apple.security.get-task-allow",
];

function certView(c: CertInfo) {
  return { subject: clean(c.subject), issuer: clean(c.issuer), not_before: c.notBefore, not_after: c.notAfter, signature_algorithm: c.signatureAlgorithm, sha256: c.sha256 };
}

function strList(v: PlistValue[], max = 200): string[] {
  return v.filter((x): x is string => typeof x === "string").slice(0, max);
}

export const inspect = defineTool({
  name: "lens_ios_inspect",
  description:
    "Describe un .ipa o una carpeta .app del lab: Info.plist (XML o binario), bundle id, versiones, iOS mínimo, URL schemes, " +
    "LSApplicationQueriesSchemes, App Transport Security y sus excepciones, permisos de privacidad (texto como dato no " +
    "confiable), frameworks embebidos → SDKs, entitlements (firma del ejecutable y embedded.mobileprovision), si el binario " +
    "está cifrado (FairPlay: lo informa y NO intenta descifrar), framework (Flutter, React Native, Unity…), endpoints y " +
    "claves (redactadas). No ejecuta ni instala la app. Costo: medio (lee el plist, el ejecutable principal con tope y " +
    "algunos recursos; topes anti zip-bomb).",
  cost: "medio",
  positional: ["path"],
  input: z.object({ path: z.string().min(1).max(4096) }).strict(),

  async handler(input, ctx) {
    const warnings: string[] = [];
    const staticSdks = new Set<string>();
    let budgetHit = false;
    const warn = (m: string, budget?: boolean) => {
      if (budget === true) budgetHit = true;
      if (warnings.length < 100) warnings.push(clean(m, 300));
    };

    // ---- Abrir: archivo (.ipa/zip) o carpeta (.app) ---------------------------------------
    let src: PackageSource;
    let r: ReturnType<typeof ctx.result>;
    let kind: string;
    const abs = await resolveInLab(input.path);
    const rel = labRelative(await labRoot(), abs);
    let file: Awaited<ReturnType<typeof readLabFile>> | null = null;
    let openError: unknown = null;
    try {
      file = await readLabFile(input.path);
    } catch (err) {
      // Carpeta (.app) → se recorre con walkLab; cualquier otro error se relanza más abajo.
      openError = err;
    }
    if (file !== null) {
      const sha256 = createHash("sha256").update(file.data).digest("hex");
      kind = /\.ipa$/i.test(file.rel) ? "ipa" : "zip";
      r = ctx.result({ kind, ref: file.rel, sha256, bytes: file.bytes });
      try {
        src = zipSource(file.data);
      } catch (err) {
        r.finding({ id: "ios.not_a_package", severity: "info", title: "No es un IPA/zip legible", evidence: clean(err instanceof Error ? err.message : "zip ilegible", 300) });
        return r.done("El archivo no se pudo leer como IPA (zip); no se analizó nada más.", { warnings });
      }
    } else {
      src = await dirSource(input.path, abs).catch(() => {
        throw openError;
      });
      if (src.files.length === 0) throw openError;
      kind = "app-folder";
      r = ctx.result({ kind, ref: rel });
    }
    for (const l of src.limitsHit) r.limitHit(l);
    const unsafe = src.rejected.filter((x) => !x.reason.startsWith("symlink"));
    const links = src.rejected.filter((x) => x.reason.startsWith("symlink"));
    if (unsafe.length > 0) {
      r.finding({
        id: "ios.archive_rejected_entries",
        severity: "medium",
        title: "El paquete trae entradas con nombres peligrosos (no se leyeron)",
        evidence: unsafe.slice(0, 10).map((x) => `${clean(x.rawName, 120)} (${x.reason})`).join("; "),
      });
    }
    if (links.length > 0) {
      // En carpetas .app los symlinks son normales (WrappedBundle, Versions/Current); en un IPA no.
      r.finding({
        id: "ios.symlinks_not_followed",
        severity: kind === "app-folder" ? "info" : "low",
        title: `${links.length} symlink(s) que no se siguieron`,
        evidence: links.slice(0, 10).map((x) => clean(x.rawName, 120)).join("; "),
      });
    }

    const bundle = findBundle(src);
    if (bundle === null) {
      r.finding({ id: "ios.no_bundle", severity: "info", title: "No se encontró un bundle .app con Info.plist", evidence: "se buscó Payload/*.app/Info.plist, Info.plist, Wrapper/*.app/Info.plist y Contents/Info.plist" });
      return r.done("No se encontró un bundle de app (Info.plist) en la entrada; no se analizó nada más.", { warnings });
    }
    if (bundle.extraBundles > 0) warn(`hay ${bundle.extraBundles} bundle(s) .app adicionales; se analizó el primero`);
    const b = bundle.src;

    // ---- Info.plist ----------------------------------------------------------------------
    let info: PlistDict | undefined;
    const infoData = await tryRead(b, bundle.info, LIMITS.mobile.maxXmlBytes, warn);
    if (infoData !== null) {
      try {
        const v = parsePlist(infoData);
        if (isDict(v)) info = v;
        else warn("Info.plist no es un diccionario");
      } catch (err) {
        warn(`Info.plist: ${err instanceof Error ? err.message : "ilegible"}`);
      }
    }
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
    if (info !== undefined) scan(JSON.stringify(toJsonSafe(info, (s) => s)), bundle.info);

    const bundleId = str(info, "CFBundleIdentifier");
    const exeName = str(info, "CFBundleExecutable");
    const privacy: Array<{ key: string; text: string }> = [];
    for (const k of Object.keys(info ?? {})) {
      if (/^NS[A-Za-z]+UsageDescription$/.test(k) || k === "NSUserTrackingUsageDescription") {
        const t = str(info, k) ?? "";
        privacy.push({ key: k, text: t });
        r.addUntrusted(untrusted(`Info.plist ${clean(k, 80)}`, t, 1_000));
      }
    }
    const urlSchemes = arr(info, "CFBundleURLTypes").flatMap((t) => (isDict(t) ? strList(arr(t, "CFBundleURLSchemes"), 20) : []));
    const querySchemes = strList(arr(info, "LSApplicationQueriesSchemes"), 500);
    const ats = dict(info, "NSAppTransportSecurity");
    const atsExceptions: Array<{ domain: string; insecure_http: boolean; subdomains: boolean; min_tls?: string }> = [];
    const exDomains = dict(ats, "NSExceptionDomains");
    for (const d of Object.keys(exDomains ?? {}).slice(0, 200)) {
      const e = dict(exDomains, d);
      const ex: { domain: string; insecure_http: boolean; subdomains: boolean; min_tls?: string } = {
        domain: d,
        insecure_http: bool(e, "NSExceptionAllowsInsecureHTTPLoads") === true || bool(e, "NSThirdPartyExceptionAllowsInsecureHTTPLoads") === true || bool(e, "NSTemporaryExceptionAllowsInsecureHTTPLoads") === true,
        subdomains: bool(e, "NSIncludesSubdomains") === true,
      };
      const tls = str(e, "NSExceptionMinimumTLSVersion") ?? str(e, "NSTemporaryExceptionMinimumTLSVersion");
      if (tls !== undefined) ex.min_tls = tls;
      atsExceptions.push(ex);
    }

    // ---- Ejecutable principal -------------------------------------------------------------
    let macho: MachoInfo | null = null;
    let exePath: string | null = null;
    let encrypted = false;
    if (exeName !== undefined) {
      if (/[/\\]|^\.\.?$/.test(exeName) || exeName.length > 255) warn("CFBundleExecutable con un nombre inválido: no se lee");
      else {
        exePath = `${bundle.exeDir}${exeName}`;
        const size = b.size(exePath);
        if (size === undefined) warn("el ejecutable declarado en Info.plist no está en el bundle");
        else if (size > LIMITS.mobile.maxBinaryBytes) {
          r.limitHit(`mobile.maxBinaryBytes=${LIMITS.mobile.maxBinaryBytes}`);
          warn(`ejecutable de ${size} bytes supera el tope: no se analizó`);
        } else {
          const d = await tryRead(b, exePath, LIMITS.mobile.maxBinaryBytes, warn);
          if (d !== null && looksLikeMacho(d)) {
            macho = parseMacho(d);
            for (const w of macho.warnings) warn(`Mach-O: ${w}`);
            encrypted = macho.slices.some((s) => (s.encryption?.cryptid ?? 0) !== 0);
            scan(asciiRuns(d, 8, 12 * 1024 * 1024), exePath);
            const sdkText = asciiRuns(d, 5, 12 * 1024 * 1024);
            for (const [re, name] of IOS_CLASS_MARKERS) if (re.test(sdkText)) staticSdks.add(name);
          } else if (d !== null) warn("el ejecutable no es Mach-O");
        }
      }
    }

    // ---- Frameworks, plugins y framework de la app ----------------------------------------
    const fwNames = [...new Set(b.files.flatMap((f) => (f.startsWith(bundle.frameworksDir) ? (/^([^/]+)\.framework\//.exec(f.slice(bundle.frameworksDir.length))?.[1] ?? []) : [])))];
    const dylibs = [...new Set(b.files.flatMap((f) => (f.startsWith(bundle.frameworksDir) && /^[^/]+\.dylib$/.test(f.slice(bundle.frameworksDir.length)) ? [f.slice(bundle.frameworksDir.length)] : [])))];
    const plugins = [...new Set(b.files.flatMap((f) => /^(?:Contents\/)?PlugIns\/([^/]+\.appex)\//.exec(f)?.[1] ?? []))];
    const sdkSet = new Map<string, string>();
    for (const fw of fwNames) {
      const sdk = matchIosFramework(fw);
      if (sdk !== undefined && !sdkSet.has(sdk)) sdkSet.set(sdk, `${fw}.framework`);
    }
    for (const s of staticSdks) if (!sdkSet.has(s)) sdkSet.set(s, "strings del ejecutable (enlazado estático)");
    const linked = macho?.slices[0]?.dylibs ?? [];
    for (const l of linked) {
      const fw = /\/([^/]+)\.framework\//.exec(l)?.[1];
      const sdk = fw !== undefined ? matchIosFramework(fw) : undefined;
      if (sdk !== undefined && !sdkSet.has(sdk)) sdkSet.set(sdk, `LC_LOAD_DYLIB ${fw}`);
    }

    const has = (n: string) => b.size(n) !== undefined;
    const frameworks: Array<{ name: string; evidence: string; detail?: string }> = [];
    if (fwNames.includes("Flutter")) frameworks.push({ name: "Flutter", evidence: ["Flutter.framework", fwNames.includes("App") ? "App.framework" : ""].filter(Boolean).join(", ") });
    const jsBundle = [`${bundle.resourcesDir}main.jsbundle`].find(has);
    if (jsBundle !== undefined || fwNames.some((f) => /^React|^hermes/.test(f))) {
      const fw: { name: string; evidence: string; detail?: string } = { name: "React Native", evidence: [jsBundle ?? "", ...fwNames.filter((f) => /^React|^hermes/.test(f)).map((f) => `${f}.framework`)].filter(Boolean).join(", ") };
      if (jsBundle !== undefined) {
        if ((b.size(jsBundle) ?? 0) > 64 * 1024 * 1024) r.limitHit("ios.jsBundleBytes=67108864");
        const d = await tryRead(b, jsBundle, 64 * 1024 * 1024, warn);
        if (d !== null) {
          const hermes = d.length >= 8 && Buffer.from(d.subarray(0, 8)).equals(HBC_MAGIC);
          fw.detail = hermes ? "bundle Hermes bytecode" : "bundle JavaScript plano";
          scan(hermes ? asciiRuns(d, 8, 8 * 1024 * 1024) : Buffer.from(d.subarray(0, 16 * 1024 * 1024)).toString("utf8"), jsBundle);
        }
      }
      frameworks.push(fw);
    }
    const unityMeta = b.files.find((f) => /(^|\/)Data\/Managed\/Metadata\/global-metadata\.dat$/.test(f));
    if (fwNames.includes("UnityFramework") || unityMeta !== undefined) {
      let detail = "backend IL2CPP";
      if (unityMeta !== undefined) {
        const d = await tryRead(b, unityMeta, 128 * 1024 * 1024, warn);
        if (d !== null && d.length >= 8) {
          const dv = new DataView(d.buffer, d.byteOffset, d.byteLength);
          detail += dv.getUint32(0, true) === 0xfab11baf ? `, global-metadata v${dv.getUint32(4, true)}` : ", global-metadata con magic no estándar";
          scan(asciiRuns(d, 8, 8 * 1024 * 1024), unityMeta);
        }
      }
      frameworks.push({ name: "Unity", evidence: fwNames.includes("UnityFramework") ? "UnityFramework.framework" : "Data/Managed/Metadata/global-metadata.dat", detail });
    }
    if (has(`${bundle.resourcesDir}www/cordova.js`)) frameworks.push({ name: "Cordova", evidence: "www/cordova.js" });
    if (has(`${bundle.resourcesDir}capacitor.config.json`) || fwNames.some((f) => f.startsWith("Capacitor"))) frameworks.push({ name: "Capacitor", evidence: "capacitor.config.json / Capacitor.framework" });
    if (b.files.some((f) => /\.(dll|exe)$/i.test(f) && !f.includes("/")) || fwNames.some((f) => /^Xamarin|^Mono/.test(f))) frameworks.push({ name: "Xamarin / .NET MAUI", evidence: "ensamblados .NET en el bundle" });
    if (fwNames.includes("Electron Framework")) frameworks.push({ name: "Electron", evidence: "Electron Framework.framework (usar lens_electron_*)" });

    // Plists y JSON de configuración en la raíz del bundle (GoogleService-Info.plist, etc.).
    const configFiles = b.files.filter((f) => f.startsWith(bundle.resourcesDir) && /^[^/]+\.(plist|json|xcconfig|strings)$/i.test(f.slice(bundle.resourcesDir.length)) && f !== bundle.info).slice(0, LIMITS.mobile.maxTextFiles);
    for (const f of configFiles) {
      const d = await tryRead(b, f, LIMITS.mobile.maxTextFileBytes, warn);
      if (d === null) continue;
      let text: string;
      if (f.endsWith(".plist")) {
        try {
          text = JSON.stringify(toJsonSafe(parsePlist(d), (s) => s));
        } catch {
          text = Buffer.from(d).toString("utf8");
        }
      } else text = Buffer.from(d).toString("utf8");
      scan(text, f);
    }

    // ---- Firma y perfil -------------------------------------------------------------------
    const sig = macho?.slices.find((s) => s.codeSignature !== undefined)?.codeSignature;
    for (const w of sig?.warnings ?? []) warn(`firma: ${w}`);
    let prov: ProvisionInfo | null = null;
    const provData = await tryRead(b, bundle.provision, 4 * 1024 * 1024, warn);
    if (provData !== null) {
      try {
        prov = parseProvision(provData);
        for (const w of prov.warnings) warn(`perfil: ${w}`);
      } catch (err) {
        warn(`perfil: ${err instanceof Error ? err.message : "ilegible"}`);
      }
    }
    const ents: PlistDict | undefined = sig?.entitlements ?? prov?.entitlements;

    // ---- Hallazgos ----------------------------------------------------------------------
    if (encrypted) {
      r.finding({
        id: "ios.binary_encrypted",
        severity: "info",
        title: "Ejecutable cifrado con FairPlay (cryptid=1): no se intenta descifrar",
        evidence: "LC_ENCRYPTION_INFO cryptid=1. Descifrar es una línea roja legal; los strings, endpoints y SDKs enlazados estáticamente del ejecutable quedan incompletos.",
        location: clean(exePath ?? "", 200),
      });
    }
    if (bool(ats, "NSAllowsArbitraryLoads") === true) {
      r.finding({ id: "ios.ats_arbitrary_loads", severity: "medium", title: "App Transport Security desactivado (NSAllowsArbitraryLoads)", evidence: "NSAppTransportSecurity.NSAllowsArbitraryLoads = true", location: "Info.plist" });
    }
    if (bool(ats, "NSAllowsArbitraryLoadsInWebContent") === true) {
      r.finding({ id: "ios.ats_web_content", severity: "low", title: "ATS desactivado para contenido web (NSAllowsArbitraryLoadsInWebContent)", evidence: "NSAllowsArbitraryLoadsInWebContent = true", location: "Info.plist" });
    }
    const insecure = atsExceptions.filter((e) => e.insecure_http);
    if (insecure.length > 0) {
      r.finding({ id: "ios.ats_insecure_exceptions", severity: "low", title: `${insecure.length} dominio(s) con HTTP sin cifrar permitido por ATS`, evidence: insecure.slice(0, 15).map((e) => clean(e.domain, 120)).join(", "), location: "Info.plist" });
    }
    if (bool(ents, "get-task-allow") === true) {
      r.finding({ id: "ios.get_task_allow", severity: "high", title: "Build de desarrollo: get-task-allow=true (permite adjuntar un depurador)", evidence: `get-task-allow = true (${sig?.entitlements ? "firma del ejecutable" : "embedded.mobileprovision"})`, location: clean(exePath ?? bundle.provision, 200) });
    }
    if (str(ents, "aps-environment") === "development") {
      r.finding({ id: "ios.aps_development", severity: "low", title: "Push en entorno de desarrollo (aps-environment=development)", evidence: "aps-environment = development" });
    }
    if (prov !== null) {
      const expired = prov.expirationDate !== undefined && Date.parse(prov.expirationDate) < Date.now();
      r.finding({
        id: "ios.provisioning_profile",
        severity: expired ? "low" : "info",
        title: `Perfil de aprovisionamiento ${prov.type}${expired ? " (vencido)" : ""}`,
        evidence: `equipo ${prov.teamIds.map((t) => clean(t, 20)).join(",") || "?"}, vence ${prov.expirationDate ?? "?"}, ${prov.provisionedDevices} dispositivos${prov.provisionsAllDevices ? ", todos los dispositivos (enterprise)" : ""}`,
        location: bundle.provision,
      });
    }
    if (privacy.length > 0) {
      r.finding({ id: "ios.privacy_permissions", severity: "info", title: `${privacy.length} permisos de privacidad declarados`, evidence: privacy.map((p) => clean(p.key.replace(/UsageDescription$/, ""), 60)).join(", "), location: "Info.plist" });
    }
    if (urlSchemes.length > 0) {
      r.finding({ id: "ios.url_schemes", severity: "info", title: `${urlSchemes.length} URL scheme(s) propios (deep links)`, evidence: urlSchemes.slice(0, 20).map((s) => clean(s, 80)).join(", "), location: "Info.plist" });
    }
    if (querySchemes.length > 0) {
      r.finding({ id: "ios.queries_schemes", severity: "info", title: `Consulta ${querySchemes.length} esquemas de otras apps (LSApplicationQueriesSchemes)`, evidence: querySchemes.slice(0, 20).map((s) => clean(s, 60)).join(", "), location: "Info.plist" });
    }
    const minOs = str(info, "MinimumOSVersion") ?? str(info, "LSMinimumSystemVersion") ?? macho?.slices[0]?.minOs;
    const minMajor = minOs !== undefined ? Number(minOs.split(".")[0]) : Number.NaN;
    if (bundle.layout === "ios" && minOs !== undefined && Number.isFinite(minMajor) && minMajor < 13) {
      r.finding({ id: "ios.min_os_old", severity: "low", title: `iOS mínimo ${clean(minOs, 20)} (versiones sin parches de seguridad)`, evidence: `MinimumOSVersion = ${clean(minOs, 20)}`, location: "Info.plist" });
    }
    if (sig === undefined && macho !== null) r.finding({ id: "ios.unsigned", severity: "low", title: "El ejecutable no trae firma de código", evidence: "sin LC_CODE_SIGNATURE" });
    for (const s of secrets.found) {
      r.finding({ id: `ios.secret.${s.type}`, severity: s.severity, title: `Posible secreto embebido (${s.type})`, evidence: `${s.preview} (largo ${s.length})${s.note !== undefined ? ` · ${clean(s.note, 80)}` : ""}`, location: clean(s.location ?? "", 200) });
    }
    if (secrets.capped) r.limitHit(`mobile.maxSecretFindings=${LIMITS.mobile.maxSecretFindings}`);
    const ep = endpoints.report();
    if (ep.cleartextUrls.length > 0) {
      r.finding({ id: "ios.cleartext_urls", severity: "low", title: `${ep.cleartextUrls.length} URL(s) http:// sin TLS`, evidence: ep.cleartextUrls.slice(0, 5).map((u) => clean(u, 200)).join(" · ") });
    }
    if (sdkSet.size > 0) {
      r.finding({ id: "ios.third_party_sdks", severity: "info", title: `${sdkSet.size} SDK(s) de terceros detectados`, evidence: [...sdkSet.entries()].slice(0, 15).map(([s, e]) => `${s} (${clean(e, 80)})`).join(", ") });
    }
    if (frameworks.length > 0) {
      r.finding({ id: "ios.framework", severity: "info", title: `Framework: ${frameworks.map((f) => f.name).join(", ")}`, evidence: frameworks.map((f) => `${f.name}: ${clean(f.evidence, 160)}${f.detail ? ` (${f.detail})` : ""}`).join(" · ") });
    }

    // ---- Respuesta ---------------------------------------------------------------------
    const entKeys = Object.keys(ents ?? {});
    const notable = Object.create(null) as Record<string, unknown>;
    for (const k of NOTABLE_ENTITLEMENTS) {
      if (ents !== undefined && k in ents) notable[k] = toJsonSafe(ents[k]!, (s) => clean(s, 200));
    }
    const certs: CertInfo[] = [...(sig?.certificates ?? [])];
    const data: Record<string, unknown> = {
      format: kind,
      bundle_path: clean(bundle.prefix || ".", 300),
      layout: bundle.layout,
      bundle_id: bundleId !== undefined ? clean(bundleId, 200) : null,
      name: clean(str(info, "CFBundleDisplayName") ?? str(info, "CFBundleName") ?? "", 120) || null,
      version: clean(str(info, "CFBundleShortVersionString") ?? "", 60) || null,
      build: clean(str(info, "CFBundleVersion") ?? "", 60) || null,
      min_os: minOs !== undefined ? clean(minOs, 20) : null,
      platforms: strList(arr(info, "CFBundleSupportedPlatforms"), 10).map((p) => clean(p, 40)),
      device_family: arr(info, "UIDeviceFamily").filter((x): x is number => typeof x === "number").map((n) => ({ 1: "iPhone", 2: "iPad", 3: "TV", 4: "Watch", 6: "Mac Catalyst", 7: "Vision" })[n] ?? n),
      executable: exeName !== undefined ? clean(exeName, 120) : null,
      url_schemes: urlSchemes.map((s) => clean(s, 120)),
      queries_schemes: querySchemes.map((s) => clean(s, 120)),
      background_modes: strList(arr(info, "UIBackgroundModes"), 30).map((s) => clean(s, 60)),
      ats: ats
        ? {
            allows_arbitrary_loads: bool(ats, "NSAllowsArbitraryLoads") ?? false,
            allows_arbitrary_loads_in_web_content: bool(ats, "NSAllowsArbitraryLoadsInWebContent") ?? false,
            allows_local_networking: bool(ats, "NSAllowsLocalNetworking") ?? false,
            exception_domains: atsExceptions.map((e) => ({ ...e, domain: clean(e.domain, 200), ...(e.min_tls !== undefined ? { min_tls: clean(e.min_tls, 20) } : {}) })),
          }
        : null,
      privacy_permissions: privacy.map((p) => clean(p.key, 80)),
      binary: macho
        ? {
            fat: macho.fat,
            slices: macho.slices.map((s) => ({
              arch: s.arch,
              platform: s.platform ?? null,
              min_os: s.minOs ?? null,
              sdk: s.sdk ?? null,
              encrypted: (s.encryption?.cryptid ?? 0) !== 0,
              ...(s.encryption ? { encryption: { cryptid: s.encryption.cryptid, cryptoff: s.encryption.cryptoff, cryptsize: s.encryption.cryptsize } } : {}),
              linked_libraries: s.dylibs.slice(0, 300).map((d) => clean(d, 300)),
            })),
          }
        : null,
      encrypted,
      code_signature: sig
        ? {
            identifier: sig.identifier !== undefined ? clean(sig.identifier, 200) : null,
            team_id: sig.teamId !== undefined ? clean(sig.teamId, 40) : null,
            adhoc: sig.adhoc,
            der_entitlements: sig.hasDerEntitlements,
            certificates: certs.map(certView),
          }
        : null,
      entitlements: { source: sig?.entitlements ? "code_signature" : prov?.entitlements ? "mobileprovision" : null, keys: entKeys.slice(0, 200).map((k) => clean(k, 200)), notable },
      provisioning_profile: prov
        ? {
            name: prov.name !== undefined ? clean(prov.name, 200) : null,
            app_id_name: prov.appIdName !== undefined ? clean(prov.appIdName, 200) : null,
            team_ids: prov.teamIds.map((t) => clean(t, 40)),
            team_name: prov.teamName !== undefined ? clean(prov.teamName, 200) : null,
            type: prov.type,
            created: prov.creationDate ?? null,
            expires: prov.expirationDate ?? null,
            provisioned_devices: prov.provisionedDevices,
            platforms: prov.platforms.map((p) => clean(p, 40)),
            developer_certificates: prov.developerCertificates.map(certView),
          }
        : null,
      embedded_frameworks: fwNames.slice(0, 300).map((f) => clean(f, 200)),
      embedded_dylibs: dylibs.slice(0, 200).map((f) => clean(f, 200)),
      plugins: plugins.slice(0, 100).map((p) => clean(p, 200)),
      sdks: [...sdkSet.entries()].map(([sdk, evidence]) => ({ sdk, evidence: clean(evidence, 200) })),
      frameworks: frameworks.map((f) => ({ name: f.name, evidence: clean(f.evidence, 300), ...(f.detail ? { detail: f.detail } : {}) })),
      endpoints: { urls: ep.urls.map((u) => clean(u, 300)), domains: ep.domains.map((d) => ({ domain: clean(d.domain, 253), count: d.count })), total_urls: ep.totalUrls },
      secrets: secrets.found.map((s) => ({ type: s.type, severity: s.severity, preview: s.preview, length: s.length, location: clean(s.location ?? "", 200) })),
      warnings,
    };

    const summary =
      `${bundle.layout === "macos" ? "Bundle macOS" : "App iOS"} ${bundleId !== undefined ? clean(bundleId, 120) : "(sin bundle id)"} ${data.version ? `v${String(data.version)}` : ""} (mínimo ${minOs !== undefined ? clean(minOs, 20) : "?"}).\n` +
      `${privacy.length} permisos de privacidad, ${urlSchemes.length} URL schemes, ATS ${bool(ats, "NSAllowsArbitraryLoads") === true ? "DESACTIVADO" : `con ${atsExceptions.length} excepciones`}; ${fwNames.length} frameworks embebidos, ${sdkSet.size} SDKs, framework: ${frameworks.map((f) => f.name).join(", ") || "nativo/no detectado"}.\n` +
      `Ejecutable: ${macho ? macho.slices.map((s) => s.arch).join("+") : "no analizado"}${encrypted ? " CIFRADO (FairPlay, no se descifra)" : ""}; ${entKeys.length} entitlements; perfil: ${prov?.type ?? "no hay"}.\n` +
      `${ep.totalUrls} URLs, ${secrets.found.length} posibles secretos (redactados).`;
    if (budgetHit) r.limitHit(`archive.maxTotalBytes=${LIMITS.archive.maxTotalBytes} o archive.maxRatio(agregada)=${LIMITS.archive.maxRatio}`);
    return r.done(summary, data);
  },
});
