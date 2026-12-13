/**
 * Modelo del AndroidManifest a partir del árbol decodificado (AXML o protobuf). Función PURA.
 *
 * Los strings que devuelve vienen del objetivo: el handler los pasa por `clean()` antes de
 * ponerlos en la respuesta.
 */
import { attr, attrBool, attrInt, attrStr, type XmlElement } from "./axml.js";
import { LIMITS } from "../../core/limits.js";

/** Permisos «dangerous» (runtime) de la plataforma, según developer.android.com. */
const DANGEROUS = new Set([
  "READ_CALENDAR", "WRITE_CALENDAR", "CAMERA", "READ_CONTACTS", "WRITE_CONTACTS", "GET_ACCOUNTS",
  "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "ACCESS_BACKGROUND_LOCATION", "ACCESS_MEDIA_LOCATION",
  "RECORD_AUDIO", "READ_PHONE_STATE", "READ_PHONE_NUMBERS", "CALL_PHONE", "ANSWER_PHONE_CALLS",
  "READ_CALL_LOG", "WRITE_CALL_LOG", "ADD_VOICEMAIL", "USE_SIP", "PROCESS_OUTGOING_CALLS", "ACCEPT_HANDOVER",
  "BODY_SENSORS", "BODY_SENSORS_BACKGROUND", "ACTIVITY_RECOGNITION",
  "SEND_SMS", "RECEIVE_SMS", "READ_SMS", "RECEIVE_WAP_PUSH", "RECEIVE_MMS",
  "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO", "READ_MEDIA_AUDIO",
  "READ_MEDIA_VISUAL_USER_SELECTED", "BLUETOOTH_SCAN", "BLUETOOTH_CONNECT", "BLUETOOTH_ADVERTISE",
  "NEARBY_WIFI_DEVICES", "UWB_RANGING", "POST_NOTIFICATIONS",
]);

/** Permisos especiales (appop / ajustes del sistema): no son runtime pero son sensibles. */
const SPECIAL = new Set([
  "SYSTEM_ALERT_WINDOW", "WRITE_SETTINGS", "REQUEST_INSTALL_PACKAGES", "MANAGE_EXTERNAL_STORAGE",
  "QUERY_ALL_PACKAGES", "PACKAGE_USAGE_STATS", "SCHEDULE_EXACT_ALARM", "USE_FULL_SCREEN_INTENT",
  "BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN", "BIND_NOTIFICATION_LISTENER_SERVICE", "READ_PRIVILEGED_PHONE_STATE",
]);

export type PermissionClass = "dangerous" | "special" | "normal" | "custom";

export interface Permission {
  name: string;
  cls: PermissionClass;
  maxSdk?: number;
}

export interface IntentFilter {
  actions: string[];
  categories: string[];
  data: Array<{ scheme?: string; host?: string; port?: string; path?: string; pathPrefix?: string; pathPattern?: string; mimeType?: string }>;
  autoVerify?: boolean;
}

export type ComponentKind = "activity" | "activity-alias" | "service" | "receiver" | "provider";

export interface Component {
  kind: ComponentKind;
  name: string;
  /** Valor efectivo (explícito o regla por defecto de la plataforma). */
  exported: boolean;
  exportedExplicit: boolean;
  permission?: string;
  readPermission?: string;
  writePermission?: string;
  authorities?: string;
  enabled?: boolean;
  intentFilters: IntentFilter[];
  /** Actividad MAIN/LAUNCHER (exportarla es normal). */
  launcher: boolean;
}

export interface DeepLink {
  component: string;
  url: string;
  browsable: boolean;
  autoVerify: boolean;
}

export interface Manifest {
  package: string;
  versionCode?: number;
  versionName?: string;
  minSdk?: number;
  targetSdk?: number;
  compileSdk?: number;
  permissions: Permission[];
  /** Permisos que la app DECLARA (`<permission>`) con su protectionLevel. */
  declaredPermissions: Array<{ name: string; protectionLevel?: string }>;
  application: {
    name?: string;
    label?: string;
    debuggable?: boolean;
    allowBackup?: boolean;
    usesCleartextTraffic?: boolean;
    networkSecurityConfig?: string;
    extractNativeLibs?: boolean;
  };
  components: Component[];
  componentsTotal: number;
  deepLinks: DeepLink[];
  queriesPackages: string[];
  features: string[];
}

const COMPONENT_KINDS = new Set<string>(["activity", "activity-alias", "service", "receiver", "provider"]);

export function classifyPermission(name: string): PermissionClass {
  const m = /^android\.permission\.([A-Z0-9_]+)$/.exec(name);
  if (m === null) return "custom";
  const short = m[1]!;
  if (DANGEROUS.has(short)) return "dangerous";
  if (SPECIAL.has(short)) return "special";
  return "normal";
}

/** Nombre de clase completo: `.Main` → `com.app.Main`. */
function fqcn(pkg: string, name: string | undefined): string {
  if (name === undefined || name === "") return "(sin nombre)";
  if (name.startsWith(".")) return pkg + name;
  if (!name.includes(".") && pkg !== "") return `${pkg}.${name}`;
  return name;
}

function parseFilter(f: XmlElement): IntentFilter {
  const out: IntentFilter = { actions: [], categories: [], data: [] };
  const av = attrBool(f, "autoVerify");
  if (av !== undefined) out.autoVerify = av;
  for (const c of f.children) {
    if (c.name === "action") {
      const n = attrStr(c, "name");
      if (n !== undefined && out.actions.length < 64) out.actions.push(n);
    } else if (c.name === "category") {
      const n = attrStr(c, "name");
      if (n !== undefined && out.categories.length < 64) out.categories.push(n);
    } else if (c.name === "data" && out.data.length < 64) {
      const d: IntentFilter["data"][number] = {};
      for (const k of ["scheme", "host", "port", "path", "pathPrefix", "pathPattern", "mimeType"] as const) {
        const v = attrStr(c, k);
        if (v !== undefined) d[k] = v;
      }
      out.data.push(d);
    }
  }
  return out;
}

/** URLs de deep link de un filtro VIEW (combinación de schemes × hosts × paths, acotada). */
function deepLinksOf(component: string, f: IntentFilter): DeepLink[] {
  if (!f.actions.includes("android.intent.action.VIEW")) return [];
  const schemes = [...new Set(f.data.map((d) => d.scheme).filter((x): x is string => x !== undefined))];
  if (schemes.length === 0) return [];
  const hosts = [...new Set(f.data.map((d) => d.host).filter((x): x is string => x !== undefined))];
  const paths = [...new Set(f.data.flatMap((d) => [d.path, d.pathPrefix ? `${d.pathPrefix}*` : undefined, d.pathPattern]).filter((x): x is string => x !== undefined))];
  const browsable = f.categories.includes("android.intent.category.BROWSABLE");
  const out: DeepLink[] = [];
  for (const s of schemes) {
    for (const h of hosts.length > 0 ? hosts : [""]) {
      for (const p of paths.length > 0 ? paths : [""]) {
        if (out.length >= 32) return out;
        out.push({ component, url: h === "" ? `${s}:` : `${s}://${h}${p}`, browsable, autoVerify: f.autoVerify === true });
      }
    }
  }
  return out;
}

/** Convierte el árbol del manifiesto en el modelo. `root` debe ser `<manifest>`. */
export function readManifest(root: XmlElement): Manifest {
  const pkg = attrStr(root, "package") ?? "";
  const m: Manifest = {
    package: pkg,
    permissions: [],
    declaredPermissions: [],
    application: {},
    components: [],
    componentsTotal: 0,
    deepLinks: [],
    queriesPackages: [],
    features: [],
  };
  const vc = attrInt(root, "versionCode");
  if (vc !== undefined) m.versionCode = vc;
  const vn = attrStr(root, "versionName");
  if (vn !== undefined) m.versionName = vn;
  const cs = attrInt(root, "compileSdkVersion");
  if (cs !== undefined) m.compileSdk = cs;

  const seenPerm = new Set<string>();
  let app: XmlElement | undefined;
  for (const c of root.children) {
    if (c.name === "uses-sdk") {
      const min = attrInt(c, "minSdkVersion");
      const tgt = attrInt(c, "targetSdkVersion");
      if (min !== undefined) m.minSdk = min;
      if (tgt !== undefined) m.targetSdk = tgt;
    } else if (c.name === "uses-permission" || c.name === "uses-permission-sdk-23" || c.name === "uses-permission-sdk-m") {
      const n = attrStr(c, "name");
      if (n !== undefined && !seenPerm.has(n) && m.permissions.length < 1_000) {
        seenPerm.add(n);
        const p: Permission = { name: n, cls: classifyPermission(n) };
        const max = attrInt(c, "maxSdkVersion");
        if (max !== undefined) p.maxSdk = max;
        m.permissions.push(p);
      }
    } else if (c.name === "permission") {
      const n = attrStr(c, "name");
      const lvl = attr(c, "protectionLevel");
      if (n !== undefined && m.declaredPermissions.length < 200) {
        const d: Manifest["declaredPermissions"][number] = { name: n };
        if (lvl !== undefined && lvl !== null) d.protectionLevel = protectionLevelName(lvl);
        m.declaredPermissions.push(d);
      }
    } else if (c.name === "uses-feature") {
      const n = attrStr(c, "name");
      if (n !== undefined && m.features.length < 200) m.features.push(n);
    } else if (c.name === "queries") {
      for (const q of c.children) {
        if (q.name === "package") {
          const n = attrStr(q, "name");
          if (n !== undefined && m.queriesPackages.length < 500) m.queriesPackages.push(n);
        }
      }
    } else if (c.name === "application" && app === undefined) {
      app = c;
    }
  }
  // Sin uses-sdk, la plataforma asume minSdk 1 (y targetSdk = minSdk).
  if (app === undefined) return m;

  const a = m.application;
  const appName = attrStr(app, "name");
  if (appName !== undefined) a.name = fqcn(pkg, appName);
  const label = attrStr(app, "label");
  if (label !== undefined) a.label = label;
  for (const k of ["debuggable", "allowBackup", "usesCleartextTraffic", "extractNativeLibs"] as const) {
    const v = attrBool(app, k);
    if (v !== undefined) a[k] = v;
  }
  const nsc = attrStr(app, "networkSecurityConfig");
  if (nsc !== undefined) a.networkSecurityConfig = nsc;

  const target = m.targetSdk ?? m.minSdk ?? 1;
  for (const c of app.children) {
    if (!COMPONENT_KINDS.has(c.name)) continue;
    m.componentsTotal++;
    const kind = c.name as ComponentKind;
    const name = fqcn(pkg, attrStr(c, "name"));
    const filters = c.children.filter((x) => x.name === "intent-filter").slice(0, 64).map(parseFilter);
    const explicit = attrBool(c, "exported");
    // Reglas por defecto: con intent-filter → exportado; provider exportado por defecto si targetSdk < 17.
    const exported = explicit ?? (kind === "provider" ? target < 17 : filters.length > 0);
    const launcher = filters.some((f) => f.actions.includes("android.intent.action.MAIN") && (f.categories.includes("android.intent.category.LAUNCHER") || f.categories.includes("android.intent.category.LEANBACK_LAUNCHER")));
    const comp: Component = { kind, name, exported, exportedExplicit: explicit !== undefined, intentFilters: filters, launcher };
    for (const k of ["permission", "readPermission", "writePermission", "authorities"] as const) {
      const v = attrStr(c, k);
      if (v !== undefined) comp[k] = v;
    }
    const en = attrBool(c, "enabled");
    if (en !== undefined) comp.enabled = en;
    if (m.components.length < LIMITS.mobile.maxComponents) m.components.push(comp);
    for (const f of filters) {
      for (const dl of deepLinksOf(name, f)) {
        if (m.deepLinks.length < LIMITS.mobile.maxDeepLinks) m.deepLinks.push(dl);
      }
    }
  }
  return m;
}

function protectionLevelName(v: string | number | boolean): string {
  if (typeof v !== "number") return String(v);
  const base = ["normal", "dangerous", "signature", "signatureOrSystem"][v & 0xf] ?? `0x${v.toString(16)}`;
  return (v & ~0xf) !== 0 ? `${base}|0x${(v & ~0xf).toString(16)}` : base;
}

export interface NetworkSecurityConfig {
  baseCleartextPermitted?: boolean;
  /** Dominios con `cleartextTrafficPermitted="true"`. */
  cleartextDomains: string[];
  /** Algún trust-anchors acepta certificados instalados por el usuario. */
  trustsUserCerts: boolean;
  /** Solo en debug-overrides (no aplica a builds release). */
  debugOverridesUserCerts: boolean;
  pinnedDomains: string[];
  domains: string[];
}

/** Lee un `<network-security-config>` ya decodificado. */
export function readNetworkSecurityConfig(root: XmlElement): NetworkSecurityConfig {
  const out: NetworkSecurityConfig = { cleartextDomains: [], trustsUserCerts: false, debugOverridesUserCerts: false, pinnedDomains: [], domains: [] };
  const trustsUser = (el: XmlElement): boolean =>
    el.children.some((t) => t.name === "trust-anchors" && t.children.some((c) => c.name === "certificates" && attrStr(c, "src") === "user"));
  const domainsOf = (el: XmlElement): string[] => el.children.filter((d) => d.name === "domain").map((d) => textOrAttr(d)).filter((x) => x !== "");
  const visit = (el: XmlElement, depth: number) => {
    if (depth > 16) return;
    for (const c of el.children) {
      if (c.name === "base-config") {
        const ct = attrBool(c, "cleartextTrafficPermitted");
        if (ct !== undefined) out.baseCleartextPermitted = ct;
        if (trustsUser(c)) out.trustsUserCerts = true;
      } else if (c.name === "domain-config") {
        const ds = domainsOf(c);
        for (const d of ds) if (out.domains.length < 200) out.domains.push(d);
        if (attrBool(c, "cleartextTrafficPermitted") === true) for (const d of ds) if (out.cleartextDomains.length < 200) out.cleartextDomains.push(d);
        if (trustsUser(c)) out.trustsUserCerts = true;
        if (c.children.some((x) => x.name === "pin-set")) for (const d of ds) if (out.pinnedDomains.length < 200) out.pinnedDomains.push(d);
        visit(c, depth + 1);
      } else if (c.name === "debug-overrides") {
        if (trustsUser(c)) out.debugOverridesUserCerts = true;
      }
    }
  };
  visit(root, 0);
  return out;
}

/** `<domain>` lleva el dominio como texto (CDATA). */
function textOrAttr(el: XmlElement): string {
  return (el.text ?? attrStr(el, "name") ?? "").trim();
}
