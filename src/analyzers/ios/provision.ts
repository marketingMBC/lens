/**
 * Perfil de aprovisionamiento (`embedded.mobileprovision` / `embedded.provisionprofile`):
 * CMS SignedData cuyo contenido es un plist XML. Lo sacamos parseando el CMS (DER/BER) y, si el
 * CMS no se puede leer, buscando el plist entre `<?xml` y `</plist>`. Función PURA.
 * No se verifica la firma de Apple: se describe lo que el perfil declara.
 */
import { type CertInfo, parseCertificate, parsePkcs7 } from "../android/der.js";
import { LIMITS } from "../../core/limits.js";
import { arr, bool, dict, isDict, parsePlist, type PlistDict, str } from "./plist.js";

export interface ProvisionInfo {
  name?: string;
  appIdName?: string;
  teamIds: string[];
  teamName?: string;
  creationDate?: string;
  expirationDate?: string;
  platforms: string[];
  /** development · ad-hoc · enterprise · app-store (inferido). */
  type: "development" | "ad-hoc" | "enterprise" | "app-store" | "desconocido";
  provisionedDevices: number;
  provisionsAllDevices: boolean;
  entitlements?: PlistDict;
  developerCertificates: CertInfo[];
  /** Cómo se obtuvo el plist. */
  source: "cms" | "scan";
  warnings: string[];
}

function dateOf(d: PlistDict, k: string): string | undefined {
  const v = d[k];
  if (v !== null && typeof v === "object" && !Array.isArray(v) && !(v instanceof Uint8Array) && "date" in v && typeof v.date === "string") return v.date;
  return typeof v === "string" ? v : undefined;
}

/** Extrae el plist interno. Lanza Error si no hay ninguno. */
function innerPlist(buf: Uint8Array, warnings: string[]): { plist: Uint8Array; source: "cms" | "scan" } {
  try {
    const p7 = parsePkcs7(buf);
    if (p7.content !== null && p7.content.length > 0) return { plist: p7.content, source: "cms" };
    warnings.push("CMS sin contenido encapsulado");
  } catch (err) {
    warnings.push(`CMS ilegible (${err instanceof Error ? err.message : "?"}); se busca el plist por texto`);
  }
  const s = Buffer.from(buf.subarray(0, Math.min(buf.length, LIMITS.mobile.maxXmlBytes))).toString("latin1");
  const a = s.indexOf("<?xml");
  const b = s.indexOf("</plist>", a);
  if (a < 0 || b < 0) throw new Error("no se encontró el plist dentro del perfil");
  return { plist: buf.subarray(a, b + 8), source: "scan" };
}

export function parseProvision(buf: Uint8Array): ProvisionInfo {
  const warnings: string[] = [];
  const { plist, source } = innerPlist(buf, warnings);
  const root = parsePlist(plist);
  if (!isDict(root)) throw new Error("el plist del perfil no es un diccionario");
  const devices = arr(root, "ProvisionedDevices").length;
  const allDevices = bool(root, "ProvisionsAllDevices") === true;
  const ent = dict(root, "Entitlements");
  const getTaskAllow = bool(ent, "get-task-allow") === true;
  const type: ProvisionInfo["type"] = allDevices ? "enterprise" : devices > 0 ? (getTaskAllow ? "development" : "ad-hoc") : ent !== undefined ? "app-store" : "desconocido";
  const info: ProvisionInfo = {
    teamIds: arr(root, "TeamIdentifier").filter((x): x is string => typeof x === "string").slice(0, 10),
    platforms: arr(root, "Platform").filter((x): x is string => typeof x === "string").slice(0, 10),
    type,
    provisionedDevices: devices,
    provisionsAllDevices: allDevices,
    developerCertificates: [],
    source,
    warnings,
  };
  const name = str(root, "Name");
  if (name !== undefined) info.name = name;
  const appId = str(root, "AppIDName");
  if (appId !== undefined) info.appIdName = appId;
  const team = str(root, "TeamName");
  if (team !== undefined) info.teamName = team;
  const cd = dateOf(root, "CreationDate");
  if (cd !== undefined) info.creationDate = cd;
  const ed = dateOf(root, "ExpirationDate");
  if (ed !== undefined) info.expirationDate = ed;
  if (ent !== undefined) info.entitlements = ent;
  for (const c of arr(root, "DeveloperCertificates").slice(0, LIMITS.mobile.maxCerts)) {
    if (!(c instanceof Uint8Array)) continue;
    try {
      info.developerCertificates.push(parseCertificate(c));
    } catch {
      warnings.push("certificado de desarrollador ilegible");
    }
  }
  return info;
}
