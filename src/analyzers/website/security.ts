/**
 * Evaluación de headers de seguridad y cookies de una respuesta HTTP. Pura: recibe headers ya
 * aplanados por `safeFetch` y devuelve hallazgos (redactados por nosotros) + un resumen estructurado.
 * Los valores del objetivo que se devuelven pasan por `clean()` en el tool, no acá.
 */
import type { Finding, Severity } from "../../core/result.js";

export interface CookieInfo {
  name: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite: string | null;
  domain: string | null;
  path: string | null;
  persistent: boolean;
}

export interface CspInfo {
  present: boolean;
  reportOnly: boolean;
  source: "header" | "meta" | null;
  directives: string[];
  issues: string[];
}

export interface SecuritySummary {
  https: boolean;
  csp: CspInfo;
  hsts: { present: boolean; maxAge: number | null; includeSubDomains: boolean; preload: boolean };
  xFrameOptions: string | null;
  frameAncestors: boolean;
  xContentTypeOptions: string | null;
  referrerPolicy: string | null;
  permissionsPolicy: boolean;
  crossOriginOpenerPolicy: string | null;
  cors: string | null;
  server: string | null;
  poweredBy: string | null;
  cookies: CookieInfo[];
}

type H = Record<string, string | string[]>;

function one(h: H, name: string): string | null {
  const v = h[name];
  if (v === undefined) return null;
  return Array.isArray(v) ? v.join(", ") : v;
}

function many(h: H, name: string): string[] {
  const v = h[name];
  if (v === undefined) return [];
  return Array.isArray(v) ? v : [v];
}

export function parseCsp(value: string): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const part of value.split(";").slice(0, 100)) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    const name = tokens[0]?.toLowerCase();
    if (name === undefined || out.has(name)) continue;
    out.set(name, tokens.slice(1, 200).map((t) => (t.startsWith("'") ? t.toLowerCase() : t)));
  }
  return out;
}

function cspIssues(csp: Map<string, string[]>): string[] {
  const issues: string[] = [];
  const script = csp.get("script-src") ?? csp.get("default-src");
  if (script === undefined) issues.push("sin script-src ni default-src: no restringe scripts");
  else {
    const hasNonceOrHash = script.some((s) => /^'(?:nonce-|sha256-|sha384-|sha512-)/.test(s));
    const strictDynamic = script.includes("'strict-dynamic'");
    if (script.includes("'unsafe-inline'") && !hasNonceOrHash && !strictDynamic) issues.push("script-src permite 'unsafe-inline' sin nonce/hash");
    if (script.includes("'unsafe-eval'")) issues.push("script-src permite 'unsafe-eval'");
    if (script.some((s) => s === "*" || s === "http:" || s === "https:" || s === "data:")) issues.push("script-src con comodín o esquema completo (*, https:, data:)");
  }
  const obj = csp.get("object-src") ?? csp.get("default-src");
  if (obj === undefined || !obj.includes("'none'")) issues.push("object-src no es 'none'");
  if (!csp.has("base-uri")) issues.push("sin base-uri");
  return issues;
}

export function parseSetCookie(raw: string): CookieInfo {
  const parts = raw.split(";").slice(0, 30);
  const nv = parts[0] ?? "";
  const eq = nv.indexOf("=");
  const name = (eq >= 0 ? nv.slice(0, eq) : nv).trim().slice(0, 200);
  const info: CookieInfo = { name, secure: false, httpOnly: false, sameSite: null, domain: null, path: null, persistent: false };
  for (const p of parts.slice(1)) {
    const [k = "", ...rest] = p.split("=");
    const key = k.trim().toLowerCase();
    const val = rest.join("=").trim();
    if (key === "secure") info.secure = true;
    else if (key === "httponly") info.httpOnly = true;
    else if (key === "samesite") info.sameSite = val.slice(0, 20) || null;
    else if (key === "domain") info.domain = val.slice(0, 253) || null;
    else if (key === "path") info.path = val.slice(0, 200) || null;
    else if (key === "expires" || key === "max-age") info.persistent = true;
  }
  return info;
}

/** Nombres de cookies que suelen ser de sesión/autenticación (deberían ser HttpOnly). */
const SESSIONY = /sess|auth|token|sid\b|jwt|login|csrf|xsrf|supabase|sb-/i;

export function evaluateSecurity(headers: H, url: URL, metaCsp?: string): { summary: SecuritySummary; findings: Finding[] } {
  const findings: Finding[] = [];
  const add = (id: string, severity: Severity, title: string, evidence: string) => findings.push({ id, severity, title, evidence, location: "headers" });
  const https = url.protocol === "https:";

  // CSP
  const cspHeader = one(headers, "content-security-policy");
  const cspRO = one(headers, "content-security-policy-report-only");
  const cspValue = cspHeader ?? metaCsp ?? null;
  const cspMap = cspValue !== null ? parseCsp(cspValue) : new Map<string, string[]>();
  const csp: CspInfo = {
    present: cspValue !== null,
    reportOnly: cspValue === null && cspRO !== null,
    source: cspHeader !== null ? "header" : metaCsp !== undefined ? "meta" : null,
    directives: [...cspMap.keys()].slice(0, 50),
    issues: cspValue !== null ? cspIssues(cspMap) : [],
  };
  if (!csp.present) {
    if (csp.reportOnly) add("website.csp_report_only", "low", "CSP solo en modo report-only", "Hay Content-Security-Policy-Report-Only pero ninguna política aplicada.");
    else add("website.csp_missing", "medium", "Sin Content-Security-Policy", "La respuesta no trae Content-Security-Policy (ni en header ni en <meta>): no hay segunda barrera ante XSS.");
  } else {
    for (const issue of csp.issues) add("website.csp_weak", issue.includes("unsafe-inline") || issue.includes("comodín") ? "medium" : "low", "CSP débil", issue);
  }
  const frameAncestors = cspMap.has("frame-ancestors") && cspHeader !== null; // frame-ancestors no aplica en <meta>

  // HSTS
  const hstsRaw = one(headers, "strict-transport-security");
  let maxAge: number | null = null;
  if (hstsRaw !== null) {
    const m = /max-age\s*=\s*"?(\d{1,12})/i.exec(hstsRaw);
    maxAge = m?.[1] !== undefined ? Number(m[1]) : null;
  }
  const hsts = {
    present: hstsRaw !== null,
    maxAge,
    includeSubDomains: hstsRaw !== null && /includesubdomains/i.test(hstsRaw),
    preload: hstsRaw !== null && /preload/i.test(hstsRaw),
  };
  if (https && !hsts.present) add("website.hsts_missing", "medium", "Sin Strict-Transport-Security", "El sitio es HTTPS pero no fija HSTS: un primer acceso por HTTP puede ser interceptado.");
  else if (https && (maxAge ?? 0) < 15_552_000) add("website.hsts_short", "low", "HSTS con max-age corto", `max-age=${maxAge ?? "?"} (< 180 días).`);
  if (!https) add("website.no_https", "high", "La página se sirvió por HTTP", "La URL final no es HTTPS.");

  // Clickjacking
  const xfo = one(headers, "x-frame-options");
  if (xfo === null && !frameAncestors) add("website.clickjacking", "medium", "Sin protección contra clickjacking", "Falta X-Frame-Options y CSP frame-ancestors: la página puede embeberse en un iframe ajeno.");

  const xcto = one(headers, "x-content-type-options");
  if (xcto === null || !/nosniff/i.test(xcto)) add("website.nosniff_missing", "low", "Sin X-Content-Type-Options: nosniff", "El navegador puede adivinar tipos MIME.");

  const rp = one(headers, "referrer-policy");
  if (rp === null) add("website.referrer_policy_missing", "info", "Sin Referrer-Policy", "Rige el default del navegador (strict-origin-when-cross-origin en los actuales).");
  else if (/unsafe-url|no-referrer-when-downgrade/i.test(rp)) add("website.referrer_policy_weak", "low", "Referrer-Policy permisiva", "unsafe-url / no-referrer-when-downgrade filtran la URL completa a terceros.");

  const pp = one(headers, "permissions-policy");
  if (pp === null) add("website.permissions_policy_missing", "low", "Sin Permissions-Policy", "No se restringen cámara, micrófono, geolocalización ni otras APIs para iframes de terceros.");

  const server = one(headers, "server");
  if (server !== null && /\d+\.\d+/.test(server)) add("website.server_version", "low", "El header Server expone versión", "Facilita buscar CVE de esa versión.");
  const powered = one(headers, "x-powered-by");
  if (powered !== null) add("website.powered_by", "info", "Header X-Powered-By presente", "Expone tecnología del servidor (información, no vulnerabilidad por sí sola).");

  const cors = one(headers, "access-control-allow-origin");
  if (cors === "*") add("website.cors_wildcard", "info", "CORS abierto (*) en la página", "Normal en contenido público; revisar si las APIs del mismo origen también lo hacen.");

  // Cookies
  const cookies = many(headers, "set-cookie").slice(0, 50).map(parseSetCookie);
  for (const c of cookies) {
    const where = `cookie ${c.name.slice(0, 80)}`;
    if (https && !c.secure) findings.push({ id: "website.cookie_insecure", severity: "medium", title: "Cookie sin Secure", evidence: `${where}: puede viajar por HTTP.`, location: "set-cookie" });
    if (!c.httpOnly && SESSIONY.test(c.name)) findings.push({ id: "website.cookie_no_httponly", severity: "medium", title: "Cookie de sesión sin HttpOnly", evidence: `${where}: legible desde JavaScript (XSS la roba).`, location: "set-cookie" });
    else if (!c.httpOnly) findings.push({ id: "website.cookie_no_httponly", severity: "info", title: "Cookie sin HttpOnly", evidence: `${where}: legible desde JavaScript.`, location: "set-cookie" });
    if (c.sameSite === null) findings.push({ id: "website.cookie_no_samesite", severity: "low", title: "Cookie sin SameSite", evidence: `${where}: rige el default del navegador (Lax).`, location: "set-cookie" });
    else if (/^none$/i.test(c.sameSite) && !c.secure) findings.push({ id: "website.cookie_samesite_none_insecure", severity: "medium", title: "SameSite=None sin Secure", evidence: `${where}: los navegadores la rechazan o la envían en contextos cruzados sin cifrar.`, location: "set-cookie" });
  }

  return {
    summary: {
      https,
      csp,
      hsts,
      xFrameOptions: xfo,
      frameAncestors,
      xContentTypeOptions: xcto,
      referrerPolicy: rp,
      permissionsPolicy: pp !== null,
      crossOriginOpenerPolicy: one(headers, "cross-origin-opener-policy"),
      cors,
      server,
      poweredBy: powered,
      cookies,
    },
    findings,
  };
}
