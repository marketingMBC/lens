/**
 * Detección y redacción de secretos (SPEC §2.7).
 *
 * Si el objetivo trae claves, se reportan como hallazgo con tipo, ubicación y los primeros
 * 4 caracteres. NUNCA el valor completo: ni en `findings`, ni en `untrusted`, ni en artefactos.
 *
 * Todas las regex son de forma acotada (sin cuantificadores anidados), lineales en la entrada.
 */
import type { Severity } from "./result.js";

export interface SecretPattern {
  type: string;
  severity: Severity;
  /** Debe tener flag `g`. Si tiene un grupo `secret`, se redacta solo ese grupo. */
  re: RegExp;
  /** Entropía mínima (bits/char) del valor para aceptar el match (filtra falsos positivos). */
  minEntropy?: number;
}

/** Catálogo. Orden: de más específico a más genérico (el primero que cubre un rango gana). */
export const SECRET_PATTERNS: readonly SecretPattern[] = Object.freeze([
  { type: "private_key_block", severity: "high", re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g },
  { type: "aws_access_key_id", severity: "high", re: /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g },
  {
    type: "aws_secret_access_key",
    severity: "high",
    re: /aws.{0,20}?(?:secret|private).{0,20}?['"=:\s](?<secret>[0-9a-zA-Z/+]{40})(?![0-9a-zA-Z/+])/gi,
    minEntropy: 4,
  },
  { type: "google_api_key", severity: "medium", re: /\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])/g },
  { type: "google_oauth_client_secret", severity: "high", re: /\bGOCSPX-[A-Za-z0-9_-]{28}(?![A-Za-z0-9_-])/g },
  { type: "stripe_secret_key", severity: "high", re: /\b(?:sk|rk)_live_[0-9a-zA-Z]{16,99}\b/g },
  { type: "stripe_test_secret_key", severity: "medium", re: /\b(?:sk|rk)_test_[0-9a-zA-Z]{16,99}\b/g },
  { type: "stripe_publishable_key", severity: "info", re: /\bpk_(?:live|test)_[0-9a-zA-Z]{16,99}\b/g },
  { type: "slack_token", severity: "high", re: /\bxox[abposr]-[0-9A-Za-z-]{10,250}/g },
  { type: "slack_webhook", severity: "high", re: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{6,20}\/B[A-Z0-9]{6,20}\/[A-Za-z0-9]{20,40}/g },
  { type: "github_token", severity: "high", re: /\bgh[pousr]_[A-Za-z0-9]{36,255}\b/g },
  { type: "github_fine_grained_pat", severity: "high", re: /\bgithub_pat_[A-Za-z0-9_]{22,255}\b/g },
  { type: "anthropic_api_key", severity: "high", re: /\bsk-ant-[A-Za-z0-9_-]{20,200}/g },
  { type: "openai_api_key", severity: "high", re: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,200}/g },
  { type: "twilio_api_key", severity: "high", re: /\bSK[0-9a-f]{32}\b/g },
  { type: "jwt", severity: "medium", re: /\beyJ[A-Za-z0-9_-]{8,4000}\.eyJ[A-Za-z0-9_-]{8,8000}\.[A-Za-z0-9_-]{8,2000}/g },
  {
    type: "generic_secret_assignment",
    severity: "low",
    re: /(?:api[_-]?key|apikey|secret|token|passwd|password|auth[_-]?token|access[_-]?key)["']?\s{0,3}[:=]\s{0,3}["'](?<secret>[A-Za-z0-9_\-./+=]{16,200})["']/gi,
    minEntropy: 3.5,
  },
]);

export interface SecretFinding {
  type: string;
  severity: Severity;
  /** Primeros 4 caracteres del valor + «…». */
  preview: string;
  /** Largo del valor (no el valor). */
  length: number;
  /** Offset en caracteres dentro del texto escaneado. */
  offset: number;
  /** Ubicación legible si se pasó `location` (archivo, línea). */
  location?: string;
  /** Datos no secretos que ayudan a evaluar (ej. claim `role` de un JWT de Supabase). */
  note?: string;
}

/** Entropía de Shannon en bits por carácter. */
export function shannonEntropy(s: string): number {
  if (s.length === 0) return 0;
  const counts = new Map<string, number>();
  for (const ch of s) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let h = 0;
  for (const c of counts.values()) {
    const p = c / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

/** «abcd…» — nunca más de 4 caracteres del valor. */
export function previewOf(value: string): string {
  return `${value.slice(0, 4)}…`;
}

interface RawMatch {
  type: string;
  severity: Severity;
  start: number;
  end: number;
  value: string;
}

function collect(text: string, maxMatches: number): RawMatch[] {
  const out: RawMatch[] = [];
  for (const p of SECRET_PATTERNS) {
    p.re.lastIndex = 0;
    for (const m of text.matchAll(p.re)) {
      const secret = m.groups?.secret;
      const value = secret ?? m[0];
      const start = (m.index ?? 0) + (secret !== undefined ? m[0].lastIndexOf(secret) : 0);
      if (p.minEntropy !== undefined && shannonEntropy(value) < p.minEntropy) continue;
      // Un rango ya cubierto por un patrón más específico no se reporta dos veces.
      if (out.some((o) => start < o.end && start + value.length > o.start)) continue;
      out.push({ type: p.type, severity: p.severity, start, end: start + value.length, value });
      if (out.length >= maxMatches) return out;
    }
  }
  return out.sort((a, b) => a.start - b.start);
}

/** Lee el claim `role` de un JWT sin verificar firma (solo informativo; JSON.parse, nunca eval). */
function jwtNote(token: string): string | undefined {
  const payload = token.split(".")[1];
  if (payload === undefined || payload.length > 8000) return undefined;
  try {
    const json: unknown = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    if (json !== null && typeof json === "object") {
      const role = (json as Record<string, unknown>).role;
      const iss = (json as Record<string, unknown>).iss;
      const parts: string[] = [];
      if (typeof role === "string" && /^[a-z_]{1,40}$/i.test(role)) parts.push(`role=${role}`);
      if (typeof iss === "string" && /^[a-z0-9_.:/-]{1,40}$/i.test(iss)) parts.push(`iss=${iss}`);
      return parts.length > 0 ? parts.join(" ") : undefined;
    }
  } catch {
    // payload no es JSON: nada que agregar
  }
  return undefined;
}

/** Busca secretos en `text`. No devuelve nunca el valor completo. */
export function scanSecrets(
  text: string,
  opts: { location?: string; maxFindings?: number } = {},
): SecretFinding[] {
  return collect(text, opts.maxFindings ?? 200).map((m) => {
    const f: SecretFinding = {
      type: m.type,
      severity: m.severity,
      preview: previewOf(m.value),
      length: m.value.length,
      offset: m.start,
    };
    if (opts.location !== undefined) f.location = opts.location;
    if (m.type === "jwt") {
      const note = jwtNote(m.value);
      if (note !== undefined) {
        f.note = note;
        // Una service_role de Supabase expuesta es crítica.
        if (note.includes("role=service_role")) f.severity = "high";
      }
    }
    return f;
  });
}

/** Reemplaza cada secreto por `abcd…[REDACTADO:tipo]`. */
export function redactSecrets(text: string): string {
  const matches = collect(text, 10_000);
  if (matches.length === 0) return text;
  let out = "";
  let cursor = 0;
  for (const m of matches) {
    out += text.slice(cursor, m.start) + `${previewOf(m.value)}[REDACTADO:${m.type}]`;
    cursor = m.end;
  }
  return out + text.slice(cursor);
}
