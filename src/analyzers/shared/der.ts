/**
 * COMPARTIDO entre analizadores (`binary`, `electron`, `ios`, `android`): copia literal de
 * `src/analyzers/android/der.ts` del PR #3 (feat/analyzer-mobile), movida acá para no duplicar parsers. Cuando
 * se mergeen ambos PR, `ios`/`android` importan de `../shared/` y borran su copia (DEDUPE PENDIENTE;
 * `tests/shared-dedupe.test.ts` falla si las copias divergen mientras tanto).
 *
 * DER/BER mínimo y X.509 / PKCS#7 (CMS) de solo lectura. Funciones PURAS, sin dependencias.
 *
 * Alcance: lo justo para describir certificados de firma (APK v1/v2/v3, mobileprovision) y sacar
 * el contenido encapsulado de un CMS SignedData (el plist de un .mobileprovision).
 * NO verifica firmas ni cadenas: describe. Todo offset y largo se valida contra el buffer; los
 * largos indefinidos (BER) se aceptan con tope de profundidad y de nodos.
 */
import { createHash } from "node:crypto";

import { LIMITS } from "../../core/limits.js";

export class DerError extends Error {
  override readonly name = "DerError";
}

export interface DerNode {
  /** Clase (0 universal, 1 application, 2 context, 3 private). */
  cls: number;
  constructed: boolean;
  /** Número de tag (dentro de la clase). */
  tag: number;
  /** Offset del primer byte del TLV. */
  start: number;
  /** Offset del contenido. */
  contentStart: number;
  /** Fin del contenido (exclusivo), sin el EOC de un largo indefinido. */
  contentEnd: number;
  /** Fin del TLV completo (exclusivo). */
  end: number;
  children?: DerNode[];
}

interface Budget {
  nodes: number;
}

function readHeader(buf: Uint8Array, off: number, limit: number): { cls: number; constructed: boolean; tag: number; len: number | null; hdr: number } {
  if (off + 2 > limit) throw new DerError("TLV truncado");
  const b0 = buf[off]!;
  const cls = b0 >> 6;
  const constructed = (b0 & 0x20) !== 0;
  let tag = b0 & 0x1f;
  let p = off + 1;
  if (tag === 0x1f) {
    tag = 0;
    for (let i = 0; ; i++) {
      if (p >= limit || i > 4) throw new DerError("tag largo inválido");
      const b = buf[p++]!;
      tag = tag * 128 + (b & 0x7f);
      if ((b & 0x80) === 0) break;
    }
  }
  if (p >= limit) throw new DerError("largo truncado");
  const l0 = buf[p++]!;
  let len: number | null;
  if (l0 < 0x80) len = l0;
  else if (l0 === 0x80) len = null;
  else {
    const n = l0 & 0x7f;
    if (n > 4 || p + n > limit) throw new DerError("largo inválido");
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[p++]!;
  }
  return { cls, constructed, tag, len, hdr: p - off };
}

function parseAt(buf: Uint8Array, off: number, limit: number, depth: number, budget: Budget): DerNode {
  if (depth > LIMITS.mobile.maxDerDepth) throw new DerError("DER demasiado profundo");
  if (++budget.nodes > LIMITS.mobile.maxDerNodes) throw new DerError("DER con demasiados nodos");
  const h = readHeader(buf, off, limit);
  const contentStart = off + h.hdr;
  if (h.len !== null) {
    const contentEnd = contentStart + h.len;
    if (contentEnd > limit) throw new DerError("contenido fuera del buffer");
    const node: DerNode = { cls: h.cls, constructed: h.constructed, tag: h.tag, start: off, contentStart, contentEnd, end: contentEnd };
    if (h.constructed) {
      node.children = [];
      let p = contentStart;
      while (p < contentEnd) {
        const c = parseAt(buf, p, contentEnd, depth + 1, budget);
        node.children.push(c);
        p = c.end;
      }
    }
    return node;
  }
  // Largo indefinido (BER): solo válido en constructed; hijos hasta EOC (00 00).
  if (!h.constructed) throw new DerError("largo indefinido en primitivo");
  const children: DerNode[] = [];
  let p = contentStart;
  for (;;) {
    if (p + 2 > limit) throw new DerError("largo indefinido sin fin");
    if (buf[p] === 0 && buf[p + 1] === 0) break;
    const c = parseAt(buf, p, limit, depth + 1, budget);
    children.push(c);
    p = c.end;
  }
  return { cls: h.cls, constructed: true, tag: h.tag, start: off, contentStart, contentEnd: p, end: p + 2, children };
}

/** Parsea un TLV (con sus hijos) que empieza en `off`. Lanza DerError si es inválido. */
export function parseDer(buf: Uint8Array, off = 0, limit = buf.length): DerNode {
  return parseAt(buf, off, Math.min(limit, buf.length), 0, { nodes: 0 });
}

export function isUniversal(n: DerNode | undefined, tag: number): n is DerNode {
  return n !== undefined && n.cls === 0 && n.tag === tag;
}

export function isContext(n: DerNode | undefined, tag: number): n is DerNode {
  return n !== undefined && n.cls === 2 && n.tag === tag;
}

/** Contenido de un primitivo, o la concatenación de los segmentos de un OCTET STRING constructed. */
export function contentBytes(buf: Uint8Array, n: DerNode, maxBytes = 64 * 1024 * 1024): Uint8Array {
  if (!n.constructed) return buf.subarray(n.contentStart, n.contentEnd);
  const parts: Uint8Array[] = [];
  let total = 0;
  const walk = (x: DerNode) => {
    for (const c of x.children ?? []) {
      if (c.constructed) walk(c);
      else {
        total += c.contentEnd - c.contentStart;
        if (total > maxBytes) throw new DerError("contenido segmentado demasiado grande");
        parts.push(buf.subarray(c.contentStart, c.contentEnd));
      }
    }
  };
  walk(n);
  const out = new Uint8Array(total);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export function decodeOid(bytes: Uint8Array): string {
  if (bytes.length === 0 || bytes.length > 64) return "";
  const parts: number[] = [];
  let v = 0;
  for (const b of bytes) {
    v = v * 128 + (b & 0x7f);
    if ((b & 0x80) === 0) {
      parts.push(v);
      v = 0;
    }
  }
  if (parts.length === 0) return "";
  const first = parts[0]!;
  const a = first < 40 ? 0 : first < 80 ? 1 : 2;
  return [a, first - a * 40, ...parts.slice(1)].join(".");
}

function oidOf(buf: Uint8Array, n: DerNode | undefined): string {
  return isUniversal(n, 6) ? decodeOid(buf.subarray(n.contentStart, n.contentEnd)) : "";
}

const NAME_OIDS: Record<string, string> = {
  "2.5.4.3": "CN",
  "2.5.4.4": "SN",
  "2.5.4.5": "serialNumber",
  "2.5.4.6": "C",
  "2.5.4.7": "L",
  "2.5.4.8": "ST",
  "2.5.4.10": "O",
  "2.5.4.11": "OU",
  "2.5.4.12": "title",
  "1.2.840.113549.1.9.1": "emailAddress",
  "0.9.2342.19200300.100.1.1": "UID",
};

const ALG_OIDS: Record<string, string> = {
  "1.2.840.113549.1.1.1": "rsaEncryption",
  "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
  "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
  "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
  "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
  "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
  "1.2.840.113549.1.1.10": "rsassa-pss",
  "1.2.840.10045.2.1": "ecPublicKey",
  "1.2.840.10045.4.1": "ecdsa-with-SHA1",
  "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
  "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
  "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
  "1.2.840.10040.4.1": "dsa",
  "1.2.840.10040.4.3": "dsa-with-SHA1",
  "2.16.840.1.101.3.4.3.2": "dsa-with-SHA256",
  "1.3.101.112": "ed25519",
};

export function algName(oid: string): string {
  return ALG_OIDS[oid] ?? oid;
}

function decodeString(buf: Uint8Array, n: DerNode): string {
  const b = buf.subarray(n.contentStart, Math.min(n.contentEnd, n.contentStart + 1024));
  if (n.tag === 0x1e) {
    // BMPString: UTF-16BE
    let s = "";
    for (let i = 0; i + 1 < b.length; i += 2) s += String.fromCharCode((b[i]! << 8) | b[i + 1]!);
    return s;
  }
  if (n.tag === 0x0c) return Buffer.from(b).toString("utf8");
  return Buffer.from(b).toString("latin1");
}

/** Name X.500 → «CN=…, O=…». Los valores vienen del objetivo: el llamador los pasa por `clean()`. */
export function decodeName(buf: Uint8Array, name: DerNode): string {
  const parts: string[] = [];
  for (const rdn of name.children ?? []) {
    for (const atv of rdn.children ?? []) {
      const [oidN, valN] = atv.children ?? [];
      if (oidN === undefined || valN === undefined) continue;
      const oid = oidOf(buf, oidN);
      parts.push(`${NAME_OIDS[oid] ?? oid}=${decodeString(buf, valN)}`);
      if (parts.length >= 32) return parts.join(", ");
    }
  }
  return parts.join(", ");
}

function decodeTime(buf: Uint8Array, n: DerNode | undefined): string | null {
  if (n === undefined || (n.tag !== 0x17 && n.tag !== 0x18)) return null;
  const s = Buffer.from(buf.subarray(n.contentStart, Math.min(n.contentEnd, n.contentStart + 32))).toString("latin1");
  const m = n.tag === 0x17 ? /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z$/.exec(s) : /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(?:\.\d+)?Z$/.exec(s);
  if (m === null) return null;
  let year = Number(m[1]);
  if (n.tag === 0x17) year += year >= 50 ? 1900 : 2000;
  const iso = `${String(year).padStart(4, "0")}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6] ?? "00"}Z`;
  return Number.isNaN(Date.parse(iso)) ? null : iso;
}

export interface CertInfo {
  subject: string;
  issuer: string;
  serial: string;
  notBefore: string | null;
  notAfter: string | null;
  signatureAlgorithm: string;
  publicKeyAlgorithm: string;
  /** Bits de la clave RSA (si aplica). */
  publicKeyBits?: number;
  sha256: string;
  sha1: string;
  selfSigned: boolean;
}

/** Describe un certificado X.509 a partir de su nodo DER (Certificate ::= SEQUENCE). */
export function describeCert(buf: Uint8Array, cert: DerNode): CertInfo {
  const tbs = cert.children?.[0];
  const sigAlg = cert.children?.[1];
  if (!isUniversal(tbs, 16) || tbs.children === undefined) throw new DerError("certificado sin tbsCertificate");
  let i = 0;
  if (isContext(tbs.children[0], 0)) i = 1; // [0] version
  const serialN = tbs.children[i];
  const issuerN = tbs.children[i + 2];
  const validityN = tbs.children[i + 3];
  const subjectN = tbs.children[i + 4];
  const spkiN = tbs.children[i + 5];
  if (!isUniversal(serialN, 2) || !isUniversal(issuerN, 16) || !isUniversal(subjectN, 16)) throw new DerError("tbsCertificate incompleto");
  const der = buf.subarray(cert.start, cert.end);
  const subject = decodeName(buf, subjectN);
  const issuer = decodeName(buf, issuerN);
  const serialBytes = buf.subarray(serialN.contentStart, Math.min(serialN.contentEnd, serialN.contentStart + 40));
  const info: CertInfo = {
    subject,
    issuer,
    serial: Buffer.from(serialBytes).toString("hex"),
    notBefore: decodeTime(buf, validityN?.children?.[0]),
    notAfter: decodeTime(buf, validityN?.children?.[1]),
    signatureAlgorithm: algName(oidOf(buf, sigAlg?.children?.[0])),
    publicKeyAlgorithm: algName(oidOf(buf, spkiN?.children?.[0]?.children?.[0])),
    sha256: createHash("sha256").update(der).digest("hex"),
    sha1: createHash("sha1").update(der).digest("hex"),
    selfSigned: subject === issuer,
  };
  if (info.publicKeyAlgorithm === "rsaEncryption") {
    try {
      const bitStr = spkiN?.children?.[1];
      if (isUniversal(bitStr, 3)) {
        const rsa = parseDer(buf, bitStr.contentStart + 1, bitStr.contentEnd);
        const mod = rsa.children?.[0];
        if (isUniversal(mod, 2)) {
          let len = mod.contentEnd - mod.contentStart;
          if (buf[mod.contentStart] === 0) len--;
          info.publicKeyBits = len * 8;
        }
      }
    } catch {
      // clave ilegible: se omite el tamaño
    }
  }
  return info;
}

/** Parsea un certificado X.509 DER suelto. */
export function parseCertificate(der: Uint8Array): CertInfo {
  return describeCert(der, parseDer(der));
}

export interface Pkcs7Info {
  /** OID del contenido encapsulado (1.2.840.113549.1.7.1 = data). */
  contentType: string;
  /** Contenido encapsulado (plist de un mobileprovision), si viene adjunto. */
  content: Uint8Array | null;
  certificates: CertInfo[];
  /** Certificados que no se pudieron describir. */
  badCertificates: number;
}

const OID_SIGNED_DATA = "1.2.840.113549.1.7.2";

/** PKCS#7 / CMS SignedData: contenido encapsulado + certificados. Lanza DerError si no lo es. */
export function parsePkcs7(buf: Uint8Array): Pkcs7Info {
  const root = parseDer(buf);
  if (!isUniversal(root, 16)) throw new DerError("PKCS#7 sin SEQUENCE raíz");
  const [oidN, explicit] = root.children ?? [];
  if (oidOf(buf, oidN) !== OID_SIGNED_DATA) throw new DerError("no es un PKCS#7 SignedData");
  const sd = explicit?.children?.[0];
  if (!isContext(explicit, 0) || !isUniversal(sd, 16) || sd.children === undefined) throw new DerError("SignedData mal formado");
  const encap = sd.children[2];
  const contentType = oidOf(buf, encap?.children?.[0]);
  let content: Uint8Array | null = null;
  const contentExplicit = encap?.children?.[1];
  if (isContext(contentExplicit, 0)) {
    const octets = contentExplicit.children?.[0];
    if (octets !== undefined) content = contentBytes(buf, octets);
  }
  const certificates: CertInfo[] = [];
  let badCertificates = 0;
  const certsN = sd.children.slice(3).find((c) => isContext(c, 0));
  for (const c of certsN?.children ?? []) {
    if (certificates.length >= LIMITS.mobile.maxCerts) break;
    try {
      certificates.push(describeCert(buf, c));
    } catch {
      badCertificates++;
    }
  }
  return { contentType, content, certificates, badCertificates };
}
