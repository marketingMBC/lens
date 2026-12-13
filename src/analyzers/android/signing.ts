/**
 * Firma de un APK, descrita sin verificarla:
 *   - v1 (JAR): `META-INF/*.RSA|DSA|EC` = PKCS#7 SignedData con el certificado del firmante.
 *   - v2/v3/v3.1: «APK Signing Block» justo antes del directorio central del zip
 *     (magic `APK Sig Block 42`); de cada firmante sacamos sus certificados X.509.
 * Funciones PURAS. Nada se verifica criptográficamente: solo se describe lo que el archivo declara.
 */
import { type CertInfo, parseCertificate, parsePkcs7 } from "./der.js";
import { LIMITS } from "../../core/limits.js";

export const SIG_BLOCK_IDS: Readonly<Record<number, string>> = Object.freeze({
  0x7109871a: "v2",
  0xf05368c0: "v3",
  0x1b93ad61: "v3.1",
  0x42726577: "padding",
  0x6dff800d: "source-stamp",
  0x2146444e: "google-play-metadata",
});

export interface SigningBlock {
  present: boolean;
  /** Esquemas encontrados: v2, v3, v3.1… y ids desconocidos como `0x…`. */
  schemes: string[];
  certificates: Array<CertInfo & { scheme: string }>;
  warnings: string[];
}

function eocdCdOffset(buf: Buffer): number | null {
  const min = Math.max(0, buf.length - 22 - 0xffff);
  for (let i = buf.length - 22; i >= min; i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) return buf.readUInt32LE(i + 16);
  }
  return null;
}

/** Lee secuencias `u32 len + bytes` dentro de [start, end). */
function lenPrefixed(buf: Buffer, start: number, end: number, max = 64): Array<[number, number]> {
  const out: Array<[number, number]> = [];
  let p = start;
  while (p + 4 <= end && out.length < max) {
    const len = buf.readUInt32LE(p);
    if (p + 4 + len > end) throw new Error("secuencia con largo fuera del bloque");
    out.push([p + 4, p + 4 + len]);
    p += 4 + len;
  }
  return out;
}

/** Busca y describe el APK Signing Block. Nunca lanza. */
export function readSigningBlock(buf: Buffer): SigningBlock {
  const res: SigningBlock = { present: false, schemes: [], certificates: [], warnings: [] };
  try {
    const cd = eocdCdOffset(buf);
    if (cd === null || cd < 32 || cd > buf.length) return res;
    if (buf.toString("latin1", cd - 16, cd) !== "APK Sig Block 42") return res;
    res.present = true;
    const sizeFooter = buf.readBigUInt64LE(cd - 24);
    if (sizeFooter > BigInt(cd) || sizeFooter < 24n) {
      res.warnings.push("tamaño del signing block inválido");
      return res;
    }
    const start = cd - Number(sizeFooter) - 8;
    if (start < 0 || buf.readBigUInt64LE(start) !== sizeFooter) {
      res.warnings.push("tamaños del signing block no coinciden");
      return res;
    }
    let p = start + 8;
    const end = cd - 24;
    let pairs = 0;
    while (p + 12 <= end && pairs++ < 64) {
      const len = buf.readBigUInt64LE(p);
      if (len < 4n || len > BigInt(end - p - 8)) {
        res.warnings.push("par del signing block con largo inválido");
        break;
      }
      const id = buf.readUInt32LE(p + 8);
      const vStart = p + 12;
      const vEnd = p + 8 + Number(len);
      const scheme = SIG_BLOCK_IDS[id] ?? `0x${id.toString(16).padStart(8, "0")}`;
      if (!res.schemes.includes(scheme)) res.schemes.push(scheme);
      if (scheme === "v2" || scheme === "v3" || scheme === "v3.1") {
        try {
          for (const [sigStart, sigEnd] of lenPrefixed(buf, vStart, vEnd)) {
            for (const [signerStart, signerEnd] of lenPrefixed(buf, sigStart, sigEnd, 1)) {
              // signer = signed_data (len-prefixed) …
              const sd = lenPrefixed(buf, signerStart, signerEnd, 1)[0];
              if (sd === undefined) continue;
              // signed_data = digests (len-prefixed), certificates (len-prefixed), …
              const parts = lenPrefixed(buf, sd[0], sd[1], 2);
              const certsRange = parts[1];
              if (certsRange === undefined) continue;
              for (const [cs, ce] of lenPrefixed(buf, certsRange[0], certsRange[1], LIMITS.mobile.maxCerts)) {
                if (res.certificates.length >= LIMITS.mobile.maxCerts) break;
                try {
                  res.certificates.push({ ...parseCertificate(buf.subarray(cs, ce)), scheme });
                } catch {
                  res.warnings.push(`certificado ${scheme} ilegible`);
                }
              }
            }
          }
        } catch (err) {
          res.warnings.push(`${scheme}: ${err instanceof Error ? err.message : "ilegible"}`);
        }
      }
      p = vEnd;
    }
  } catch (err) {
    res.warnings.push(err instanceof Error ? err.message : "signing block ilegible");
  }
  return res;
}

/** Describe la firma v1 de un archivo `META-INF/*.RSA|DSA|EC`. Lanza DerError si no es PKCS#7. */
export function readV1Signature(data: Uint8Array): CertInfo[] {
  return parsePkcs7(data).certificates;
}

/** true si el certificado es el de depuración por defecto del SDK de Android. */
export function isDebugCert(c: CertInfo): boolean {
  return /(^|, )CN=Android Debug(,|$)/.test(c.subject);
}
