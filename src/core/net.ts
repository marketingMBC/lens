/**
 * Red acotada y anti-SSRF (SPEC §2.5).
 *
 * - Solo `http:`/`https:`, solo GET/HEAD, sin cookies ni credenciales (se rechazan URLs con
 *   usuario/clave; nunca enviamos `Cookie` ni `Authorization`).
 * - Resolvemos DNS NOSOTROS y rechazamos si CUALQUIER dirección del host cae en un rango no
 *   público (loopback, RFC1918, link-local, CGNAT, multicast, metadata 169.254.169.254, IPv6
 *   equivalentes, IPv4 mapeadas…). Luego conectamos a la IP ya validada (`lookup` fijado), así un
 *   DNS que cambia entre la comprobación y la conexión (rebinding) no sirve.
 * - También se rechazan las direcciones propias de la máquina (`os.networkInterfaces()`) y los
 *   puertos fuera de 80/443/8080/8443.
 * - Lo mismo en CADA redirección (máx. 5), a mano: nunca dejamos que la librería las siga.
 * - Deadline total, tope de bytes con corte en streaming (también tras descomprimir).
 *
 * `safeFetch` acepta dependencias inyectables (`resolve`, `transport`) SOLO para tests; los
 * tools siempre usan las reales.
 */
import { lookup as dnsLookup } from "node:dns/promises";
import * as http from "node:http";
import * as https from "node:https";
import { networkInterfaces } from "node:os";
import { BlockList, isIP, type LookupFunction } from "node:net";
import type { Readable } from "node:stream";
import * as zlib from "node:zlib";

import { LIMITS } from "./limits.js";
import { LENS_VERSION } from "./result.js";

export const USER_AGENT = `MBC-Lens/${LENS_VERSION} (+https://metabuild.city)`;

export type NetErrorCode =
  | "bad_url"
  | "scheme"
  | "credentials"
  | "blocked_host"
  | "blocked_address"
  | "dns"
  | "too_many_redirects"
  | "timeout"
  | "too_large"
  | "transport"
  | "port"
  | "own_address";

export class NetError extends Error {
  override readonly name = "NetError";
  constructor(
    readonly code: NetErrorCode,
    message: string,
  ) {
    super(message);
  }
}

// ---------------------------------------------------------------------------------------------
// Política de direcciones
// ---------------------------------------------------------------------------------------------

const BLOCKED = new BlockList();
// IPv4 (RFC 6890 y afines)
for (const [net, prefix] of [
  ["0.0.0.0", 8], // «esta red»
  ["10.0.0.0", 8], // RFC1918
  ["100.64.0.0", 10], // CGNAT
  ["127.0.0.0", 8], // loopback
  ["169.254.0.0", 16], // link-local (incluye 169.254.169.254, metadata de nubes)
  ["172.16.0.0", 12], // RFC1918
  ["192.0.0.0", 24], // IETF protocol assignments
  ["192.0.2.0", 24], // TEST-NET-1
  ["192.88.99.0", 24], // 6to4 relay anycast
  ["192.168.0.0", 16], // RFC1918
  ["198.18.0.0", 15], // benchmarking
  ["198.51.100.0", 24], // TEST-NET-2
  ["203.0.113.0", 24], // TEST-NET-3
  ["224.0.0.0", 4], // multicast
  ["240.0.0.0", 4], // reservado + broadcast
] as const) {
  BLOCKED.addSubnet(net, prefix, "ipv4");
}
// IPv6: solo aceptamos unicast global (2000::/3) y dentro de él bloqueamos rangos especiales.
const IPV6_GLOBAL = new BlockList();
IPV6_GLOBAL.addSubnet("2000::", 3, "ipv6");
for (const [net, prefix] of [
  ["2001::", 32], // Teredo (encapsula IPv4)
  ["2001:2::", 48], // benchmarking
  ["2001:10::", 28], // ORCHID
  ["2001:20::", 28], // ORCHIDv2
  ["2001:db8::", 32], // documentación
  ["2002::", 16], // 6to4 (encapsula IPv4)
] as const) {
  BLOCKED.addSubnet(net, prefix, "ipv6");
}

/** Expande una IPv6 a 8 hextetos numéricos (acepta `::`, zona `%x` y cola IPv4 punteada). */
function ipv6Hextets(addr: string): number[] | undefined {
  let a = addr.toLowerCase();
  const zone = a.indexOf("%");
  if (zone >= 0) a = a.slice(0, zone);
  const lastColon = a.lastIndexOf(":");
  if (lastColon < 0) return undefined;
  const maybeV4 = a.slice(lastColon + 1);
  if (maybeV4.includes(".")) {
    if (isIP(maybeV4) !== 4) return undefined;
    const o = maybeV4.split(".").map(Number) as [number, number, number, number];
    a = `${a.slice(0, lastColon + 1)}${((o[0] << 8) | o[1]).toString(16)}:${((o[2] << 8) | o[3]).toString(16)}`;
  }
  const halves = a.split("::");
  if (halves.length > 2) return undefined;
  const parse = (s: string) => (s === "" ? [] : s.split(":").map((x) => (/^[0-9a-f]{1,4}$/.test(x) ? parseInt(x, 16) : NaN)));
  const head = parse(halves[0]!);
  if (halves.length === 1) return head.length === 8 && head.every((n) => !Number.isNaN(n)) ? head : undefined;
  const tail = parse(halves[1]!);
  const fill = 8 - head.length - tail.length;
  if (fill < 1) return undefined;
  const out = [...head, ...Array.from({ length: fill }, () => 0), ...tail];
  return out.every((n) => !Number.isNaN(n)) ? out : undefined;
}

/** IPv4 embebida si la IPv6 es mapeada (::ffff:a.b.c.d) o compatible (::a.b.c.d) o NAT64. */
function embeddedIPv4(h: number[]): string | undefined {
  const toV4 = (hi: number, lo: number) => `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`;
  const first5zero = h.slice(0, 5).every((x) => x === 0);
  if (first5zero && (h[5] === 0xffff || h[5] === 0)) return toV4(h[6]!, h[7]!);
  // NAT64 bien conocido 64:ff9b::/96
  if (h[0] === 0x64 && h[1] === 0xff9b && h.slice(2, 6).every((x) => x === 0)) return toV4(h[6]!, h[7]!);
  return undefined;
}

/**
 * true si la dirección es pública y podemos conectarnos. Conservador: ante duda, false.
 */
export function isPublicAddress(address: string): boolean {
  const fam = isIP(address);
  if (fam === 4) return !BLOCKED.check(address, "ipv4");
  if (fam !== 6) return false;
  const h = ipv6Hextets(address);
  if (h === undefined) return false;
  const v4 = embeddedIPv4(h);
  if (v4 !== undefined) return false; // IPv4 envuelta en IPv6: no la aceptamos nunca
  const norm = h.map((x) => x.toString(16)).join(":");
  if (!IPV6_GLOBAL.check(norm, "ipv6")) return false; // fuera de 2000::/3 (::1, fc00::/7, fe80::/10, ff00::/8…)
  return !BLOCKED.check(norm, "ipv6");
}

/** Nombres que nunca resolvemos (atajos a la máquina local o a metadata interna). */
export function isBlockedHostname(host: string): boolean {
  const h = host.toLowerCase().replace(/\.$/, "");
  return (
    h === "" ||
    h === "localhost" ||
    h.endsWith(".localhost") ||
    h.endsWith(".local") ||
    h.endsWith(".internal") ||
    h.endsWith(".home.arpa") ||
    h === "metadata" ||
    !h.includes(".") // nombres sin punto: búsqueda en dominios locales
  );
}

// ---------------------------------------------------------------------------------------------
// Dependencias inyectables
// ---------------------------------------------------------------------------------------------

export interface ResolvedAddress {
  address: string;
  family: 4 | 6;
}

export interface TransportRequest {
  url: URL;
  method: "GET" | "HEAD";
  /** IP YA VALIDADA a la que hay que conectarse. */
  address: ResolvedAddress;
  headers: Record<string, string>;
  signal: AbortSignal;
}

export interface TransportResponse {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  body: Readable;
  /** IP real del socket (defensa en profundidad). */
  remoteAddress?: string;
}

export interface NetDeps {
  resolve(host: string, signal: AbortSignal): Promise<ResolvedAddress[]>;
  transport(req: TransportRequest): Promise<TransportResponse>;
  /** Direcciones propias de esta máquina (default: `os.networkInterfaces()`, leído en cada salto). */
  localAddresses?(): string[];
}

async function realResolve(host: string, signal: AbortSignal): Promise<ResolvedAddress[]> {
  const both = AbortSignal.any([signal, AbortSignal.timeout(LIMITS.net.dnsTimeoutMs)]);
  let onAbort: (() => void) | undefined;
  const aborted = new Promise<never>((_, reject) => {
    onAbort = () => reject(new NetError("dns", `DNS sin respuesta para ${host}`));
    both.addEventListener("abort", onAbort, { once: true });
  });
  try {
    const res = await Promise.race([dnsLookup(host, { all: true, order: "verbatim" }), aborted]);
    return res
      .filter((r) => r.family === 4 || r.family === 6)
      .map((r) => ({ address: r.address, family: r.family as 4 | 6 }));
  } finally {
    if (onAbort) both.removeEventListener("abort", onAbort);
  }
}

function realTransport(req: TransportRequest): Promise<TransportResponse> {
  const mod = req.url.protocol === "https:" ? https : http;
  // `lookup` fijado: el socket conecta a la IP que ya validamos, aunque el DNS cambie.
  const pinned: LookupFunction = (_host, options, cb) => {
    if (options.all) {
      (cb as unknown as (e: null, a: Array<{ address: string; family: number }>) => void)(null, [
        { address: req.address.address, family: req.address.family },
      ]);
    } else {
      cb(null, req.address.address, req.address.family);
    }
  };
  return new Promise((resolve, reject) => {
    const r = mod.request(
      {
        protocol: req.url.protocol,
        hostname: req.url.hostname.replace(/^\[|\]$/g, ""), // SNI y verificación TLS usan el nombre
        port: req.url.port || undefined,
        path: `${req.url.pathname}${req.url.search}`,
        method: req.method,
        headers: req.headers,
        agent: false,
        lookup: pinned,
        signal: req.signal,
        maxHeaderSize: 64 * 1024,
        insecureHTTPParser: false,
      },
      (res) => {
        resolve({
          status: res.statusCode ?? 0,
          headers: res.headers,
          body: res,
          remoteAddress: res.socket?.remoteAddress,
        });
      },
    );
    r.on("error", (e) => reject(e));
    r.end();
  });
}

/** Direcciones de TODAS las interfaces de esta máquina, ahora (la red puede cambiar). */
export function ownAddresses(): string[] {
  const out: string[] = [];
  for (const list of Object.values(networkInterfaces())) {
    for (const a of list ?? []) out.push(a.address);
  }
  return out;
}

export const REAL_NET: NetDeps = { resolve: realResolve, transport: realTransport, localAddresses: ownAddresses };

/** Forma canónica para comparar direcciones (IPv6 expandida, sin zona). */
function canonical(addr: string): string {
  if (isIP(addr) === 6) return ipv6Hextets(addr)?.join(":") ?? addr.toLowerCase();
  return addr;
}

/**
 * true si `address` es una dirección de esta máquina. Cierra el caso «el objetivo ve nuestra IPv6
 * global de origen y redirige a http://[esa-ipv6]:3000/» → servicio local escuchando en `::`
 * (review WALLS #1, Media 4). La IPv6 global es pública para `isPublicAddress`, por eso hace falta.
 */
export function isOwnAddress(address: string, local: string[] = ownAddresses()): boolean {
  const c = canonical(address);
  return local.some((l) => canonical(l) === c);
}

/** Puertos permitidos (review WALLS #1, Baja 7): no mandamos GET a SMTP, Redis, SSH… de terceros. */
export const ALLOWED_PORTS: ReadonlySet<number> = new Set([80, 443, 8080, 8443]);

// ---------------------------------------------------------------------------------------------
// safeFetch
// ---------------------------------------------------------------------------------------------

export interface FetchOptions {
  method?: "GET" | "HEAD";
  /** Tope de bytes del cuerpo (default `LIMITS.net.maxBytes`, nunca mayor). */
  maxBytes?: number;
  /** Deadline total (default `LIMITS.net.timeoutMs`, nunca mayor). */
  timeoutMs?: number;
  /** Qué hacer si el cuerpo supera el tope: cortar y marcar `truncated` (default) o fallar. */
  onTooLarge?: "truncate" | "error";
  /** Valor del header Accept. */
  accept?: string;
  signal?: AbortSignal;
}

export interface RedirectHop {
  from: string;
  status: number;
  to: string;
}

export interface FetchResult {
  /** URL final (tras redirecciones). */
  url: string;
  status: number;
  headers: Record<string, string | string[]>;
  body: Buffer;
  bytes: number;
  truncated: boolean;
  /** `content-encoding` que decodificamos (si hubo). */
  decoded?: string;
  redirects: RedirectHop[];
  /** IP a la que efectivamente nos conectamos. */
  address: string;
}

/** Valida forma de URL (sin red). Lanza NetError. */
export function checkUrl(raw: string | URL): URL {
  let u: URL;
  try {
    u = typeof raw === "string" ? new URL(raw) : new URL(raw.href);
  } catch {
    throw new NetError("bad_url", "URL inválida");
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") throw new NetError("scheme", `esquema no permitido: ${u.protocol}`);
  if (u.username !== "" || u.password !== "") throw new NetError("credentials", "la URL no puede llevar usuario ni clave");
  const port = u.port === "" ? (u.protocol === "https:" ? 443 : 80) : Number(u.port);
  if (!ALLOWED_PORTS.has(port)) throw new NetError("port", `puerto no permitido: ${port} (solo 80, 443, 8080, 8443)`);
  u.hash = "";
  return u;
}

async function vetHost(u: URL, deps: NetDeps, signal: AbortSignal): Promise<ResolvedAddress> {
  const host = u.hostname.replace(/^\[|\]$/g, "");
  const local = deps.localAddresses?.() ?? [];
  const literal = isIP(host);
  if (literal !== 0) {
    if (!isPublicAddress(host)) throw new NetError("blocked_address", `dirección no pública bloqueada: ${host}`);
    if (isOwnAddress(host, local)) throw new NetError("own_address", `dirección propia de esta máquina bloqueada: ${host}`);
    return { address: host, family: literal as 4 | 6 };
  }
  if (isBlockedHostname(host)) throw new NetError("blocked_host", `host bloqueado: ${host}`);
  let addrs: ResolvedAddress[];
  try {
    addrs = await deps.resolve(host, signal);
  } catch (e) {
    if (e instanceof NetError) throw e;
    throw new NetError("dns", `no se pudo resolver ${host}`);
  }
  if (addrs.length === 0) throw new NetError("dns", `sin direcciones para ${host}`);
  // Si CUALQUIER dirección es privada, rechazamos (un atacante podría alternarlas).
  const bad = addrs.find((a) => !isPublicAddress(a.address));
  if (bad !== undefined) throw new NetError("blocked_address", `${host} resuelve a una dirección no pública (${bad.address})`);
  const own = addrs.find((a) => isOwnAddress(a.address, local));
  if (own !== undefined) throw new NetError("own_address", `${host} resuelve a una dirección propia de esta máquina (${own.address})`);
  return addrs[0]!;
}

const REDIRECTS = new Set([301, 302, 303, 307, 308]);

function flattenHeaders(h: Record<string, string | string[] | undefined>): Record<string, string | string[]> {
  const out: Record<string, string | string[]> = {};
  let n = 0;
  for (const [k, v] of Object.entries(h)) {
    if (v === undefined) continue;
    if (++n > LIMITS.net.maxHeaders) break;
    const cap = (s: string) => s.slice(0, LIMITS.net.maxHeaderValueChars);
    out[k.toLowerCase()] = Array.isArray(v) ? v.slice(0, 50).map(cap) : cap(v);
  }
  return out;
}

function decoderFor(encoding: string | undefined): zlib.Gunzip | zlib.Inflate | zlib.BrotliDecompress | undefined {
  switch ((encoding ?? "").trim().toLowerCase()) {
    case "gzip":
    case "x-gzip":
      return zlib.createGunzip();
    case "deflate":
      return zlib.createInflate();
    case "br":
      return zlib.createBrotliDecompress();
    default:
      return undefined;
  }
}

/** Lee el cuerpo con tope; corta el stream apenas se supera (también tras descomprimir). */
async function readCapped(
  body: Readable,
  encoding: string | undefined,
  maxBytes: number,
): Promise<{ buf: Buffer; truncated: boolean; decoded?: string }> {
  const decoder = decoderFor(encoding);
  const source: Readable = decoder ? body.pipe(decoder) : body;
  const chunks: Buffer[] = [];
  let total = 0;
  let truncated = false;
  try {
    for await (const chunk of source as AsyncIterable<Buffer>) {
      const room = maxBytes - total;
      if (chunk.length > room) {
        if (room > 0) chunks.push(chunk.subarray(0, room));
        total += Math.max(room, 0);
        truncated = true;
        break;
      }
      chunks.push(chunk);
      total += chunk.length;
    }
  } finally {
    body.destroy();
    decoder?.destroy();
  }
  const out: { buf: Buffer; truncated: boolean; decoded?: string } = { buf: Buffer.concat(chunks, total), truncated };
  if (decoder) out.decoded = (encoding ?? "").trim().toLowerCase();
  return out;
}

/**
 * GET/HEAD seguro. Lanza `NetError` ante cualquier violación de política.
 * Los mensajes de error pueden incluir hosts del objetivo: quien los muestre debe pasarlos por
 * `clean()` (runTool ya lo hace).
 */
export async function safeFetch(rawUrl: string, opts: FetchOptions = {}, deps: NetDeps = REAL_NET): Promise<FetchResult> {
  const maxBytes = Math.min(opts.maxBytes ?? LIMITS.net.maxBytes, LIMITS.net.maxBytes);
  const timeoutMs = Math.min(opts.timeoutMs ?? LIMITS.net.timeoutMs, LIMITS.net.timeoutMs);
  const deadline = AbortSignal.timeout(timeoutMs);
  const signal = opts.signal ? AbortSignal.any([opts.signal, deadline]) : deadline;

  let url = checkUrl(rawUrl);
  let method: "GET" | "HEAD" = opts.method ?? "GET";
  const redirects: RedirectHop[] = [];

  try {
    for (let hop = 0; ; hop++) {
      const address = await vetHost(url, deps, signal);
      const res = await deps.transport({
        url,
        method,
        address,
        signal,
        headers: {
          "user-agent": USER_AGENT,
          accept: opts.accept ?? "*/*",
          "accept-encoding": "gzip, deflate, br",
          connection: "close",
        },
      });

      // Defensa en profundidad: el socket debe haber ido a una IP pública.
      if (
        res.remoteAddress !== undefined &&
        (!isPublicAddress(res.remoteAddress) || isOwnAddress(res.remoteAddress, deps.localAddresses?.() ?? []))
      ) {
        res.body.destroy();
        throw new NetError("blocked_address", `conexión terminó en dirección no pública (${res.remoteAddress})`);
      }

      const location = res.headers.location;
      if (REDIRECTS.has(res.status) && typeof location === "string" && location !== "") {
        res.body.destroy();
        if (hop >= LIMITS.net.maxRedirects) {
          throw new NetError("too_many_redirects", `más de ${LIMITS.net.maxRedirects} redirecciones`);
        }
        let next: URL;
        try {
          next = checkUrl(new URL(location, url));
        } catch (e) {
          throw e instanceof NetError ? e : new NetError("bad_url", "redirección a URL inválida");
        }
        redirects.push({ from: url.href, status: res.status, to: next.href });
        if (res.status === 303) method = method === "HEAD" ? "HEAD" : "GET";
        url = next;
        continue;
      }

      const headers = flattenHeaders(res.headers);
      if (method === "HEAD") {
        res.body.destroy();
        return { url: url.href, status: res.status, headers, body: Buffer.alloc(0), bytes: 0, truncated: false, redirects, address: address.address };
      }

      // Si el servidor declara un tamaño mayor al tope y se pidió fallar, ni siquiera leemos.
      const declared = Number(headers["content-length"]);
      if (opts.onTooLarge === "error" && Number.isFinite(declared) && declared > maxBytes) {
        res.body.destroy();
        throw new NetError("too_large", `el recurso declara ${declared} bytes (tope ${maxBytes})`);
      }

      const enc = typeof headers["content-encoding"] === "string" ? headers["content-encoding"] : undefined;
      const { buf, truncated, decoded } = await readCapped(res.body, enc, maxBytes);
      if (truncated && opts.onTooLarge === "error") throw new NetError("too_large", `el recurso supera el tope de ${maxBytes} bytes`);
      const out: FetchResult = { url: url.href, status: res.status, headers, body: buf, bytes: buf.length, truncated, redirects, address: address.address };
      if (decoded !== undefined) out.decoded = decoded;
      return out;
    }
  } catch (e) {
    if (e instanceof NetError) throw e;
    if (deadline.aborted) throw new NetError("timeout", `se superó el deadline de ${timeoutMs} ms`);
    if (opts.signal?.aborted) throw new NetError("timeout", "cancelado");
    throw new NetError("transport", e instanceof Error ? `fallo de red: ${e.message}` : "fallo de red");
  }
}
