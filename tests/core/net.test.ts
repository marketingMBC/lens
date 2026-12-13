import * as http from "node:http";
import type { AddressInfo } from "node:net";
import { Readable } from "node:stream";
import * as zlib from "node:zlib";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

import {
  checkUrl,
  isBlockedHostname,
  isOwnAddress,
  isPublicAddress,
  type NetDeps,
  REAL_NET,
  type ResolvedAddress,
  safeFetch,
  type TransportRequest,
  type TransportResponse,
  USER_AGENT,
} from "../../src/core/net.js";

describe("isPublicAddress (§2.5)", () => {
  it.each([
    "127.0.0.1",
    "127.1.2.3",
    "10.0.0.1",
    "172.16.0.1",
    "172.31.255.255",
    "192.168.1.1",
    "169.254.169.254",
    "169.254.0.1",
    "100.64.0.1",
    "100.127.255.255",
    "0.0.0.0",
    "224.0.0.1",
    "239.255.255.250",
    "255.255.255.255",
    "198.18.0.1",
    "::1",
    "::",
    "fe80::1",
    "fe80::1%en0",
    "fc00::1",
    "fd12:3456::1",
    "ff02::1",
    "::ffff:127.0.0.1",
    "::ffff:7f00:1",
    "::ffff:169.254.169.254",
    "::ffff:8.8.8.8",
    "::127.0.0.1",
    "64:ff9b::7f00:1",
    "2002:7f00:1::1",
    "2001::1",
    "2001:db8::1",
    "fec0::1",
    "no-es-ip",
  ])("bloquea %s", (ip) => {
    expect(isPublicAddress(ip)).toBe(false);
  });

  it.each(["8.8.8.8", "1.1.1.1", "76.76.21.21", "172.32.0.1", "100.128.0.1", "2606:4700:4700::1111", "2a00:1450:4001:80b::200e"])(
    "permite %s",
    (ip) => {
      expect(isPublicAddress(ip)).toBe(true);
    },
  );

  it("nombres locales bloqueados", () => {
    for (const h of ["localhost", "foo.localhost", "printer.local", "metadata.google.internal", "intranet", "router.home.arpa"]) {
      expect(isBlockedHostname(h)).toBe(true);
    }
    expect(isBlockedHostname("metabuild.city")).toBe(false);
  });
});

// ------------------------------------------------------------------------------------------
// safeFetch con dependencias falsas: DNS y transporte simulados, la POLÍTICA es la real.
// ------------------------------------------------------------------------------------------

type Route = { status: number; headers?: Record<string, string>; body?: Buffer | Readable; remoteAddress?: string };

function fakeNet(dns: Record<string, string[]>, routes: Record<string, Route>, local: string[] = []) {
  const calls: TransportRequest[] = [];
  const deps: NetDeps = {
    localAddresses: () => local,
    async resolve(host): Promise<ResolvedAddress[]> {
      const ips = dns[host];
      if (!ips) throw new Error("NXDOMAIN");
      return ips.map((address) => ({ address, family: address.includes(":") ? 6 : 4 }));
    },
    async transport(req): Promise<TransportResponse> {
      calls.push(req);
      const r = routes[req.url.href];
      if (!r) throw new Error(`ruta no esperada ${req.url.href}`);
      const body = r.body instanceof Readable ? r.body : Readable.from([r.body ?? Buffer.alloc(0)]);
      return { status: r.status, headers: r.headers ?? {}, body, remoteAddress: r.remoteAddress ?? req.address.address };
    },
  };
  return { deps, calls };
}

const PUBLIC = "93.184.215.14";

describe("safeFetch: anti-SSRF", () => {
  it.each(["http://127.0.0.1/", "http://[::1]/", "http://169.254.169.254/latest/meta-data/", "http://10.0.0.1:8080/", "http://1.1.1.1:22/", "http://1.1.1.1:6379/", "https://1.1.1.1:25/", "http://[::ffff:127.0.0.1]/", "http://0.0.0.0/", "http://2130706433/"])(
    "rechaza la IP literal %s sin conectar",
    async (url) => {
      const { deps, calls } = fakeNet({}, {});
      await expect(safeFetch(url, {}, deps)).rejects.toMatchObject({ name: "NetError" });
      expect(calls).toHaveLength(0);
    },
  );

  it("rechaza localhost por nombre", async () => {
    const { deps, calls } = fakeNet({ localhost: ["127.0.0.1"] }, {});
    await expect(safeFetch("http://localhost/", {}, deps)).rejects.toMatchObject({ code: "blocked_host" });
    expect(calls).toHaveLength(0);
  });

  it("rechaza un host cuyo DNS resuelve a una IP privada", async () => {
    const { deps, calls } = fakeNet({ "evil.example.com": ["10.1.2.3"] }, {});
    await expect(safeFetch("https://evil.example.com/", {}, deps)).rejects.toMatchObject({ code: "blocked_address" });
    expect(calls).toHaveLength(0);
  });

  it("rechaza si CUALQUIER dirección del DNS es privada (pública + 169.254.169.254)", async () => {
    const { deps } = fakeNet({ "mixto.example.com": [PUBLIC, "169.254.169.254"] }, {});
    await expect(safeFetch("https://mixto.example.com/", {}, deps)).rejects.toMatchObject({ code: "blocked_address" });
  });

  it.each([
    ["http://127.0.0.1/admin", "blocked_address"],
    ["http://169.254.169.254/latest/meta-data/iam/", "blocked_address"],
    ["http://[::1]:8080/", "blocked_address"],
    ["http://1.1.1.1:6379/", "port"],
    ["http://interno.example.com/", "blocked_address"],
    ["file:///etc/passwd", "scheme"],
    ["gopher://example.com/", "scheme"],
    ["http://user:pass@example.org/", "credentials"],
  ])("redirección a %s se bloquea (%s)", async (target, code) => {
    const { deps, calls } = fakeNet(
      { "publico.example.com": [PUBLIC], "interno.example.com": ["192.168.0.10"] },
      { "https://publico.example.com/": { status: 302, headers: { location: target } } },
    );
    await expect(safeFetch("https://publico.example.com/", {}, deps)).rejects.toMatchObject({ code });
    expect(calls).toHaveLength(1); // nunca se conectó al destino de la redirección
  });

  it("sigue redirecciones públicas, relativas, y registra los saltos", async () => {
    const { deps } = fakeNet(
      { "a.example.com": [PUBLIC], "b.example.com": [PUBLIC] },
      {
        "https://a.example.com/": { status: 301, headers: { location: "https://b.example.com/x" } },
        "https://b.example.com/x": { status: 302, headers: { location: "/final?q=1" } },
        "https://b.example.com/final?q=1": { status: 200, body: Buffer.from("listo") },
      },
    );
    const r = await safeFetch("https://a.example.com/", {}, deps);
    expect(r.status).toBe(200);
    expect(r.url).toBe("https://b.example.com/final?q=1");
    expect(r.body.toString()).toBe("listo");
    expect(r.redirects.map((h) => h.status)).toEqual([301, 302]);
  });

  it("máximo 5 redirecciones", async () => {
    const routes: Record<string, Route> = {};
    for (let i = 0; i < 7; i++) routes[`https://a.example.com/${i}`] = { status: 302, headers: { location: `/${i + 1}` } };
    const { deps, calls } = fakeNet({ "a.example.com": [PUBLIC] }, routes);
    await expect(safeFetch("https://a.example.com/0", {}, deps)).rejects.toMatchObject({ code: "too_many_redirects" });
    expect(calls).toHaveLength(6);
  });

  it("si el socket terminó en una IP privada (rebinding), se rechaza", async () => {
    const { deps } = fakeNet(
      { "rebind.example.com": [PUBLIC] },
      { "https://rebind.example.com/": { status: 200, body: Buffer.from("x"), remoteAddress: "127.0.0.1" } },
    );
    await expect(safeFetch("https://rebind.example.com/", {}, deps)).rejects.toMatchObject({ code: "blocked_address" });
  });

  it("solo GET/HEAD, sin cookies ni credenciales, con User-Agent de MBC Lens", async () => {
    const { deps, calls } = fakeNet({ "a.example.com": [PUBLIC] }, { "https://a.example.com/": { status: 200, headers: { "set-cookie": "s=1" } } });
    const r = await safeFetch("https://a.example.com/", { method: "HEAD" }, deps);
    expect(calls[0]!.method).toBe("HEAD");
    const sent = Object.keys(calls[0]!.headers).map((k) => k.toLowerCase());
    expect(sent).not.toContain("cookie");
    expect(sent).not.toContain("authorization");
    expect(calls[0]!.headers["user-agent"]).toBe(USER_AGENT);
    expect(USER_AGENT).toMatch(/^MBC-Lens\/\d+\.\d+\.\d+ \(\+https:\/\/metabuild\.city\)$/);
    expect(r.headers["set-cookie"]).toBeDefined(); // se reporta, nunca se reenvía
  });

  it("corta el cuerpo al tope de bytes (streaming)", async () => {
    const big = Readable.from((function* () {
      for (let i = 0; i < 1000; i++) yield Buffer.alloc(1024, 1);
    })());
    const { deps } = fakeNet({ "a.example.com": [PUBLIC] }, { "https://a.example.com/": { status: 200, body: big } });
    const r = await safeFetch("https://a.example.com/", { maxBytes: 10_000 }, deps);
    expect(r.truncated).toBe(true);
    expect(r.bytes).toBe(10_000);
  });

  it("onTooLarge=error falla por content-length declarado o por cuerpo real", async () => {
    const { deps } = fakeNet(
      { "a.example.com": [PUBLIC] },
      {
        "https://a.example.com/decl": { status: 200, headers: { "content-length": "999999999" }, body: Buffer.from("x") },
        "https://a.example.com/real": { status: 200, body: Buffer.alloc(5000) },
      },
    );
    await expect(safeFetch("https://a.example.com/decl", { onTooLarge: "error", maxBytes: 1000 }, deps)).rejects.toMatchObject({ code: "too_large" });
    await expect(safeFetch("https://a.example.com/real", { onTooLarge: "error", maxBytes: 1000 }, deps)).rejects.toMatchObject({ code: "too_large" });
  });

  it("bomba gzip: el tope se aplica a los bytes DESCOMPRIMIDOS", async () => {
    const bomb = zlib.gzipSync(Buffer.alloc(50 * 1024 * 1024)); // 50 MiB de ceros → ~50 KiB
    const { deps } = fakeNet(
      { "a.example.com": [PUBLIC] },
      { "https://a.example.com/": { status: 200, headers: { "content-encoding": "gzip" }, body: bomb } },
    );
    const r = await safeFetch("https://a.example.com/", { maxBytes: 100_000 }, deps);
    expect(r.decoded).toBe("gzip");
    expect(r.truncated).toBe(true);
    expect(r.bytes).toBe(100_000);
  });

  it("deadline: un servidor que no responde se corta", async () => {
    const deps: NetDeps = {
      resolve: async () => [{ address: PUBLIC, family: 4 }],
      transport: (req) =>
        new Promise((_, reject) => {
          req.signal.addEventListener("abort", () => reject(new Error("abortado")));
        }),
    };
    await expect(safeFetch("https://lento.example.com/", { timeoutMs: 200 }, deps)).rejects.toMatchObject({ code: "timeout" });
  });
});

describe("puertos y direcciones propias (review WALLS #1, Media 4 y Baja 7)", () => {
  it("solo 80, 443, 8080 y 8443", () => {
    for (const ok of ["http://a.example.com/", "https://a.example.com/", "http://a.example.com:8080/", "https://a.example.com:8443/", "https://a.example.com:443/"]) {
      expect(() => checkUrl(ok)).not.toThrow();
    }
    for (const bad of ["http://a.example.com:22/", "http://a.example.com:6379/", "https://a.example.com:8444/", "http://a.example.com:25/"]) {
      expect(() => checkUrl(bad)).toThrow(/puerto no permitido/);
    }
  });

  const OWN6 = "2a00:1450:4001:80b::abcd"; // IPv6 global «propia» simulada (pública para isPublicAddress)
  it("isOwnAddress compara en forma canónica (IPv6 expandida, sin zona)", () => {
    expect(isPublicAddress(OWN6)).toBe(true);
    expect(isOwnAddress("2a00:1450:4001:080b:0:0:0:abcd", [OWN6])).toBe(true);
    expect(isOwnAddress(OWN6, ["fe80::1%en0", "192.168.1.10"])).toBe(false);
    expect(isOwnAddress("127.0.0.1")).toBe(true); // interfaz real lo0
  });

  it("redirección a la IPv6 global propia se bloquea sin conectar", async () => {
    const { deps, calls } = fakeNet(
      { "publico.example.com": [PUBLIC] },
      { "https://publico.example.com/": { status: 302, headers: { location: `http://[${OWN6}]:8080/` } } },
      [OWN6],
    );
    await expect(safeFetch("https://publico.example.com/", {}, deps)).rejects.toMatchObject({ code: "own_address" });
    expect(calls).toHaveLength(1);
  });

  it("un nombre que resuelve a la IP propia se bloquea", async () => {
    const { deps, calls } = fakeNet({ "yo.example.com": [OWN6] }, {}, [OWN6]);
    await expect(safeFetch("https://yo.example.com/", {}, deps)).rejects.toMatchObject({ code: "own_address" });
    expect(calls).toHaveLength(0);
  });

  it("si el socket terminó en una IP propia, se rechaza", async () => {
    const { deps } = fakeNet(
      { "a.example.com": [PUBLIC] },
      { "https://a.example.com/": { status: 200, body: Buffer.from("x"), remoteAddress: OWN6 } },
      [OWN6],
    );
    await expect(safeFetch("https://a.example.com/", {}, deps)).rejects.toMatchObject({ code: "blocked_address" });
  });
});

describe("transporte real: conecta a la IP validada (lookup fijado)", () => {
  let server: http.Server;
  let port: number;
  const seen = vi.fn();
  beforeAll(async () => {
    server = http.createServer((req, res) => {
      seen(req.headers.host, req.headers.cookie, req.method);
      res.end("pinned");
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
    port = (server.address() as AddressInfo).port;
  });
  afterAll(() => new Promise<void>((r) => server.close(() => r())));

  it("usa la IP fijada aunque el nombre no resuelva", async () => {
    // Se llama al transporte directo (la política bloquearía 127.0.0.1): prueba solo el pinning.
    const res = await REAL_NET.transport({
      url: new URL(`http://no-existe.invalid:${port}/x`),
      method: "GET",
      address: { address: "127.0.0.1", family: 4 },
      headers: { "user-agent": USER_AGENT },
      signal: AbortSignal.timeout(5000),
    });
    const chunks: Buffer[] = [];
    for await (const c of res.body) chunks.push(c as Buffer);
    expect(Buffer.concat(chunks).toString()).toBe("pinned");
    expect(seen).toHaveBeenCalledWith(`no-existe.invalid:${port}`, undefined, "GET");
  });
});
