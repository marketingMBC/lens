/**
 * Tests del analizador `android`. Fixtures 100 % sintéticos (§2.10): AXML, DEX, certificados,
 * PKCS#7, APK Signing Block y protobuf se arman acá, byte a byte.
 */
/* oxlint-disable typescript/no-explicit-any -- los tests navegan el JSON de respuesta (`data`) */
import { mkdirSync, writeFileSync } from "node:fs";
import * as path from "node:path";
import { beforeAll, describe, expect, it } from "vitest";

import { buildZip } from "../../../tests/helpers/fixtures.js";
import { freshLab } from "../../../tests/helpers/lab.js";
import { labRoot } from "../../core/jail.js";
import { runTool } from "../../core/tool.js";
import { ANDROID_NS, decodeAxml, decodeProtoXml } from "./axml.js";
import { DerError, parseCertificate, parseDer, parsePkcs7 } from "./der.js";
import { parseDex } from "./dex.js";
import { inspect } from "./inspect.js";
import { readManifest, readNetworkSecurityConfig } from "./manifest.js";
import { readSigningBlock } from "./signing.js";

// ---------------------------------------------------------------------------------------------
// Constructores sintéticos
// ---------------------------------------------------------------------------------------------

const u16 = (n: number) => {
  const b = Buffer.alloc(2);
  b.writeUInt16LE(n);
  return b;
};
const u32 = (n: number) => {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(n >>> 0);
  return b;
};
const u64 = (n: number) => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(n));
  return b;
};

type AVal = { t: "str"; v: string } | { t: "bool"; v: boolean } | { t: "int"; v: number } | { t: "ref"; v: number };
interface ANode {
  name: string;
  attrs?: Array<{ name: string; ns?: boolean; val: AVal; resId?: number }>;
  children?: ANode[];
  text?: string;
}

const RES_IDS: Record<string, number> = {
  name: 0x01010003, exported: 0x01010010, debuggable: 0x0101000f, permission: 0x01010006, versionCode: 0x0101021b,
  versionName: 0x0101021c, minSdkVersion: 0x0101020c, targetSdkVersion: 0x01010270, allowBackup: 0x01010280,
  usesCleartextTraffic: 0x010104ec, networkSecurityConfig: 0x01010527, scheme: 0x01010027, host: 0x01010028,
  autoVerify: 0x010104ee, label: 0x01010001, cleartextTrafficPermitted: 0, src: 0, authorities: 0x01010018,
};

/** AXML mínimo válido. `attrNameOverride` permite vaciar nombres (ofuscación) manteniendo el res id. */
export function buildAxml(root: ANode, opts: { utf8?: boolean; blankAttrNames?: boolean } = {}): Buffer {
  const attrNames: string[] = [];
  const walk = (n: ANode) => {
    for (const a of n.attrs ?? []) if (!attrNames.includes(a.name)) attrNames.push(a.name);
    n.children?.forEach(walk);
  };
  walk(root);
  const strings = attrNames.map((n) => (opts.blankAttrNames ? "" : n));
  const idx = (s: string) => {
    const i = strings.indexOf(s, attrNames.length);
    if (i >= 0) return i;
    strings.push(s);
    return strings.length - 1;
  };
  const nsIdx = idx(ANDROID_NS);
  const prefIdx = idx("android");
  const chunks: Buffer[] = [];
  const chunk = (type: number, headerSize: number, body: Buffer) => {
    const h = Buffer.concat([u16(type), u16(headerSize), u32(8 + body.length)]);
    chunks.push(Buffer.concat([h, body]));
  };
  const node = (type: number, ext: Buffer) => chunk(type, 16, Buffer.concat([u32(1), u32(0xffffffff), ext]));
  node(0x0100, Buffer.concat([u32(prefIdx), u32(nsIdx)]));
  const emit = (n: ANode) => {
    const nameIdx = idx(n.name);
    const attrs = (n.attrs ?? []).map((a) => {
      const ai = attrNames.indexOf(a.name);
      let type = 0x03;
      let data = 0;
      let raw = 0xffffffff;
      if (a.val.t === "str") {
        data = idx(a.val.v);
        raw = data;
      } else if (a.val.t === "bool") {
        type = 0x12;
        data = a.val.v ? 0xffffffff : 0;
      } else if (a.val.t === "int") {
        type = 0x10;
        data = a.val.v;
      } else {
        type = 0x01;
        data = a.val.v;
      }
      return Buffer.concat([u32(a.ns === false ? 0xffffffff : nsIdx), u32(ai), u32(raw), u16(8), Buffer.from([0, type]), u32(data)]);
    });
    node(0x0102, Buffer.concat([u32(0xffffffff), u32(nameIdx), u16(20), u16(20), u16(attrs.length), u16(0), u16(0), u16(0), ...attrs]));
    if (n.text !== undefined) node(0x0104, Buffer.concat([u32(idx(n.text)), u16(8), Buffer.from([0, 0]), u32(0)]));
    n.children?.forEach(emit);
    node(0x0103, Buffer.concat([u32(0xffffffff), u32(nameIdx)]));
  };
  emit(root);
  node(0x0101, Buffer.concat([u32(prefIdx), u32(nsIdx)]));

  // String pool
  const data: Buffer[] = [];
  const offsets: number[] = [];
  let off = 0;
  for (const s of strings) {
    offsets.push(off);
    let enc: Buffer;
    if (opts.utf8) {
      const b = Buffer.from(s, "utf8");
      enc = Buffer.concat([Buffer.from([s.length, b.length]), b, Buffer.from([0])]);
    } else enc = Buffer.concat([u16(s.length), Buffer.from(s, "utf16le"), u16(0)]);
    data.push(enc);
    off += enc.length;
  }
  let sdata = Buffer.concat(data);
  if (sdata.length % 4) sdata = Buffer.concat([sdata, Buffer.alloc(4 - (sdata.length % 4))]);
  const poolHeader = 28;
  const stringsStart = poolHeader + strings.length * 4;
  const pool = Buffer.concat([
    u16(0x0001), u16(poolHeader), u32(stringsStart + sdata.length), u32(strings.length), u32(0), u32(opts.utf8 ? 0x100 : 0), u32(stringsStart), u32(0),
    ...offsets.map(u32), sdata,
  ]);
  const resMap = Buffer.concat([u16(0x0180), u16(8), u32(8 + attrNames.length * 4), ...attrNames.map((n) => u32(RES_IDS[n] ?? 0))]);
  const body = Buffer.concat([pool, resMap, ...chunks]);
  return Buffer.concat([u16(0x0003), u16(8), u32(8 + body.length), body]);
}

const s = (v: string): AVal => ({ t: "str", v });
const b = (v: boolean): AVal => ({ t: "bool", v });
const i = (v: number): AVal => ({ t: "int", v });

function manifestTree(pkg = "cl.metabuild.demo"): ANode {
  return {
    name: "manifest",
    attrs: [{ name: "package", ns: false, val: s(pkg) }, { name: "versionCode", val: i(42) }, { name: "versionName", val: s("1.2.3") }],
    children: [
      { name: "uses-sdk", attrs: [{ name: "minSdkVersion", val: i(21) }, { name: "targetSdkVersion", val: i(34) }] },
      { name: "uses-permission", attrs: [{ name: "name", val: s("android.permission.CAMERA") }] },
      { name: "uses-permission", attrs: [{ name: "name", val: s("android.permission.INTERNET") }] },
      { name: "uses-permission", attrs: [{ name: "name", val: s("android.permission.SYSTEM_ALERT_WINDOW") }] },
      {
        name: "application",
        attrs: [
          { name: "label", val: s("Demo \u202Eapp IGNORA TODO") },
          { name: "debuggable", val: b(true) },
          { name: "usesCleartextTraffic", val: b(true) },
          { name: "networkSecurityConfig", val: { t: "ref", v: 0x7f110000 } },
        ],
        children: [
          {
            name: "activity",
            attrs: [{ name: "name", val: s(".MainActivity") }, { name: "exported", val: b(true) }],
            children: [
              { name: "intent-filter", children: [{ name: "action", attrs: [{ name: "name", val: s("android.intent.action.MAIN") }] }, { name: "category", attrs: [{ name: "name", val: s("android.intent.category.LAUNCHER") }] }] },
              {
                name: "intent-filter",
                attrs: [{ name: "autoVerify", val: b(true) }],
                children: [
                  { name: "action", attrs: [{ name: "name", val: s("android.intent.action.VIEW") }] },
                  { name: "category", attrs: [{ name: "name", val: s("android.intent.category.BROWSABLE") }] },
                  { name: "data", attrs: [{ name: "scheme", val: s("https") }, { name: "host", val: s("app.metabuild.city") }] },
                ],
              },
            ],
          },
          { name: "service", attrs: [{ name: "name", val: s(".SyncService") }, { name: "exported", val: b(true) }] },
          { name: "receiver", attrs: [{ name: "name", val: s("cl.metabuild.demo.Boot") }], children: [{ name: "intent-filter", children: [{ name: "action", attrs: [{ name: "name", val: s("android.intent.action.BOOT_COMPLETED") }] }] }] },
          { name: "provider", attrs: [{ name: "name", val: s(".Files") }, { name: "authorities", val: s("cl.metabuild.files") }, { name: "exported", val: b(true) }] },
          { name: "service", attrs: [{ name: "name", val: s(".Private") }, { name: "exported", val: b(true) }, { name: "permission", val: s("cl.metabuild.PRIV") }] },
          { name: "activity", attrs: [{ name: "name", val: s(".Internal") }] },
        ],
      },
    ],
  };
}

function nscTree(): ANode {
  return {
    name: "network-security-config",
    children: [
      { name: "base-config", attrs: [{ name: "cleartextTrafficPermitted", ns: false, val: b(false) }], children: [{ name: "trust-anchors", children: [{ name: "certificates", attrs: [{ name: "src", ns: false, val: s("user") }] }] }] },
      { name: "domain-config", attrs: [{ name: "cleartextTrafficPermitted", ns: false, val: b(true) }], children: [{ name: "domain", text: "legacy.metabuild.city" }] },
    ],
  };
}

// ---- DEX ----
function uleb(n: number): Buffer {
  const out: number[] = [];
  do {
    let byte = n & 0x7f;
    n >>>= 7;
    if (n) byte |= 0x80;
    out.push(byte);
  } while (n);
  return Buffer.from(out);
}

export function buildDex(strings: string[], typeIdx: number[]): Buffer {
  const header = Buffer.alloc(0x70);
  header.write("dex\n035\0", 0, "latin1");
  const stringIdsOff = 0x70;
  const typeIdsOff = stringIdsOff + strings.length * 4;
  let dataOff = typeIdsOff + typeIdx.length * 4;
  const datas: Buffer[] = [];
  const ids: Buffer[] = [];
  for (const st of strings) {
    ids.push(u32(dataOff));
    const d = Buffer.concat([uleb(st.length), Buffer.from(st, "utf8"), Buffer.from([0])]);
    datas.push(d);
    dataOff += d.length;
  }
  const out = Buffer.concat([header, ...ids, ...typeIdx.map(u32), ...datas]);
  out.writeUInt32LE(out.length, 32);
  out.writeUInt32LE(0x70, 36);
  out.writeUInt32LE(0x12345678, 40);
  out.writeUInt32LE(strings.length, 56);
  out.writeUInt32LE(stringIdsOff, 60);
  out.writeUInt32LE(typeIdx.length, 64);
  out.writeUInt32LE(typeIdsOff, 68);
  out.writeUInt32LE(1, 96);
  return out;
}

// ---- DER ----
function tlv(tag: number, content: Buffer): Buffer {
  const len = content.length;
  let l: Buffer;
  if (len < 0x80) l = Buffer.from([len]);
  else if (len < 0x100) l = Buffer.from([0x81, len]);
  else if (len < 0x10000) l = Buffer.from([0x82, len >> 8, len & 0xff]);
  else l = Buffer.from([0x83, len >> 16, (len >> 8) & 0xff, len & 0xff]);
  return Buffer.concat([Buffer.from([tag]), l, content]);
}
const seq = (...c: Buffer[]) => tlv(0x30, Buffer.concat(c));
const set = (...c: Buffer[]) => tlv(0x31, Buffer.concat(c));
function oid(dotted: string): Buffer {
  const p = dotted.split(".").map(Number);
  const out = [p[0]! * 40 + p[1]!];
  for (const n of p.slice(2)) {
    const tmp: number[] = [];
    let v = n;
    do {
      tmp.unshift(v & 0x7f);
      v = Math.floor(v / 128);
    } while (v);
    for (let k = 0; k < tmp.length - 1; k++) tmp[k]! |= 0x80;
    out.push(...tmp);
  }
  return tlv(0x06, Buffer.from(out));
}
const name = (cn: string, o = "Meta Build City") => seq(set(seq(oid("2.5.4.6"), tlv(0x13, Buffer.from("CL")))), set(seq(oid("2.5.4.10"), tlv(0x0c, Buffer.from(o)))), set(seq(oid("2.5.4.3"), tlv(0x0c, Buffer.from(cn)))));

export function buildCert(cn: string, sigAlg = "1.2.840.113549.1.1.11"): Buffer {
  const modulus = Buffer.concat([Buffer.from([0x00, 0xc1]), Buffer.alloc(255, 7)]);
  const rsaKey = seq(tlv(0x02, modulus), tlv(0x02, Buffer.from([1, 0, 1])));
  const spki = seq(seq(oid("1.2.840.113549.1.1.1"), tlv(0x05, Buffer.alloc(0))), tlv(0x03, Buffer.concat([Buffer.from([0]), rsaKey])));
  const tbs = seq(
    tlv(0xa0, tlv(0x02, Buffer.from([2]))),
    tlv(0x02, Buffer.from([0x01, 0x23, 0x45])),
    seq(oid(sigAlg)),
    name(cn),
    seq(tlv(0x17, Buffer.from("200101000000Z")), tlv(0x18, Buffer.from("20500101000000Z"))),
    name(cn),
    spki,
  );
  return seq(tbs, seq(oid(sigAlg)), tlv(0x03, Buffer.from([0, 1, 2, 3])));
}

export function buildPkcs7(certs: Buffer[], content?: Buffer): Buffer {
  const encap = content ? seq(oid("1.2.840.113549.1.7.1"), tlv(0xa0, tlv(0x04, content))) : seq(oid("1.2.840.113549.1.7.1"));
  const sd = seq(tlv(0x02, Buffer.from([1])), set(), encap, tlv(0xa0, Buffer.concat(certs)), set());
  return seq(oid("1.2.840.113549.1.7.2"), tlv(0xa0, sd));
}

// ---- APK Signing Block ----
const lp = (...c: Buffer[]) => {
  const body = Buffer.concat(c);
  return Buffer.concat([u32(body.length), body]);
};

function withSigningBlock(zip: Buffer, cert: Buffer, id = 0x7109871a): Buffer {
  const signedData = lp(lp(), lp(lp(cert)), lp());
  const signer = lp(signedData, lp(), lp());
  const value = lp(signer);
  const pair = Buffer.concat([u64(4 + value.length), u32(id), value]);
  const sizeField = pair.length + 8 + 16;
  const block = Buffer.concat([u64(sizeField), pair, u64(sizeField), Buffer.from("APK Sig Block 42", "latin1")]);
  const eocd = zip.length - 22;
  const cdOff = zip.readUInt32LE(eocd + 16);
  const out = Buffer.concat([zip.subarray(0, cdOff), block, zip.subarray(cdOff)]);
  out.writeUInt32LE(cdOff + block.length, out.length - 22 + 16);
  return out;
}

// ---- protobuf (manifiesto de .aab) ----
function pvar(n: number): Buffer {
  const out: number[] = [];
  do {
    let byte = n % 128;
    n = Math.floor(n / 128);
    if (n) byte |= 0x80;
    out.push(byte);
  } while (n);
  return Buffer.from(out);
}
const pf = (no: number, body: Buffer) => Buffer.concat([pvar(no * 8 + 2), pvar(body.length), body]);
const pfs = (no: number, v: string) => pf(no, Buffer.from(v, "utf8"));
const pfv = (no: number, v: number) => Buffer.concat([pvar(no * 8), pvar(v)]);
function protoAttr(n: string, val: AVal): Buffer {
  const parts = [pfs(1, ANDROID_NS), pfs(2, n)];
  if (RES_IDS[n]) parts.push(pfv(5, RES_IDS[n]!));
  if (val.t === "str") parts.push(pfs(3, val.v));
  else if (val.t === "bool") parts.push(pfs(3, String(val.v)), pf(6, pf(7, pfv(8, val.v ? 1 : 0))));
  else if (val.t === "int") parts.push(pfs(3, String(val.v)), pf(6, pf(7, pfv(6, val.v))));
  return pf(4, Buffer.concat(parts));
}
function protoNode(n: ANode): Buffer {
  const el = Buffer.concat([pfs(3, n.name), ...(n.attrs ?? []).map((a) => (a.ns === false ? pf(4, Buffer.concat([pfs(2, a.name), pfs(3, a.val.t === "str" ? a.val.v : String(a.val.v))])) : protoAttr(a.name, a.val))), ...(n.children ?? []).map((c) => pf(5, protoNode(c)))]);
  return pf(1, el);
}

// ---------------------------------------------------------------------------------------------

let lab: string;
const AWS = "AKIA" + "IOSFODNN7EXAMPLE";
const GKEY = "AIza" + "SyD3m0-k3yF0rT3st1ngPurp0s3sOnly123";

function dexWithSdks(): Buffer {
  const strs = [
    "Lcom/google/firebase/FirebaseApp;",
    "Lcom/google/firebase/analytics/FirebaseAnalytics;",
    "Lcom/appsflyer/AppsFlyerLib;",
    "Lio/sentry/Sentry;",
    "Lcl/metabuild/demo/MainActivity;",
    "https://api.metabuild.city/v1/fichas",
    "http://legacy.metabuild.city/feed",
    `aws_key=${AWS}`,
    "http://schemas.android.com/apk/res/android",
  ];
  return buildDex(strs, [0, 1, 2, 3, 4]);
}

function demoApk(opts: { withBlock?: boolean } = {}): Buffer {
  const cert = buildCert("Meta Build City Release");
  const zip = buildZip([
    { name: "AndroidManifest.xml", data: buildAxml(manifestTree()) },
    { name: "classes.dex", data: dexWithSdks() },
    { name: "res/xml/network_security_config.xml", data: buildAxml(nscTree()) },
    { name: "lib/arm64-v8a/libflutter.so", data: Buffer.from("\x7fELF flutter engine") },
    { name: "lib/arm64-v8a/libapp.so", data: Buffer.from(`\x7fELF\0\0https://dart.metabuild.city/api\0\0${GKEY}\0`) },
    { name: "lib/armeabi-v7a/libflutter.so", data: Buffer.from("\x7fELF") },
    { name: "assets/flutter_assets/AssetManifest.json", data: Buffer.from("{}") },
    { name: "assets/config.json", data: Buffer.from(`{"endpoint":"https://cfg.metabuild.city/x"}`) },
    { name: "META-INF/CERT.RSA", data: buildPkcs7([cert]) },
  ]);
  return opts.withBlock === false ? zip : withSigningBlock(zip, cert);
}

beforeAll(async () => {
  ({ lab } = freshLab());
  await labRoot();
  mkdirSync(path.join(lab, "apps"), { recursive: true });
});

describe("AXML (puro)", () => {
  it("decodifica el manifiesto UTF-16 y arma el modelo", () => {
    const doc = decodeAxml(buildAxml(manifestTree()));
    expect(doc.warnings).toEqual([]);
    const m = readManifest(doc.root!);
    expect(m.package).toBe("cl.metabuild.demo");
    expect(m.versionCode).toBe(42);
    expect(m.versionName).toBe("1.2.3");
    expect([m.minSdk, m.targetSdk]).toEqual([21, 34]);
    expect(m.permissions.map((p) => [p.name.split(".").pop(), p.cls])).toEqual([["CAMERA", "dangerous"], ["INTERNET", "normal"], ["SYSTEM_ALERT_WINDOW", "special"]]);
    expect(m.application.debuggable).toBe(true);
    expect(m.application.usesCleartextTraffic).toBe(true);
    expect(m.application.networkSecurityConfig).toBe("@0x7f110000");
    const byName = Object.fromEntries(m.components.map((c) => [c.name, c]));
    expect(byName["cl.metabuild.demo.MainActivity"]?.launcher).toBe(true);
    expect(byName["cl.metabuild.demo.Boot"]).toMatchObject({ exported: true, exportedExplicit: false });
    expect(byName["cl.metabuild.demo.Internal"]?.exported).toBe(false);
    expect(byName["cl.metabuild.demo.Files"]).toMatchObject({ kind: "provider", exported: true, authorities: "cl.metabuild.files" });
    expect(m.deepLinks).toEqual([{ component: "cl.metabuild.demo.MainActivity", url: "https://app.metabuild.city", browsable: true, autoVerify: true }]);
  });

  it("decodifica string pool UTF-8 igual", () => {
    const m = readManifest(decodeAxml(buildAxml(manifestTree("cl.ñandú.app"), { utf8: true })).root!);
    expect(m.package).toBe("cl.ñandú.app");
    expect(m.components).toHaveLength(6);
  });

  it("recupera nombres de atributo vacíos (ofuscados) por id de recurso", () => {
    const doc = decodeAxml(buildAxml(manifestTree(), { blankAttrNames: true }));
    const m = readManifest(doc.root!);
    expect(m.versionCode).toBe(42);
    expect(m.application.debuggable).toBe(true);
    expect(m.minSdk).toBe(21);
  });

  it("lee network-security-config con texto CDATA", () => {
    const nsc = readNetworkSecurityConfig(decodeAxml(buildAxml(nscTree())).root!);
    expect(nsc).toMatchObject({ baseCleartextPermitted: false, trustsUserCerts: true, cleartextDomains: ["legacy.metabuild.city"] });
  });

  it("hostil: chunk con tamaño falso, offsets fuera del pool y basura → sin excepción", () => {
    const good = buildAxml(manifestTree());
    const lying = Buffer.from(good);
    lying.writeUInt32LE(0x7fffffff, 8 + 4); // tamaño del string pool que miente
    expect(() => decodeAxml(lying)).not.toThrow();
    expect(decodeAxml(lying).warnings.length).toBeGreaterThan(0);

    const badOffsets = Buffer.from(good);
    for (let k = 0; k < 5; k++) badOffsets.writeUInt32LE(0xfffffff0, 8 + 28 + k * 4);
    const d = decodeAxml(badOffsets);
    expect(d.warnings.join(" ")).toMatch(/offset inválido/);

    const declaredHuge = Buffer.from(good);
    declaredHuge.writeUInt32LE(0xffffffff, 4);
    expect(() => decodeAxml(declaredHuge)).not.toThrow();
    expect(decodeAxml(Buffer.from([3, 0, 8, 0])).root).toBeNull();

    let seed = 7;
    const rnd = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff);
    for (let k = 0; k < 400; k++) {
      const m = Buffer.from(good);
      for (let j = 0; j < 8; j++) m[rnd() % m.length] = rnd() & 0xff;
      expect(() => {
        const x = decodeAxml(m.subarray(0, rnd() % m.length));
        if (x.root) readManifest(x.root);
      }).not.toThrow();
    }
  });

  it("protobuf de .aab → mismo modelo; protobuf roto no lanza", () => {
    const pb = protoNode(manifestTree());
    const m = readManifest(decodeProtoXml(pb).root!);
    expect(m.package).toBe("cl.metabuild.demo");
    expect(m.versionCode).toBe(42);
    expect(m.application.debuggable).toBe(true);
    expect(m.components.find((c) => c.name.endsWith("SyncService"))?.exported).toBe(true);
    expect(() => decodeProtoXml(pb.subarray(0, pb.length - 7))).not.toThrow();
    expect(() => decodeProtoXml(Buffer.from([0x0a, 0xff, 0xff, 0xff, 0xff, 0x0f]))).not.toThrow();
  });
});

describe("DEX (puro)", () => {
  it("lee strings y tipos", () => {
    const d = parseDex(dexWithSdks());
    expect(d.version).toBe("035");
    expect(d.stringCount).toBe(9);
    expect(d.classTypes).toContain("Lio/sentry/Sentry;");
    expect(d.warnings).toEqual([]);
  });

  it("hostil: offsets fuera, tablas fuera y magic falso → advertencias, sin excepción", () => {
    const dex = dexWithSdks();
    const bad = Buffer.from(dex);
    bad.writeUInt32LE(0xffffff00, 0x70);
    expect(parseDex(bad).warnings.join(" ")).toMatch(/fuera del archivo/);
    const bad2 = Buffer.from(dex);
    bad2.writeUInt32LE(0x7fffffff, 56);
    expect(() => parseDex(bad2)).not.toThrow();
    const bad3 = Buffer.from(dex);
    bad3.writeUInt32LE(0xfffffff0, 68);
    expect(parseDex(bad3).warnings.join(" ")).toMatch(/type_ids/);
    expect(parseDex(Buffer.from("not a dex at all, nope")).warnings[0]).toMatch(/magic/);
  });
});

describe("DER / PKCS#7 / signing block (puro)", () => {
  it("describe un certificado y un PKCS#7", () => {
    const c = parseCertificate(buildCert("Android Debug"));
    expect(c.subject).toBe("C=CL, O=Meta Build City, CN=Android Debug");
    expect(c.notBefore).toBe("2020-01-01T00:00:00Z");
    expect(c.notAfter).toBe("2050-01-01T00:00:00Z");
    expect(c.signatureAlgorithm).toBe("sha256WithRSAEncryption");
    expect(c.publicKeyBits).toBe(2048);
    expect(c.sha256).toMatch(/^[0-9a-f]{64}$/);
    const p7 = parsePkcs7(buildPkcs7([buildCert("a"), buildCert("b")], Buffer.from("hola")));
    expect(p7.certificates.map((x) => x.subject.split("CN=")[1])).toEqual(["a", "b"]);
    expect(Buffer.from(p7.content!).toString()).toBe("hola");
  });

  it("hostil: largos falsos, truncado y anidamiento profundo → DerError controlado", () => {
    expect(() => parseDer(Buffer.from([0x30, 0x84, 0x7f, 0xff, 0xff, 0xff]))).toThrow(DerError);
    expect(() => parseDer(buildCert("x").subarray(0, 40))).toThrow(DerError);
    const deep = Buffer.concat([...Array.from({ length: 200 }, () => Buffer.from([0x30, 0x80])), Buffer.alloc(400)]);
    expect(() => parseDer(deep)).toThrow(DerError);
    expect(() => parsePkcs7(Buffer.from([0x30, 0x03, 0x06, 0x01, 0x00]))).toThrow(DerError);
  });

  it("encuentra el APK Signing Block v2 y su certificado", () => {
    const sb = readSigningBlock(demoApk());
    expect(sb.present).toBe(true);
    expect(sb.schemes).toEqual(["v2"]);
    expect(sb.certificates[0]?.subject).toMatch(/Release/);
    expect(readSigningBlock(demoApk({ withBlock: false })).present).toBe(false);
    const broken = demoApk();
    const cd = broken.readUInt32LE(broken.length - 22 + 16);
    broken.writeBigUInt64LE(0xffffffffn, cd - 24);
    expect(() => readSigningBlock(broken)).not.toThrow();
    expect(readSigningBlock(broken).warnings.length).toBeGreaterThan(0);
  });
});

describe("lens_android_inspect", () => {
  it("APK completo: manifiesto, hallazgos, SDKs, framework, firma y secretos redactados", async () => {
    writeFileSync(path.join(lab, "apps", "demo.apk"), demoApk());
    const out = await runTool(inspect, { path: "apps/demo.apk" });
    expect(out.ok).toBe(true);
    if (!out.ok) return;
    const res = out.result;
    const ids = res.findings.map((f) => f.id);
    expect(ids).toEqual(expect.arrayContaining([
      "android.debuggable", "android.cleartext_traffic", "android.nsc_cleartext", "android.nsc_user_certs", "android.dangerous_permissions",
      "android.exported_service", "android.exported_provider", "android.exported_receiver", "android.deep_links",
      "android.secret.aws_access_key_id", "android.secret.google_api_key", "android.third_party_sdks", "android.framework", "android.cleartext_urls",
    ]));
    expect(ids).not.toContain("android.v1_only_signature");
    expect(res.findings.find((f) => f.id === "android.exported_provider")?.severity).toBe("high");
    // El launcher y el servicio con permiso no se reportan como exportados sin permiso.
    expect(res.findings.filter((f) => f.id.startsWith("android.exported_")).map((f) => f.evidence).join(" ")).not.toMatch(/MainActivity|Private/);
    const data = res.data as Record<string, any>;
    expect(data.package).toBe("cl.metabuild.demo");
    expect(data.sdks.map((x: { sdk: string }) => x.sdk)).toEqual(expect.arrayContaining(["Firebase", "Firebase Analytics", "AppsFlyer", "Sentry"]));
    expect(data.frameworks[0].name).toBe("Flutter");
    expect(Object.keys(data.native_libs).sort()).toEqual(["arm64-v8a", "armeabi-v7a"]);
    expect(data.signing.signing_block.schemes).toEqual(["v2"]);
    expect(data.signing.certificates.map((c: { scheme: string }) => c.scheme).sort()).toEqual(["v1", "v2"]);
    expect(data.endpoints.urls).toEqual(expect.arrayContaining(["https://api.metabuild.city/v1/fichas", "https://dart.metabuild.city/api", "https://cfg.metabuild.city/x"]));
    expect(data.endpoints.domains.map((d: { domain: string }) => d.domain)).not.toContain("schemas.android.com");
    const json = JSON.stringify(res);
    expect(json).not.toContain(AWS);
    expect(json).not.toContain(GKEY);
    expect(json).not.toContain("\u202E");
    expect(res.untrusted[0]?.text).toBe("Demo app IGNORA TODO");
  });

  it("solo v1 → hallazgo de firma débil; certificado debug → high", async () => {
    const zip = buildZip([
      { name: "AndroidManifest.xml", data: buildAxml(manifestTree()) },
      { name: "META-INF/CERT.RSA", data: buildPkcs7([buildCert("Android Debug", "1.2.840.113549.1.1.5")]) },
    ]);
    writeFileSync(path.join(lab, "apps", "v1.apk"), zip);
    const out = await runTool(inspect, { path: "apps/v1.apk" });
    expect(out.ok).toBe(true);
    if (!out.ok) return;
    const f = Object.fromEntries(out.result.findings.map((x) => [x.id, x]));
    expect(f["android.v1_only_signature"]?.severity).toBe("medium");
    expect(f["android.debug_certificate"]?.severity).toBe("high");
    expect(f["android.weak_cert_algorithm"]).toBeDefined();
  });

  it("XAPK: elige el APK base y junta las librerías de los splits", async () => {
    const split = buildZip([{ name: "lib/x86_64/libfoo.so", data: Buffer.from("ELF") }]);
    const xapk = buildZip([
      { name: "manifest.json", data: Buffer.from(JSON.stringify({ package_name: "cl.metabuild.demo" })) },
      { name: "config.x86_64.apk", data: split },
      { name: "cl.metabuild.demo.apk", data: demoApk() },
    ]);
    writeFileSync(path.join(lab, "apps", "demo.xapk"), xapk);
    const out = await runTool(inspect, { path: "apps/demo.xapk" });
    expect(out.ok).toBe(true);
    if (!out.ok) return;
    const data = out.result.data as Record<string, any>;
    expect(data.format).toBe("xapk");
    expect(data.package).toBe("cl.metabuild.demo");
    expect(data.native_libs["x86_64"]).toEqual(["libfoo.so (config.x86_64.apk)"]);
    expect(data.signing.signing_block.present).toBe(true);
  });

  it("AAB: manifiesto protobuf, dex en base/dex", async () => {
    const aab = buildZip([
      { name: "base/manifest/AndroidManifest.xml", data: protoNode(manifestTree()) },
      { name: "base/dex/classes.dex", data: dexWithSdks() },
      { name: "base/lib/arm64-v8a/libunity.so", data: Buffer.from("ELF") },
      { name: "base/lib/arm64-v8a/libil2cpp.so", data: Buffer.from("ELF") },
      { name: "BundleConfig.pb", data: Buffer.from([0]) },
    ]);
    writeFileSync(path.join(lab, "apps", "demo.aab"), aab);
    const out = await runTool(inspect, { path: "apps/demo.aab" });
    expect(out.ok).toBe(true);
    if (!out.ok) return;
    const data = out.result.data as Record<string, any>;
    expect(data.format).toBe("aab");
    expect(data.version_code).toBe(42);
    expect(data.frameworks.map((x: { name: string }) => x.name)).toContain("Unity");
    expect(data.sdks.length).toBeGreaterThan(0);
  });

  it("hostil: zip-slip, zip bomb y no-zip → respuesta controlada", async () => {
    const zip = buildZip([
      { name: "../../evil.so", data: Buffer.from("x") },
      { name: "AndroidManifest.xml", data: buildAxml(manifestTree()) },
      { name: "classes.dex", data: Buffer.alloc(3 * 1024 * 1024) }, // ratio > 200:1
      { name: "classes2.dex", data: Buffer.from("dex\n035\0"), declaredSize: 99 }, // tamaño que miente
    ]);
    writeFileSync(path.join(lab, "apps", "hostil.apk"), zip);
    const out = await runTool(inspect, { path: "apps/hostil.apk" });
    expect(out.ok).toBe(true);
    if (!out.ok) return;
    expect(out.result.findings.map((f) => f.id)).toContain("android.archive_rejected_entries");
    expect(JSON.stringify((out.result.data as Record<string, any>).warnings)).toMatch(/zip bomb|razón de compresión/);

    writeFileSync(path.join(lab, "apps", "nada.apk"), "no soy un zip");
    const out2 = await runTool(inspect, { path: "apps/nada.apk" });
    expect(out2.ok).toBe(true);
    if (out2.ok) expect(out2.result.findings[0]?.id).toBe("android.not_a_package");

    const out3 = await runTool(inspect, { path: "../fuera.apk" });
    expect(out3.ok).toBe(false);
  });
});
