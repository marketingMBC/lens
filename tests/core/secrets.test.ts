import { describe, expect, it } from "vitest";

import { previewOf, redactSecrets, scanSecrets, shannonEntropy } from "../../src/core/secrets.js";

// Los valores se arman por partes para que ningún escáner de secretos (GitHub push protection)
// confunda los fixtures con claves reales. Son sintéticos.
const j = (...p: string[]) => p.join("");
const b64url = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
const jwt = (payload: unknown) => `${b64url({ alg: "HS256", typ: "JWT" })}.${b64url(payload)}.${"s1gnatur3".repeat(4)}`;

const CASES: Array<[string, string]> = [
  ["aws_access_key_id", j("AKIA", "IOSFODNN7EXAMPLE")],
  ["google_api_key", j("AIza", "SyD-1234567890abcdefghijklmnopqrstu")],
  ["google_oauth_client_secret", j("GOCSPX-", "abcdefghijklmnopqrstuvwxyz12")],
  ["stripe_secret_key", j("sk_", "live_", "51Habcdefghijklmnopqrstuv")],
  ["stripe_test_secret_key", j("sk_", "test_", "51Habcdefghijklmnopqrstuv")],
  ["stripe_publishable_key", j("pk_", "live_", "51Habcdefghijklmnopqrstuv")],
  ["slack_token", j("xox", "b-", "123456789012-abcdefghijkl")],
  ["slack_webhook", j("https://hooks.slack.com/services/", "T0000000A/B0000000B/", "abcdefghijklmnopqrstuvwx")],
  ["github_token", j("gh", "p_", "abcdefghijklmnopqrstuvwxyz0123456789")],
  ["github_fine_grained_pat", j("github_", "pat_", "11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz")],
  ["anthropic_api_key", j("sk-", "ant-", "api03-abcdefghijklmnopqrstuvwxyz")],
  ["openai_api_key", j("sk-", "proj-", "abcdefghijklmnopqrstuvwxyz0123456789ABCD")],
  ["private_key_block", j("-----BEGIN ", "RSA PRIVATE KEY-----")],
  ["jwt", jwt({ sub: "1", role: "anon" })],
];

describe("core/secrets (§2.7)", () => {
  it.each(CASES)("detecta %s y solo muestra 4 caracteres", (type, value) => {
    const f = scanSecrets(`config = { x: "${value}" }`);
    expect(f.map((x) => x.type)).toContain(type);
    const hit = f.find((x) => x.type === type)!;
    expect(hit.preview).toBe(previewOf(value));
    expect(hit.preview.length).toBe(5);
    expect(JSON.stringify(f)).not.toContain(value);
  });

  it("aws secret por contexto, con entropía", () => {
    const secret = j("wJalrXUtnFEMI/K7MDENG/", "bPxRfiCYEXAMPLEKEY");
    const f = scanSecrets(`aws_secret_access_key = "${secret}"`);
    expect(f.map((x) => x.type)).toContain("aws_secret_access_key");
    expect(f[0]!.preview).toBe("wJal…");
  });

  it("JWT de Supabase con role=service_role es severidad alta", () => {
    const f = scanSecrets(jwt({ iss: "supabase", role: "service_role" }));
    expect(f[0]).toMatchObject({ type: "jwt", severity: "high", note: "role=service_role iss=supabase" });
  });

  it("genérico exige entropía (no reporta placeholders)", () => {
    expect(scanSecrets(`api_key = "aaaaaaaaaaaaaaaaaaaaaa"`)).toEqual([]);
    expect(scanSecrets(`api_key = "${j("Zx9", "Qw2Lm7Pk4Rt8Vn3B")}"`).map((x) => x.type)).toEqual(["generic_secret_assignment"]);
  });

  it("redactSecrets reemplaza todo y conserva el resto del texto", () => {
    const a = j("AKIA", "IOSFODNN7EXAMPLE");
    const g = j("gh", "p_", "abcdefghijklmnopqrstuvwxyz0123456789");
    const out = redactSecrets(`uno ${a} dos ${g} tres`);
    expect(out).toBe("uno AKIA…[REDACTADO:aws_access_key_id] dos ghp_…[REDACTADO:github_token] tres");
  });

  it("no hay doble reporte del mismo rango", () => {
    const f = scanSecrets(`token = "${j("gh", "p_", "abcdefghijklmnopqrstuvwxyz0123456789")}"`);
    expect(f).toHaveLength(1);
  });

  it("entropía", () => {
    expect(shannonEntropy("aaaa")).toBe(0);
    expect(shannonEntropy("abcd")).toBe(2);
  });
});
