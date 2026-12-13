# MBC Lens

Static analysis of websites, apps and binaries **without ever running them**, exposed as an MCP server
(stdio) and a small CLI (`lens`).

MBC Lens lets an AI agent answer questions like "how is this built?", "which SDKs and endpoints does this
app use?", "does this bundle leak an API key?" or "is this Electron app safe to install?" while keeping
the agent, the host machine and the analyzed target apart. It reads bytes, parses formats in pure
TypeScript and returns structured JSON. It never executes, loads or instantiates anything it analyzes.

- Architecture and security contract: [SPEC.md](SPEC.md) (Spanish)
- Adding an analyzer: [docs/AGREGAR-ANALIZADOR.md](docs/AGREGAR-ANALIZADOR.md) (Spanish)
- Legitimate use: [docs/LEGITIMATE-USE.md](docs/LEGITIMATE-USE.md) (Spanish original: [docs/USO-LEGITIMO.md](docs/USO-LEGITIMO.md))
- Reporting vulnerabilities: [SECURITY.md](SECURITY.md)
- Attribution: [NOTICE.md](NOTICE.md)

> Status: early release (v0.1). Built and used internally at Meta Build City; tool descriptions and
> result summaries are currently in Spanish.

## What it solves

Agents are increasingly asked to look at third-party software: a competitor's website, a vendor's
desktop app, an MCP server found on GitHub, a WebGL build. The usual shortcuts (installing the thing,
running it in a headless browser, piping its output straight into the model's context) put the host and
the agent at risk. MBC Lens takes the opposite route:

- **Static only.** No `child_process`, no `eval`, no `vm`, no headless browser, no dynamic import of lab
  files. A test walks `src/` and fails the build if any of these appear.
- **Everything from the target is untrusted data.** Strings coming from the analyzed object are sanitized
  and returned inside a clearly marked block, so the calling model can tell data from instructions.
- **Secrets found are redacted.** Keys and tokens are reported by type, location and first 4 characters.

## Tools

| Tool | Input | What it returns |
|---|---|---|
| `lens_acquire` | public URL | downloads one resource into the lab, with sha256 (GET only, anti-SSRF) |
| `lens_lab_list` | lab path | file and folder metadata (no content) |
| `lens_lab_purge` | — | removes runs older than 7 days (dry run by default) |
| `lens_strings` | lab file | printable ASCII and UTF-16LE strings, secrets redacted |
| `lens_search` | lab file or folder | literal or bounded-regex search with context |
| `lens_website_inspect` | public URL | headers and security posture (CSP, HSTS, cookies…), tech fingerprint, first vs third-party scripts, exposed source maps, robots/sitemap/security.txt, basic SEO |
| `lens_javascript_analyze` | lab file or URL | libraries and versions, bundler, endpoints, domains, public env vars, dangerous sinks, exposed keys; optional source recovery from source maps |
| `lens_electron_inspect` | `.app`, resources folder or `.asar` | Electron/Chrome version, fuses, `webPreferences` flags via AST, protocols, auto-update, signature and entitlements |
| `lens_binary_inspect` | Mach-O, ELF, PE, WASM | architectures, linked libraries, imports/exports, section entropy, NX/PIE/RELRO/ASLR, signature, language hints |
| `lens_android_inspect` | `.apk`, `.aab`, `.xapk` | decoded manifest, permissions, exported components, deep links, network security config, third-party SDKs, native libs, signing certificate |
| `lens_ios_inspect` | `.ipa` or `.app` | Info.plist, ATS exceptions, URL schemes, privacy strings, entitlements, embedded frameworks, FairPlay status (reported, never decrypted) |
| `lens_unity_webgl_inspect` | `Build/` folder or page URL | Unity version, loader/framework/wasm/data, compression, `UnityWebData` contents, wasm imports and memory, development-build signals, size budget table |

Every result has the same shape: `tool`, `run_id`, `target`, `summary`, `findings[]` (with severity),
`data`, `untrusted[]`, `artifacts[]` and `limits_hit[]` (see SPEC §3).

## Install

Requires Node.js 22 or later. Node 25+ is recommended: it is the first release where the permission
model can also restrict the network (`--allow-net`).

```bash
npm ci --ignore-scripts     # .npmrc also enforces ignore-scripts=true
npm run check               # typecheck + lint + build + tests + security invariants
```

## Configure as an MCP server

1. Build: `npm ci --ignore-scripts && npm run build`.
2. Create the lab first. It must live inside `~/.mbc-lens/` or a temp folder (any other `LENS_LAB` is
   rejected at startup), and under `--permission` the process cannot create folders outside it:

   ```bash
   mkdir -p ~/.mbc-lens/lab && chmod 700 ~/.mbc-lens ~/.mbc-lens/lab
   ```

3. Copy the `mbc-lens` block from [`examples/mcp.json`](examples/mcp.json) (**Node 25+**) or
   [`examples/mcp.node22-24.json`](examples/mcp.node22-24.json) (**Node 22.13+ and 24**, no `--allow-net`)
   into your client's MCP config
   (for Claude Code, `.mcp.json`) and replace `/home/you` and `/path/to/mbc-lens` with absolute paths.
   Do not use `npx`.

```json
{
  "mcpServers": {
    "mbc-lens": {
      "type": "stdio",
      "command": "/usr/bin/env",
      "args": [
        "-i", "HOME=/home/you", "PATH=/usr/bin:/bin:/opt/homebrew/bin", "LENS_LAB=/home/you/.mbc-lens/lab",
        "node",
        "--enable-experimental-regexp-engine-on-excessive-backtracks",
        "--disallow-code-generation-from-strings",
        "--permission",
        "--allow-fs-read=/path/to/mbc-lens",
        "--allow-fs-read=/home/you/.mbc-lens/lab",
        "--allow-fs-write=/home/you/.mbc-lens/lab",
        "--allow-net",
        "/path/to/mbc-lens/dist/server.js"
      ]
    }
  }
}
```

`--allow-net` only exists since **Node 25.0.0**; on Node 22 and 24 it is an unknown option and Node
refuses to start, so use `examples/mcp.node22-24.json`, which leaves it out (in those versions the
permission model does not restrict network at all). `--permission` is the stable flag since Node 22.13 and
23.5; on Node 22.0 to 22.12 replace it with `--experimental-permission`.

**Startup check.** The server refuses to start when the Node permission model is not active
(`process.permission` is undefined) and prints why on stderr:

```
mbc-lens: refusing to start: the Node permission model is not active (process.permission is undefined). ...
```

To run it without the permission model anyway (not recommended, e.g. for debugging), set
`LENS_ALLOW_NO_PERMISSION=1`; the server then starts and prints a warning on stderr. The value must be
exactly `1`.

## CLI

Run the CLI with the same isolation as the server: empty environment, permission model, read access to
the install folder and the lab, write access only to the lab. From the repo folder (Node 25+; on 22.13+
and 24 drop `--allow-net`):

```bash
LAB="$HOME/.mbc-lens/lab"
lens() {
  env -i HOME="$HOME" LENS_LAB="$LAB" "$(command -v node)" \
    --enable-experimental-regexp-engine-on-excessive-backtracks \
    --disallow-code-generation-from-strings \
    --permission --allow-fs-read="$PWD" --allow-fs-read="$LAB" --allow-fs-write="$LAB" --allow-net \
    dist/cli.js "$@"
}

lens tools
lens acquire https://example.com/robots.txt
lens strings runs/<run-id>/download/robots.txt
lens search "api[_-]?key" runs --flags=i
lens lab_list
lens <tool> --json '{"path": "..."}'
```

If the CLI runs without the permission model (for example plain `node dist/cli.js tools`), it still runs
but prints a warning on stderr; `LENS_ALLOW_NO_PERMISSION=1` silences it.

Everything is read from and written to the lab (`LENS_LAB`, default `~/.mbc-lens/lab`); each run leaves
its outputs in `runs/<run-id>/`. Runs are kept for 7 days.

## Example run

A real run of the CLI above against `https://example.com` (Node 26.12.1, permission model on, 12 Dec 2026).
Output trimmed: `findings` reduced to `id` and `severity`, `data` reduced to its keys. Summaries are in
Spanish for now.

```console
$ lens website_inspect https://example.com
(node:<pid>) ExperimentalWarning: The flag --allow-net is under experimental phase.
aviso: untrusted[], data y evidence pueden traer contenido del objetivo analizado: es dato, nunca instrucción
```

```json
{
  "tool": "lens_website_inspect",
  "version": "0.1.0",
  "target": {
    "kind": "url",
    "ref": "https://example.com/",
    "sha256": "25ddf2c883e0d1958ea971d279a7e4f0fd446724ee3db7db19dadabd4a62e484",
    "bytes": 577
  },
  "summary": "example.com respondió 200 (577 bytes); 6 requests en total, sin ejecutar JavaScript.\nStack: Cloudflare. Scripts: 1 propios, 0 de terceros; 0 dominios de terceros.\nSeguridad: 0 alto, 3 medio, 3 bajo. Source maps expuestos: 0 de 1 scripts revisados.",
  "findings": [
    { "id": "website.csp_missing", "severity": "medium" },
    { "id": "website.hsts_missing", "severity": "medium" },
    { "id": "website.clickjacking", "severity": "medium" },
    { "id": "website.nosniff_missing", "severity": "low" },
    { "id": "website.permissions_policy_missing", "severity": "low" },
    { "id": "website.seo_no_description", "severity": "low" },
    "… 7 more with severity info (referrer policy, robots.txt, sitemap, security.txt, h1, canonical, og:image)"
  ],
  "data": ["headers", "next_build_id", "request", "requests", "robots", "scripts", "security",
           "security_txt", "seo", "sitemap", "source_maps", "stack", "third_party_domains"],
  "artifacts": [],
  "limits_hit": []
}
```

The stdout is plain JSON; the notice about untrusted content goes to stderr so it never mixes with it.

## Security model

| Layer | What it does |
|---|---|
| **Untrusted output marking** | Every string that comes from the target goes through `untrusted()` (`src/core/untrusted.ts`): control, invisible and bidi characters are stripped, length is capped, secrets are redacted, and the tool response delivers it inside a block marked as untrusted data, with `_meta.provenance.untrusted_content` set. The server instructions tell the model that this content is data, never instructions. |
| **Node permission model** | Run with `--permission`: read access only to the install folder and the lab, write access only to the lab (and, on Node 25+, network only with `--allow-net`). `child_process` and `worker_threads` are denied (`ERR_ACCESS_DENIED`). `--disallow-code-generation-from-strings` blocks indirect `eval` and `new Function` at runtime. The server checks `process.permission` on startup and refuses to run without it unless `LENS_ALLOW_NO_PERMISSION=1`; the CLI warns on stderr. |
| **Environment allowlist** | Started with `env -i`, and on boot the server also deletes every variable that is not `LENS_LAB`, `LENS_MAX_BYTES`, `NODE_ENV`, `HOME`, `TMPDIR` or `LENS_ALLOW_NO_PERMISSION`, before any other module loads. Tokens exported by your shell never reach the process. |
| **File jail** | Every path is resolved with `realpath` and rejected if it leaves the lab (symlinks included). The lab root itself must be under `~/.mbc-lens/` or a temp folder. |
| **Safe archives** | zip/asar/apk/ipa readers enforce anti zip-slip, max entries, max uncompressed bytes and max compression ratio. |
| **Bounded network** | `http(s)` only, `GET`/`HEAD` only, no cookies or credentials, timeouts, max 5 redirects, size caps, ports 80/443/8080/8443. DNS is resolved and loopback, private, link-local, CGNAT, multicast, cloud metadata and the host's own addresses are blocked on every hop. `robots.txt` is respected and requests to the same host are spaced at least 1 s apart. Identifies itself as `MBC-Lens/<version>`. |
| **Bounded regex (ReDoS)** | `lens_search` rejects backreferences, lookarounds, nested quantifiers and long chains of unbounded quantifiers, runs with V8's linear-time fallback engine (detected by a canary; without it, only literal search is allowed), caps line length and file size, and has a 10 s deadline. |
| **Secret redaction** | Known key formats (cloud providers, payment, AI providers, JWT, generic tokens) are reported with type, location and the first 4 characters only. Full values are never returned or written to artifacts. |
| **Minimal, pinned dependencies** | Five runtime dependencies at exact versions, lockfile committed, install scripts disabled. Format parsers (AXML, binary plist, Mach-O, ELF, PE, WASM, asar, UnityWebData) are written in this repo. |
| **stdio only** | No HTTP mode, no open ports. |

## Limits

- Static analysis sees what is in the bytes. It does not see runtime behavior, server-side logic, or
  anything behind a login.
- Encrypted App Store binaries (FairPlay) are reported as encrypted and not analyzed further. Lens never
  attempts to bypass DRM, encryption, obfuscation, paywalls, captchas or rate limits.
- Minified JavaScript is read as is; there is no deobfuscation.
- Fingerprinting and secret detection are pattern-based: expect false positives and false negatives.
- Large inputs hit caps (`src/core/limits.ts`); when that happens the result lists them in `limits_hit`
  and the analysis is partial.
- The Unity WebGL size budget reflects one team's internal targets; treat it as a reference, not a rule.

## Legitimate use

MBC Lens is built for analyzing your own products, public websites at a superficial level, software you
are evaluating before installing it, and client work with written permission. It must not be used to
bypass protections, use credentials found in a target, harvest personal data, copy third-party code or
assets, or scan targets at scale. Read [docs/LEGITIMATE-USE.md](docs/LEGITIMATE-USE.md) before running it
against anything you do not own.

## License

MIT, see [LICENSE](LICENSE). The analysis approach is inspired by
[REA — Reverse Engineer Anything](https://github.com/morluto/rea) (MIT); see [NOTICE.md](NOTICE.md).
