# Security policy

MBC Lens analyzes untrusted software, so its own security matters. Thank you for helping keep it safe.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | yes |

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

Use GitHub's private vulnerability reporting: go to the **Security** tab of this repository and click
**Report a vulnerability**. Include:

- what you found and which invariant it breaks (see [SPEC.md](SPEC.md) §2),
- a minimal reproduction (a synthetic input file or URL pattern, not a real third-party target),
- the Node.js version and the exact command line or MCP config used.

We aim to acknowledge reports within 5 business days and to agree on a fix and disclosure timeline with
you. We will credit you in the release notes unless you prefer otherwise.

## What we consider in scope

- Any path by which analyzed content gets **executed**, loaded or instantiated.
- Escaping the lab jail (path traversal, symlinks, zip-slip, asar offsets).
- Archive bombs or inputs that bypass the caps in `src/core/limits.ts`.
- SSRF: reaching loopback, private, link-local, metadata or the host's own addresses, including via
  redirects or DNS rebinding.
- Environment leaks: any variable outside the allowlist reaching the process or its output.
- Secrets returned unredacted in results or artifacts.
- Target content escaping the untrusted-data marking, or prompt-injection payloads that survive
  sanitization (control, bidi or invisible characters).
- ReDoS in `lens_search` despite the bounded-regex rules.

## Out of scope

- Findings that require running Lens without the recommended flags (`env -i`, `--permission`,
  `--disallow-code-generation-from-strings`), including with `LENS_ALLOW_NO_PERMISSION=1`. A way to make
  the server start without the permission model and without that variable **is** in scope.
- False positives or negatives of fingerprinting and secret detection (please open a normal issue).
- Vulnerabilities in third-party targets that Lens helped you find: report those to their owners,
  following [docs/LEGITIMATE-USE.md](docs/LEGITIMATE-USE.md) §3.7.
