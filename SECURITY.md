# Security Policy

`ovpn-checker` deals with untrusted `.ovpn` files, private keys, and the launching
of a network client. Security is a first-class design goal, not an afterthought.

## Threat model & built-in protections

- **Untrusted configs are sandboxed.** Probing uses a **default-deny allowlist**
  config containing only crypto + verification directives. Anything that executes
  code (`up`/`down`/`route-up`/`plugin`/`script`), daemonises, writes files, reads
  credentials, opens its own management/log, or includes other files is dropped.
  Security overrides (`--script-security 0`, etc.) are passed as CLI args **after**
  `--config` so a malicious source cannot re-enable them.
- **Output secrecy.** Optimized configs may embed a private key, so they are
  written **atomically with `0600`** permissions and never through a symlink.
- **No import-time side effects** and no self-modifying "integrity" code.
- **Launching a config is opt-in** (`--run`), defaults to *no*, and warns loudly
  about code-executing directives before running anything.

## Reporting a vulnerability

If you find a security issue, **please do not open a public issue.**
Instead, use GitHub's private **[Report a vulnerability](https://github.com/0xRadikal/ovpn-checker/security/advisories/new)**
advisory form. You will receive an acknowledgement as soon as possible, and a fix
or mitigation will be coordinated before public disclosure.

## Supported versions

| Version | Supported |
|---------|-----------|
| 8.0.x   | ✅        |
| < 8.0   | ❌        |
