# Changelog

All notable changes to **ovpn-checker** are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [8.0.0] - 2026-07-21

Second full expert audit (protocol + statistics + security, line-by-line).
All five P0 (critical) defects fixed, plus many parser / measurement / config fixes.

### Fixed — P0 (critical)
- **P0-1 Remote targeting.** A CLI `--remote` is *added* to the config's remote
  list, not substituted, so OpenVPN could measure a different server than the one
  reported. Two-layer fix: probe a sanitised single-remote config **and** drive
  `--management-query-remote`, answering `>REMOTE:` with `remote MOD <ip> <port>`
  to deterministically force the exact resolved endpoint.
- **P0-2 Fake latency.** Recorded latency was ≈ the process timeout, not the
  server's response time. Timing is now derived from the management `>STATE:`
  event stream (timestamp of the transition into `AUTH`+).
- **P0-3 Over-claiming.** "Handshake validated" was printed when only an initial
  packet had been sent. Replaced with honest, stage-based tiers (`SERVER_RESPONSE`,
  `TUNNEL_UP`). A sent packet is never called "authenticated/validated".
- **P0-4 Weak sandbox.** Replaced `--script-security 0`-only with a default-deny
  allowlist probe config; security overrides are passed as CLI args **after**
  `--config` so a malicious source can't re-enable them.
- **P0-5 Wrong dedup.** Dedup by `host:port:proto` collapsed genuinely-distinct
  profiles. Now dedup by connection-profile fingerprint (endpoint identity +
  control-channel key SHA-256 + proxy).

### Fixed — other
- Parser backslash escaping corrected against the real OpenVPN manual
  (`\\`→`\`, `\"`→`"`, `\<space>`→space outside single quotes; single quotes literal).
- `remote` grammar corrected: `remote host [port] [proto]`; non-numeric 2nd token
  is a service name resolved via `getservbyname`.
- Transport vs address-family split (`udp4`/`udp6`/`tcp4`/`tcp6` → `ANY`/`V4`/`V6`).
- Honest statistics: `jitter` renamed to `rtt_stddev` (population stddev);
  added median and p95 (nearest-rank); packet loss clamped to `[0,1]`.
- Try every A **and** AAAA record in preference order; IPv6 scope-id preserved.
- Safer config writer: refuses to overwrite any scanned input, refuses to write
  through a symlink, atomic write + `chmod 0600`, temp cleanup on every path.
- Categorised security scan (`[exec]` / `[side-effect]` / `[secret]`) that follows
  `config` includes with cycle protection.
- CLI `--minimum-tier` gate (default `server-response`) refuses to auto-write a
  config below the required confidence tier.

### Tests
- 53 passing tests; pyflakes-clean.

[8.0.0]: https://github.com/0xRadikal/ovpn-checker/releases/tag/v8.0.0
