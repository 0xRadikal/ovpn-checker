# Contributing to ovpn-checker

Thanks for your interest! This project values **correctness and honesty over
impressive-looking-but-wrong output**, so contributions are held to that bar.

## Ground rules

1. **Never over-claim.** The tool must not label a result "validated / authenticated
   / tunnel-up" without evidence for that specific claim. New tiers or metrics need a
   clear definition of what they prove.
2. **Keep the sandbox tight.** Any change to the probe config path must preserve the
   default-deny allowlist (see [`SECURITY.md`](SECURITY.md)).
3. **Tests are required.** New behaviour needs tests. Bug fixes should come with a
   regression test that fails before the fix.

## Dev setup

```bash
git clone https://github.com/0xRadikal/ovpn-checker.git
cd ovpn-checker
python -m pip install -e ".[dev]"      # or: pip install pytest pyflakes
```

## Before you open a PR

```bash
python -m pytest ovpn_checker/tests/ -q   # all tests must pass
python -m pyflakes ovpn_checker           # must be clean
```

## Commit / PR style

- Small, focused, reversible changes.
- Describe *why*, not just *what*.
- Reference the audit item or issue number when relevant.

## Reporting bugs

Open an issue with: the command you ran, the (redacted) config shape, expected vs
actual output, and your OS + Python + `openvpn --version`.
