"""
Command-line interface for ovpn_checker.

All side effects live here (never at import time — review #23). No self-modifying
"integrity" DRM (review #22). Concurrency is bounded (review #18). Running the
produced config is opt-in and warns about risky directives (#25).

Second-audit additions:
  - strict argument validation (review CLI-1)
  - a --minimum-tier gate; by default the tool will NOT write a config from a
    non-VPN (ICMP/other-port) selection (review CLI-2)
  - --allow-exec-directives required to launch a config containing code-executing
    directives (review CLI-3)
  - --json machine-readable output
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import math
import os
import subprocess
import sys
from typing import List

from . import measure
from .config_builder import (
    build_optimized_config,
    scan_for_dangerous_directives,
    write_config_securely,
)
from .measure import check_remote, openvpn_available, openvpn_version
from .model import ConfidenceTier, Remote
from .parser import load_all_remotes, discover_ovpn_files

DEFAULT_OUTPUT = "optimized.ovpn"

_TIER_BY_NAME = {
    "tunnel-up": ConfidenceTier.TUNNEL_UP,
    "server-response": ConfidenceTier.SERVER_RESPONSE,
    "vpn-port-tcp": ConfidenceTier.VPN_PORT_TCP,
    "icmp": ConfidenceTier.ICMP,
    "other-port-tcp": ConfidenceTier.OTHER_PORT_TCP,
    "dns-only": ConfidenceTier.DNS_ONLY,
}


def _banner() -> None:
    print("=" * 68)
    print("  ovpn_checker 8.0 — honest OpenVPN endpoint benchmarker")
    print("=" * 68)


def _fmt_latency(ms: float) -> str:
    if ms == math.inf:
        return "  timeout"
    tag = "🔴" if ms > 300 else ("🟡" if ms > 100 else "🟢")
    return f"{tag}{ms:7.1f}ms"


def _fmt_row(r: Remote) -> str:
    res = r.result
    if not res.succeeded:
        return f"❌ {res.tier.label}"
    parts = [_fmt_latency(res.latency_median)]
    if res.rtt_stddev > 0:
        parts.append(f"σ={res.rtt_stddev:.1f}ms")
    if res.loss > 0:
        parts.append(f"loss={int(res.loss * 100)}%")
    parts.append(f"[{res.method}]")
    return "  ".join(parts)


# ── validators ───────────────────────────────────────────────
def _positive_int(v: str) -> int:
    iv = int(v)
    if iv <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return iv


def _positive_float(v: str) -> float:
    fv = float(v)
    if not (fv > 0) or math.isinf(fv) or math.isnan(fv):
        raise argparse.ArgumentTypeError("must be a positive, finite number")
    return fv


def _nonneg_float(v: str) -> float:
    fv = float(v)
    if fv < 0 or math.isinf(fv) or math.isnan(fv):
        raise argparse.ArgumentTypeError("must be a non-negative, finite number")
    return fv


def run(args: argparse.Namespace) -> int:
    _banner()

    measure.PROBE_COUNT = args.probes
    measure.TCP_TIMEOUT = args.tcp_timeout
    measure.OPENVPN_TIMEOUT = args.openvpn_timeout

    if openvpn_available():
        ver = openvpn_version() or "unknown version"
        print(f"✅ openvpn found ({ver}) — control-channel validation enabled.\n")
    else:
        print("⚠️  openvpn binary not found. Falling back to transport probes.")
        print("   Results are reported at a LOWER confidence tier and do NOT prove")
        print("   the VPN service is running. Install openvpn for real validation.\n")

    remotes = load_all_remotes(args.dir, output_basename=os.path.basename(args.output))
    if not remotes:
        return 1

    with_key = sum(1 for r in remotes if r.control.present)
    print(f"🔑 {with_key}/{len(remotes)} profile(s) declare a TLS control-channel key.\n")

    print(f"Probing with {args.probes} attempt(s), {args.workers} workers...\n")
    results: List[Remote] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futures = {ex.submit(check_remote, r, args.prefer_ipv6): r for r in remotes}
        for fut in concurrent.futures.as_completed(futures):
            r = futures[fut]
            try:
                r = fut.result()
            except Exception as exc:  # isolate per-remote crashes
                print(f"  ⚠️  {r} -> error: {exc}")
            results.append(r)
            print(f"  {str(r)[:48]:<48} {_fmt_row(r)}")

    print()
    return _report_and_build(results, args)


def _to_json(results: List[Remote]) -> str:
    def one(r: Remote):
        res = r.result
        return {
            "profile": r.profile_name,
            "host": r.host,
            "port": r.port,
            "transport": r.transport.value,
            "family": r.family.value,
            "resolved_ip": r.resolved_ip,
            "tier": res.tier.name,
            "tier_label": res.tier.label,
            "method": res.method,
            "proves_vpn": res.tier.proves_vpn,
            "samples_ms": [round(s, 2) for s in res.samples_ms],
            "latency_median_ms": None if res.latency_median == math.inf else round(res.latency_median, 2),
            "latency_p95_ms": None if res.latency_p95 == math.inf else round(res.latency_p95, 2),
            "rtt_stddev_ms": round(res.rtt_stddev, 2),
            "loss": round(res.loss, 3),
            "max_state": res.max_state,
        }
    return json.dumps([one(r) for r in results], indent=2)


def _report_and_build(results: List[Remote], args: argparse.Namespace) -> int:
    by_tier: dict = {}
    for r in results:
        by_tier.setdefault(r.result.tier, []).append(r)
    for tier in by_tier:
        by_tier[tier].sort(key=lambda r: r.score(args.stddev_weight, args.loss_penalty))

    reachable_tiers = [t for t in sorted(by_tier) if t < ConfidenceTier.DNS_ONLY]

    total = len(results)
    n_tunnel = len(by_tier.get(ConfidenceTier.TUNNEL_UP, []))
    n_server = len(by_tier.get(ConfidenceTier.SERVER_RESPONSE, []))
    n_reach = sum(len(by_tier[t]) for t in reachable_tiers)
    print(
        f"📊 {total} profile(s) | {n_reach} host-reachable "
        f"| {n_server} server-responded | {n_tunnel} tunnel-up\n"
    )

    if args.json:
        print(_to_json(results))

    if not reachable_tiers:
        print("❌ No reachable endpoints found (only DNS-only / unreachable).")
        return 2

    print("Results by confidence tier (higher tier = more trustworthy):\n")
    for tier in reachable_tiers:
        group = by_tier[tier]
        print(f"── Tier: {tier.label} ({len(group)}) ──")
        for i, r in enumerate(group[:10], 1):
            sc = r.score(args.stddev_weight, args.loss_penalty)
            sc_str = f"{sc:.1f}" if sc != math.inf else "∞"
            print(f"  {i:>2}. {str(r)[:44]:<44} {_fmt_latency(r.result.latency_median)}"
                  f"  score={sc_str:>7}")
        print()

    best_tier = reachable_tiers[0]
    best = by_tier[best_tier][0]

    print(f"🚀 Selected: {best}")
    print(f"   tier={best.result.tier.label}  method={best.result.method}")
    print(f"   median={best.result.latency_median:.1f}ms  "
          f"p95={best.result.latency_p95:.1f}ms  "
          f"σ={best.result.rtt_stddev:.1f}ms  loss={int(best.result.loss * 100)}%")
    if not best.result.tier.proves_vpn:
        print("   ⚠️  This selection is NOT VPN-proven (host reachability only).")
    print()

    if args.no_output:
        print("ℹ️  --no-output set; not writing a config file.")
        return 0

    # Minimum-tier gate (review CLI-2): default requires the VPN server to have
    # responded before we auto-write a config.
    min_tier = _TIER_BY_NAME[args.minimum_tier]
    if best.result.tier > min_tier:
        print(f"🛑 Best selection tier ({best.result.tier.label}) is below the required")
        print(f"   minimum ({min_tier.label}). Not writing a config.")
        print("   Lower the bar with --minimum-tier or install openvpn for validation.")
        return 4

    config = build_optimized_config(best)
    # Protect every input in the scan tree from being clobbered — including the
    # file that matched the output basename and was skipped during parsing.
    protected = set(discover_ovpn_files(args.dir))
    protected.update(r.ovpn_path for r in results if r.ovpn_path)
    try:
        write_config_securely(
            config, args.output,
            source_path=best.ovpn_path,
            protected_paths=protected,
        )
    except OSError as exc:
        print(f"❌ Failed to write '{args.output}': {exc}")
        return 3
    print(f"✅ Optimized config written to '{args.output}' (mode 0600).\n")

    if args.run:
        _maybe_launch(args.output, best, args)
    return 0


def _maybe_launch(output: str, best: Remote, args: argparse.Namespace) -> None:
    dangerous = scan_for_dangerous_directives(best.ovpn_path)
    exec_risks = [d for d in dangerous if d.startswith("[exec]")]
    if dangerous:
        print("⛔ SECURITY WARNING: the source config contains risky directives that")
        print("   run with the privileges of the openvpn process (often root):")
        for d in dangerous[:12]:
            print(f"     • {d}")
        print()

    if exec_risks and not args.allow_exec_directives:
        print("Refusing to launch: code-executing directives present. Re-run with")
        print("--allow-exec-directives if you fully trust this file.")
        return

    if sys.platform == "win32":
        prompt = "Open the config with the OpenVPN GUI now? (y/N): "
    else:
        prompt = "Launch 'openvpn' with sudo now? (y/N): "

    if not args.yes:
        try:
            ans = input(prompt).strip().lower()
        except EOFError:
            ans = "n"
        if ans != "y":
            print("Not launching.")
            return

    try:
        if sys.platform == "win32":
            os.startfile(output)  # type: ignore[attr-defined]
            print("🚀 OpenVPN GUI opened.")
        else:
            subprocess.run(["sudo", "openvpn", "--config", output], check=False)
    except Exception as exc:
        print(f"❌ Failed to launch: {exc}")


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ovpn_checker",
        description="Benchmark OpenVPN endpoints honestly and emit an optimized config.",
    )
    p.add_argument("-d", "--dir", default=".", help="directory to scan for .ovpn files")
    p.add_argument("-o", "--output", default=DEFAULT_OUTPUT, help="output config path")
    p.add_argument("--probes", type=_positive_int, default=4,
                   help="probe attempts per endpoint (>0)")
    p.add_argument("--workers", type=_positive_int, default=16,
                   help="max concurrent workers (>0; kept modest to avoid congestion)")
    p.add_argument("--tcp-timeout", type=_positive_float, default=3.0)
    p.add_argument("--openvpn-timeout", type=_positive_float, default=8.0)
    p.add_argument("--stddev-weight", type=_nonneg_float, default=0.5,
                   help="weight for RTT standard deviation in the score")
    p.add_argument("--loss-penalty", type=_nonneg_float, default=500.0,
                   help="ms penalty for 100%% loss (count-independent)")
    p.add_argument("--minimum-tier", choices=list(_TIER_BY_NAME.keys()),
                   default="server-response",
                   help="lowest tier allowed to auto-write a config "
                        "(default: server-response)")
    p.add_argument("--prefer-ipv6", action="store_true", help="prefer AAAA over A")
    p.add_argument("--no-output", action="store_true", help="do not write a config file")
    p.add_argument("--json", action="store_true", help="also print machine-readable JSON")
    p.add_argument("--run", action="store_true",
                   help="offer to launch the config after building (opt-in)")
    p.add_argument("--yes", action="store_true", help="assume 'yes' to the launch prompt")
    p.add_argument("--allow-exec-directives", action="store_true",
                   help="permit launching a config that contains code-executing directives")
    return p


def main(argv=None) -> int:
    args = build_arg_parser().parse_args(argv)
    # If openvpn is unavailable, a server-response minimum can never be met; relax
    # the default so the tool remains useful, but say so.
    if args.minimum_tier == "server-response" and not openvpn_available():
        print("ℹ️  openvpn not installed; relaxing --minimum-tier to 'vpn-port-tcp'.")
        args.minimum_tier = "vpn-port-tcp"
    try:
        return run(args)
    except KeyboardInterrupt:
        print("\nInterrupted.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
