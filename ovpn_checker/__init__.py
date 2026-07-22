"""
ovpn_checker — a correct, honest OpenVPN endpoint benchmarker and config optimizer.

This package is a full rewrite of the original OVPN_Checker.py. The redesign is
driven by a deep protocol/statistics/security review. Key design principles:

1. Protocol honesty
   The original tried to hand-craft OpenVPN tls-crypt / tls-auth wire packets in
   pure Python. That is fundamentally unreliable: the real wire format derives the
   AES-CTR IV from the HMAC tag, authenticates the *plaintext* plus associated data,
   and validates the server reply with the receive-direction key. Re-implementing
   that (and keeping it correct across 2.4/2.5/2.6/2.7 and tls-crypt-v2) is a losing
   game. Instead, when a real `openvpn` binary is available we let *it* perform the
   handshake and we simply time/observe the result. When it is not available we do
   NOT pretend to validate the VPN — we report a transport-level reachability with
   an explicit, lower confidence tier.

2. Statistical honesty
   Results are grouped into confidence tiers instead of a single misleading
   `reachable` boolean. Latencies produced by non-comparable methods (an OpenVPN
   handshake vs a TCP connect to :443 vs an ICMP echo vs a DNS lookup) are never
   ranked against each other inside the same tier.

3. Security
   - Config output is written atomically with 0600 permissions (may contain a
     private key).
   - Running the produced config is opt-in, defaults to no, and warns loudly that
     an untrusted .ovpn may carry up/down/route-up/plugin/script hooks executed with
     elevated privileges.
   - No import-time side effects, no self-modifying "integrity" DRM.

4. A real parser
   Proper lexing (quotes, comments, escapes), connection-block scoping, external key
   files resolved relative to the config, deterministic de-duplication, per-file
   error isolation, and IPv4/IPv6 via getaddrinfo.
"""

from .model import (
    Remote,
    ControlChannel,
    ConfidenceTier,
    Transport,
    Family,
)
from .parser import parse_ovpn_file, load_all_remotes, tokenize, parse_proto_token
from .measure import check_remote, build_probe_config
from .config_builder import build_optimized_config
from .netutil import resolve_all

__all__ = [
    "Remote",
    "ControlChannel",
    "ConfidenceTier",
    "Transport",
    "Family",
    "parse_ovpn_file",
    "load_all_remotes",
    "tokenize",
    "parse_proto_token",
    "check_remote",
    "build_probe_config",
    "build_optimized_config",
    "resolve_all",
]

__version__ = "8.0.0"
