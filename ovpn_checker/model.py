"""
Data model for ovpn_checker.

Second-audit design decisions (in addition to the first review's fixes):

- ConfidenceTier no longer over-claims. The top *automatic* tier the tool can prove
  without credentials is that the OpenVPN server ANSWERED the control channel
  (SERVER_RESPONSE). Full "handshake/authenticated/tunnel" are separate, higher
  stages that are only reachable when the management interface reports the matching
  STATE and the user opted into credentials. We never label a mere initial packet
  as "validated / authenticated".

- The single misleading `reachable` boolean is replaced by explicit, non-overlapping
  predicates: host_reachable / transport_reachable / server_responded / tunnel_up.

- Transport and address *family* are stored separately (udp/tcp vs any/v4/v6) so a
  `proto udp6` profile is never silently probed over IPv4 (review Parser-3 / Net-3).

- ProbeResult carries a stage so a DNS-only latency is never mixed into packet-loss
  statistics (review Measure-6 / Measure-7). loss is clamped to [0,1] (Model-4).

- The dispersion metric is named `rtt_stddev` (population stddev). "jitter" has many
  legitimate definitions (RFC3550 smoothed, successive-difference, MAD); we expose a
  clearly-named stddev and let the scorer decide (review Model-3 / #16.2).
"""

from __future__ import annotations

import enum
import hashlib
import math
import statistics
from dataclasses import dataclass, field
from typing import Optional


class ControlChannelMode(enum.Enum):
    NONE = "none"
    TLS_AUTH = "tls-auth"
    TLS_CRYPT = "tls-crypt"
    TLS_CRYPT_V2 = "tls-crypt-v2"


class Transport(enum.Enum):
    """Transport protocol, kept distinct from address family."""

    UDP = "udp"
    TCP = "tcp"


class Family(enum.Enum):
    """Address-family constraint derived from a udp4/udp6/tcp4/tcp6 suffix."""

    ANY = "any"
    V4 = "v4"
    V6 = "v6"


class ConfidenceTier(enum.IntEnum):
    """
    How much a measurement actually tells us about the VPN endpoint.

    Lower value == higher confidence == sorted first. Endpoints are ranked
    *within* a tier by score, never across tiers, because the underlying
    measurements are not comparable.

    Note the honest naming: SERVER_RESPONSE means the server's OpenVPN process
    replied on the control channel (an initial control packet / reset came back).
    It does NOT assert TLS verification, authentication, or a usable tunnel.
    Those are only asserted when the management interface reports the matching
    STATE (see TUNNEL_UP), which requires valid credentials.
    """

    TUNNEL_UP = 0          # mgmt STATE reached CONNECTED — a usable tunnel (needs creds)
    SERVER_RESPONSE = 1    # server answered the control channel (initial packet/reset)
    VPN_PORT_TCP = 2       # TCP connect succeeded on the real VPN port (tcp proto)
    ICMP = 3               # host replied to ICMP echo (says nothing about the VPN)
    OTHER_PORT_TCP = 4     # connect to 443/80/... — host path estimate only
    DNS_ONLY = 5           # name resolved; no reachability proven at all
    UNREACHABLE = 9

    @property
    def label(self) -> str:
        return {
            ConfidenceTier.TUNNEL_UP: "tunnel-up (CONNECTED, validated)",
            ConfidenceTier.SERVER_RESPONSE: "server-response (control channel replied)",
            ConfidenceTier.VPN_PORT_TCP: "vpn-port-tcp (probable)",
            ConfidenceTier.ICMP: "icmp (host-only)",
            ConfidenceTier.OTHER_PORT_TCP: "other-port-tcp (host estimate)",
            ConfidenceTier.DNS_ONLY: "dns-only (unproven)",
            ConfidenceTier.UNREACHABLE: "unreachable",
        }[self]

    @property
    def proves_vpn(self) -> bool:
        """Tier actually says something about the VPN service (not just the host)."""
        return self in (ConfidenceTier.TUNNEL_UP, ConfidenceTier.SERVER_RESPONSE)


# Map management-interface STATE names to how far the handshake progressed.
# Used to pick the honest tier and to know which stage timestamp is meaningful.
MGMT_STATE_ORDER = {
    "CONNECTING": 0,
    "RESOLVE": 1,
    "TCP_CONNECT": 2,
    "WAIT": 3,        # sent initial packet, waiting for server reply
    "AUTH": 4,        # server replied and TLS is negotiating / authenticating
    "GET_CONFIG": 5,  # authenticated, pulling config
    "ASSIGN_IP": 6,
    "ADD_ROUTES": 7,
    "CONNECTED": 8,   # tunnel usable
}


@dataclass
class ControlChannel:
    """The TLS control-channel protection extracted from the config directive."""

    mode: ControlChannelMode = ControlChannelMode.NONE
    inline_key: bytes = field(default=b"", repr=False)
    key_file: Optional[str] = None
    key_direction: Optional[int] = None
    # non-fatal diagnostics collected while parsing (e.g. conflicting directives)
    diagnostics: list = field(default_factory=list, repr=False)

    @property
    def present(self) -> bool:
        return self.mode is not ControlChannelMode.NONE

    @property
    def key_fingerprint(self) -> str:
        """
        Stable fingerprint of the control-channel *material* for de-duplication.
        Two profiles with the same host:port but different tls-crypt keys are
        DIFFERENT connection profiles and must not be collapsed (review P0-5).
        """
        h = hashlib.sha256()
        h.update(self.mode.value.encode())
        if self.inline_key:
            h.update(b"|inline|")
            h.update(self.inline_key)
        elif self.key_file:
            h.update(b"|file|")
            h.update(self.key_file.encode())
        if self.key_direction is not None:
            h.update(f"|dir{self.key_direction}".encode())
        return h.hexdigest()[:16]


@dataclass
class ProbeResult:
    """A single completed measurement for one endpoint via one method."""

    method: str = ""
    tier: ConfidenceTier = ConfidenceTier.UNREACHABLE
    samples_ms: list = field(default_factory=list)  # successful RTTs only
    attempts: int = 0
    detail: str = ""
    # highest management STATE observed (for SERVER_RESPONSE / TUNNEL_UP tiers)
    max_state: str = ""

    @property
    def loss(self) -> float:
        if self.attempts <= 0:
            return 1.0
        successes = min(len(self.samples_ms), self.attempts)  # clamp (Model-4)
        return max(0.0, min(1.0, (self.attempts - successes) / self.attempts))

    @property
    def latency_min(self) -> float:
        return min(self.samples_ms) if self.samples_ms else math.inf

    @property
    def latency_avg(self) -> float:
        return statistics.fmean(self.samples_ms) if self.samples_ms else math.inf

    @property
    def latency_median(self) -> float:
        return statistics.median(self.samples_ms) if self.samples_ms else math.inf

    @property
    def latency_max(self) -> float:
        return max(self.samples_ms) if self.samples_ms else math.inf

    @property
    def latency_p95(self) -> float:
        if not self.samples_ms:
            return math.inf
        s = sorted(self.samples_ms)
        # nearest-rank p95
        k = max(0, math.ceil(0.95 * len(s)) - 1)
        return s[k]

    @property
    def rtt_stddev(self) -> float:
        """
        Population standard deviation of successful RTTs (a dispersion measure),
        NOT max-min range (original bug #16.2). Undefined (0) for <2 samples.
        This is deliberately named 'rtt_stddev' rather than 'jitter' because jitter
        has several legitimate, mutually-incompatible definitions.
        """
        if len(self.samples_ms) < 2:
            return 0.0
        return statistics.pstdev(self.samples_ms)

    @property
    def succeeded(self) -> bool:
        return bool(self.samples_ms)


@dataclass
class Remote:
    """A single VPN endpoint (one `remote` line) plus its measurement result."""

    host: str
    port: int
    transport: Transport
    family: Family = Family.ANY
    profile_name: str = ""
    ovpn_path: str = ""
    # index of the <connection> block this remote came from, or -1 for top-level
    connection_index: int = -1
    control: ControlChannel = field(default_factory=ControlChannel, repr=False)
    auth_algo: Optional[str] = None
    # host:port of an HTTP/SOCKS proxy in the same scope, if any (affects identity)
    proxy: Optional[str] = None
    source_index: int = 0

    result: ProbeResult = field(default_factory=ProbeResult, init=False)
    resolved_ip: Optional[str] = field(default=None, init=False)
    dns_ms: float = field(default=math.inf, init=False)

    # ---- derived helpers -------------------------------------------------
    @property
    def is_tcp(self) -> bool:
        return self.transport is Transport.TCP

    @property
    def proto(self) -> str:
        """Back-compat string form ('udp' | 'tcp')."""
        return self.transport.value

    @property
    def endpoint_identity(self) -> tuple:
        """Network-level identity (host + port + transport + family)."""
        return (
            self.host.lower().rstrip("."),
            self.port,
            self.transport.value,
            self.family.value,
        )

    @property
    def profile_identity(self) -> tuple:
        """
        Full connection-profile identity for de-duplication (review P0-5).
        Two entries collapse ONLY if they would produce an identical connection:
        same endpoint AND same control-channel material AND same proxy.
        """
        return self.endpoint_identity + (
            self.control.key_fingerprint,
            self.proxy or "",
        )

    @property
    def host_reachable(self) -> bool:
        """Host answered *something* (ICMP or any TCP), VPN-agnostic."""
        return self.result.tier in (
            ConfidenceTier.ICMP,
            ConfidenceTier.OTHER_PORT_TCP,
            ConfidenceTier.VPN_PORT_TCP,
            ConfidenceTier.SERVER_RESPONSE,
            ConfidenceTier.TUNNEL_UP,
        ) and self.result.succeeded

    @property
    def transport_reachable(self) -> bool:
        """A TCP connection to the real VPN port (or better) succeeded."""
        return self.result.tier in (
            ConfidenceTier.VPN_PORT_TCP,
            ConfidenceTier.SERVER_RESPONSE,
            ConfidenceTier.TUNNEL_UP,
        ) and self.result.succeeded

    @property
    def server_responded(self) -> bool:
        """The OpenVPN server actually replied on the control channel."""
        return self.result.tier in (
            ConfidenceTier.SERVER_RESPONSE,
            ConfidenceTier.TUNNEL_UP,
        ) and self.result.succeeded

    @property
    def tunnel_up(self) -> bool:
        """A full, usable tunnel was established (management STATE=CONNECTED)."""
        return self.result.tier == ConfidenceTier.TUNNEL_UP and self.result.succeeded

    # ---- scoring ---------------------------------------------------------
    def score(self, stddev_weight: float, loss_penalty_ms: float) -> float:
        """
        Score is only meaningful for ranking endpoints *within the same tier*.
        Uses median RTT (robust to a single slow sample) plus a dispersion term
        and a count-independent loss penalty (original bug #16.4).
        """
        r = self.result
        if not r.succeeded:
            return math.inf
        base = r.latency_median if r.latency_median != math.inf else r.latency_avg
        return base + r.rtt_stddev * stddev_weight + r.loss * loss_penalty_ms

    def __str__(self) -> str:
        fam = "" if self.family is Family.ANY else f"/{self.family.value}"
        return f"{self.profile_name} | {self.host}:{self.port} [{self.transport.value.upper()}{fam}]"
