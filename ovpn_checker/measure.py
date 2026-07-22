"""
Measurement layer with honest, stage-based confidence tiers.

Second-audit rewrite of the OpenVPN probe (reviews P0-1..P0-4, Measure-1..9):

  * Determinism (P0-1): a plain `--remote` on the command line is ADDED to the
    config's remote list, not substituted — so we could end up measuring a different
    server than we report. We fix this two ways, belt and braces:
        (a) we run OpenVPN against a *sanitised, single-remote* probe config built
            from the selected connection profile (so there is only one remote), and
        (b) we drive `--management-query-remote`, answering the >REMOTE query with
            `remote MOD <ip> <port>` so the exact resolved address is enforced.
  * Real timing (P0-2): we do NOT time "process start -> process death". We stream
    the management `>STATE:` events and timestamp the transition into WAIT/AUTH (the
    server's first control-channel reply). That is the RTT we record.
  * Honest tiers (P0-3): reaching WAIT/AUTH => SERVER_RESPONSE. Only STATE=CONNECTED
    => TUNNEL_UP. We never call an initial packet "authenticated/validated".
  * Sandboxing (P0-4 / Measure-2): the probe config is an allowlist of crypto +
    verification directives with exactly one remote. Anything that executes code,
    daemonises, writes files, opens its own management/log, includes other files, or
    reads credentials is dropped. We also pass --script-security 0 etc. as CLI args
    AFTER --config so a malicious source can't re-enable them.

If the `openvpn` binary is absent we degrade to transport probes (TCP/ICMP) and label
them at their true, lower tier — we never fake VPN validation.
"""

from __future__ import annotations

import math
import os
import platform as _platform
import re
import shutil
import socket
import subprocess
import tempfile
import time
from typing import List, Optional, Tuple

from .model import (
    ConfidenceTier,
    Family,
    ProbeResult,
    Remote,
    MGMT_STATE_ORDER,
)
from .netutil import resolve_all, ordered_addresses

# ---- tunables (overridable from CLI) ------------------------------------
TCP_TIMEOUT = 3.0
ICMP_TIMEOUT = 2
OPENVPN_TIMEOUT = 8.0
PROBE_COUNT = 4
PROBE_DELAY = 0.10
FALLBACK_PORTS = [443, 80, 8080, 1194]

# Directives that are safe to copy into a sanitised probe config. Everything not on
# this list is dropped (default-deny). Crypto/verification only — no I/O, no exec.
_PROBE_ALLOW = {
    "client", "tls-client", "dev-type",
    "ca", "cert", "key", "dh", "pkcs12",
    "tls-auth", "tls-crypt", "tls-crypt-v2", "key-direction",
    "cipher", "data-ciphers", "data-ciphers-fallback", "auth",
    "tls-version-min", "tls-version-max", "tls-cipher", "tls-ciphersuites",
    "remote-cert-tls", "remote-cert-ku", "remote-cert-eku",
    "verify-x509-name", "x509-username-field", "ns-cert-type",
    "reneg-sec", "hand-window", "tran-window",
    "comp-lzo", "compress", "allow-compression",
    "tun-mtu", "mssfix", "fragment", "mtu-disc",
    "key-method", "ncp-ciphers",
}
# Inline crypto blocks we copy verbatim into the sanitised config.
_PROBE_ALLOW_BLOCKS = ("ca", "cert", "key", "dh", "tls-auth", "tls-crypt", "tls-crypt-v2")

_OPENVPN_BIN = None
_OPENVPN_BIN_RESOLVED = False


def _openvpn_bin() -> Optional[str]:
    """Resolve the openvpn binary lazily so PATH / monkeypatching still work
    (review Measure-9)."""
    global _OPENVPN_BIN, _OPENVPN_BIN_RESOLVED
    if not _OPENVPN_BIN_RESOLVED:
        _OPENVPN_BIN = os.environ.get("OPENVPN_BIN") or shutil.which("openvpn")
        _OPENVPN_BIN_RESOLVED = True
    return _OPENVPN_BIN


def openvpn_available() -> bool:
    return _openvpn_bin() is not None


def openvpn_version() -> Optional[str]:
    binp = _openvpn_bin()
    if not binp:
        return None
    try:
        out = subprocess.run(
            [binp, "--version"], capture_output=True, text=True, timeout=5
        )
        first = (out.stdout or out.stderr or "").splitlines()
        return first[0].strip() if first else None
    except (OSError, subprocess.SubprocessError):
        return None


def _sleep_between():
    time.sleep(PROBE_DELAY)


# ─────────────────────────────────────────────────────────────
#  TCP connect RTT
# ─────────────────────────────────────────────────────────────
def _tcp_connect_once(family: int, ip: str, port: int, timeout: float,
                      scope_id: int = 0) -> float:
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        start = time.perf_counter()
        if family == socket.AF_INET6:
            sock.connect((ip, port, 0, scope_id))
        else:
            sock.connect((ip, port))
        return (time.perf_counter() - start) * 1000.0
    except Exception:
        return math.inf
    finally:
        try:
            sock.close()
        except Exception:
            pass


def probe_tcp(family: int, ip: str, port: int, count: int, scope_id: int = 0) -> List[float]:
    samples = []
    for i in range(count):
        if i:
            _sleep_between()
        rtt = _tcp_connect_once(family, ip, port, TCP_TIMEOUT, scope_id)
        if rtt != math.inf:
            samples.append(rtt)
    return samples


# ─────────────────────────────────────────────────────────────
#  ICMP echo (host-only signal)
# ─────────────────────────────────────────────────────────────
def probe_icmp(family: int, ip: str, count: int) -> List[float]:
    is_win = _platform.system().lower().startswith("win")
    is_v6 = family == socket.AF_INET6
    ping = "ping"
    try:
        if is_win:
            cmd = [ping]
            if is_v6:
                cmd.append("-6")
            cmd += ["-n", str(count), "-w", str(int(ICMP_TIMEOUT * 1000)), ip]
        else:
            cmd = [ping, "-c", str(count), "-i", str(max(PROBE_DELAY, 0.2))]
            if is_v6 and _platform.system().lower() == "linux":
                cmd = ["ping", "-6", "-c", str(count), "-i", str(max(PROBE_DELAY, 0.2))]
            cmd.append(ip)

        result = subprocess.run(
            cmd, capture_output=True, text=True,
            timeout=count * (ICMP_TIMEOUT + 1) + 5,
        )
        output = (result.stdout or "") + (result.stderr or "")
    except (subprocess.TimeoutExpired, FileNotFoundError, PermissionError, OSError):
        return []

    times: List[float] = []
    for m in re.finditer(r"time[=<]\s*([\d.]+)\s*ms", output, re.IGNORECASE):
        try:
            times.append(float(m.group(1)))
        except ValueError:
            pass
    return times


# ─────────────────────────────────────────────────────────────
#  Sanitised probe config (allowlist)
# ─────────────────────────────────────────────────────────────
def build_probe_config(remote: Remote) -> str:
    """
    Build a minimal, sanitised OpenVPN config for probing exactly one endpoint.

    Only crypto + verification directives from the source are copied (default-deny).
    No remote line is emitted here — the remote is enforced at runtime via
    --management-query-remote. Anything that could execute code, write files, read
    credentials, daemonise, or open its own management/log interface is excluded.
    """
    from .parser import tokenize  # local import to avoid a cycle

    try:
        with open(remote.ovpn_path, "r", encoding="utf-8", errors="ignore") as f:
            src = f.read()
    except OSError:
        src = ""

    out: List[str] = ["# sanitised probe config generated by ovpn_checker", "client"]

    # copy allowlisted single-line directives from the GLOBAL scope only
    from .parser import _strip_connection_blocks  # type: ignore
    for raw in _strip_connection_blocks(src).splitlines():
        s = raw.strip()
        if not s or s.startswith(("#", ";", "<")):
            continue
        toks = tokenize(s)
        if not toks:
            continue
        name = toks[0].lower()
        if name in ("client", "tls-client", "remote"):
            continue  # already added / enforced at runtime
        if name in _PROBE_ALLOW:
            out.append(s)

    # copy allowlisted inline crypto blocks verbatim
    for tag in _PROBE_ALLOW_BLOCKS:
        m = re.search(rf"(<{tag}>.*?</{tag}>)", src, re.DOTALL | re.IGNORECASE)
        if m:
            out.append(m.group(1))

    return "\n".join(out) + "\n"


# ─────────────────────────────────────────────────────────────
#  Management-interface driven handshake (deterministic + honest)
# ─────────────────────────────────────────────────────────────
def _drain_management(sock: socket.socket, ip: str, port: int,
                      deadline: float) -> Tuple[str, Optional[float]]:
    """
    Talk to OpenVPN's management interface. Enable state notifications, release the
    hold, and answer the >REMOTE query to force our exact endpoint. Return the
    highest STATE reached and the elapsed-ms to the first server reply (WAIT/AUTH).

    Returns (max_state, server_response_ms).
    """
    buf = b""
    max_state = "CONNECTING"
    start = time.perf_counter()
    server_response_ms: Optional[float] = None
    remote_answered = False

    def send(line: str):
        try:
            sock.sendall((line + "\n").encode())
        except OSError:
            pass

    sock.settimeout(0.5)
    # ask for state notifications and release the startup hold
    send("state on")
    send("hold release")

    while time.perf_counter() < deadline:
        try:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
        except socket.timeout:
            continue
        except OSError:
            break

        while b"\n" in buf:
            raw, buf = buf.split(b"\n", 1)
            line = raw.decode("utf-8", "ignore").strip()
            if not line:
                continue

            # Answer the remote query -> force the exact resolved endpoint (P0-1).
            if line.startswith(">REMOTE:") and not remote_answered:
                send(f"remote MOD {ip} {port}")
                remote_answered = True
                continue

            if line.startswith(">STATE:"):
                # >STATE:<time>,<name>,<desc>,<localip>,<remoteip>...
                parts = line[len(">STATE:"):].split(",")
                if len(parts) >= 2:
                    name = parts[1].strip()
                    if MGMT_STATE_ORDER.get(name, -1) > MGMT_STATE_ORDER.get(max_state, -1):
                        max_state = name
                    # first evidence the server replied on the control channel
                    if server_response_ms is None and MGMT_STATE_ORDER.get(name, -1) >= MGMT_STATE_ORDER["WAIT"]:
                        # WAIT means we've *sent* the initial packet; AUTH means the
                        # server answered. Record time when we leave WAIT into AUTH,
                        # or immediately on AUTH/GET_CONFIG/CONNECTED.
                        if MGMT_STATE_ORDER.get(name, -1) >= MGMT_STATE_ORDER["AUTH"]:
                            server_response_ms = (time.perf_counter() - start) * 1000.0
                    if name == "CONNECTED":
                        return "CONNECTED", server_response_ms
                continue

            # A fatal error or auth failure: stop; we still know how far we got.
            if line.startswith(">FATAL:") or "AUTH_FAILED" in line:
                break

    return max_state, server_response_ms


def _openvpn_probe_once(remote: Remote, ip: str, port: int,
                        probe_cfg_path: str) -> Tuple[str, Optional[float]]:
    """
    Run one management-driven probe. Returns (max_state, server_response_ms).

    max_state is the furthest management STATE reached; server_response_ms is the
    time to the server's first control-channel reply (None if it never replied).
    """
    binp = _openvpn_bin()
    if binp is None:
        return "CONNECTING", None

    # bind a management socket on loopback, let the OS choose a free port
    mgmt = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    mgmt.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    mgmt.bind(("127.0.0.1", 0))
    mgmt.listen(1)
    mgmt_port = mgmt.getsockname()[1]

    proto = "tcp-client" if remote.is_tcp else "udp"
    if remote.family is Family.V4:
        proto = proto.replace("tcp-client", "tcp4-client").replace("udp", "udp4")
    elif remote.family is Family.V6:
        proto = proto.replace("tcp-client", "tcp6-client").replace("udp", "udp6")

    cmd = [
        binp,
        "--config", probe_cfg_path,
        # deterministic single endpoint enforced via management query
        "--proto", proto,
        "--management", "127.0.0.1", str(mgmt_port),
        "--management-hold",
        "--management-query-remote",
        "--nobind",
        "--script-security", "0",
        "--dev", "null",
        "--verb", "3",
        "--connect-retry", "0",
        "--connect-timeout", str(int(TCP_TIMEOUT) + 1),
        "--auth-nocache",
        "--route-noexec",
        "--ifconfig-noexec",
        "--pull-filter", "ignore", "redirect-gateway",
        "--pull-filter", "ignore", "route",
        "--pull-filter", "ignore", "dhcp-option",
    ]

    proc = None
    max_state, resp_ms = "CONNECTING", None
    try:
        proc = subprocess.Popen(
            cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL, start_new_session=True,
        )
        mgmt.settimeout(TCP_TIMEOUT + 2)
        try:
            conn, _ = mgmt.accept()
        except socket.timeout:
            return "CONNECTING", None
        with conn:
            deadline = time.perf_counter() + OPENVPN_TIMEOUT
            max_state, resp_ms = _drain_management(conn, ip, port, deadline)
    except (OSError, ValueError):
        return "CONNECTING", None
    finally:
        try:
            mgmt.close()
        except OSError:
            pass
        if proc is not None:
            _terminate(proc)

    return max_state, resp_ms


def _terminate(proc: subprocess.Popen) -> None:
    """Terminate the whole process group and reap it (review P3)."""
    try:
        if hasattr(os, "killpg"):
            import signal
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        else:
            proc.terminate()
    except (OSError, ProcessLookupError):
        pass
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
            proc.wait(timeout=2)
        except (OSError, subprocess.TimeoutExpired):
            pass


def probe_openvpn(remote: Remote, ip: str, port: int,
                  count: int) -> Tuple[List[float], str]:
    """
    Probe `count` times. Returns (server_response_samples_ms, best_state).
    A sample is recorded only when the server actually replied.
    """
    cfg_text = build_probe_config(remote)
    fd, cfg_path = tempfile.mkstemp(suffix=".probe.ovpn", text=True)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(cfg_text)
        os.chmod(cfg_path, 0o600)
        samples: List[float] = []
        best_state = "CONNECTING"
        for i in range(count):
            if i:
                _sleep_between()
            state, resp_ms = _openvpn_probe_once(remote, ip, port, cfg_path)
            if MGMT_STATE_ORDER.get(state, -1) > MGMT_STATE_ORDER.get(best_state, -1):
                best_state = state
            if resp_ms is not None:
                samples.append(resp_ms)
        return samples, best_state
    finally:
        try:
            os.remove(cfg_path)
        except OSError:
            pass


# ─────────────────────────────────────────────────────────────
#  Orchestration for one remote
# ─────────────────────────────────────────────────────────────
def check_remote(remote: Remote, prefer_ipv6: bool = False) -> Remote:
    """
    Measure one endpoint, populating remote.result with the highest-confidence tier
    that succeeded. Every reachable IP (A and AAAA) is tried, not just the preferred
    one (review Net-2 / Measure-8).
    """
    addrs, dns_ms = resolve_all(
        remote.host, remote.port, constraint=remote.family
    )
    remote.dns_ms = dns_ms
    ordered = ordered_addresses(addrs, prefer_ipv6=prefer_ipv6)

    if not ordered:
        remote.result = ProbeResult(
            method="dns_failed",
            tier=ConfidenceTier.UNREACHABLE,
            attempts=PROBE_COUNT,
        )
        return remote

    remote.resolved_ip = ordered[0][1]
    have_openvpn = openvpn_available()

    # 1) Real OpenVPN control-channel probe (management-driven, deterministic).
    if have_openvpn:
        for family, ip, _scope in ordered:
            samples, state = probe_openvpn(remote, ip, remote.port, PROBE_COUNT)
            if state == "CONNECTED":
                remote.resolved_ip = ip
                remote.result = ProbeResult(
                    method="openvpn_tunnel",
                    tier=ConfidenceTier.TUNNEL_UP,
                    samples_ms=samples or [0.0],
                    attempts=PROBE_COUNT,
                    detail=remote.control.mode.value,
                    max_state=state,
                )
                return remote
            if samples:  # server replied on the control channel
                remote.resolved_ip = ip
                remote.result = ProbeResult(
                    method="openvpn_server_response",
                    tier=ConfidenceTier.SERVER_RESPONSE,
                    samples_ms=samples,
                    attempts=PROBE_COUNT,
                    detail=f"{remote.control.mode.value}; max_state={state}",
                    max_state=state,
                )
                return remote

    # 2) TCP connect to the actual VPN port (tcp proto only).
    for family, ip, scope in ordered:
        if remote.is_tcp:
            samples = probe_tcp(family, ip, remote.port, PROBE_COUNT, scope)
            if samples:
                remote.resolved_ip = ip
                remote.result = ProbeResult(
                    method="vpn_port_tcp_connect",
                    tier=ConfidenceTier.VPN_PORT_TCP,
                    samples_ms=samples,
                    attempts=PROBE_COUNT,
                )
                return remote

    # 3) ICMP echo (host-only).
    for family, ip, _scope in ordered:
        samples = probe_icmp(family, ip, PROBE_COUNT)
        if samples:
            remote.resolved_ip = ip
            remote.result = ProbeResult(
                method="icmp_echo",
                tier=ConfidenceTier.ICMP,
                samples_ms=samples,
                attempts=PROBE_COUNT,
            )
            return remote

    # 4) TCP connect to common fallback ports (host path estimate only).
    family, ip, scope = ordered[0]
    best_samples: List[float] = []
    best_port = -1
    for port in FALLBACK_PORTS:
        s = probe_tcp(family, ip, port, PROBE_COUNT, scope)
        if s and (not best_samples or (sum(s) / len(s)) < (sum(best_samples) / len(best_samples))):
            best_samples = s
            best_port = port
    if best_samples:
        remote.result = ProbeResult(
            method=f"other_port_tcp:{best_port}",
            tier=ConfidenceTier.OTHER_PORT_TCP,
            samples_ms=best_samples,
            attempts=PROBE_COUNT,
            detail=f"connected to :{best_port} (NOT the VPN port)",
        )
        return remote

    # 5) DNS-only — resolved but nothing reachable. Do NOT fabricate packet loss
    #    from a single DNS lookup (review Measure-6/-7): report 0 attempts.
    if dns_ms != math.inf:
        remote.result = ProbeResult(
            method="dns_only",
            tier=ConfidenceTier.DNS_ONLY,
            samples_ms=[],
            attempts=0,
            detail=f"name resolved in {dns_ms:.0f}ms; no reachability proven",
        )
        return remote

    remote.result = ProbeResult(
        method="unreachable",
        tier=ConfidenceTier.UNREACHABLE,
        attempts=PROBE_COUNT,
    )
    return remote
