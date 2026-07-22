"""
Tests for the measurement layer after the second-audit (8.0) rewrite.

The real handshake path drives OpenVPN's management interface, which cannot run
in this sandbox (no `openvpn` binary, no network). So we test the *logic* around
it with mocks:

  * build_probe_config  -> sanitised allowlist (no exec/secret/remote directives)
  * _drain_management   -> STATE parsing, >REMOTE answer, server-response timing
  * probe_openvpn       -> independent attempts, (samples, best_state) contract
  * check_remote        -> honest tier selection & fall-through order
  * _terminate          -> process-group kill without raising

These replace the pre-8.0 tests that referenced the removed OPENVPN_HANDSHAKE tier
and `_openvpn_handshake_once` marker-scraping helper.
"""

import os
import socket
import sys
import tempfile
import threading
import time
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from ovpn_checker import measure
from ovpn_checker.model import ConfidenceTier, Family, Remote, Transport


# ─────────────────────────────────────────────────────────────
#  helpers
# ─────────────────────────────────────────────────────────────
def _write(tmp, name, text):
    path = os.path.join(tmp, name)
    with open(path, "w") as f:
        f.write(text)
    return path


def _mk_remote(tmp, transport=Transport.UDP, family=Family.ANY, body=None):
    if body is None:
        body = "client\nproto udp\nremote 1.2.3.4 1194\n"
    path = _write(tmp, "r.ovpn", body)
    return Remote(
        host="1.2.3.4",
        port=1194,
        transport=transport,
        family=family,
        profile_name="p",
        ovpn_path=path,
    )


# ─────────────────────────────────────────────────────────────
#  build_probe_config: sanitisation / default-deny
# ─────────────────────────────────────────────────────────────
def test_probe_config_keeps_crypto_drops_dangerous():
    with tempfile.TemporaryDirectory() as tmp:
        body = (
            "client\n"
            "proto udp\n"
            "remote evil.example.com 1194\n"     # must NOT appear (enforced at runtime)
            "cipher AES-256-GCM\n"               # allowlisted -> kept
            "auth SHA256\n"                      # allowlisted -> kept
            "remote-cert-tls server\n"           # allowlisted -> kept
            "up /etc/openvpn/up.sh\n"            # exec risk -> dropped
            "script-security 2\n"                # exec enabler -> dropped
            "auth-user-pass creds.txt\n"         # secret -> dropped
            "log /tmp/leak.log\n"                # side effect -> dropped
            "management 127.0.0.1 9\n"           # would fight ours -> dropped
        )
        r = _mk_remote(tmp, body=body)
        cfg = measure.build_probe_config(r)

        # kept
        assert "cipher AES-256-GCM" in cfg
        assert "auth SHA256" in cfg
        assert "remote-cert-tls server" in cfg
        assert cfg.strip().splitlines()[1] == "client"

        # dropped (default-deny)
        for banned in ("evil.example.com", "up ", "script-security",
                       "auth-user-pass", "log ", "management "):
            assert banned not in cfg, f"{banned!r} leaked into probe config"


def test_probe_config_copies_inline_crypto_blocks():
    with tempfile.TemporaryDirectory() as tmp:
        body = (
            "client\nproto udp\nremote h 1194\n"
            "<ca>\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n</ca>\n"
            "<tls-crypt>\n-----BEGIN OpenVPN Static key V1-----\nabcd\n-----END OpenVPN Static key V1-----\n</tls-crypt>\n"
        )
        r = _mk_remote(tmp, body=body)
        cfg = measure.build_probe_config(r)
        assert "<ca>" in cfg and "</ca>" in cfg
        assert "<tls-crypt>" in cfg and "</tls-crypt>" in cfg


# ─────────────────────────────────────────────────────────────
#  _drain_management: STATE parsing + >REMOTE answer + timing
# ─────────────────────────────────────────────────────────────
def _mgmt_pair():
    """A connected socketpair; [0]=our side (passed to _drain_management),
    [1]=fake-openvpn side we script."""
    a, b = socket.socketpair()
    return a, b


def test_drain_management_answers_remote_and_reaches_connected():
    ours, fake = _mgmt_pair()

    def fake_openvpn():
        # Wait for the driver to enable state + release hold.
        data = b""
        while b"hold release\n" not in data:
            try:
                data += fake.recv(1024)
            except OSError:
                return
        # It should also have asked for state notifications.
        assert b"state on" in data
        # Prompt a remote query; expect a `remote MOD <ip> <port>` answer.
        fake.sendall(b">REMOTE:1.2.3.4,1194,udp\n")
        reply = b""
        while b"\n" not in reply:
            reply += fake.recv(1024)
        assert reply.strip() == b"remote MOD 9.9.9.9 443", reply
        # Now walk the state machine up to CONNECTED.
        for st in ("CONNECTING", "RESOLVE", "TCP_CONNECT", "WAIT", "AUTH",
                   "GET_CONFIG", "ASSIGN_IP", "CONNECTED"):
            fake.sendall(f">STATE:0,{st},,,\n".encode())
            time.sleep(0.005)

    t = threading.Thread(target=fake_openvpn)
    t.start()
    deadline = time.perf_counter() + 5
    max_state, resp_ms = measure._drain_management(ours, "9.9.9.9", 443, deadline)
    t.join(timeout=5)
    ours.close(); fake.close()

    assert max_state == "CONNECTED"
    assert resp_ms is not None and resp_ms >= 0.0


def test_drain_management_server_response_without_tunnel():
    """Server replies (AUTH) but never CONNECTED -> SERVER_RESPONSE-level state."""
    ours, fake = _mgmt_pair()

    def fake_openvpn():
        data = b""
        while b"hold release\n" not in data:
            try:
                data += fake.recv(1024)
            except OSError:
                return
        for st in ("CONNECTING", "TCP_CONNECT", "WAIT", "AUTH"):
            fake.sendall(f">STATE:0,{st},,,\n".encode())
            time.sleep(0.005)
        fake.sendall(b">FATAL:auth-failure\n")

    t = threading.Thread(target=fake_openvpn)
    t.start()
    deadline = time.perf_counter() + 5
    max_state, resp_ms = measure._drain_management(ours, "1.1.1.1", 1194, deadline)
    t.join(timeout=5)
    ours.close(); fake.close()

    assert max_state == "AUTH"
    assert resp_ms is not None  # server did reply on the control channel
    # AUTH proves a server response but NOT a usable tunnel.
    from ovpn_checker.model import MGMT_STATE_ORDER
    assert MGMT_STATE_ORDER["AUTH"] < MGMT_STATE_ORDER["CONNECTED"]


def test_drain_management_no_server_reply():
    """Only local states (CONNECTING/WAIT); server never answers -> no sample."""
    ours, fake = _mgmt_pair()

    def fake_openvpn():
        data = b""
        while b"hold release\n" not in data:
            try:
                data += fake.recv(1024)
            except OSError:
                return
        fake.sendall(b">STATE:0,CONNECTING,,,\n")
        fake.sendall(b">STATE:0,WAIT,,,\n")
        # ...and then silence (server unreachable)

    t = threading.Thread(target=fake_openvpn)
    t.start()
    deadline = time.perf_counter() + 1.0   # short: we expect a timeout drain
    max_state, resp_ms = measure._drain_management(ours, "1.1.1.1", 1194, deadline)
    t.join(timeout=5)
    ours.close(); fake.close()

    assert max_state in ("CONNECTING", "WAIT")
    assert resp_ms is None  # WAIT alone is not a server response


# ─────────────────────────────────────────────────────────────
#  probe_openvpn: independent attempts + (samples, best_state)
# ─────────────────────────────────────────────────────────────
def test_probe_openvpn_independent_attempts_and_contract():
    with tempfile.TemporaryDirectory() as tmp:
        r = _mk_remote(tmp)
        calls = []

        def fake_once(remote, ip, port, cfg_path):
            calls.append((ip, port))
            # server replies each attempt, tunnel comes up
            return "CONNECTED", 12.0 + len(calls)

        with mock.patch.object(measure, "_openvpn_bin", return_value="/x/openvpn"), \
             mock.patch.object(measure, "_openvpn_probe_once", side_effect=fake_once), \
             mock.patch.object(measure, "PROBE_DELAY", 0.0):
            samples, best_state = measure.probe_openvpn(r, "1.2.3.4", 1194, 3)

        assert len(calls) == 3           # three independent probes, no reused packet
        assert len(samples) == 3         # each recorded a server-response time
        assert best_state == "CONNECTED"


def test_probe_openvpn_records_only_when_server_replies():
    with tempfile.TemporaryDirectory() as tmp:
        r = _mk_remote(tmp)

        seq = [("WAIT", None), ("AUTH", 20.0), ("WAIT", None)]

        def fake_once(remote, ip, port, cfg_path):
            return seq.pop(0)

        with mock.patch.object(measure, "_openvpn_bin", return_value="/x/openvpn"), \
             mock.patch.object(measure, "_openvpn_probe_once", side_effect=fake_once), \
             mock.patch.object(measure, "PROBE_DELAY", 0.0):
            samples, best_state = measure.probe_openvpn(r, "1.2.3.4", 1194, 3)

        assert samples == [20.0]         # only the AUTH attempt produced a sample
        assert best_state == "AUTH"      # highest state seen


# ─────────────────────────────────────────────────────────────
#  check_remote: honest tier selection & fall-through
# ─────────────────────────────────────────────────────────────
def test_check_remote_tunnel_up_tier():
    with tempfile.TemporaryDirectory() as tmp:
        r = _mk_remote(tmp)
        with mock.patch.object(measure, "openvpn_available", return_value=True), \
             mock.patch.object(measure, "probe_openvpn",
                               return_value=([10.0, 11.0], "CONNECTED")), \
             mock.patch.object(measure, "resolve_all",
                               return_value=([(socket.AF_INET, "1.2.3.4", 0)], 1.0)):
            out = measure.check_remote(r)
        assert out.result.tier == ConfidenceTier.TUNNEL_UP
        assert out.tunnel_up is True
        assert out.server_responded is True


def test_check_remote_server_response_tier():
    with tempfile.TemporaryDirectory() as tmp:
        r = _mk_remote(tmp)
        with mock.patch.object(measure, "openvpn_available", return_value=True), \
             mock.patch.object(measure, "probe_openvpn",
                               return_value=([25.0], "AUTH")), \
             mock.patch.object(measure, "resolve_all",
                               return_value=([(socket.AF_INET, "1.2.3.4", 0)], 1.0)):
            out = measure.check_remote(r)
        assert out.result.tier == ConfidenceTier.SERVER_RESPONSE
        assert out.server_responded is True
        assert out.tunnel_up is False     # a control-channel reply is NOT a tunnel


def test_check_remote_falls_back_to_vpn_port_tcp():
    with tempfile.TemporaryDirectory() as tmp:
        r = _mk_remote(tmp, transport=Transport.TCP)
        with mock.patch.object(measure, "openvpn_available", return_value=True), \
             mock.patch.object(measure, "probe_openvpn", return_value=([], "CONNECTING")), \
             mock.patch.object(measure, "probe_tcp", return_value=[5.0, 6.0]), \
             mock.patch.object(measure, "resolve_all",
                               return_value=([(socket.AF_INET, "1.2.3.4", 0)], 1.0)):
            out = measure.check_remote(r)
        assert out.result.tier == ConfidenceTier.VPN_PORT_TCP
        assert out.server_responded is False   # TCP open != VPN server responded
        assert out.transport_reachable is True


def test_check_remote_udp_does_not_claim_vpn_port_tcp():
    """A UDP remote must not be 'proven' by a TCP connect to its port."""
    with tempfile.TemporaryDirectory() as tmp:
        r = _mk_remote(tmp, transport=Transport.UDP)
        with mock.patch.object(measure, "openvpn_available", return_value=True), \
             mock.patch.object(measure, "probe_openvpn", return_value=([], "CONNECTING")), \
             mock.patch.object(measure, "probe_tcp", return_value=[5.0]), \
             mock.patch.object(measure, "probe_icmp", return_value=[7.0]), \
             mock.patch.object(measure, "resolve_all",
                               return_value=([(socket.AF_INET, "1.2.3.4", 0)], 1.0)):
            out = measure.check_remote(r)
        # UDP: skip vpn_port_tcp, land on ICMP
        assert out.result.tier == ConfidenceTier.ICMP
        assert out.transport_reachable is False


def test_check_remote_dns_only_no_fabricated_loss():
    with tempfile.TemporaryDirectory() as tmp:
        r = _mk_remote(tmp)
        with mock.patch.object(measure, "openvpn_available", return_value=False), \
             mock.patch.object(measure, "probe_tcp", return_value=[]), \
             mock.patch.object(measure, "probe_icmp", return_value=[]), \
             mock.patch.object(measure, "resolve_all",
                               return_value=([(socket.AF_INET, "1.2.3.4", 0)], 3.0)):
            out = measure.check_remote(r)
        assert out.result.tier == ConfidenceTier.DNS_ONLY
        # DNS-only: 0 attempts, so no fabricated 100% packet loss narrative
        assert out.result.attempts == 0
        assert out.result.samples_ms == []
        assert out.server_responded is False


def test_check_remote_dns_failure_unreachable():
    with tempfile.TemporaryDirectory() as tmp:
        r = _mk_remote(tmp)
        with mock.patch.object(measure, "openvpn_available", return_value=False), \
             mock.patch.object(measure, "resolve_all",
                               return_value=([], float("inf"))):
            out = measure.check_remote(r)
        assert out.result.tier == ConfidenceTier.UNREACHABLE


def test_check_remote_tries_all_addresses():
    """If the first A record is dead, the second should still be tried."""
    with tempfile.TemporaryDirectory() as tmp:
        r = _mk_remote(tmp, transport=Transport.TCP)
        tried = []

        def fake_tcp(family, ip, port, count, scope=0):
            tried.append(ip)
            return [4.0] if ip == "5.6.7.8" else []

        with mock.patch.object(measure, "openvpn_available", return_value=False), \
             mock.patch.object(measure, "probe_tcp", side_effect=fake_tcp), \
             mock.patch.object(measure, "resolve_all",
                               return_value=([(socket.AF_INET, "1.2.3.4", 0),
                                              (socket.AF_INET, "5.6.7.8", 0)], 1.0)):
            out = measure.check_remote(r)
        assert tried == ["1.2.3.4", "5.6.7.8"]     # both addresses attempted
        assert out.resolved_ip == "5.6.7.8"
        assert out.result.tier == ConfidenceTier.VPN_PORT_TCP


# ─────────────────────────────────────────────────────────────
#  _terminate: robust process-group kill
# ─────────────────────────────────────────────────────────────
def test_terminate_kills_process_group():
    import subprocess
    proc = subprocess.Popen(
        ["sleep", "30"], stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, start_new_session=True,
    )
    assert proc.poll() is None
    measure._terminate(proc)
    # after _terminate the process must be reaped
    assert proc.poll() is not None


def test_terminate_on_already_dead_process_is_safe():
    import subprocess
    proc = subprocess.Popen(["true"], start_new_session=True)
    proc.wait()
    # should not raise even though the process is already gone
    measure._terminate(proc)
