"""Tests for the parser, model and config builder — the correctness-critical parts."""

import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from ovpn_checker.model import (
    ControlChannelMode,
    ConfidenceTier,
    ProbeResult,
    Remote,
    Transport,
    Family,
)
from ovpn_checker.parser import (
    parse_ovpn_file,
    tokenize,
    parse_proto_token,
    _decode_static_key,
)
from ovpn_checker.config_builder import (
    build_optimized_config,
    scan_for_dangerous_directives,
    write_config_securely,
)


def _write(tmp, name, content):
    path = os.path.join(tmp, name)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    return path


def _mk_remote(host, port, transport=Transport.UDP, family=Family.ANY,
               path="x.ovpn", conn=-1):
    return Remote(host=host, port=port, transport=transport, family=family,
                  profile_name="p", ovpn_path=path, connection_index=conn)


# ── tokenizer ────────────────────────────────────────────────
def test_tokenize_quotes_and_comments():
    assert tokenize('remote "vpn host.com" 1194 udp') == ["remote", "vpn host.com", "1194", "udp"]
    assert tokenize("remote vpn.example.com 1194 # comment") == ["remote", "vpn.example.com", "1194"]
    assert tokenize("verb 3 ; trailing") == ["verb", "3"]
    assert tokenize("") == []


def test_tokenize_hash_only_comments_at_token_start():
    assert tokenize("remote vpn#1.example.com 1194") == ["remote", "vpn#1.example.com", "1194"]
    assert tokenize("remote a;b.example.com 443") == ["remote", "a;b.example.com", "443"]
    assert tokenize("  # a full comment") == []
    assert tokenize("verb 3   # tail") == ["verb", "3"]


def test_tokenize_backslash_matches_openvpn_rules():
    # Per the OpenVPN manual, backslash escaping applies OUTSIDE single quotes:
    #   \\ -> \ , \" -> " , \<space> -> literal space
    assert tokenize(r'x a\\b') == ["x", r"a\b"]          # \\ collapses to one backslash
    assert tokenize(r'x a\ b') == ["x", "a b"]            # escaped space stays in token
    assert tokenize('x a\\"b') == ["x", 'a"b']            # escaped quote is literal
    # inside single quotes everything is literal, including backslash
    assert tokenize(r"x 'a\b'") == ["x", r"a\b"]
    # inside double quotes, \\ and \" are escapes
    assert tokenize('x "a\\"b"') == ["x", 'a"b']
    assert tokenize('x "a\\\\b"') == ["x", "a\\b"]


def test_tokenize_windows_path_needs_doubling_or_quotes():
    # A single-backslash Windows path is genuinely ambiguous in OpenVPN: an
    # unrecognised \x escape drops the backslash (this is real OpenVPN behaviour).
    # The robust ways to write it are doubled backslashes or single quotes.
    assert tokenize(r"ca C:\\Users\\me\\ca.crt") == ["ca", r"C:\Users\me\ca.crt"]
    assert tokenize(r"ca 'C:\Users\me\ca.crt'") == ["ca", r"C:\Users\me\ca.crt"]


def test_tokenize_strict_unterminated_quote_raises():
    import pytest
    from ovpn_checker.parser import TokenizeError
    with pytest.raises(TokenizeError):
        tokenize('remote "vpn.example.com', strict=True)
    # non-strict tolerates it
    assert tokenize('remote "vpn.example.com') == ["remote", "vpn.example.com"]


# ── proto/family split ───────────────────────────────────────
def test_parse_proto_token_family():
    assert parse_proto_token("udp") == (Transport.UDP, Family.ANY)
    assert parse_proto_token("tcp-client") == (Transport.TCP, Family.ANY)
    assert parse_proto_token("udp6") == (Transport.UDP, Family.V6)
    assert parse_proto_token("tcp4-client") == (Transport.TCP, Family.V4)


def test_proto_family_preserved_in_remote():
    cfg = "client\nproto udp6\nremote vpn.example.com 1194\n"
    with tempfile.TemporaryDirectory() as tmp:
        path = _write(tmp, "a.ovpn", cfg)
        remotes = parse_ovpn_file(path)
        assert remotes[0].transport is Transport.UDP
        assert remotes[0].family is Family.V6


# ── static key decoding ──────────────────────────────────────
def test_decode_static_key_hex():
    hex_body = "48" * 256
    block = (
        "-----BEGIN OpenVPN Static key V1-----\n"
        + "\n".join(hex_body[i:i+32] for i in range(0, len(hex_body), 32))
        + "\n-----END OpenVPN Static key V1-----\n"
    )
    decoded = _decode_static_key(block)
    assert len(decoded) == 256
    assert decoded == b"\x48" * 256


def test_decode_static_key_rejects_tiny_garbage():
    # a couple of hex digits is not a plausible key -> rejected
    block = "-----BEGIN OpenVPN Static key V1-----\nab\n-----END OpenVPN Static key V1-----\n"
    assert _decode_static_key(block) == b""


# ── remote parsing edge cases ────────────────────────────────
def test_remote_without_port_uses_default():
    with tempfile.TemporaryDirectory() as tmp:
        path = _write(tmp, "a.ovpn", "client\nproto udp\nport 1195\nremote vpn.example.com\n")
        remotes = parse_ovpn_file(path)
        assert len(remotes) == 1
        assert remotes[0].host == "vpn.example.com"
        assert remotes[0].port == 1195
        assert remotes[0].proto == "udp"


def test_remote_quoted_host():
    with tempfile.TemporaryDirectory() as tmp:
        path = _write(tmp, "a.ovpn", 'client\nremote "my vpn.example.com" 443 tcp\n')
        remotes = parse_ovpn_file(path)
        assert len(remotes) == 1
        assert remotes[0].host == "my vpn.example.com"
        assert remotes[0].port == 443
        assert remotes[0].proto == "tcp"


def test_connection_blocks_scoped_proto():
    cfg = """client
proto udp
<connection>
remote 1.2.3.4 1194
proto tcp
</connection>
<connection>
remote 5.6.7.8 1195
</connection>
"""
    with tempfile.TemporaryDirectory() as tmp:
        path = _write(tmp, "a.ovpn", cfg)
        remotes = parse_ovpn_file(path)
        assert len(remotes) == 2
        by_host = {r.host: r for r in remotes}
        assert by_host["1.2.3.4"].proto == "tcp"
        assert by_host["5.6.7.8"].proto == "udp"


def test_connection_block_proto_does_not_leak_to_global():
    cfg = """client
<connection>
remote 1.2.3.4 443
proto tcp
</connection>
remote 5.6.7.8 1194
"""
    with tempfile.TemporaryDirectory() as tmp:
        path = _write(tmp, "a.ovpn", cfg)
        remotes = parse_ovpn_file(path)
        by_host = {r.host: r for r in remotes}
        assert by_host["1.2.3.4"].proto == "tcp"
        assert by_host["5.6.7.8"].proto == "udp"


def test_connection_index_tracked():
    cfg = """client
<connection>
remote 1.2.3.4 1194
</connection>
remote 5.6.7.8 1194
"""
    with tempfile.TemporaryDirectory() as tmp:
        path = _write(tmp, "a.ovpn", cfg)
        remotes = parse_ovpn_file(path)
        by_host = {r.host: r for r in remotes}
        assert by_host["1.2.3.4"].connection_index == 0
        assert by_host["5.6.7.8"].connection_index == -1


# ── control channel ──────────────────────────────────────────
def test_tls_crypt_mode_by_directive():
    cfg = """client
remote 1.2.3.4 1194
<tls-crypt>
-----BEGIN OpenVPN Static key V1-----
""" + "\n".join(["48" * 16] * 16) + """
-----END OpenVPN Static key V1-----
</tls-crypt>
"""
    with tempfile.TemporaryDirectory() as tmp:
        path = _write(tmp, "a.ovpn", cfg)
        remotes = parse_ovpn_file(path)
        assert remotes[0].control.mode == ControlChannelMode.TLS_CRYPT


def test_tls_auth_with_direction():
    cfg = """client
remote 1.2.3.4 1194
tls-auth ta.key 1
"""
    with tempfile.TemporaryDirectory() as tmp:
        _write(tmp, "ta.key", "-----BEGIN OpenVPN Static key V1-----\n" + "48"*16 + "\n-----END OpenVPN Static key V1-----\n")
        path = _write(tmp, "a.ovpn", cfg)
        remotes = parse_ovpn_file(path)
        assert remotes[0].control.mode == ControlChannelMode.TLS_AUTH
        assert remotes[0].control.key_direction == 1
        assert remotes[0].control.key_file is not None


def test_control_channel_conflict_diagnostic():
    cfg = "client\nremote 1.2.3.4 1194\ntls-auth ta.key\ntls-crypt tc.key\n"
    with tempfile.TemporaryDirectory() as tmp:
        path = _write(tmp, "a.ovpn", cfg)
        remotes = parse_ovpn_file(path)
        diags = remotes[0].control.diagnostics
        assert any("conflicting" in d for d in diags)


def test_auth_via_token_stream():
    cfg = "client\nremote 1.2.3.4 1194\nauth SHA256\n"
    with tempfile.TemporaryDirectory() as tmp:
        path = _write(tmp, "a.ovpn", cfg)
        remotes = parse_ovpn_file(path)
        assert remotes[0].auth_algo == "SHA256"


def test_broken_file_isolated():
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "missing.ovpn")
        assert parse_ovpn_file(path) == []


# ── model: stddev, clamped loss, count-independent penalty ────
def test_rtt_stddev_not_range():
    pr = ProbeResult(samples_ms=[10.0, 20.0, 30.0], attempts=3)
    assert abs(pr.rtt_stddev - 8.16496580927726) < 1e-6
    assert pr.loss == 0.0


def test_loss_computation():
    pr = ProbeResult(samples_ms=[10.0], attempts=4)
    assert pr.loss == 0.75


def test_loss_clamped_when_more_samples_than_attempts():
    # Model-4: never negative even if sample count exceeds attempts.
    pr = ProbeResult(samples_ms=[1.0, 2.0, 3.0], attempts=2)
    assert pr.loss == 0.0


def test_dns_only_has_no_fabricated_loss():
    # Measure-7: a DNS-only result uses attempts=0 -> loss property returns 1.0 by
    # definition but samples are empty; the scorer treats it as not-succeeded.
    pr = ProbeResult(method="dns_only", tier=ConfidenceTier.DNS_ONLY,
                     samples_ms=[], attempts=0)
    assert not pr.succeeded


def test_score_loss_penalty_count_independent():
    r = _mk_remote("h", 1194)
    r.result = ProbeResult(samples_ms=[20.0, 20.0], attempts=4, tier=ConfidenceTier.ICMP)
    # median 20 + stddev 0 + loss 0.5 * 500 = 270
    assert abs(r.score(0.5, 500.0) - 270.0) < 1e-6


# ── honest tiers / predicates ────────────────────────────────
def test_server_response_tier_naming_and_predicates():
    r = _mk_remote("h", 1194)
    r.result = ProbeResult(method="openvpn_server_response",
                           tier=ConfidenceTier.SERVER_RESPONSE,
                           samples_ms=[30.0], attempts=4)
    assert r.server_responded
    assert r.host_reachable
    assert not r.tunnel_up
    assert r.result.tier.proves_vpn


def test_icmp_is_not_vpn_proven():
    r = _mk_remote("h", 1194)
    r.result = ProbeResult(method="icmp_echo", tier=ConfidenceTier.ICMP,
                           samples_ms=[10.0], attempts=4)
    assert r.host_reachable
    assert not r.server_responded
    assert not r.result.tier.proves_vpn


# ── profile-level de-dup (P0-5) ──────────────────────────────
def test_dedup_keeps_profiles_with_different_keys():
    from ovpn_checker.model import ControlChannel
    a = _mk_remote("vpn.example.com", 443, Transport.TCP, path="A.ovpn")
    b = _mk_remote("vpn.example.com", 443, Transport.TCP, path="B.ovpn")
    a.control = ControlChannel(mode=ControlChannelMode.TLS_CRYPT, inline_key=b"K" * 32)
    b.control = ControlChannel(mode=ControlChannelMode.TLS_CRYPT, inline_key=b"Z" * 32)
    # same endpoint but different control-channel material => different profiles
    assert a.endpoint_identity == b.endpoint_identity
    assert a.profile_identity != b.profile_identity


# ── config builder ───────────────────────────────────────────
def test_build_config_promotes_and_preserves():
    cfg = """client
dev tun
proto udp
remote 1.2.3.4 1194
remote 5.6.7.8 1194
tun-mtu 1400
mssfix 1360
dhcp-option DOMAIN corp.local
"""
    with tempfile.TemporaryDirectory() as tmp:
        path = _write(tmp, "a.ovpn", cfg)
        best = _mk_remote("5.6.7.8", 1194, path=path)
        best.result = ProbeResult(method="icmp_echo", tier=ConfidenceTier.ICMP, samples_ms=[10.0], attempts=1)
        out = build_optimized_config(best)
        assert "tun-mtu 1400" in out
        assert "mssfix 1360" in out
        assert "dhcp-option DOMAIN corp.local" in out
        assert "remote 1.2.3.4 1194" in out
        promoted = out.index("preferred endpoint promoted")
        first_original = out.index("remote 1.2.3.4 1194")
        assert promoted < first_original
        with open(path, "w") as f:
            f.write(out)
        out2 = build_optimized_config(best)
        assert out2.count("preferred endpoint promoted") == 1


def test_build_config_no_duplicate_selected_remote():
    cfg = "client\nremote 1.2.3.4 1194\nremote 5.6.7.8 1194\n"
    with tempfile.TemporaryDirectory() as tmp:
        path = _write(tmp, "a.ovpn", cfg)
        best = _mk_remote("5.6.7.8", 1194, path=path)
        best.result = ProbeResult(method="icmp_echo", tier=ConfidenceTier.ICMP, samples_ms=[10.0], attempts=1)
        out = build_optimized_config(best)
        assert out.count("remote 5.6.7.8 1194") == 1
        assert "remote 1.2.3.4 1194" in out


def test_build_config_reorders_connection_block_to_front():
    # Config-1: a winner inside a <connection> block must move the WHOLE block up,
    # keeping its proxy scope, not hoist a bare remote to global.
    cfg = """client
<connection>
remote 1.1.1.1 1194
http-proxy proxy.local 8080
</connection>
<connection>
remote 9.9.9.9 1194
</connection>
"""
    with tempfile.TemporaryDirectory() as tmp:
        path = _write(tmp, "a.ovpn", cfg)
        best = _mk_remote("9.9.9.9", 1194, path=path, conn=1)
        best.result = ProbeResult(method="openvpn_server_response",
                                  tier=ConfidenceTier.SERVER_RESPONSE,
                                  samples_ms=[10.0], attempts=1)
        out = build_optimized_config(best)
        # the chosen block is now before the other block
        assert out.index("remote 9.9.9.9 1194") < out.index("remote 1.1.1.1 1194")
        # the proxy scope of the non-selected block is preserved
        assert "http-proxy proxy.local 8080" in out
        # no bare global remote for 9.9.9.9 was injected (stays inside a block)
        assert out.count("remote 9.9.9.9 1194") == 1


def test_build_config_transport_aware_match_keeps_other_proto():
    # Config-2: same host:port different transport is a distinct endpoint; keep it.
    cfg = "client\nremote vpn.x 443 udp\nremote vpn.x 443 tcp\n"
    with tempfile.TemporaryDirectory() as tmp:
        path = _write(tmp, "a.ovpn", cfg)
        best = _mk_remote("vpn.x", 443, Transport.TCP, path=path)
        best.result = ProbeResult(method="vpn_port_tcp_connect",
                                  tier=ConfidenceTier.VPN_PORT_TCP,
                                  samples_ms=[10.0], attempts=1)
        out = build_optimized_config(best)
        # the udp line survives (different endpoint), tcp promoted once
        assert "remote vpn.x 443 udp" in out
        assert out.count("remote vpn.x 443 tcp-client") == 1  # promoted form


def test_build_config_no_cipher_downgrade():
    cfg = "client\nremote 1.2.3.4 1194\ndata-ciphers AES-256-GCM\n"
    with tempfile.TemporaryDirectory() as tmp:
        path = _write(tmp, "a.ovpn", cfg)
        best = _mk_remote("1.2.3.4", 1194, path=path)
        best.result = ProbeResult(method="icmp_echo", tier=ConfidenceTier.ICMP, samples_ms=[10.0], attempts=1)
        out = build_optimized_config(best)
        assert "AES-128-CBC" not in out
        assert "data-ciphers AES-256-GCM" in out


def test_scan_dangerous_directives_categorised():
    cfg = "client\nremote 1.2.3.4 1194\nup /etc/openvpn/up.sh\nauth-user-pass creds.txt\ndaemon\n"
    with tempfile.TemporaryDirectory() as tmp:
        path = _write(tmp, "a.ovpn", cfg)
        found = scan_for_dangerous_directives(path)
        assert any(d.startswith("[exec]") and "up /etc" in d for d in found)
        assert any(d.startswith("[secret]") and "auth-user-pass" in d for d in found)
        assert any(d.startswith("[side-effect]") and "daemon" in d for d in found)


def test_scan_follows_config_includes():
    with tempfile.TemporaryDirectory() as tmp:
        _write(tmp, "inc.ovpn", "up /tmp/x.sh\n")
        path = _write(tmp, "a.ovpn", "client\nconfig inc.ovpn\n")
        found = scan_for_dangerous_directives(path)
        assert any("up /tmp/x.sh" in d for d in found)


def test_write_config_refuses_overwriting_input():
    import pytest
    with tempfile.TemporaryDirectory() as tmp:
        src = _write(tmp, "in.ovpn", "client\n")
        with pytest.raises(OSError):
            write_config_securely("x\n", src, source_path=src)


def test_write_config_refuses_overwriting_any_scanned_input():
    """Even if the OUTPUT differs from the selected profile's source, it must not
    clobber a *different* scanned input config (real e2e bug found in 8.0)."""
    import pytest
    with tempfile.TemporaryDirectory() as tmp:
        selected_src = _write(tmp, "selected.ovpn", "client\n")
        other_src = _write(tmp, "other.ovpn", "client\nproto tcp\n")
        # user aims -o at 'other.ovpn' while the selected profile came from 'selected.ovpn'
        with pytest.raises(OSError):
            write_config_securely(
                "x\n", other_src,
                source_path=selected_src,
                protected_paths={selected_src, other_src},
            )


def test_write_config_secure_perms():
    with tempfile.TemporaryDirectory() as tmp:
        out = os.path.join(tmp, "out.ovpn")
        write_config_securely("secret private key\n", out)
        assert os.path.exists(out)
        mode = os.stat(out).st_mode & 0o777
        if os.name == "posix":
            assert mode == 0o600
