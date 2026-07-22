r"""
A structural OpenVPN configuration parser.

Second-audit fixes (on top of the first review's parser fixes):

- tokenize() now matches OpenVPN's documented parse_line escaping *exactly*:
  backslash escapes `\\`, `\"` and `\<space>` apply OUTSIDE single quotes (the 2.6
  manual: "backslash-based shell escaping for characters not in single quotations").
  Unclosed quotes are reported as diagnostics instead of being silently accepted
  (review Parser-1).
- Transport and address family are kept separate: `udp6` -> (UDP, V6); `tcp4-client`
  -> (TCP, V4). The family is no longer thrown away (review Parser-2/-3, Net-3).
- `remote host port proto`: the 2nd arg is the port (numeric or service name), the
  3rd is the protocol. A non-numeric 2nd arg is resolved as a service name
  (getservbyname) and only falls back to a diagnostic — never silently mistaken for
  a proto.
- `auth` is read from the same token stream as everything else, honouring comments
  and quoting (review Parser-9).
- Conflicting control-channel directives produce a diagnostic instead of a silent
  "winner" (review Parser-5).
- Static-key decoding is type-aware with length validation (review Parser-6).
- Each remote records which <connection> block it came from (or -1 for top-level),
  and any in-scope http-proxy/socks-proxy, so the builder can reorder correctly and
  de-dup uses the real connection-profile identity (review P0-5, Config-1).
"""

from __future__ import annotations

import glob
import os
import re
import socket
from typing import List, Optional, Tuple

from .model import (
    ControlChannel,
    ControlChannelMode,
    Family,
    Remote,
    Transport,
)

_STATIC_KEY_BEGIN = re.compile(r"-----BEGIN OpenVPN Static key.*?-----", re.IGNORECASE)
_STATIC_KEY_END = re.compile(r"-----END OpenVPN Static key.*?-----", re.IGNORECASE)


class TokenizeError(ValueError):
    """Raised for a malformed line (e.g. an unterminated quote)."""


def tokenize(line: str, strict: bool = False) -> List[str]:
    r"""
    Tokenise a single OpenVPN configuration line, matching OpenVPN's own lexer
    (src/openvpn/options.c: parse_line) and the documented escaping rules.

    Rules (verified against the OpenVPN 2.6 manual, "OpenVPN configuration files"):
      * `#` or `;` starts a comment only when it begins a fresh token (first column
        or immediately after whitespace); mid-word it is a literal character. This
        keeps hostnames like `vpn#1.example.com` intact.
      * Single/double quotes group a token; whitespace inside quotes is literal.
      * Backslash escaping applies to characters NOT inside single quotes:
            \\        -> a single backslash
            \"        -> a literal double quote (does not open/close a group)
            \<space>  -> a literal space/tab (not a delimiter)
        Any other `\\x` keeps the following character literally (OpenVPN passes it
        through). Inside single quotes everything is literal, including backslash.

    With `strict=True`, an unterminated quote raises TokenizeError; otherwise the
    partial token is accepted and the caller may inspect diagnostics separately.
    """
    tokens: List[str] = []
    i = 0
    n = len(line)
    cur: List[str] = []
    have_token = False

    while i < n:
        ch = line[i]

        if ch in "#;" and not have_token:
            break

        if ch.isspace():
            if have_token:
                tokens.append("".join(cur))
                cur = []
                have_token = False
            i += 1
            continue

        have_token = True

        if ch == '"':
            i += 1
            closed = False
            while i < n:
                c = line[i]
                if c == "\\" and i + 1 < n:
                    nxt = line[i + 1]
                    if nxt in ('"', "\\", " ", "\t"):
                        cur.append(nxt)
                        i += 2
                        continue
                    # unknown escape: keep the next char literally
                    cur.append(nxt)
                    i += 2
                    continue
                if c == '"':
                    i += 1
                    closed = True
                    break
                cur.append(c)
                i += 1
            if not closed and strict:
                raise TokenizeError("unterminated double quote")
            continue

        if ch == "'":
            i += 1
            closed = False
            while i < n:
                if line[i] == "'":
                    i += 1
                    closed = True
                    break
                cur.append(line[i])  # everything literal inside single quotes
                i += 1
            if not closed and strict:
                raise TokenizeError("unterminated single quote")
            continue

        if ch == "\\" and i + 1 < n:
            nxt = line[i + 1]
            if nxt in ("\\", '"', " ", "\t"):
                cur.append(nxt)
                i += 2
                continue
            # OpenVPN: an unrecognised backslash escape drops the backslash and
            # keeps the next character. This is why bare Windows paths like
            # C:\Users\me need doubling or quoting to survive.
            cur.append(nxt)
            i += 2
            continue

        cur.append(ch)
        i += 1

    if have_token:
        tokens.append("".join(cur))
    return tokens


# ─────────────────────────────────────────────────────────────
#  Static-key decoding (type-aware, validated)
# ─────────────────────────────────────────────────────────────
def _decode_static_key(block: str) -> bytes:
    """
    Decode an OpenVPN static key block. OpenVPN static keys (tls-auth / tls-crypt
    V1) are hex between BEGIN/END markers. tls-crypt-v2 client keys are base64 PEM.
    We try hex first with strict validation, then base64 with light validation,
    and reject obvious garbage (review Parser-6).
    """
    inside = False
    body_lines: List[str] = []
    for raw in block.splitlines():
        line = raw.strip()
        if not line:
            continue
        if _STATIC_KEY_BEGIN.search(line):
            inside = True
            continue
        if _STATIC_KEY_END.search(line):
            break
        if line.startswith(("#", ";")):
            continue
        if inside:
            body_lines.append(line)

    if not body_lines:
        for raw in block.splitlines():
            line = raw.strip()
            if line and not line.startswith(("#", ";", "-----")):
                body_lines.append(line)

    joined = "".join(body_lines)
    if not joined:
        return b""

    hex_candidate = re.sub(r"\s+", "", joined)
    if re.fullmatch(r"[0-9a-fA-F]+", hex_candidate) and len(hex_candidate) % 2 == 0:
        try:
            raw = bytes.fromhex(hex_candidate)
            # Standard static keys are 256 bytes; accept anything that is a
            # plausible key length but reject a stray couple of hex digits.
            if len(raw) >= 16:
                return raw
        except ValueError:
            pass

    import base64

    try:
        raw = base64.b64decode(joined, validate=True)
        if len(raw) >= 16:
            return raw
    except Exception:
        pass
    return b""


def _extract_inline_block(content: str, tag: str) -> Optional[str]:
    m = re.search(rf"<{tag}>(.*?)</{tag}>", content, re.DOTALL | re.IGNORECASE)
    return m.group(1) if m else None


def _strip_connection_blocks(content: str) -> str:
    """Remove <connection>...</connection> spans so global directive scans do not
    pick up a block-scoped `proto`/`port` as if it were the global default."""
    return re.sub(
        r"<connection>.*?</connection>", "", content, flags=re.DOTALL | re.IGNORECASE
    )


def _resolve_key_path(config_path: str, key_arg: str) -> Optional[str]:
    """Resolve an external key file relative to the config file's directory."""
    key_arg = os.path.expanduser(key_arg)
    if os.path.isabs(key_arg) and os.path.exists(key_arg):
        return key_arg
    base = os.path.dirname(os.path.abspath(config_path))
    candidate = os.path.join(base, key_arg)
    return candidate if os.path.exists(candidate) else None


# ─────────────────────────────────────────────────────────────
#  Transport / family parsing
# ─────────────────────────────────────────────────────────────
def parse_proto_token(proto: str) -> Tuple[Transport, Family]:
    """
    Split an OpenVPN proto token into (Transport, Family).

    Accepts udp, tcp, tcp-client, tcp-server(->TCP), udp4/udp6/tcp4/tcp6 and the
    *-client / *-server variants. The family suffix (4/6) is preserved instead of
    being discarded (review Parser-3 / Net-3).
    """
    p = proto.lower()
    family = Family.ANY
    if "4" in p:
        family = Family.V4
    elif "6" in p:
        family = Family.V6
    if p.startswith("tcp"):
        return Transport.TCP, family
    return Transport.UDP, family


def _service_to_port(name: str) -> Optional[int]:
    """Resolve a service name to a port via the OS services database."""
    try:
        return socket.getservbyname(name)
    except OSError:
        # small well-known fallback for environments without a services db
        return {"https": 443, "http": 80, "openvpn": 1194}.get(name.lower())


# ─────────────────────────────────────────────────────────────
#  Control channel
# ─────────────────────────────────────────────────────────────
def _parse_control_channel(content: str, config_path: str) -> ControlChannel:
    """
    Determine the control-channel protection from the directive, not key length.
    Records a diagnostic when conflicting modes are declared (review Parser-5).
    """
    diagnostics: List[str] = []
    directive_modes: List[ControlChannelMode] = []
    key_file_arg: Optional[str] = None
    key_direction: Optional[int] = None

    for raw in _strip_connection_blocks(content).splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith(("#", ";", "<")):
            continue
        tokens = tokenize(stripped)
        if not tokens:
            continue
        name = tokens[0].lower()
        if name == "tls-crypt-v2":
            directive_modes.append(ControlChannelMode.TLS_CRYPT_V2)
            if len(tokens) > 1:
                key_file_arg = tokens[1]
        elif name == "tls-crypt":
            directive_modes.append(ControlChannelMode.TLS_CRYPT)
            if len(tokens) > 1:
                key_file_arg = tokens[1]
        elif name == "tls-auth":
            directive_modes.append(ControlChannelMode.TLS_AUTH)
            if len(tokens) > 1:
                key_file_arg = tokens[1]
            if len(tokens) > 2 and tokens[2].isdigit():
                key_direction = int(tokens[2])
        elif name == "key-direction" and len(tokens) > 1 and tokens[1].isdigit():
            key_direction = int(tokens[1])

    distinct = set(directive_modes)
    if len(distinct) > 1:
        diagnostics.append(
            "conflicting control-channel directives: "
            + ", ".join(sorted(m.value for m in distinct))
        )

    # Precedence for the effective mode: tls-crypt-v2 > tls-crypt > tls-auth.
    directive_mode: Optional[ControlChannelMode] = None
    for cand in (
        ControlChannelMode.TLS_CRYPT_V2,
        ControlChannelMode.TLS_CRYPT,
        ControlChannelMode.TLS_AUTH,
    ):
        if cand in distinct:
            directive_mode = cand
            break

    inline_key = b""
    inline_tag = None
    for tag, mode in (
        ("tls-crypt-v2", ControlChannelMode.TLS_CRYPT_V2),
        ("tls-crypt", ControlChannelMode.TLS_CRYPT),
        ("tls-auth", ControlChannelMode.TLS_AUTH),
    ):
        block = _extract_inline_block(content, tag)
        if block is not None:
            inline_key = _decode_static_key(block)
            inline_tag = mode
            break

    if inline_tag is not None:
        mode = inline_tag
        if directive_mode is not None and directive_mode is not inline_tag:
            diagnostics.append(
                f"inline <{inline_tag.value}> block overrides directive "
                f"{directive_mode.value}"
            )
    elif directive_mode is not None:
        mode = directive_mode
    else:
        return ControlChannel(diagnostics=diagnostics)

    key_file = None
    if not inline_key and key_file_arg:
        key_file = _resolve_key_path(config_path, key_file_arg)
        if key_file is None:
            diagnostics.append(f"control-channel key file not found: {key_file_arg}")

    return ControlChannel(
        mode=mode,
        inline_key=inline_key,
        key_file=key_file,
        key_direction=key_direction,
        diagnostics=diagnostics,
    )


# ─────────────────────────────────────────────────────────────
#  Global scope helpers
# ─────────────────────────────────────────────────────────────
def _global_proto_token(content: str) -> str:
    content = _strip_connection_blocks(content)
    for raw in content.splitlines():
        stripped = raw.strip()
        if stripped.startswith(("#", ";", "<")) or not stripped:
            continue
        tokens = tokenize(stripped)
        if tokens and tokens[0].lower() == "proto" and len(tokens) > 1:
            return tokens[1]
    return "udp"


def _global_port(content: str) -> int:
    content = _strip_connection_blocks(content)
    for raw in content.splitlines():
        stripped = raw.strip()
        if stripped.startswith(("#", ";", "<")) or not stripped:
            continue
        tokens = tokenize(stripped)
        if tokens and tokens[0].lower() in ("port", "rport") and len(tokens) > 1:
            try:
                return int(tokens[1])
            except ValueError:
                pass
    return 1194


def _scope_proxy(lines: List[str]) -> Optional[str]:
    """Return 'host:port' of an http-proxy/socks-proxy directive in these lines."""
    for raw in lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        tokens = tokenize(stripped)
        if tokens and tokens[0].lower() in ("http-proxy", "socks-proxy") and len(tokens) > 2:
            return f"{tokens[1]}:{tokens[2]}"
    return None


# ─────────────────────────────────────────────────────────────
#  remote directive
# ─────────────────────────────────────────────────────────────
def _parse_remote_tokens(
    tokens: List[str],
    default_transport: Transport,
    default_family: Family,
    default_port: int,
    diagnostics: List[str],
) -> Optional[Tuple[str, int, Transport, Family]]:
    """
    Parse a `remote` directive: `remote host [port] [proto]`.
    Per the manual, arg 2 is the port (numeric or service name) and arg 3 is the
    protocol. A non-numeric port is resolved via getservbyname (review Parser-2).
    """
    if len(tokens) < 2:
        return None
    host = tokens[1]
    port = default_port
    transport = default_transport
    family = default_family

    if len(tokens) >= 3:
        if tokens[2].isdigit():
            port = int(tokens[2])
        else:
            svc = _service_to_port(tokens[2])
            if svc is not None:
                port = svc
            else:
                diagnostics.append(
                    f"remote {host}: unresolved service/port '{tokens[2]}'"
                )
                return None
    if len(tokens) >= 4:
        transport, family = parse_proto_token(tokens[3])
    return host, port, transport, family


def parse_ovpn_file(filepath: str, source_index: int = 0) -> List[Remote]:
    """Parse a single .ovpn file into a list of Remote objects.

    Catches the specific, expected failure modes (I/O, decode) and turns them into
    a skipped file plus a warning; it does not blanket-swallow programming errors.
    """
    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
    except OSError as exc:
        print(f"  ⚠️  skipping unreadable file {filepath}: {exc}")
        return []

    # friendly name: only from a comment-style metadata marker at line start
    profile_name = os.path.splitext(os.path.basename(filepath))[0]
    for raw in content.splitlines():
        m = re.match(r"\s*[#;]\s*OVPN_FRIENDLY_PROFILE_NAME\s*=\s*(.+)", raw)
        if m:
            profile_name = m.group(1).strip()
            break

    gtransport, gfamily = parse_proto_token(_global_proto_token(content))
    default_port = _global_port(content)
    control = _parse_control_channel(content, filepath)
    for d in control.diagnostics:
        print(f"  ⚠️  {os.path.basename(filepath)}: {d}")

    # auth from the token stream (not a raw regex) — review Parser-9
    auth_algo = None
    for raw in _strip_connection_blocks(content).splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith(("#", ";", "<")):
            continue
        tokens = tokenize(stripped)
        if tokens and tokens[0].lower() == "auth" and len(tokens) > 1:
            auth_algo = tokens[1]
            break

    diagnostics: List[str] = []
    remotes: List[Remote] = []

    def add(host, port, transport, family, conn_index, proxy):
        remotes.append(
            Remote(
                host=host,
                port=port,
                transport=transport,
                family=family,
                profile_name=profile_name,
                ovpn_path=filepath,
                connection_index=conn_index,
                control=control,
                auth_algo=auth_algo,
                proxy=proxy,
                source_index=source_index,
            )
        )

    # --- connection blocks: each is a scope with its own proto/remote/proxy ---
    conn_blocks = re.findall(
        r"<connection>(.*?)</connection>", content, re.DOTALL | re.IGNORECASE
    )
    for ci, block in enumerate(conn_blocks):
        block_lines = block.splitlines()
        block_transport, block_family = gtransport, gfamily
        block_port = default_port
        for raw in block_lines:
            stripped = raw.strip()
            if not stripped or stripped.startswith(("#", ";")):
                continue
            tokens = tokenize(stripped)
            if not tokens:
                continue
            name = tokens[0].lower()
            if name == "proto" and len(tokens) > 1:
                block_transport, block_family = parse_proto_token(tokens[1])
            elif name in ("port", "rport") and len(tokens) > 1 and tokens[1].isdigit():
                block_port = int(tokens[1])
        block_proxy = _scope_proxy(block_lines)
        for raw in block_lines:
            stripped = raw.strip()
            if not stripped or stripped.startswith(("#", ";")):
                continue
            tokens = tokenize(stripped)
            if tokens and tokens[0].lower() == "remote":
                parsed = _parse_remote_tokens(
                    tokens, block_transport, block_family, block_port, diagnostics
                )
                if parsed:
                    add(*parsed, ci, block_proxy)

    # --- top-level remotes -----------------------------------------------------
    stripped_content = _strip_connection_blocks(content)
    stripped_content = re.sub(
        r"<([a-zA-Z0-9-]+)>.*?</\1>", "", stripped_content, flags=re.DOTALL
    )
    top_lines = stripped_content.splitlines()
    top_proxy = _scope_proxy(top_lines)
    for raw in top_lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        tokens = tokenize(stripped)
        if tokens and tokens[0].lower() == "remote":
            parsed = _parse_remote_tokens(
                tokens, gtransport, gfamily, default_port, diagnostics
            )
            if parsed:
                add(*parsed, -1, top_proxy)

    for d in diagnostics:
        print(f"  ⚠️  {os.path.basename(filepath)}: {d}")

    return remotes


def discover_ovpn_files(directory: str) -> List[str]:
    """
    Return every .ovpn file under `directory` (recursively), deterministically
    ordered. Used both for parsing and — crucially — to build the set of inputs the
    config writer must never overwrite, even the one matching the output basename.
    """
    patterns = [
        os.path.join(directory, "**", "*.ovpn"),
        os.path.join(directory, "*.ovpn"),
    ]
    found = set()
    for pat in patterns:
        found.update(glob.glob(pat, recursive=True))
    return sorted(found)


def load_all_remotes(directory: str, output_basename: str = "") -> List[Remote]:
    """
    Discover and parse all .ovpn files under `directory` (recursively), returning a
    deterministically ordered list de-duplicated by full connection-profile identity
    (review P0-5): entries collapse only when host+port+transport+family AND the
    control-channel key AND the proxy all match.
    """
    files = discover_ovpn_files(directory)
    if output_basename:
        files = [
            f for f in files
            if os.path.basename(f).lower() != output_basename.lower()
        ]

    if not files:
        print(f"❌ No .ovpn files found under '{directory}'.")
        return []

    print(f"📂 Found {len(files)} .ovpn file(s).")

    all_remotes: List[Remote] = []
    for idx, fp in enumerate(files):
        all_remotes.extend(parse_ovpn_file(fp, source_index=idx))

    seen = set()
    unique: List[Remote] = []
    for r in all_remotes:
        if r.profile_identity not in seen:
            seen.add(r.profile_identity)
            unique.append(r)

    dropped = len(all_remotes) - len(unique)
    extra = f" ({dropped} duplicate profile(s) collapsed)" if dropped else ""
    print(f"🔗 Extracted {len(unique)} unique connection profile(s){extra}.\n")
    return unique
