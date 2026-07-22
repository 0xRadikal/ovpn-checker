"""
Safe, minimal, honest config optimizer.

Second-audit fixes (reviews Config-1..9):

- If the winner comes from inside a <connection> block, we reorder that WHOLE block
  to the front (preserving its proxy/local/bind scope) instead of hoisting a bare
  `remote` line to the global scope where it would lose that context (Config-1).
- Duplicate matching is transport+family aware and quote-safe (Config-2/-3/-4).
- `remote-random` detection is case-insensitive (Config-6).
- We refuse to overwrite the input file unless explicitly allowed (Config-7).
- The temp file is always cleaned up, even if os.replace fails (Config-8).
- The security scanner follows `config`/`include`-style references and reports
  side-effect and secret-access risks, not only code execution (Config-9).
- Output is written atomically, 0600, symlink-refusing (review #24).
"""

from __future__ import annotations

import os
import re
import tempfile
from typing import Iterable, List, Optional

from .model import Family, Remote, Transport
from .parser import parse_proto_token, tokenize

_MARKER = "# === ovpn_checker: preferred endpoint promoted to top ==="
_MARKER_END = "# === ovpn_checker: end ==="


def _serialize_token(tok: str) -> str:
    """Quote/escape a token so parse(serialize(tok)) == tok (review Config-4)."""
    if tok and re.fullmatch(r"[^\s\"'#;\\]+", tok):
        return tok
    escaped = tok.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _remote_line(host: str, port: int, transport: Transport, family: Family) -> str:
    proto = "tcp-client" if transport is Transport.TCP else "udp"
    if family is Family.V4:
        proto = "tcp4-client" if transport is Transport.TCP else "udp4"
    elif family is Family.V6:
        proto = "tcp6-client" if transport is Transport.TCP else "udp6"
    return f"remote {_serialize_token(host)} {port} {proto}"


def _remotes_match(tokens: List[str], best: Remote) -> bool:
    """
    True if a `remote` directive refers to the selected endpoint, comparing host,
    port and transport+family (review Config-2/-3). A port-less remote matches on
    host only (its effective port is the config default that produced `best`).
    """
    if len(tokens) < 2 or tokens[0].lower() != "remote":
        return False
    if tokens[1].lower().rstrip(".") != best.host.lower().rstrip("."):
        return False
    if len(tokens) >= 3:
        if tokens[2].isdigit():
            if int(tokens[2]) != best.port:
                return False
        # non-numeric service name: fall through to host-only match
    if len(tokens) >= 4:
        t, f = parse_proto_token(tokens[3])
        if t is not best.transport:
            return False
        if best.family is not Family.ANY and f is not Family.ANY and f is not best.family:
            return False
    return True


def _split_connection_blocks(lines: List[str]):
    """Yield ('global', line) or ('block', block_index, [lines]) preserving order."""
    result = []
    i = 0
    block_idx = -1
    while i < len(lines):
        low = re.sub(r"\s+", "", lines[i].strip().lower())
        if low == "<connection>":
            block_idx += 1
            block = [lines[i]]
            i += 1
            while i < len(lines):
                block.append(lines[i])
                if re.sub(r"\s+", "", lines[i].strip().lower()) == "</connection>":
                    i += 1
                    break
                i += 1
            result.append(("block", block_idx, block))
        else:
            result.append(("global", lines[i]))
            i += 1
    return result


def build_optimized_config(best: Remote, source_override: Optional[str] = None) -> str:
    """
    Return the original config with the chosen endpoint promoted so OpenVPN connects
    to it first, preserving every other directive, connection block, DNS, MTU, cipher
    and failover behaviour untouched.
    """
    path = source_override or best.ovpn_path
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        original = f.read()

    lines = original.splitlines()
    # strip any previous injection block (idempotent)
    tmp: List[str] = []
    skipping = False
    for line in lines:
        s = line.strip()
        if s == _MARKER:
            skipping = True
            continue
        if s == _MARKER_END:
            skipping = False
            continue
        if not skipping:
            tmp.append(line)
    lines = tmp

    segments = _split_connection_blocks(lines)

    injection: List[str]
    rebuilt: List[str] = []

    if best.connection_index >= 0:
        # Winner is inside a <connection> block: move that whole block to the front.
        chosen_block = None
        others = []
        for seg in segments:
            if seg[0] == "block" and seg[1] == best.connection_index:
                chosen_block = seg[2]
            else:
                others.append(seg)
        injection = [
            _MARKER,
            f"# Selected by ovpn_checker: {best} "
            f"(tier={best.result.tier.label}, method={best.result.method})",
        ]
        if chosen_block is not None:
            rebuilt.extend(injection)
            rebuilt.extend(chosen_block)
            rebuilt.append(_MARKER_END)
            for seg in others:
                if seg[0] == "global":
                    rebuilt.append(seg[1])
                else:
                    rebuilt.extend(seg[2])
        else:
            rebuilt = lines[:]  # shouldn't happen; leave untouched
    else:
        # Winner is a top-level remote: drop exactly one matching top-level remote
        # line and inject the promoted remote after `client` (or at the top).
        removed = False
        flat: List[str] = []
        for seg in segments:
            if seg[0] == "global":
                s = seg[1].strip()
                toks = tokenize(s)
                if not removed and _remotes_match(toks, best):
                    removed = True
                    continue
                flat.append(seg[1])
            else:
                flat.extend(seg[2])  # connection blocks preserved verbatim

        anchor = 0
        for i, line in enumerate(flat):
            toks = tokenize(line.strip())
            if toks and toks[0].lower() in ("client", "tls-client"):
                anchor = i + 1
                break
        injection = [
            _MARKER,
            f"# Selected by ovpn_checker: {best} "
            f"(tier={best.result.tier.label}, method={best.result.method})",
            _remote_line(best.host, best.port, best.transport, best.family),
            _MARKER_END,
        ]
        rebuilt = flat[:anchor] + injection + flat[anchor:]

    out = "\n".join(rebuilt).rstrip() + "\n"

    has_remote_random = any(
        (tokenize(l.strip())[:1] or [""])[0].lower() == "remote-random"
        for l in rebuilt if l.strip()
    )
    if has_remote_random:
        out += (
            "\n# NOTE: 'remote-random' is present in your config. It shuffles remote\n"
            "# order at connect time, which can override the promotion above. Remove\n"
            "# it manually only if you want the selected endpoint to always be first.\n"
        )
    return out


def write_config_securely(
    content: str,
    path: str,
    source_path: str = "",
    protected_paths: Optional[Iterable[str]] = None,
) -> None:
    """
    Atomically write `content` to `path` with 0600 permissions. Refuses to write
    through a symlink or to overwrite ANY input file (review Config-7). Cleans up the
    temp file on any failure (review Config-8).

    `source_path` is the selected profile's source (kept for back-compat); it is
    merged into `protected_paths`, the full set of scanned inputs we must never
    clobber — so pointing -o at a *different* input config than the selected one is
    still refused.
    """
    abspath = os.path.abspath(path)

    guarded = set()
    if source_path:
        guarded.add(source_path)
    if protected_paths:
        guarded.update(protected_paths)

    if os.path.exists(path):
        for src in guarded:
            if not src or not os.path.exists(src):
                continue
            try:
                if os.path.samefile(src, path):
                    raise OSError(
                        f"refusing to overwrite the input file: {path} "
                        "(choose a different -o/--output)"
                    )
            except OSError as exc:
                if "refusing" in str(exc):
                    raise
                # samefile can raise on odd filesystems; fall back to path compare
                if os.path.abspath(src) == abspath:
                    raise OSError(
                        f"refusing to overwrite the input file: {path} "
                        "(choose a different -o/--output)"
                    )

    directory = os.path.dirname(abspath) or "."
    os.makedirs(directory, exist_ok=True)
    if os.path.islink(path):
        raise OSError(f"refusing to write through symlink: {path}")

    fd, tmp_path = tempfile.mkstemp(dir=directory, suffix=".tmp")
    try:
        os.write(fd, content.encode("utf-8"))
        os.fsync(fd)
        os.close(fd)
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        os.replace(tmp_path, abspath)
        tmp_path = None  # replaced successfully
    finally:
        if tmp_path is not None and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
    try:
        os.chmod(abspath, 0o600)
    except OSError:
        pass


# ── security scanning ────────────────────────────────────────
EXECUTION_RISK = {
    "up", "down", "route-up", "route-pre-down", "ipchange", "tls-verify",
    "client-connect", "client-disconnect", "learn-address",
    "auth-user-pass-verify", "plugin", "script-security",
}
SIDE_EFFECT_RISK = {
    "daemon", "management", "log", "log-append", "status", "writepid",
    "cd", "chroot", "tmp-dir", "ifconfig-pool-persist",
}
SECRET_ACCESS_RISK = {"auth-user-pass", "askpass", "pkcs11-provider", "management-external-key"}
_INCLUDE_DIRECTIVES = {"config"}

_ALL_RISK = EXECUTION_RISK | SIDE_EFFECT_RISK | SECRET_ACCESS_RISK


def scan_for_dangerous_directives(path: str, _seen=None) -> List[str]:
    """
    Return a categorised list of risky directives found in the config, following
    `config <file>` includes (with cycle protection). Each entry is prefixed with
    its risk category (review Config-9).
    """
    if _seen is None:
        _seen = set()
    real = os.path.abspath(path)
    if real in _seen:
        return []
    _seen.add(real)

    found: List[str] = []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
    except OSError:
        return found

    base = os.path.dirname(real)
    for raw in content.splitlines():
        s = raw.strip()
        if not s or s.startswith(("#", ";", "<")):
            continue
        toks = tokenize(s)
        if not toks:
            continue
        name = toks[0].lower()
        if name in EXECUTION_RISK:
            found.append(f"[exec] {s}")
        elif name in SIDE_EFFECT_RISK:
            found.append(f"[side-effect] {s}")
        elif name in SECRET_ACCESS_RISK:
            found.append(f"[secret] {s}")
        if name in _INCLUDE_DIRECTIVES and len(toks) > 1:
            inc = toks[1] if os.path.isabs(toks[1]) else os.path.join(base, toks[1])
            if os.path.exists(inc):
                found.extend(scan_for_dangerous_directives(inc, _seen))
    return found
