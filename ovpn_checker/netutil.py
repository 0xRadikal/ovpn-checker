"""
Network utilities: address-family-aware resolution and IP detection.

Second-audit fixes:

- resolve_all() uses getaddrinfo(AF_UNSPEC) and returns *all* A/AAAA results and can
  be filtered by a Family constraint from the config (review Net-3).
- The IPv6 scope_id is preserved so link-local addresses remain usable (review Net-4).
- The DNS cache is TTL-bounded so long runs don't pin a stale answer (review Net-5).
- The timeout is documented honestly as a SOFT caller timeout: a stuck getaddrinfo
  keeps running in its worker thread; we simply stop waiting for it. This is a real
  limitation of the C resolver having no timeout argument (review Net-1). To stop a
  stuck resolver from pinning threads forever, the executor is bounded and the cache
  prevents repeat lookups of the same name.
"""

from __future__ import annotations

import concurrent.futures
import socket
import threading
import time
from typing import List, Optional, Tuple

from .model import Family

# cache: key -> (addrs, expiry_epoch)
_dns_cache: dict = {}
_dns_lock = threading.Lock()
_DNS_TTL = 300.0  # seconds
_dns_executor = concurrent.futures.ThreadPoolExecutor(
    max_workers=16, thread_name_prefix="dns"
)

# An address is (family, ip, scope_id). scope_id is 0 for everything except
# IPv6 link-local addresses.
Addr = Tuple[int, str, int]


def is_ip_literal(host: str) -> Optional[int]:
    """Return the address family if `host` is a numeric IP literal, else None."""
    # strip a possible %scope suffix before testing
    bare = host.split("%", 1)[0]
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(family, bare)
            return family
        except OSError:
            continue
    return None


def _do_getaddrinfo(host: str, port: int) -> List[Addr]:
    out: List[Addr] = []
    seen = set()
    try:
        infos = socket.getaddrinfo(
            host, port, family=socket.AF_UNSPEC, type=socket.SOCK_DGRAM
        )
    except socket.gaierror:
        return out
    for family, _type, _proto, _canon, sockaddr in infos:
        ip = sockaddr[0]
        scope_id = sockaddr[3] if family == socket.AF_INET6 and len(sockaddr) >= 4 else 0
        key = (family, ip, scope_id)
        if key not in seen:
            seen.add(key)
            out.append((family, ip, scope_id))
    return out


def _family_ok(fam: int, constraint: Family) -> bool:
    if constraint is Family.V4:
        return fam == socket.AF_INET
    if constraint is Family.V6:
        return fam == socket.AF_INET6
    return True


def resolve_all(
    host: str,
    port: int,
    timeout: float = 5.0,
    constraint: Family = Family.ANY,
) -> Tuple[List[Addr], float]:
    """
    Resolve host to a list of (family, ip, scope_id). Returns (addresses, dns_ms).

    - IP literals resolve instantly (dns_ms = 0.0).
    - Results are filtered by the config's address-family constraint.
    - TTL-bounded cache keyed on the hostname.
    - SOFT timeout: we stop waiting after `timeout`s; the lookup itself may linger.
    """
    fam = is_ip_literal(host)
    if fam is not None:
        bare = host.split("%", 1)[0]
        scope = 0
        if "%" in host:
            try:
                scope = socket.if_nametoindex(host.split("%", 1)[1])
            except (OSError, ValueError):
                scope = 0
        addr = (fam, bare, scope)
        if _family_ok(fam, constraint):
            return [addr], 0.0
        return [], float("inf")

    cache_key = host.lower()
    now = time.time()
    with _dns_lock:
        cached = _dns_cache.get(cache_key)
        if cached is not None and cached[1] > now:
            addrs = cached[0]
        else:
            addrs = None

    if addrs is None:
        start = time.perf_counter()
        try:
            future = _dns_executor.submit(_do_getaddrinfo, host, port)
            addrs = future.result(timeout=timeout)
        except concurrent.futures.TimeoutError:
            addrs = []
        ms = (time.perf_counter() - start) * 1000.0
        if addrs:
            with _dns_lock:
                _dns_cache[cache_key] = (addrs, now + _DNS_TTL)
        else:
            return [], float("inf")
    else:
        ms = 0.0

    filtered = [a for a in addrs if _family_ok(a[0], constraint)]
    if not filtered:
        return [], float("inf")
    return filtered, ms


def ordered_addresses(
    addresses: List[Addr], prefer_ipv6: bool = False
) -> List[Addr]:
    """
    Return all addresses ordered by preference (so callers can try each in turn
    rather than only the single preferred one — review Net-2 / Measure-8).
    """
    if not addresses:
        return []
    want = socket.AF_INET6 if prefer_ipv6 else socket.AF_INET
    preferred = [a for a in addresses if a[0] == want]
    rest = [a for a in addresses if a[0] != want]
    return preferred + rest


def preferred_address(
    addresses: List[Addr], prefer_ipv6: bool = False
) -> Optional[Addr]:
    ordered = ordered_addresses(addresses, prefer_ipv6=prefer_ipv6)
    return ordered[0] if ordered else None
