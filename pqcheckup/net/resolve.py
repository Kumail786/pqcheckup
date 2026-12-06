"""DNS resolution with IP pinning and the SSRF policy (IMPLEMENTATION_PLAN §5.1).

``resolve`` returns ONE pinned address that every connection of a scan reuses; this defeats DNS
rebinding between the policy check and the connections.
"""

from __future__ import annotations

import socket
import threading
from ipaddress import IPv4Address, IPv6Address

from pqcheckup.errors import BlockedAddress, ResolutionError
from pqcheckup.models import IpPolicy, ResolvedTarget
from pqcheckup.net.ipguard import forbidden_reason, parse_ip

__all__ = ["resolve"]

_MAX_ADDRESSES = 32


def _getaddrinfo_with_timeout(host: str, port: int, timeout_s: float) -> list[str]:
    """Run ``getaddrinfo`` in a daemon thread so a stuck resolver can never block the scan."""
    box: dict[str, object] = {}
    done = threading.Event()

    def worker() -> None:
        try:
            box["result"] = socket.getaddrinfo(
                host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP
            )
        except BaseException as exc:  # handed to the caller below
            box["error"] = exc
        finally:
            done.set()

    thread = threading.Thread(target=worker, name=f"pqcheckup-dns-{host}", daemon=True)
    thread.start()
    if not done.wait(max(0.05, timeout_s)):
        raise ResolutionError(f"could not resolve {host}: DNS timeout after {timeout_s:.1f} s")
    error = box.get("error")
    if isinstance(error, socket.gaierror):
        raise ResolutionError(f"could not resolve {host}: {error.strerror or error}") from error
    if isinstance(error, UnicodeError):
        raise ResolutionError(f"could not resolve {host}: invalid name") from error
    if isinstance(error, BaseException):
        raise ResolutionError(f"could not resolve {host}: {error}") from error
    infos = box.get("result")
    out: list[str] = []
    if isinstance(infos, list):
        for info in infos:
            sockaddr = info[4]
            addr = str(sockaddr[0]).split("%", 1)[0] if info[0] == socket.AF_INET6 else sockaddr[0]
            if isinstance(addr, str) and addr not in out:
                out.append(addr)
            if len(out) >= _MAX_ADDRESSES:
                break
    return out


def resolve(host: str, port: int, policy: IpPolicy, timeout_s: float) -> ResolvedTarget:
    """Resolve ``host`` and pin one address (first IPv4, else first IPv6).

    Under ``IpPolicy.PUBLIC_ONLY`` EVERY resolved address must be public; one private address
    anywhere in the answer raises ``BlockedAddress``. Raises ``ResolutionError`` on failure.
    """
    literal = parse_ip(host)
    if literal is not None:
        ips = [str(literal)]
    else:
        ips = _getaddrinfo_with_timeout(host, port, timeout_s)
    parsed: list[IPv4Address | IPv6Address] = []
    for text in ips:
        ip = parse_ip(text)
        if ip is not None:
            parsed.append(ip)
    if not parsed:
        raise ResolutionError(f"could not resolve {host}: no addresses")
    if policy == IpPolicy.PUBLIC_ONLY:
        for ip in parsed:
            reason = forbidden_reason(ip)
            if reason is not None:
                raise BlockedAddress(host, str(ip), reason)
    pin = next((ip for ip in parsed if ip.version == 4), parsed[0])
    return ResolvedTarget(host, str(pin), port, tuple(str(ip) for ip in parsed))
