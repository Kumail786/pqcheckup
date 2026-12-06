"""Target validation for the hosted scanner (IMPLEMENTATION_PLAN.md §8.2).

``normalize_target`` follows the plan's nine steps exactly:

1. strip whitespace; reject input over 300 characters;
2. URLs: take host and port from ``urlsplit``;
3. strip a trailing dot and lower-case;
4. reject IP literals (and numeric look-alikes such as ``127.1`` that resolvers accept);
5. IDNA-encode;
6. every label matches ``^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$``; ≤253 characters; ≥2 labels;
7. reject reserved TLDs;
8. the port must be 443 or 8443;
9. check the blocklist for the domain and every parent domain.

``allow_private=True`` (``PQCHECKUP_ALLOW_PRIVATE_TARGETS``, tests only, refused in production)
skips steps 4, 6's two-label rule, 7 and 8 so a local ``openssl s_server`` can be scanned.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import unicodedata
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from urllib.parse import urlsplit

from pqcheckup.errors import BlockedAddress, InvalidTarget, PqcheckupError, ResolutionError
from pqcheckup.models import IpPolicy, TargetSpec

__all__ = [
    "ALLOWED_PORTS",
    "RESERVED_TLDS",
    "TargetBlocked",
    "TargetRejected",
    "normalize_domain",
    "normalize_target",
    "parent_domains",
    "precheck_resolution",
]

MAX_INPUT_LEN = 300
MAX_HOST_LEN = 253
ALLOWED_PORTS = (443, 8443)
RESERVED_TLDS = frozenset(
    {
        "localhost",
        "local",
        "internal",
        "test",
        "invalid",
        "example",
        "onion",
        "arpa",
        "home",
        "lan",
        "corp",
    }
)
_MSG_IP = "IP addresses cannot be checked here. Enter a domain name instead."
_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


class TargetRejected(InvalidTarget):
    """The input is not a scannable public domain (HTTP 400). ``message`` is user-facing."""

    def __init__(self, message: str) -> None:
        self.message = message
        super().__init__(message)


class TargetBlocked(PqcheckupError):
    """The domain (or a parent) opted out of scanning (HTTP 403)."""

    def __init__(self, domain: str, matched: str) -> None:
        self.domain = domain
        self.matched = matched
        super().__init__(f"{domain} has opted out of scanning ({matched})")


def parent_domains(host: str) -> list[str]:
    """``a.b.example.com`` -> ``[a.b.example.com, b.example.com, example.com, com]``."""
    labels = host.split(".")
    return [".".join(labels[i:]) for i in range(len(labels))]


def _split_input(text: str) -> tuple[str, int | None]:
    """Steps 1-2: return the raw host and the port written in the text (if any).

    The text is NFKC-normalized first, so full-width digits, letters, colons and slashes
    (U+FF10 to U+FF5A, U+FF0E ...) are seen exactly as the resolver and IDNA would see them.
    """
    text = unicodedata.normalize("NFKC", text[: MAX_INPUT_LEN * 4]).strip()
    if not text:
        raise TargetRejected("Enter a domain name, such as example.com.")
    if len(text) > MAX_INPUT_LEN:
        raise TargetRejected("That is too long to be a domain name.")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        raise TargetRejected("A domain name cannot contain spaces or control characters.")
    if "://" in text:
        parts = urlsplit(text)
        if parts.scheme.lower() not in {"http", "https"}:
            raise TargetRejected("Enter a domain name or an https:// address.")
    else:
        parts = urlsplit("//" + text)
    if "@" in parts.netloc:
        raise TargetRejected("Enter just the domain name, without a user name.")
    host = parts.hostname or ""
    try:
        port = parts.port
    except ValueError as exc:
        raise TargetRejected("That port number is not valid.") from exc
    if not host:
        raise TargetRejected("Enter a domain name, such as example.com.")
    return host, port


def _is_ip_like(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return True
    # Resolvers accept inet_aton forms such as "127.1", "0x7f.1" or "2130706433". No real TLD is
    # all-numeric (RFC 3696 §2), so a numeric last label means "address", never "domain".
    last = host.rsplit(".", 1)[-1]
    if last.isdigit():
        return True
    return bool(re.fullmatch(r"0x[0-9a-f]+", last))


def normalize_host(text: str, *, allow_private: bool = False) -> tuple[str, int | None]:
    """Steps 1-7. Returns ``(idna_host, port_written_in_text_or_None)``."""
    host, port = _split_input(text)
    # Step 3: one trailing dot is the DNS root; lower-case everything.
    host = host.removesuffix(".").lower()
    if not host:
        raise TargetRejected("Enter a domain name, such as example.com.")
    # Step 4 (before IDNA, for IPv6 literals, which the IDNA codec cannot encode).
    if _is_ip_like(host):
        if allow_private:
            return host, port
        raise TargetRejected(_MSG_IP)
    # Step 5.
    try:
        ascii_host = host.encode("idna").decode("ascii").lower().removesuffix(".")
    except UnicodeError as exc:
        raise TargetRejected("That is not a valid domain name.") from exc
    # Step 4 again on the encoded form: IDNA maps more code points (such as "。") than NFKC, and
    # every later check, the blocklist and the resolver all see this form.
    if _is_ip_like(ascii_host):
        if allow_private:
            return ascii_host, port
        raise TargetRejected(_MSG_IP)
    # Step 6.
    labels = ascii_host.split(".")
    if len(ascii_host) > MAX_HOST_LEN or not all(_LABEL_RE.match(label) for label in labels):
        raise TargetRejected("That is not a valid domain name.")
    if allow_private:
        return ascii_host, port
    if len(labels) < 2:
        raise TargetRejected("Enter a full domain name, such as example.com.")
    # Step 7.
    if labels[-1] in RESERVED_TLDS:
        raise TargetRejected(
            f"“.{labels[-1]}” names only work on private networks, so we cannot check them."
        )
    return ascii_host, port


def _coerce_port(port: int | str | None) -> int | None:
    if port is None or port == "":
        return None
    if isinstance(port, int):
        return port
    if not port.strip().isdigit():
        raise TargetRejected("That port number is not valid.")
    return int(port.strip())


def normalize_target(
    text: str,
    port: int | str | None = None,
    *,
    blocklist: Callable[[Sequence[str]], str | None] | None = None,
    allow_private: bool = False,
) -> TargetSpec:
    """Validate user input into a ``TargetSpec`` (steps 1-9).

    ``port`` is the form's port field; a port written in ``text`` wins. ``blocklist`` receives
    the domain and every parent domain and returns the matching entry or ``None``.
    Raises :class:`TargetRejected` (400) or :class:`TargetBlocked` (403).
    """
    host, text_port = normalize_host(text, allow_private=allow_private)
    chosen = text_port if text_port is not None else _coerce_port(port)
    final_port = 443 if chosen is None else chosen
    # Step 8.
    if allow_private:
        if not 1 <= final_port <= 65535:
            raise TargetRejected("That port number is not valid.")
    elif final_port not in ALLOWED_PORTS:
        raise TargetRejected("We only check websites on port 443 or 8443.")
    # Step 9.
    if blocklist is not None:
        matched = blocklist(parent_domains(host))
        if matched is not None:
            raise TargetBlocked(host, matched)
    return TargetSpec(host=host, port=final_port)


def normalize_domain(text: str) -> str:
    """A bare public domain for the opt-out flow (steps 1-7; any port is ignored)."""
    host, _ = normalize_host(text, allow_private=False)
    return host


# --------------------------------------------------------------------------- DNS pre-check
_DNS_POOL = ThreadPoolExecutor(max_workers=8, thread_name_prefix="pqcheckup-dns")

# Mirrors IMPLEMENTATION_PLAN §5.1 for the fallback only; the engine's ipguard is authoritative.
_EXTRA_BLOCKED = tuple(
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "100.64.0.0/10",
        "169.254.0.0/16",
        "168.63.129.16/32",
        "192.0.0.0/24",
        "198.18.0.0/15",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "255.255.255.255/32",
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "fec0::/10",
        "ff00::/8",
        "fd00:ec2::254/128",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "2002::/16",
        "2001::/32",
    )
)


def _fallback_reason(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return "ipv4-mapped"
    for net in _EXTRA_BLOCKED:
        if ip.version == net.version and ip in net:
            return "reserved"
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast:
        return "private"
    if ip.is_reserved or ip.is_unspecified or not ip.is_global:
        return "reserved"
    return None


def _fallback_resolve(host: str, port: int, policy: IpPolicy, timeout_s: float) -> None:
    future = _DNS_POOL.submit(socket.getaddrinfo, host, port, type=socket.SOCK_STREAM)
    try:
        infos = future.result(timeout=timeout_s)
    except FutureTimeout as exc:
        raise ResolutionError(f"DNS timeout for {host}") from exc
    except (OSError, UnicodeError) as exc:
        raise ResolutionError(f"could not resolve {host}") from exc
    ips = [str(info[4][0]).split("%", 1)[0] for info in infos]
    if not ips:
        raise ResolutionError(f"could not resolve {host}")
    if policy != IpPolicy.PUBLIC_ONLY:
        return
    for text in ips:
        reason = _fallback_reason(ipaddress.ip_address(text))
        if reason is not None:
            raise BlockedAddress(host, text, reason)


def precheck_resolution(host: str, port: int, *, policy: IpPolicy, timeout_s: float) -> None:
    """Resolve once before queueing, so private names fail fast with a 400.

    Uses the engine's resolver (``pqcheckup.net.resolve.resolve``, called through the module so
    tests can patch it) when available, else a stdlib fallback with the same address rules. The
    engine still resolves, checks and pins the address again at scan time (DNS rebinding).
    Raises ``ResolutionError`` or ``BlockedAddress``.
    """
    try:
        from pqcheckup.net import resolve as net_resolve
    except ImportError:
        net_resolve = None  # type: ignore[assignment]
    if net_resolve is not None and hasattr(net_resolve, "resolve"):
        try:
            net_resolve.resolve(host, port, policy, timeout_s)
        except NotImplementedError:
            pass
        else:
            return
    _fallback_resolve(host, port, policy, timeout_s)
