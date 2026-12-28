"""Outbound URL validation for provider connection tests."""

from __future__ import annotations

import ipaddress
import os
import re
import socket
from urllib.parse import urlparse

import idna
from urllib3.exceptions import LocationParseError
from urllib3.util import parse_url

from prowler.lib.logger import logger

ALLOWED_PRIVATE_NETWORKS_ENV = "PROWLER_ALLOWED_PRIVATE_NETWORKS"

# The check stays on unless a host process opts out. `prowler/__main__.py` opts the
# CLI out, because there the operator and the person supplying the URL are the same
# and there is no SSRF boundary to defend. Anything else -- Prowler App's API and
# worker above all -- keeps the check, so a missing setting fails safe.
SKIP_OUTBOUND_CHECK_ENV = "PROWLER_SKIP_OUTBOUND_HOST_CHECK"

_TRUTHY = {"1", "true", "yes", "on"}

_NON_PUBLIC_IP_PROPERTIES = (
    "is_private",
    "is_loopback",
    "is_link_local",
    "is_multicast",
    "is_reserved",
    "is_unspecified",
)

# scp-like git remotes (user@host:path) carry no scheme, so urlparse cannot read them
_SCP_LIKE_REMOTE = re.compile(r"^(?:[^@/]+@)?(?P<host>[^:/]+):(?!//)")

_NAT64_WELL_KNOWN_PREFIX = ipaddress.IPv6Network("64:ff9b::/96")


class OutboundURLNotAllowedError(Exception):
    """A supplied URL points at a destination the worker must not reach."""


def parse_allowed_networks(
    raw: str | None, env: str = ALLOWED_PRIVATE_NETWORKS_ENV
) -> tuple:
    """Networks in a comma-separated list; ``env`` names the variable in the error."""
    if not raw or not raw.strip():
        return ()
    networks = []
    for entry in raw.split(","):
        entry = entry.strip()
        if not entry:
            continue
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError as error:
            raise OutboundURLNotAllowedError(
                f"Malformed entry {entry!r} in {env}: {error}"
            )
    return tuple(networks)


def allowed_private_networks() -> tuple:
    """Operator-configured private networks the SSRF guard must not block."""
    networks = parse_allowed_networks(os.environ.get(ALLOWED_PRIVATE_NETWORKS_ENV))
    if networks:
        logger.warning(
            f"{ALLOWED_PRIVATE_NETWORKS_ENV} is set — SSRF protection relaxed for private networks: "
            + ", ".join(str(network) for network in networks)
        )
    return networks


def outbound_check_skipped() -> bool:
    """Whether this process asked to skip the non-public destination check."""
    return os.environ.get(SKIP_OUTBOUND_CHECK_ENV, "").strip().lower() in _TRUTHY


def _unwrap_ipv6(address: ipaddress._BaseAddress) -> ipaddress._BaseAddress:
    if not isinstance(address, ipaddress.IPv6Address):
        return address
    embedded = address.ipv4_mapped or address.sixtofour
    if embedded is None and address in _NAT64_WELL_KNOWN_PREFIX:
        embedded = ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
    return embedded or address


def _ip_is_non_public(address: str) -> bool:
    try:
        parsed = _unwrap_ipv6(ipaddress.ip_address(address))
    except ValueError:
        return False
    # is_global is the broad check; the properties stay because some multicast
    # ranges report is_global and would otherwise slip through
    if not parsed.is_global:
        return True
    return any(getattr(parsed, prop) for prop in _NON_PUBLIC_IP_PROPERTIES)


def ip_is_allowlisted(address: str, networks: tuple) -> bool:
    """Whether address falls inside one of networks."""
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return False
    return any(
        parsed.version == network.version and parsed in network for network in networks
    )


def _resolve(host: str) -> set:
    try:
        return {sockaddr[0] for *_, sockaddr in socket.getaddrinfo(host, None)}
    except socket.gaierror as error:
        raise OutboundURLNotAllowedError(f"Could not resolve host {host!r}: {error}")


def extract_host(url: str) -> str:
    """Host of a URL, accepting scp-like git remotes that carry no scheme."""
    scp_like = _SCP_LIKE_REMOTE.match(url)
    if scp_like and "://" not in url:
        return scp_like.group("host")
    url = url.strip()
    host = urlparse(url).hostname
    if not host:
        # The URL itself stays out of the message: a configured repository or auth
        # URL can carry credentials in its userinfo, and this message is logged
        raise OutboundURLNotAllowedError("Could not read a host from the supplied URL")
    # urllib3, which requests and the kubernetes client dial through, ends the
    # authority at a backslash; urlparse does not, so the two can disagree on the host
    dialed = _dialed_host(url)
    if dialed not in (host, _idna_form(host)):
        raise OutboundURLNotAllowedError(
            "The supplied URL has an ambiguous host and cannot be reached"
        )
    # The dialed form: getaddrinfo would encode a Unicode host with the stdlib codec
    return dialed


def _dialed_host(url: str) -> str | None:
    try:
        host = parse_url(url).host
    except LocationParseError:
        return None
    return host.strip("[]").lower() if host else None


def _idna_form(host: str) -> str:
    # The encoder urllib3 applies to http(s) hosts; the stdlib codec differs (ß)
    try:
        return idna.encode(host, uts46=True).decode("ascii")
    except idna.IDNAError:
        return host


def validate_outbound_host(host: str) -> None:
    """Reject a host that is, or resolves to, a non-public address.

    Resolution happens here and again inside the client that connects, so a
    hostile DNS server can still answer differently the second time.
    """
    if outbound_check_skipped():
        logger.warning(
            f"{SKIP_OUTBOUND_CHECK_ENV} is set — destination check disabled for host {host!r}"
        )
        return

    networks = allowed_private_networks()

    try:
        ipaddress.ip_address(host)
    except ValueError:
        addresses = _resolve(host)
    else:
        addresses = {host}

    for address in addresses:
        if _ip_is_non_public(address) and not ip_is_allowlisted(address, networks):
            raise OutboundURLNotAllowedError(
                f"Host {host!r} resolves to non-public address {address} and cannot be "
                f"reached. To scan a target on a private network, list the trusted "
                f"ranges in the {ALLOWED_PRIVATE_NETWORKS_ENV} environment variable of "
                f"the process running the scan"
            )


def validate_outbound_url(
    url: str, *, allowed_schemes: tuple = ("http", "https")
) -> None:
    """Reject a URL whose scheme is not allowed or whose host is not public."""
    scheme = urlparse(url).scheme
    if scheme and scheme not in allowed_schemes:
        raise OutboundURLNotAllowedError(
            f"Disallowed URL scheme {scheme!r}. Allowed: {', '.join(allowed_schemes)}"
        )
    validate_outbound_host(extract_host(url))
