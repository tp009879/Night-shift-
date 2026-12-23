"""Small helpers shared by both parsers."""

import ipaddress
from datetime import datetime, timezone

# What the logs write when there is no network address.
NO_ADDRESS = {"", "-", "local", "unknown", "localhost"}


class BadLine(Exception):
    """This line is broken. Count it and move on."""


def parse_iso_time(text):
    try:
        time = datetime.fromisoformat(text)
        if time.tzinfo is None:
            time = time.replace(tzinfo=timezone.utc)
        time = time.astimezone(timezone.utc)
    except (ValueError, OverflowError) as error:
        raise BadLine(f"bad time: {error}") from error
    if not 1990 <= time.year <= 2100:
        raise BadLine("year makes no sense")
    return time


def parse_ip(text):
    """Return a tidy IP string, None for "no address", or raise BadLine."""
    if text.strip().lower() in NO_ADDRESS:
        return None
    try:
        address = ipaddress.ip_address(text.strip())
    except ValueError as error:
        raise BadLine("bad IP address") from error
    # ::ffff:192.0.2.1 is just 192.0.2.1 in IPv6 clothing.
    address = getattr(address, "ipv4_mapped", None) or address
    return None if address.is_loopback else str(address)
