"""URL normalization helpers used by the online transport."""
import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

from .models import resolve


def http_url(url):
    """Return whether *url* is an absolute HTTP(S) URL accepted by the client."""
    return resolve("", url) is not None


# Compatibility for callers that imported the original helper. It now checks
# the supported protocol/URL shape and does not restrict the hostname.
local_url = http_url


def origin(url):
    parsed = urlsplit(url)
    return parsed.scheme, parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80)


def pinned_url(url):
    """Avoid environment DNS resolution for localhost in the HTTP transport."""
    parsed = urlsplit(url)
    if parsed.hostname == "localhost":
        authority = "127.0.0.1" + (f":{parsed.port}" if parsed.port else "")
        return urlunsplit(parsed._replace(netloc=authority))
    return url


def normalize_focus(target, value):
    """Return the hostname suffix used by opt-in focused collection."""
    if value is None:
        return None
    host = (urlsplit(target).hostname or "").lower().rstrip(".")
    requested = str(value).strip().lower().rstrip(".")
    if requested:
        if "://" in requested:
            requested = (urlsplit(requested).hostname or "").lower().rstrip(".")
        requested = requested.removeprefix("*.")
    else:
        requested = host[4:] if host.startswith("www.") else host
    try:
        ipaddress.ip_address(requested)
        return requested
    except ValueError:
        pass
    if not requested or not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", requested):
        raise ValueError("focus must be a hostname such as example.com")
    if not (host == requested or host.endswith("." + requested)):
        raise ValueError("focus must contain the target hostname")
    return requested


def in_focus(url, suffix):
    if suffix is None:
        return http_url(url)
    try:
        host = (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return False
    return http_url(url) and (host == suffix or host.endswith("." + suffix))
