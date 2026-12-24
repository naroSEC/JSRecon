"""Scoped cookies shared by the HTTP and browser collection transports."""

from dataclasses import dataclass
from datetime import timezone
from email.utils import parsedate_to_datetime
from http.cookies import CookieError, SimpleCookie
import ipaddress
import json
import math
from pathlib import Path
import re
import time
from urllib.parse import urlsplit

import tldextract


COOKIE_NAME = re.compile(r"[!#$%&'*+.^_\x60|~0-9A-Za-z-]+\Z")
DNS_NAME = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
SAME_SITE = {"strict": "Strict", "lax": "Lax", "none": "None",
             "no_restriction": "None", "unspecified": None}
# Use the bundled list so cookie validation never makes a network request.
SUFFIXES = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=(),
                                 include_psl_private_domains=True)


def _host(value):
    value = value.rstrip(".").lower()
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("cookie domain is invalid") from exc
    if not DNS_NAME.fullmatch(value):
        raise ValueError("cookie domain is invalid")
    return value


def _domain_matches(host, domain, host_only):
    return host == domain if host_only else host == domain or host.endswith("." + domain)


def _public_suffix(domain):
    try:
        ipaddress.ip_address(domain)
        return False
    except ValueError:
        result = SUFFIXES(domain)
        return (bool(result.suffix) and not result.domain) or (not result.suffix and "." not in domain)


def _path_matches(path, cookie_path):
    return path == cookie_path or (path.startswith(cookie_path) and
                                   (cookie_path.endswith("/") or path[len(cookie_path):].startswith("/")))


def _default_path(request_path):
    if not request_path.startswith("/") or request_path.count("/") <= 1:
        return "/"
    return request_path.rsplit("/", 1)[0] or "/"


def _url_cookie_path(request_path):
    # Playwright's url-form cookie defaults to the URL's directory.
    return request_path.rsplit("/", 1)[0] + "/" if "/" in request_path[1:] else "/"


def _header_pairs(raw):
    """Read one Cookie header value, optionally including the Cookie: label."""
    if not isinstance(raw, str):
        raise ValueError("Cookie header must be text")
    line = raw.strip()
    if line[:7].lower() == "cookie:":
        line = line[7:].strip()
    if not line or "\r" in line or "\n" in line:
        raise ValueError("Cookie header must be one nonempty line")
    pairs = []
    for part in line.split(";"):
        if not part.strip():
            continue
        name, separator, value = part.strip().partition("=")
        if not separator:
            raise ValueError("Cookie header entries must use NAME=VALUE")
        pairs.append((name.strip(), value.strip()))
    if not pairs:
        raise ValueError("Cookie header has no cookies")
    return pairs


@dataclass(frozen=True)
class Cookie:
    name: str
    value: str
    domain: str
    path: str = "/"
    host_only: bool = True
    secure: bool = False
    http_only: bool = False
    same_site: str | None = None
    expires: float | None = None
    partition_key: str | None = None

    @property
    def key(self):
        return self.name, self.domain, self.path, self.host_only, self.partition_key


class CookieStore:
    def __init__(self, target):
        parsed = urlsplit(target)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("cookie target must be an absolute HTTP(S) URL")
        self.target_host = _host(parsed.hostname)
        self.target_secure = parsed.scheme == "https"
        self._cookies: dict[tuple, Cookie] = {}

    @classmethod
    def from_inputs(cls, target, inline=(), file=None):
        store = cls(target)
        if file is not None:
            path = Path(file)
            content = path.read_text(encoding="utf-8-sig").strip()
            if content.startswith(("[", "{")):
                data = json.loads(content)
                items = data.get("cookies") if isinstance(data, dict) else data
                if not isinstance(items, list):
                    raise ValueError("cookies file must contain a JSON cookie list")
                for index, item in enumerate(items, 1):
                    try:
                        store.put(store._parse(item))
                    except (TypeError, ValueError) as exc:
                        raise ValueError(f"invalid cookie #{index} in {path}: {exc}") from exc
            else:
                try:
                    store._add_header(content)
                except ValueError as exc:
                    raise ValueError(f"invalid Cookie header in {path}: {exc}") from exc
        for entry in inline:
            try:
                store._add_header(entry)
            except ValueError as exc:
                raise ValueError(f"invalid --cookie value: {exc}") from exc
        return store

    def _add_header(self, raw):
        for name, value in _header_pairs(raw):
            self.put(self._parse({"name": name, "value": value, "domain": self.target_host,
                                  "path": "/", "secure": self.target_secure}))

    def _parse(self, item):
        if not isinstance(item, dict):
            raise TypeError("cookie must be a JSON object")
        name, value = item.get("name"), item.get("value")
        if not isinstance(name, str) or not COOKIE_NAME.fullmatch(name):
            raise ValueError("cookie name is invalid")
        if not isinstance(value, str) or any(ord(char) < 32 or ord(char) == 127 or char == ";" for char in value):
            raise ValueError("cookie value contains an invalid character")
        raw_domain, raw_url = item.get("domain"), item.get("url")
        explicit_host_only = item.get("hostOnly")
        if explicit_host_only is not None and not isinstance(explicit_host_only, bool):
            raise ValueError("cookie hostOnly must be a boolean")
        if raw_domain is None:
            parsed = urlsplit(raw_url) if isinstance(raw_url, str) else None
            if parsed is None or parsed.scheme not in {"http", "https"} or not parsed.hostname:
                raise ValueError("cookie requires domain or HTTP(S) url")
            domain = _host(parsed.hostname)
            host_only = True if explicit_host_only is None else explicit_host_only
            default_path = _url_cookie_path(parsed.path)
        else:
            if (not isinstance(raw_domain, str) or not raw_domain or
                    raw_domain.startswith("..") or raw_domain.endswith(".")):
                raise ValueError("cookie domain is invalid")
            host_only = not raw_domain.startswith(".") if explicit_host_only is None else explicit_host_only
            domain = _host(raw_domain.lstrip("."))
            default_path = "/"
        if not host_only and _public_suffix(domain):
            raise ValueError("cookie domain cannot be a public suffix")
        path = item.get("path") or default_path
        if not isinstance(path, str) or not path.startswith("/") or any(ord(char) < 32 for char in path):
            raise ValueError("cookie path must start with /")
        secure, http_only = item.get("secure", False), item.get("httpOnly", False)
        if not isinstance(secure, bool) or not isinstance(http_only, bool):
            raise ValueError("cookie secure and httpOnly must be booleans")
        same_site = item.get("sameSite")
        if same_site is not None:
            if not isinstance(same_site, str) or same_site.lower() not in SAME_SITE:
                raise ValueError("cookie sameSite value is unsupported")
            same_site = SAME_SITE[same_site.lower()]
        session = item.get("session")
        if session is not None and not isinstance(session, bool):
            raise ValueError("cookie session must be a boolean")
        expires = None if session else item.get("expires", item.get("expirationDate"))
        if expires is not None:
            if isinstance(expires, bool) or not isinstance(expires, (int, float)):
                raise ValueError("cookie expires must be a Unix timestamp")
            try:
                expires = float(expires)
            except OverflowError as exc:
                raise ValueError("cookie expires must be a finite Unix timestamp") from exc
            if not math.isfinite(expires):
                raise ValueError("cookie expires must be a finite Unix timestamp")
            expires = None if expires < 0 else expires
        partition_key = item.get("partitionKey")
        if partition_key is not None and not isinstance(partition_key, str):
            raise ValueError("cookie partitionKey must be a string")
        return Cookie(name, value, domain, path, host_only, secure, http_only, same_site,
                      expires, partition_key)

    def put(self, cookie):
        if cookie.expires is not None and cookie.expires <= time.time():
            self._cookies.pop(cookie.key, None)
        else:
            self._cookies[cookie.key] = cookie

    def for_url(self, url):
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return []
        host, path = _host(parsed.hostname), parsed.path or "/"
        now = time.time()
        return sorted((cookie for cookie in self._cookies.values()
                       if cookie.partition_key is None and (cookie.expires is None or cookie.expires > now)
                       and _domain_matches(host, cookie.domain, cookie.host_only)
                       and _path_matches(path, cookie.path)
                       and (not cookie.secure or parsed.scheme == "https")),
                      key=lambda cookie: -len(cookie.path))

    def header(self, url):
        return "; ".join(f"{cookie.name}={cookie.value}" for cookie in self.for_url(url))

    def playwright_cookies(self):
        result = []
        for cookie in self._cookies.values():
            if cookie.expires is not None and cookie.expires <= time.time():
                continue
            item = {"name": cookie.name, "value": cookie.value, "path": cookie.path,
                    "domain": cookie.domain if cookie.host_only else "." + cookie.domain,
                    "secure": cookie.secure, "httpOnly": cookie.http_only}
            if cookie.expires is not None:
                item["expires"] = cookie.expires
            if cookie.same_site is not None:
                item["sameSite"] = cookie.same_site
            if cookie.partition_key is not None:
                item["partitionKey"] = cookie.partition_key
            result.append(item)
        return result

    def replace_from_browser(self, cookies):
        replacement = {}
        for item in cookies:
            try:
                cookie = self._parse(item)
            except (TypeError, ValueError):
                continue
            if cookie.expires is None or cookie.expires > time.time():
                replacement[cookie.key] = cookie
        self._cookies = replacement

    def update_from_http(self, response, request_url):
        """Apply Set-Cookie using the original URL, including expired deletions."""
        parsed = urlsplit(request_url)
        request_host = _host(parsed.hostname)
        for header in response.headers.get_list("set-cookie"):
            parsed_cookie = SimpleCookie()
            try:
                parsed_cookie.load(header)
            except CookieError:
                continue
            for morsel in parsed_cookie.values():
                requested_domain = morsel["domain"].strip()
                if requested_domain.startswith("..") or requested_domain.endswith("."):
                    continue
                try:
                    domain = _host(requested_domain.lstrip(".")) if requested_domain else request_host
                except ValueError:
                    continue
                host_only = not bool(requested_domain)
                if not _domain_matches(request_host, domain, host_only):
                    continue
                if not host_only and _public_suffix(domain):
                    continue
                path = morsel["path"] or _default_path(parsed.path)
                expires = None
                if morsel["max-age"]:
                    try:
                        expires = time.time() + int(morsel["max-age"])
                    except ValueError:
                        pass
                elif morsel["expires"]:
                    try:
                        date = parsedate_to_datetime(morsel["expires"])
                        if date.tzinfo is None:
                            date = date.replace(tzinfo=timezone.utc)
                        expires = date.timestamp()
                    except (TypeError, ValueError, OverflowError):
                        pass
                raw = {"name": morsel.key, "value": morsel.value,
                       "domain": domain if host_only else "." + domain, "path": path,
                       "secure": bool(morsel["secure"]), "httpOnly": bool(morsel["httponly"]),
                       "expires": expires}
                if morsel["samesite"].lower() in SAME_SITE:
                    raw["sameSite"] = SAME_SITE[morsel["samesite"].lower()]
                try:
                    self.put(self._parse(raw))
                except ValueError:
                    continue
