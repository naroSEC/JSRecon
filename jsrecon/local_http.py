import asyncio

import httpx

from .local_scope import http_url, pinned_url
from .models import Capture, resolve


class LocalHTTP:
    def __init__(self, timeout=15, retries=2, max_bytes=20_000_000, allow=None, cookies=None):
        self.timeout = timeout
        self.retries = retries
        self.max_bytes = max_bytes
        self.allow = allow or http_url
        self.events = []
        self.cookies = cookies
        self.client = httpx.AsyncClient(timeout=timeout, http2=True, trust_env=False,
                                       headers={"User-Agent": "JSRecon/0.1"}, follow_redirects=False)

    async def close(self):
        await self.client.aclose()

    async def fetch(self, url):
        captures = []
        current = url
        for _ in range(11):
            if not self.allow(current):
                error = "INVALID_URL" if not http_url(current) else "OUT_OF_FOCUS"
                captures.append(Capture(current, None, "", 0, error=error, source="http"))
                self.events.append({"url": current, "attempt": 0, "error": error})
                break
            for attempt in range(self.retries + 1):
                try:
                    request_headers = {}
                    if self.cookies is not None:
                        # The shared store is authoritative; HTTPX must not send
                        # a second, independently scoped cookie jar.
                        self.client.cookies.clear()
                        cookie_header = self.cookies.header(current)
                        if cookie_header:
                            request_headers["Cookie"] = cookie_header
                    async with asyncio.timeout(self.timeout):
                        async with self.client.stream("GET", pinned_url(current), headers=request_headers) as response:
                            if self.cookies is not None:
                                self.cookies.update_from_http(response, current)
                            body = bytearray()
                            async for chunk in response.aiter_bytes():
                                body.extend(chunk)
                                if len(body) > self.max_bytes:
                                    raise ValueError("response exceeds configured byte limit")
                            location = response.headers.get("location", "")
                            capture = Capture(current, bytes(body), response.headers.get("content-type", ""),
                                              response.status_code, redirect=location, source="http")
                            self.events.append({"url": current, "method": "GET", "status": response.status_code,
                                                "attempt": attempt + 1, "redirect": location,
                                                "headers": {k: v for k, v in response.headers.items()
                                                            if k.lower() not in {"set-cookie", "set-cookie2"}}})
                    if response.status_code >= 500 and attempt < self.retries:
                        await asyncio.sleep(.1 * (attempt + 1))
                        continue
                    break
                except (httpx.HTTPError, ValueError, TimeoutError) as exc:
                    capture = Capture(current, None, "", 0, error=str(exc), source="http")
                    self.events.append({"url": current, "attempt": attempt + 1, "error": str(exc)})
                    if attempt < self.retries:
                        await asyncio.sleep(.1 * (attempt + 1))
            captures.append(capture)
            if capture.status in {301, 302, 303, 307, 308} and capture.redirect:
                following = resolve(current, capture.redirect)
                if following:
                    current = following
                    continue
            break
        else:
            captures.append(Capture(current, None, "", 0, error="redirect limit exceeded", source="http"))
        return captures
