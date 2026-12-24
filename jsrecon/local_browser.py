import asyncio
import json
import re
import time
from playwright.async_api import async_playwright

from .cookies import CookieStore
from .local_scope import http_url
from .models import Capture


OBSERVER = """() => {
  window.__jsreconMutations = [];
  const record = el => {
    if (!(el instanceof Element)) return;
    for (const node of [el, ...el.querySelectorAll('script,link,iframe')]) {
      if (!node.matches('script,link,iframe')) continue;
      const url = node.src || node.href;
      if (url) window.__jsreconMutations.push({url, tag:node.tagName.toLowerCase(), rel:node.rel || '', as:node.as || ''});
    }
  };
  new MutationObserver(events => {for (const e of events) {
    if (e.type === 'attributes') record(e.target);
    for (const n of e.addedNodes) record(n);
  }}).observe(document, {subtree:true,childList:true,attributes:true,attributeFilter:['src','href','rel','as']});
}"""


class LocalBrowser:
    def __init__(self, target, timeout, settle_ms, accept, allow=None, cookies=None):
        self.target, self.timeout, self.settle_ms, self.accept = target, timeout, settle_ms, accept
        self.events, self.resources, self.errors = [], [], []
        self.requests, self.websockets = [], []
        self.pending = set()
        self.initiators = {}
        self.cookie_snapshot = []
        self.cookie_store = cookies if cookies is not None else CookieStore(target)
        self.allow = allow or http_url

    async def __aenter__(self):
        self.playwright = await async_playwright().start()
        try:
            self.browser = await self.playwright.chromium.launch(args=["--host-resolver-rules=MAP localhost 127.0.0.1", "--disable-background-networking"])
            # Service workers are blocked so that they cannot bypass request routing.
            # Their source dependencies are still fetched through the static collector.
            self.context = await self.browser.new_context(service_workers="block")
            await self._sync_browser_cookies()
            await self.context.route("**/*", self.guard)
            await self.context.route_web_socket("**/*", lambda ws: ws.close())
            await self.context.add_init_script("(" + OBSERVER + ")()")
            self.context.on("response", self.schedule)
            self.context.on("request", self.schedule_request)
            self.context.on("requestfailed", lambda request: self.errors.append({"url": request.url, "error": request.failure}))
            self.page = await self.context.new_page()
            self.page.set_default_timeout(self.timeout * 1000)
            self.page.on("websocket", lambda socket: self.websockets.append({"url": socket.url, "method": "GET", "resource_type": "websocket"}))
            session = await self.context.new_cdp_session(self.page)
            await session.send("Network.enable")
            await session.send("Network.setCacheDisabled", {"cacheDisabled": True})
            session.on("Network.requestWillBeSent", self.cdp_request)
            self.session = session
            return self
        except BaseException:
            if hasattr(self, "browser"):
                await self.browser.close()
            await self.playwright.stop()
            raise

    def cdp_request(self, event):
        url = event.get("request", {}).get("url")
        if not url: return
        initiator = event.get("initiator", {})
        stack = initiator.get("stack", {}).get("callFrames", [])
        first = stack[0] if stack else {}
        self.initiators[url] = {"type": initiator.get("type"), "url": first.get("url"),
                                "line": first.get("lineNumber"), "column": first.get("columnNumber")}

    async def guard(self, route):
        request = route.request
        allowed = self.allow(request.url) and request.method in {"GET", "HEAD"}
        if allowed:
            await route.continue_()
        else:
            self.errors.append({"url": request.url, "error": "REJECTED_PROTOCOL_OR_METHOD"})
            await route.abort()

    def schedule(self, response):
        task = asyncio.create_task(self.response(response))
        self.pending.add(task)
        task.add_done_callback(self.pending.discard)

    def schedule_request(self, request):
        if not self.allow(request.url):
            return
        task = asyncio.create_task(self.request(request))
        self.pending.add(task)
        task.add_done_callback(self.pending.discard)

    async def request(self, request):
        try:
            headers = await request.all_headers()
            operation = None
            post_data = request.post_data
            if post_data and ("graphql" in request.url.lower() or "application/json" in headers.get("content-type", "")):
                try:
                    payload = json.loads(post_data)
                    operation = payload.get("operationName") if isinstance(payload, dict) else None
                    query = payload.get("query", "") if isinstance(payload, dict) else ""
                except (ValueError, TypeError):
                    query = post_data
                if not operation:
                    match = re.search(r"\b(?:query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)", query)
                    operation = match.group(1) if match else None
            self.requests.append({"url": request.url, "method": request.method,
                                  "resource_type": request.resource_type,
                                  "header_names": sorted(headers, key=str.lower),
                                  "graphql_operation": operation})
        except Exception as exc:
            self.errors.append({"url": request.url, "error": str(exc)})

    async def response(self, response):
        try:
            request = response.request
            headers = await response.all_headers()
            kind = request.resource_type
            self.events.append({"url": response.url, "status": response.status, "resource_type": kind,
                                "method": request.method, "redirected_from": request.redirected_from.url if request.redirected_from else None,
                                "initiator": self.initiators.get(response.url),
                                "headers": {k: v for k, v in headers.items() if k != "set-cookie"}})
            if http_url(response.url) and (kind == "script" or "javascript" in headers.get("content-type", "")):
                body = await asyncio.wait_for(response.body(), timeout=self.timeout)
                if len(body) > 20_000_000:
                    raise ValueError("browser body exceeds byte limit")
                self.accept(Capture(response.url, body, headers.get("content-type", ""), response.status,
                                    kind, source="browser"))
        except Exception as exc:
            self.errors.append({"url": response.url, "error": str(exc)})

    async def drain(self, timeout=None):
        if not self.pending:
            return
        tasks = list(self.pending)
        done, pending = await asyncio.wait(tasks, timeout=self.timeout if timeout is None else timeout)
        for task in pending:
            task.cancel()
        if pending:
            self.errors.append({"error": "browser response processing timeout", "cancelled_tasks": len(pending)})
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)

    async def _sync_browser_cookies(self):
        # HTTP requests may have received Set-Cookie since the previous visit.
        await self.context.clear_cookies()
        cookies = self.cookie_store.playwright_cookies()
        if cookies:
            await self.context.add_cookies(cookies)

    async def cookies(self, url):
        """Return cookies applicable to a URL from the shared session."""
        return [cookie.__dict__.copy() for cookie in self.cookie_store.for_url(url)]

    async def visit(self, url):
        try:
            await self._sync_browser_cookies()
            await self.page.goto(url, wait_until="domcontentloaded", timeout=self.timeout * 1000)
            try:
                await self.page.wait_for_load_state("load", timeout=min(self.timeout * 1000, 5000))
            except Exception:
                pass
            try:
                await self.page.wait_for_load_state("networkidle", timeout=min(self.timeout * 1000, 3000))
            except Exception:
                pass
            # Require two quiet observation windows. Both mutation activity and
            # in-flight response-body tasks reset the quiet counter.
            quiet, previous = 0, -1
            interval = max(50, min(self.settle_ms, 500))
            deadline = time.monotonic() + self.timeout
            while quiet < 2 and time.monotonic() < deadline:
                await self.page.wait_for_timeout(interval)
                count = await self.page.evaluate("(window.__jsreconMutations || []).length")
                quiet = quiet + 1 if count == previous and not self.pending else 0
                previous = count
            await self.drain(timeout=self.timeout)
            html = await self.page.content()
            resources = await self.page.evaluate("performance.getEntriesByType('resource').map(r=>({url:r.name,initiatorType:r.initiatorType}))")
            mutations = await self.page.evaluate("window.__jsreconMutations || []")
            self.resources.extend({**r, "page": url} for r in resources)
            return self.page.url, html, resources, mutations
        except Exception as exc:
            self.errors.append({"url": url, "error": str(exc)})
            return url, "", [], []
        finally:
            try:
                self.cookie_snapshot = await self.context.cookies()
                self.cookie_store.replace_from_browser(self.cookie_snapshot)
            except Exception as exc:
                self.errors.append({"url": url, "error": f"cookie sync failed: {exc}"})

    async def __aexit__(self, *args):
        await self.drain()
        await self.context.close()
        await self.browser.close()
        await self.playwright.stop()
