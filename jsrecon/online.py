"""Bounded online collector backed by the existing offline analyzer."""
from collections import deque
from pathlib import Path
from collections import Counter
from multiprocessing import get_context
from multiprocessing import TimeoutError as ProcessTimeout
import json
import re
from urllib.parse import urlsplit
from xml.etree import ElementTree

from .html import Document, ImportMap
from .javascript import validate
from .cookies import CookieStore
from .local_browser import LocalBrowser
from .local_http import LocalHTTP
from .local_scope import http_url, in_focus, normalize_focus
from .models import Capture, Reference, resolve
from .orchestrator import Engine
from .frameworks import discover_framework
from .sourcemaps import SourceMaps


def _isolated_analysis(body, url, static_ast, framework_plugins):
    """Run native Tree-sitter work outside the Playwright Python process."""
    from .javascript import analyze
    static_references, unresolved = analyze(body) if static_ast else ([], [])
    framework = discover_framework(body, url) if framework_plugins else None
    return {
        "static_references": static_references,
        "unresolved": unresolved,
        "framework_references": framework.references if framework else [],
        "framework_routes": framework.routes if framework else [],
        "frameworks": framework.frameworks if framework else set(),
        "framework_unresolved": framework.unresolved if framework else [],
    }


def _fallback_analysis(body):
    """Recover explicit dependency strings without invoking native parsers."""
    text = body.decode("utf-8", errors="replace")
    patterns = [
        (r"(?:import|export)\s+(?:[^'\"]*?\s+from\s*)?['\"]([^'\"]+)['\"]", "esm-static-import", True),
        (r"import\s*\(\s*['\"]([^'\"]+)['\"]\s*\)", "esm-dynamic-import", True),
        (r"(?:new\s+)?(?:Shared)?Worker\s*\(\s*['\"]([^'\"]+)['\"]", "worker", False),
        (r"serviceWorker\.register\s*\(\s*['\"]([^'\"]+)['\"]", "service-worker", False),
        (r"importScripts\s*\(\s*['\"]([^'\"]+)['\"]", "worker-import-scripts", False),
    ]
    references = []
    for pattern, method, module in patterns:
        references.extend(Reference(match.group(1), method, module) for match in re.finditer(pattern, text))
    return references


class Online(Engine):
    def __init__(self, target, output, timeout=15, retries=2, max_routes=20, max_assets=500, settle_ms=750,
                 browser=True, captures=None, framework_plugins=True, static_ast=True, route_navigation=True,
                 progress=None, focus=None, source_maps=True, analysis_timeout=30, cookie_store=None):
        if not http_url(target):
            raise ValueError("Online collection requires an absolute HTTP(S) URL")
        super().__init__([], target, Path(output), progress=progress)
        if self.output.exists() and any(self.output.iterdir()):
            raise ValueError("Output directory must be empty")
        if min(timeout, max_routes, max_assets, analysis_timeout) <= 0 or retries < 0 or settle_ms < 0:
            raise ValueError("Invalid collection limits")
        self.timeout, self.retries = timeout, retries
        self.max_routes, self.max_assets, self.settle_ms = max_routes, max_assets, settle_ms
        self.browser_enabled = browser
        self.enable_framework_plugins = framework_plugins
        self.enable_static_ast = static_ast
        self.enable_route_navigation = route_navigation
        self.contexts = [ImportMap()]
        self.route_queue = deque([target])
        self.route_seen = {target}
        self.route_reports = []
        self.states = {}
        self.errors = []
        self.downloaded = set()
        self.route_candidates = []
        self.initial_captures = list(captures or [])
        self.analysis_pool = None
        self.focus = normalize_focus(target, focus)
        self.allow = lambda url: in_focus(url, self.focus)
        self.source_maps_enabled = source_maps
        self.analysis_timeout = analysis_timeout
        self.cookie_store = cookie_store if cookie_store is not None else CookieStore(target)
        self.sourcemaps = SourceMaps(self.output, self.allow, progress)

    def _start_analysis_pool(self):
        return get_context("spawn").Pool(1, maxtasksperchild=100)

    def _reset_analysis_pool(self):
        if self.analysis_pool:
            self.analysis_pool.terminate()
            self.analysis_pool.join()
        self.analysis_pool = self._start_analysis_pool()

    def candidate(self, url, method, referrer, context):
        if not http_url(url):
            self.states[url] = "INVALID_URL"
            return
        if not self.allow(url):
            self.states[url] = "OUT_OF_FOCUS"
            return
        if url not in self.assets and len(self.assets) >= self.max_assets:
            self.states[url] = "LIMIT_REACHED"
            return
        self.states.setdefault(url, "QUEUED")
        super().candidate(url, method, referrer, context)

    def accept(self, capture):
        if not http_url(capture.url):
            self.states[capture.url] = "INVALID_URL"
            return
        if not self.allow(capture.url):
            self.states[capture.url] = "OUT_OF_FOCUS"
            return
        is_new_body = capture.body is not None and not any(c.body == capture.body for c in self.by_url.get(capture.url, []))
        if is_new_body:
            for key in list(self.seen):
                if key[0] == capture.url and key not in self.queue:
                    self.queue.append(key)
        self.captures.append(capture)
        self.by_url.setdefault(capture.url, []).append(capture)
        if capture.resource_type == "script" or "javascript" in capture.content_type:
            self.candidate(capture.url, capture.source + "-network", self.target, 0)

    def script(self, body, referrer, base, context):
        if self.analysis_pool is None:
            super().script(body, referrer, base, context)
            routes = discover_framework(body, referrer).routes if self.enable_framework_plugins else []
        else:
            try:
                pending = self.analysis_pool.apply_async(
                    _isolated_analysis, (body, referrer, self.enable_static_ast, self.enable_framework_plugins)
                )
                result = pending.get(timeout=self.analysis_timeout)
            except Exception as exc:
                self.errors.append({"type": "analysis-timeout" if isinstance(exc, ProcessTimeout) else "analysis-failure",
                                    "url": referrer, "error": str(exc), "fallback": "regex"})
                self._reset_analysis_pool()
                result = {"static_references": _fallback_analysis(body), "unresolved": [],
                          "framework_references": [], "framework_routes": [], "frameworks": set(),
                          "framework_unresolved": []}
            self.references(result["static_references"], referrer, base, context)
            self.references(result["framework_references"], referrer, base, context)
            self.unresolved.extend({**item, "referrer": referrer, "context": context}
                                   for item in result["unresolved"] + result["framework_unresolved"])
            self.frameworks.update(result["frameworks"])
            routes = result["framework_routes"]
        if self.enable_framework_plugins:
            for route, method in routes:
                self.route_candidate(resolve(base, route), method, referrer)

    def route_candidate(self, address, method, referrer):
        if not address or not http_url(address):
            return
        item = {"url": address, "discovered_by": method, "referrer": referrer}
        if item not in self.route_candidates:
            self.route_candidates.append(item)
        if not self.allow(address):
            self.states[address] = "OUT_OF_FOCUS"
            return
        if self.enable_route_navigation and address not in self.route_seen:
            self.route_seen.add(address)
            self.route_queue.append(address)

    def document(self, text, url, method):
        document = Document(text, url)
        self.frameworks.update(document.frameworks)
        self.contexts.append(ImportMap(document.maps[0] if document.maps else {}, document.base))
        context = len(self.contexts) - 1
        self.references(document.references, url, document.base, context)
        for ref in document.references:
            address = resolve(document.base, ref.specifier)
            if address:
                self.candidate(address, method, url, context)
        for index, script in enumerate(document.inline):
            self.script(script.encode(), f"{url}#inline-{index}", document.base, context)
        for href in document.routes:
            self.route_candidate(resolve(document.base, href), "rendered-anchor" if method == "rendered-dom" else "html-anchor", url)
        for metadata in document.metadata:
            if metadata["type"] == "next-data":
                page = metadata["value"].get("page")
                if isinstance(page, str):
                    self.route_candidate(resolve(document.base, page), "next-data", url)

    async def route_metadata(self, http):
        base = f"{urlsplit(self.target).scheme}://{urlsplit(self.target).netloc}"
        documents = []
        for path in ("/robots.txt", "/sitemap.xml"):
            captures = await http.fetch(base + path)
            documents.extend(captures)
            for capture in captures:
                if not capture.body or not 200 <= capture.status < 300:
                    continue
                text = capture.body.decode("utf-8", errors="replace")
                if path == "/robots.txt":
                    for line in text.splitlines():
                        key, separator, value = line.partition(":")
                        if not separator: continue
                        if key.strip().lower() == "sitemap":
                            sitemap = resolve(base + "/", value.strip())
                            if sitemap:
                                documents.extend(await http.fetch(sitemap))
                        elif key.strip().lower() == "allow":
                            self.route_candidate(resolve(base + "/", value.strip()), "robots-allow", capture.url)
                        elif key.strip().lower() == "disallow":
                            self.errors.append({"type": "robots-disallow", "value": value.strip(), "visited": False})
        sitemap_seen = set()
        pending = deque(c for c in documents if c.body and 200 <= c.status < 300 and ("xml" in c.content_type or c.url.endswith("sitemap.xml")))
        while pending:
            capture = pending.popleft()
            if capture.url in sitemap_seen: continue
            sitemap_seen.add(capture.url)
            try:
                root = ElementTree.fromstring(capture.body)
            except ElementTree.ParseError as exc:
                self.errors.append({"type": "invalid-sitemap", "url": capture.url, "error": str(exc)})
                continue
            kind = root.tag.rsplit("}", 1)[-1]
            for element in root.iter():
                if element.tag.rsplit("}", 1)[-1] != "loc" or not element.text: continue
                address = resolve(capture.url, element.text.strip())
                if kind == "sitemapindex" and address and http_url(address):
                    nested = await http.fetch(address)
                    pending.extend(c for c in nested if c.body and 200 <= c.status < 300)
                elif kind == "urlset":
                    self.route_candidate(address, "sitemap", capture.url)

    async def static_queue(self, http):
        while self.queue:
            self.iterations += 1
            batch = [self.queue.popleft() for _ in range(len(self.queue))]
            for index, (url, context) in enumerate(batch):
                collected = sum(state == "COLLECTED" for state in self.states.values())
                failed = sum(state in {"FAILED", "INVALID_CONTENT"} for state in self.states.values())
                queued = len(self.queue) + len(batch) - index - 1
                captures = self.by_url.get(url, [])
                available = any(c.body is not None and 200 <= c.status < 300 for c in captures)
                if not available and url not in self.downloaded:
                    self.report("download", assets=len(self.assets), collected=collected,
                                queued=queued, failed=failed, url=url)
                    self.states[url] = "FETCHING"
                    self.downloaded.add(url)
                    for capture in await http.fetch(url):
                        self.accept(capture)
                        if capture.redirect:
                            dest = resolve(capture.url, capture.redirect)
                            if dest:
                                self.candidate(dest, "http-redirect", capture.url, context)
                    captures = self.by_url.get(url, [])
                success = False
                for capture in captures:
                    if capture.body is None or not 200 <= capture.status < 300:
                        continue
                    valid, _ = validate(capture.body, capture.content_type, True)
                    if valid:
                        success = True
                        self.report("analyze", assets=len(self.assets), collected=collected,
                                    queued=queued, failed=failed, url=url)
                        self.script(capture.body, url, url, context)
                self.states[url] = "COLLECTED" if success else "INVALID_CONTENT" if any(c.body is not None and 200 <= c.status < 300 for c in captures) else "FAILED"

    async def run_online(self):
        http = LocalHTTP(self.timeout, self.retries, allow=self.allow, cookies=self.cookie_store)
        browser = None
        self.report("starting", routes=0, assets=0, queued=1, force=True)
        if self.browser_enabled:
            # tree-sitter's native extension can corrupt the Playwright host
            # process on large real-world corpora under Python 3.14. Parsing in
            # one dedicated worker preserves full analysis and contains native
            # memory ownership away from Playwright's transport.
            self.analysis_pool = self._start_analysis_pool()
        try:
            for capture in self.initial_captures:
                self.accept(capture)
                if capture.body and 200 <= capture.status < 300 and "text/html" in capture.content_type:
                    self.document(capture.body.decode("utf-8", errors="replace"), capture.url, capture.source + "-html")
            self.report("metadata", routes=0, assets=len(self.assets), queued=len(self.route_queue), force=True)
            await self.route_metadata(http)
            if self.browser_enabled:
                self.report("browser-start", routes=0, assets=len(self.assets), queued=len(self.route_queue), force=True)
                browser = await LocalBrowser(self.target, self.timeout, self.settle_ms, self.accept,
                                             self.allow, cookies=self.cookie_store).__aenter__()
            while self.route_queue and len(self.route_reports) < self.max_routes:
                url = self.route_queue.popleft()
                self.report("route", routes=f"{len(self.route_reports) + 1}/{self.max_routes}",
                            assets=len(self.assets), queued=len(self.route_queue), url=url, force=True)
                before = set(self.assets)
                for capture in await http.fetch(url):
                    self.accept(capture)
                    if capture.body and 200 <= capture.status < 300 and "text/html" in capture.content_type:
                        self.document(capture.body.decode("utf-8", errors="replace"), capture.url, "raw-html")
                if browser:
                    self.report("browser", routes=f"{len(self.route_reports) + 1}/{self.max_routes}",
                                assets=len(self.assets), queued=len(self.queue), url=url, force=True)
                    final, html, resources, mutations = await browser.visit(url)
                    if html:
                        self.accept(Capture(final, html.encode(), "text/html", 200, "document", source="rendered-dom"))
                        self.document(html, final, "rendered-dom")
                    for resource in resources:
                        if resource["initiatorType"] == "script":
                            address = resolve(final, resource["url"])
                            if address:
                                self.candidate(address, "performance-api", final, 0)
                    for mutation in mutations:
                        if mutation["tag"] == "script" or mutation["tag"] == "link" and ("modulepreload" in mutation["rel"].split() or mutation["as"] == "script"):
                            address = resolve(final, mutation["url"])
                            if address:
                                self.candidate(address, "mutation-observer", final, 0)
                await self.static_queue(http)
                self.route_reports.append({"url": url, "new_assets": sorted(set(self.assets) - before)})
            if self.route_queue:
                self.errors.append({"type": "route-limit", "unvisited": list(self.route_queue)})
            if browser:
                await browser.drain()
            await self.static_queue(http)
            sourcemap_summary = await self.sourcemaps.collect(self.captures, http) if self.source_maps_enabled else {
                "discovered": 0, "collected": 0, "embedded_sources": 0, "failed": 0}
        finally:
            await http.close()
            if browser:
                await browser.__aexit__()
            if self.analysis_pool:
                self.analysis_pool.close()
                self.analysis_pool.join()
                self.analysis_pool = None
        # Preserve original analyzer/storage; online scheduling supplies its captured bodies.
        self.report("finalize", routes=len(self.route_reports), assets=len(self.assets),
                    collected=sum(state == "COLLECTED" for state in self.states.values()), force=True)
        final = Engine(self.captures, self.target, self.output)
        final.enable_static_ast = self.enable_static_ast and not self.browser_enabled
        final.enable_framework_plugins = self.enable_framework_plugins and not self.browser_enabled
        final.enable_source_maps = False
        summary = final.run()
        for url, observed in self.assets.items():
            if url in final.assets:
                final.assets[url].discovered_by.update(observed.discovered_by)
                final.assets[url].referrers.update(observed.referrers)
            else:
                final.assets[url] = observed
        for url, asset in final.assets.items():
            if url not in self.states:
                self.states[url] = "INVALID_URL" if not http_url(url) else "FAILED"
            if not asset.variants and not asset.failures:
                asset.failures.append({"reason": self.states[url]})
        summary.update(mode="online", routes_visited=len(self.route_reports),
                       discovery_iterations=self.iterations, browser_enabled=self.browser_enabled,
                       candidate_urls=len(final.assets), collected_urls=sum(bool(a.variants) for a in final.assets.values()))
        summary["source_maps"] = sourcemap_summary
        summary["focus"] = self.focus
        summary["uncollected_urls"] = summary["candidate_urls"] - summary["collected_urls"]
        confirmed = [a for a in final.assets.values() if a.variants]
        summary["discovery_methods"] = dict(Counter(method for a in confirmed for method in a.discovered_by))
        causal = [{method for method in a.discovered_by if method != "http-network"} for a in confirmed]
        summary["unique_contribution"] = dict(Counter(next(iter(methods)) for methods in causal if len(methods) == 1))
        summary["invalid_url_rejections"] = sum(state == "INVALID_URL" for state in self.states.values())
        combined_unresolved = {json.dumps(item, sort_keys=True): item for item in final.unresolved + self.unresolved}
        summary["unresolved_references"] = len(combined_unresolved)
        final.save("metadata/assets.json", [a.json() for a in final.assets.values()])
        final.save("metadata/states.json", self.states)
        final.save("metadata/discovery.json", final.edges + [edge for edge in self.edges if edge not in final.edges])
        final.save("metadata/routes.json", self.route_reports)
        final.save("metadata/route-candidates.json", self.route_candidates)
        final.save("metadata/summary.json", summary)
        final.save("metadata/unresolved.json", list(combined_unresolved.values()))
        final.save("metadata/frameworks.json", sorted(final.frameworks | self.frameworks))
        final.save("metadata/online-errors.json", self.errors)
        final.save("target.json", {"url": self.target, "mode": "online", "network_requests": len(http.events),
                                   "scope": "focused hostname and subdomains" if self.focus else "http and https",
                                   "focus": self.focus})
        final.save("runtime/http.json", http.events)
        if browser:
            final.save("runtime/browser.json", browser.events)
            final.save("runtime/requests.json", browser.requests + browser.websockets)
            final.save("runtime/resources.json", browser.resources)
            final.save("runtime/errors.json", browser.errors)
        if self.source_maps_enabled:
            self.sourcemaps.save()
        return summary
