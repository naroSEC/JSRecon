import hashlib
import json
import re
from collections import Counter, deque
from dataclasses import asdict
from pathlib import Path
from urllib.parse import urlsplit

from .har import read_inputs
from .html import Document, ImportMap
from .javascript import analyze, validate
from .frameworks import discover_framework
from .models import Asset, Capture, resolve
from .sourcemaps import SourceMaps


class Engine:
    def __init__(self, captures: list[Capture], target: str, output: Path, progress=None):
        self.captures = captures
        self.target = target
        self.output = output
        self.by_url = {}
        for capture in captures:
            self.by_url.setdefault(capture.url, []).append(capture)
        self.assets = {}
        self.queue = deque()
        self.seen = set()
        self.edges = []
        self.unresolved = []
        self.routes = set()
        self.contexts = []
        self.iterations = 0
        self.frameworks = set()
        self.progress = progress
        self.enable_source_maps = True

    def report(self, stage, **fields):
        if self.progress:
            self.progress(stage, **fields)

    def save(self, name, value):
        path = self.output / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value, indent=2, ensure_ascii=True), encoding="utf-8")

    def body_file(self, body, directory="javascript"):
        digest = hashlib.sha256(body).hexdigest()
        relative = f"assets/{directory}/{digest}.js"
        path = self.output / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            path.write_bytes(body)
        return digest, relative

    def candidate(self, url, method, referrer, context):
        asset = self.assets.setdefault(url, Asset(url))
        asset.discovered_by.add(method)
        asset.referrers.add(referrer)
        edge = {"from": referrer, "to": url, "method": method, "context": context}
        if edge not in self.edges:
            self.edges.append(edge)
        key = (url, context)
        if key not in self.seen:
            self.seen.add(key)
            self.queue.append(key)

    def references(self, references, referrer, base, context):
        mapping = self.contexts[context]
        for reference in references:
            url = mapping.resolve(reference.specifier, base) if reference.module else resolve(base, reference.specifier)
            if url:
                self.candidate(url, reference.method, referrer, context)
            else:
                self.unresolved.append({"referrer": referrer, "type": reference.method,
                                        "expression": reference.specifier, "resolved": False,
                                        "reason": "unmapped, blocked, or unsupported URL scheme", "context": context})

    def script(self, body, referrer, base, context):
        if getattr(self, "enable_static_ast", True):
            references, unresolved = analyze(body)
            self.references(references, referrer, base, context)
            self.unresolved.extend({**item, "referrer": referrer, "context": context} for item in unresolved)
        if getattr(self, "enable_framework_plugins", True):
            framework = discover_framework(body, referrer)
            self.frameworks.update(framework.frameworks)
            self.references(framework.references, referrer, base, context)

    def run(self):
        if self.output.exists() and any(self.output.iterdir()):
            raise ValueError("Output directory must be empty to avoid mixing separate captures")
        self.output.mkdir(parents=True, exist_ok=True)
        self.report("starting", assets=0, queued=0)
        self.contexts.append(ImportMap())
        # HTML documents create independent import-map contexts. Bodies are never executed.
        for capture in self.captures:
            if capture.body is None or not 200 <= capture.status < 300:
                continue
            if capture.content_type.split(";", 1)[0].lower() not in {"text/html", "application/xhtml+xml"}:
                continue
            document = Document(capture.body.decode("utf-8", errors="replace"), capture.url)
            self.frameworks.update(document.frameworks)
            if len(document.maps) > 1:
                self.unresolved.append({"referrer": capture.url, "type": "multiple-import-maps", "resolved": False,
                                        "reason": "Only first import map used; browser incremental merge semantics unsupported"})
            self.contexts.append(ImportMap(document.maps[0] if document.maps else {}, document.base))
            context = len(self.contexts) - 1
            self.unresolved.extend({**issue, "referrer": capture.url, "resolved": False} for issue in document.issues)
            htmlpath = self.output / "initial" / (hashlib.sha256(capture.url.encode()).hexdigest() + ".html")
            htmlpath.parent.mkdir(parents=True, exist_ok=True)
            htmlpath.write_bytes(capture.body)
            self.references(document.references, capture.url, document.base, context)
            for index, text in enumerate(document.inline):
                self.body_file(text.encode(), "inline")
                self.script(text.encode(), f"{capture.url}#inline-{index}", document.base, context)
            for route in document.routes:
                url = resolve(document.base, route)
                if url:
                    self.routes.add(url)
        # Seed every observed script, including those without a .js extension.
        for capture in self.captures:
            js_mime = "javascript" in capture.content_type or "ecmascript" in capture.content_type
            extension = bool(re.search(r"\.(?:m?js|cjs)$", urlsplit(capture.url).path, re.I))
            resource = capture.resource_type.lower() in {"script", "worker", "sharedworker", "serviceworker"}
            if js_mime or extension or resource:
                self.candidate(capture.url, capture.source + "-network", self.target, 0)
        while self.queue:
            self.iterations += 1
            batch = [self.queue.popleft() for _ in range(len(self.queue))]
            for url, context in batch:
                self.report("analyze", assets=len(self.assets), queued=len(self.queue), url=url)
                asset = self.assets[url]
                captures = self.by_url.get(url, [])
                if not captures:
                    failure = {"reason": "not present in supplied captures", "http_status": None}
                    if failure not in asset.failures:
                        asset.failures.append(failure)
                for capture in captures:
                    if capture.redirect and 300 <= capture.status < 400:
                        destination = resolve(url, capture.redirect)
                        if destination:
                            self.candidate(destination, "har-redirect", url, context)
                    strong = any(method != "html-prefetch" for method in asset.discovered_by)
                    valid, reason = validate(capture.body, capture.content_type, strong) if capture.body is not None else (False, capture.error)
                    if not 200 <= capture.status < 300:
                        valid, reason = False, f"HTTP {capture.status}"
                    if not valid:
                        failure = {"reason": reason, "http_status": capture.status, "content_type": capture.content_type}
                        if failure not in asset.failures:
                            asset.failures.append(failure)
                        continue
                    digest, local = self.body_file(capture.body)
                    variant = {"sha256": digest, "local_path": local, "http_status": capture.status,
                               "content_type": capture.content_type, "resource_type": capture.resource_type,
                               "download_source": capture.source, "byte_length": len(capture.body)}
                    if variant not in asset.variants:
                        asset.variants.append(variant)
                    # URL and import-map context matter even for identical bytes.
                    self.script(capture.body, url, url, context)
        successful = [a for a in self.assets.values() if a.variants]
        hashes = {v["sha256"] for a in successful for v in a.variants}
        methods = Counter(method for asset in self.assets.values() for method in asset.discovered_by)
        unique_unresolved = {json.dumps(item, sort_keys=True): item for item in self.unresolved}
        if self.enable_source_maps:
            source_maps = SourceMaps(self.output, lambda url: True, self.progress)
            sourcemap_summary = source_maps.collect_captured(self.captures)
            source_maps.save()
        else:
            sourcemap_summary = {"discovered": 0, "collected": 0, "embedded_sources": 0, "failed": 0}
        summary = {"target": self.target, "mode": "offline", "candidate_urls": len(self.assets),
                   "collected_urls": len(successful), "unique_content_hashes": len(hashes),
                   "uncollected_urls": len(self.assets) - len(successful),
                   "unresolved_references": len(unique_unresolved), "discovery_iterations": self.iterations,
                   "observed_route_links": len(self.routes), "routes_visited": 0,
                   "discovery_methods": dict(sorted(methods.items())), "source_maps": sourcemap_summary}
        self.report("finalize", assets=len(self.assets), collected=len(successful), force=True)
        self.save("target.json", {"url": self.target, "mode": "offline", "network_requests": 0})
        self.save("metadata/assets.json", [a.json() for a in self.assets.values()])
        self.save("metadata/discovery.json", self.edges)
        self.save("metadata/unresolved.json", list(unique_unresolved.values()))
        self.save("metadata/routes.json", sorted(self.routes))
        self.save("metadata/summary.json", summary)
        self.save("metadata/frameworks.json", sorted(self.frameworks))
        self.save("runtime/network.json", [{k: v for k, v in asdict(c).items() if k != "body"} for c in self.captures])
        return summary


def collect(hars, manifest, target, output, progress=None, source_maps=True):
    engine = Engine(read_inputs(hars, manifest), target, output, progress=progress)
    engine.enable_source_maps = source_maps
    return engine.run()
