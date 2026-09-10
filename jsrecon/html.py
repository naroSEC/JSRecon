import json
from html.parser import HTMLParser

from .models import Reference, resolve


class Document(HTMLParser):
    def __init__(self, text: str, url: str):
        super().__init__(convert_charrefs=True)
        self.base = url
        self.base_seen = False
        self.references = []
        self.inline = []
        self.maps = []
        self.routes = []
        self.issues = []
        self.frameworks = set()
        self.metadata = []
        self.script = None
        self.feed(text)
        self.close()

    def handle_starttag(self, tag, attributes):
        attrs = dict(attributes)
        if tag == "base" and "href" in attrs and not self.base_seen:
            self.base = resolve(self.base, attrs["href"]) or self.base
            self.base_seen = True
        if tag == "a" and attrs.get("href"):
            self.routes.append(attrs["href"])
        if tag == "script":
            kind = (attrs.get("type") or "").lower()
            if attrs.get("src"):
                if kind in {"", "module", "text/javascript", "application/javascript"}:
                    self.references.append(Reference(attrs["src"], "html-module" if kind == "module" else "html-script"))
            else:
                self.script = (kind, attrs, [])
        if tag == "link" and attrs.get("href"):
            rel = (attrs.get("rel") or "").lower().split()
            method = None
            if "modulepreload" in rel:
                method = "html-modulepreload"
            elif "preload" in rel and attrs.get("as") == "script":
                method = "html-preload"
            elif "prefetch" in rel:
                method = "html-prefetch"
            if method:
                self.references.append(Reference(attrs["href"], method))

    def handle_data(self, data):
        if self.script is not None:
            self.script[2].append(data)

    def handle_endtag(self, tag):
        if tag != "script" or self.script is None:
            return
        kind, attrs, parts = self.script
        self.script = None
        text = "".join(parts)
        if kind == "importmap":
            try:
                value = json.loads(text)
                if not isinstance(value, dict):
                    raise ValueError("import map must be an object")
                self.maps.append(value)
            except (ValueError, TypeError) as exc:
                self.issues.append({"type": "invalid-import-map", "error": str(exc)})
        elif kind == "application/json" and attrs.get("id") == "__NEXT_DATA__":
            try:
                data = json.loads(text)
                self.metadata.append({"type": "next-data", "value": data})
                self.frameworks.add("nextjs")
            except (ValueError, TypeError) as exc:
                self.issues.append({"type": "invalid-next-data", "error": str(exc)})
        elif kind in {"", "module", "text/javascript", "application/javascript"}:
            self.inline.append(text)


class ImportMap:
    def __init__(self, raw=None, base=""):
        raw = raw or {}
        self.base = base
        self.imports = self._normalize(raw.get("imports", {}))
        self.scopes = {}
        for key, values in raw.get("scopes", {}).items():
            scope = resolve(base, key)
            if scope:
                self.scopes[scope] = self._normalize(values)

    def _normalize(self, entries):
        result = {}
        if not isinstance(entries, dict):
            return result
        for key, value in entries.items():
            normalized = resolve(self.base, key) if key.startswith(("/", "./", "../", "http:", "https:")) else key
            result[normalized] = resolve(self.base, value) if isinstance(value, str) else None
        return result

    def resolve(self, specifier, referrer):
        key = resolve(referrer, specifier) if specifier.startswith(("/", "./", "../", "http:", "https:")) else specifier
        mappings = [self.scopes[s] for s in sorted(self.scopes, key=len, reverse=True) if referrer.startswith(s)]
        for entries in [*mappings, self.imports]:
            if key in entries:
                return entries[key]
            for prefix in sorted(entries, key=len, reverse=True):
                if prefix.endswith("/") and key.startswith(prefix):
                    address = entries[prefix]
                    if address is None or not address.endswith("/"):
                        return None
                    candidate = resolve(address, key[len(prefix):])
                    return candidate if candidate and candidate.startswith(address) else None
        return key if resolve("", key) else None
