"""Parsers for explicit client-side bundler/framework metadata.

All findings come from supplied content. This module never probes conventional
paths and never performs network requests.
"""
from dataclasses import dataclass, field
from urllib.parse import urlsplit
from functools import lru_cache
import re
import json

from ..javascript import literal, parser, walk
from ..models import Reference


@dataclass
class FrameworkFinding:
    references: list[Reference] = field(default_factory=list)
    routes: list[tuple[str, str]] = field(default_factory=list)
    frameworks: set[str] = field(default_factory=set)
    unresolved: list[dict] = field(default_factory=list)


def _field(node, name):
    return node.child_by_field_name(name) if node is not None else None


def _member_parts(node):
    if node is None:
        return None
    if node.type == "identifier":
        return (node.text.decode(),)
    if node.type == "member_expression":
        owner, prop = _member_parts(_field(node, "object")), _field(node, "property")
        if owner and prop:
            return owner + (prop.text.decode(),)
    return None


def _object(node, env):
    if node is None or node.type != "object":
        return None
    result = {}
    for pair in node.named_children:
        if pair.type != "pair" or len(pair.named_children) < 2:
            return None
        key_node, value_node = pair.named_children[:2]
        key = literal(key_node)
        if key is None and key_node.type in {"number", "property_identifier", "identifier"}:
            key = key_node.text.decode()
        value = _evaluate(value_node, env)
        if key is None or value is None:
            return None
        result[str(key)] = value
    return result


def _evaluate(node, env):
    if node is None:
        return None
    value = literal(node)
    if value is not None:
        return value
    if node.type == "number":
        return node.text.decode()
    if node.type == "identifier":
        return env.get(node.text.decode())
    if node.type == "parenthesized_expression" and node.named_children:
        return _evaluate(node.named_children[0], env)
    if node.type == "binary_expression":
        left, right = _evaluate(_field(node, "left"), env), _evaluate(_field(node, "right"), env)
        operator = next((c.text for c in node.children if not c.is_named), b"")
        if operator == b"+" and left is not None and right is not None:
            return str(left) + str(right)
    if node.type == "subscript_expression":
        obj = _object(_field(node, "object"), env)
        key = _evaluate(_field(node, "index"), env)
        return obj.get(str(key)) if obj is not None and key is not None else None
    if node.type == "ternary_expression" and len(node.named_children) == 3:
        condition = node.named_children[0]
        if condition.type == "binary_expression":
            left = _evaluate(_field(condition, "left"), env)
            right = _evaluate(_field(condition, "right"), env)
            if left is not None and right is not None:
                return _evaluate(node.named_children[1 if str(left) == str(right) else 2], env)
    return None


def _parameter(function):
    parameters = _field(function, "parameters")
    if parameters and parameters.named_children:
        return parameters.named_children[0].text.decode()
    child = function.named_children[0] if function.named_children else None
    return child.text.decode() if child and child.type == "identifier" else None


def _function_body(function):
    body = _field(function, "body")
    if body and body.type == "statement_block":
        returns = [node for node in walk(body) if node.type == "return_statement" and node.named_children]
        return returns[0].named_children[0] if len(returns) == 1 else None
    return body


def _keys_for_parameter(expression, parameter):
    keys = set()
    for node in walk(expression):
        if node.type != "subscript_expression":
            continue
        index, obj = _field(node, "index"), _field(node, "object")
        if index and index.text.decode() == parameter and obj and obj.type == "object":
            for pair in obj.named_children:
                if pair.type == "pair" and pair.named_children:
                    key = literal(pair.named_children[0]) or pair.named_children[0].text.decode()
                    keys.add(str(key))
    return keys


def _numeric_member_arguments(tree, owner):
    values = set()
    for node in walk(tree.root_node):
        if node.type != "call_expression":
            continue
        function, arguments = _field(node, "function"), _field(node, "arguments")
        parts = _member_parts(function)
        if parts and parts[0] == owner and arguments and len(arguments.named_children) == 1:
            argument = arguments.named_children[0]
            if argument.type == "number":
                values.add(argument.text.decode())
    return values


def _webpack(body):
    finding, assignments = FrameworkFinding(), []
    tree = parser().parse(body)
    for node in walk(tree.root_node):
        if node.type == "assignment_expression":
            parts = _member_parts(_field(node, "left"))
            if parts:
                assignments.append((parts, _field(node, "right")))
    public_paths = {}
    for parts, right in assignments:
        value = literal(right)
        if isinstance(value, str) and value.endswith("/"):
            public_paths.setdefault(parts[0], []).append(value)
    for parts, right in assignments:
        if right is None or right.type not in {"arrow_function", "function_expression"}:
            continue
        parameter, expression = _parameter(right), _function_body(right)
        if not parameter or expression is None or b".js" not in expression.text:
            continue
        ids = _keys_for_parameter(expression, parameter) | _numeric_member_arguments(tree, parts[0])
        if not ids:
            constant = _evaluate(expression, {parameter: "0"})
            uses_parameter = any(node.type == "identifier" and node.text.decode() == parameter for node in walk(expression))
            ids = {"0"} if isinstance(constant, str) and not uses_parameter else set()
        if not ids: continue
        for chunk_id in ids:
            filename = _evaluate(expression, {parameter: chunk_id})
            if isinstance(filename, str) and filename.endswith((".js", ".mjs")):
                for public_path in public_paths.get(parts[0], [""]):
                    finding.references.append(Reference(public_path + filename, "webpack-runtime"))
        finding.frameworks.add("webpack")
    return finding


def _metadata(body, url):
    finding = FrameworkFinding()
    tree = parser().parse(body)
    text = body.decode("utf-8", errors="replace")
    next_manifest = any(m in text for m in ("__BUILD_MANIFEST", "__SSG_MANIFEST", "__BUILD_MANIFEST_CB"))
    next_runtime = any(m in text for m in ("_next/static/", "__NEXT_P", "TURBOPACK", "__turbopack_load_page_chunks__"))
    nuxt = any(m in text for m in ("__NUXT__", "__NUXT_ASYNC_DATA__", "__NUXT_PRELOAD__"))
    federation = any(m in text for m in ("webpack/container", "getScope", "remoteEntry", "__webpack_require__.I"))
    react_router = "__reactRouterManifest" in text
    vite = "vite:preloadError" in text or "modulepreload" in text and "import.meta" in text
    service_worker = urlsplit(url).path.lower().endswith(("sw.js", "service-worker.js")) or "precacheAndRoute" in text
    if next_manifest or next_runtime: finding.frameworks.add("nextjs")
    if nuxt: finding.frameworks.add("nuxt")
    if federation: finding.frameworks.add("module-federation")
    if react_router: finding.frameworks.add("react-router")
    if vite: finding.frameworks.add("vite")
    for node in walk(tree.root_node):
        if node.type not in {"string", "template_string"}:
            continue
        value = literal(node)
        if value is None:
            continue
        try:
            path = urlsplit(value).path.lower()
        except ValueError:
            # Ordinary JavaScript strings can look like malformed URL
            # authorities, for example CSS selectors such as [name="email"].
            # They are not dependency references and must not abort analysis.
            continue
        if path.endswith((".js", ".mjs")):
            if next_manifest: method = "next-build-manifest"
            elif next_runtime and ("_next/" in value or value.startswith("static/chunks/")): method = "next-runtime"
            elif nuxt: method = "nuxt-runtime"
            elif federation and ("remote" in path or value.startswith(("http://", "https://"))): method = "module-federation"
            elif react_router and value.startswith("/assets/"): method = "router-manifest"
            elif vite and value.startswith(("./", "../", "/")): method = "vite-runtime"
            elif service_worker: method = "workbox-precache" if "precacheAndRoute" in text or "__WB_MANIFEST" in text else "service-worker-precache"
            else: method = None
            if method:
                if (next_manifest or next_runtime) and value.startswith("static/chunks/"):
                    value = "/_next/" + value
                finding.references.append(Reference(value, method))
        elif service_worker and value.startswith("./workbox-"):
            # Workbox's generated AMD-style loader receives module ids and
            # explicitly appends `.js` before importScripts.
            finding.references.append(Reference(value + ".js", "service-worker-import"))
        if next_manifest and value.startswith("/") and not path.endswith((".js", ".css", ".json", ".map")):
            finding.routes.append((value, "next-route"))
        if "__next_f" in text and isinstance(value, str):
            for match in re.finditer(r"/_next/static/[A-Za-z0-9_./-]+\.js", value):
                finding.references.append(Reference(match.group(0), "next-app-runtime"))
    if react_router:
        marker = "window.__reactRouterManifest="
        start = text.find(marker)
        if start >= 0:
            try:
                manifest, _ = json.JSONDecoder().raw_decode(text, start + len(marker))
                routes = manifest.get("routes", {})
                cache = {}
                def route_path(route_id):
                    if route_id in cache: return cache[route_id]
                    route = routes.get(route_id, {})
                    parent = route_path(route.get("parentId")) if route.get("parentId") else ""
                    segment = route.get("path") or ""
                    cache[route_id] = "/" + "/".join(part for part in (parent.strip("/"), segment.strip("/")) if part)
                    return cache[route_id]
                for route_id in routes:
                    finding.routes.append((route_path(route_id), "router-manifest"))
            except (ValueError, TypeError, AttributeError) as exc:
                finding.unresolved.append({"type": "react-router-manifest", "resolved": False, "reason": str(exc)})
    return finding


@lru_cache(maxsize=1024)
def discover_framework(body, url):
    combined = FrameworkFinding()
    for finding in (_webpack(body), _metadata(body, url)):
        combined.references.extend(finding.references)
        combined.routes.extend(finding.routes)
        combined.frameworks.update(finding.frameworks)
    combined.references = list({(r.specifier, r.method, r.module): r for r in combined.references}.values())
    combined.routes = list(dict.fromkeys(combined.routes))
    return combined
