"""Endpoint extraction from a previously collected JSRecon workspace."""
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from hashlib import sha256
from html.parser import HTMLParser
import json
from pathlib import Path
import re
from multiprocessing import get_context
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

from .javascript import literal, parser, walk


ANALYZER_VERSION = 4
HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
AXIOS_METHODS = {method.lower(): method for method in HTTP_METHODS}
ASSET_SUFFIXES = (".js", ".mjs", ".cjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".woff", ".woff2", ".map")
ENDPOINT_MARKERS = (b"fetch(", b"fetch (", b"axios", b"XMLHttpRequest", b"WebSocket", b"EventSource",
                    b"sendBeacon", b"GraphQL", b"graphql", b"baseURL", b"$.ajax", b"jQuery.ajax")


def _bytes(body, node):
    return body[node.start_byte:node.end_byte]


def _text(body, node):
    return _bytes(body, node).decode("utf-8", errors="replace")


def _field(node, name):
    return node.child_by_field_name(name) if node is not None else None


def _member_parts(body, node):
    if node is None:
        return None
    # Reading the function span once is safer than recursively retaining many
    # native Node wrappers on very large/minified trees (notably core-js).
    value = _text(body, node).replace("?.", ".")
    value = re.sub(r"\[['\"]([A-Za-z_$][\w$]*)['\"]\]", r".\1", value)
    return tuple(value.split(".")) if re.fullmatch(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*", value) else None


def _properties(body, node):
    result = {}
    if node is None or node.type != "object":
        return result
    for pair in node.named_children:
        if pair.type not in {"pair", "method_definition"}:
            continue
        key, value = _field(pair, "key"), _field(pair, "value")
        if key is None and pair.named_children:
            key = pair.named_children[0]
        if value is None and len(pair.named_children) > 1:
            value = pair.named_children[-1]
        name = literal(key, body) if key else None
        if name is None and key is not None:
            name = _text(body, key)
        if name is not None and value is not None:
            result[str(name)] = value
    return result


def _pattern(body, node, env, unknown_identifier=False):
    if node is None:
        return None, False, []
    value = literal(node, body)
    if isinstance(value, str):
        return value, False, []
    if node.type == "identifier":
        name = _text(body, node)
        if name in env:
            return env[name]
        return ("{" + name + "}", True, [name]) if unknown_identifier else (None, True, [name])
    if node.type == "parenthesized_expression" and node.named_children:
        return _pattern(body, node.named_children[0], env, unknown_identifier)
    if node.type == "template_string":
        raw = _text(body, node)[1:-1]
        names = []
        dynamic = False
        def replace(match):
            nonlocal dynamic
            expression = match.group(1).strip()
            if expression in env and env[expression][0] is not None:
                value, value_dynamic, value_names = env[expression]
                dynamic = dynamic or value_dynamic
                names.extend(value_names)
                return str(value)
            name = re.sub(r"[^A-Za-z0-9_$.-]+", "_", expression).strip("_") or "value"
            names.append(name)
            dynamic = True
            return "{" + name + "}"
        result = re.sub(r"\$\{(.*?)\}", replace, raw, flags=re.S)
        return result, dynamic, list(dict.fromkeys(names))
    if node.type == "binary_expression":
        operator = next((_bytes(body, child) for child in node.children if not child.is_named), b"")
        if operator == b"+":
            left = _pattern(body, _field(node, "left"), env, True)
            right = _pattern(body, _field(node, "right"), env, True)
            if left[0] is not None and right[0] is not None:
                return str(left[0]) + str(right[0]), left[1] or right[1], list(dict.fromkeys(left[2] + right[2]))
    return None, True, [_text(body, node)[:120]]


def _normalize(pattern, base, kind):
    if not pattern:
        return None
    if pattern.startswith(("http://", "https://", "ws://", "wss://")):
        return pattern
    resolved = urljoin(base, pattern)
    if kind == "websocket":
        parts = urlsplit(resolved)
        scheme = "wss" if parts.scheme == "https" else "ws"
        resolved = urlunsplit((scheme, parts.netloc, parts.path, parts.query, parts.fragment))
    try:
        return resolved if urlsplit(resolved).scheme in {"http", "https", "ws", "wss"} else None
    except ValueError:
        return None


def _combine_base(base, path):
    if not base or not path:
        return path
    if path.startswith(("http://", "https://", "ws://", "wss://")):
        return path
    return base.rstrip("/") + "/" + path.lstrip("/")


def _query_names(url):
    try:
        return sorted({name for name, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True) if name})
    except ValueError:
        return []


def _headers(body, node):
    return sorted(_properties(body, node)) if node is not None else []


class EndpointSet:
    def __init__(self):
        self.items = {}

    def add(self, pattern, base, method=None, kind="http-api", dynamic=False, parameters=None,
            headers=None, source="", line=None, column=None, discovered_by="", observed=False,
            confidence="high", graphql_operation=None):
        normalized = _normalize(pattern, base, kind)
        if not normalized:
            return
        method = method.upper() if isinstance(method, str) and method.upper() in HTTP_METHODS else method
        key = (normalized, method or "", kind)
        endpoint = self.items.setdefault(key, {
            "url": normalized if not dynamic else None,
            "url_pattern": normalized,
            "method": method,
            "kind": kind,
            "dynamic": bool(dynamic),
            "parameters": [],
            "query_parameters": [],
            "header_names": [],
            "graphql_operations": [],
            "confidence": confidence,
            "evidence": [],
        })
        endpoint["dynamic"] = endpoint["dynamic"] or bool(dynamic)
        if endpoint["dynamic"]:
            endpoint["url"] = None
        endpoint["parameters"] = sorted(set(endpoint["parameters"]) | set(parameters or []))
        endpoint["query_parameters"] = sorted(set(endpoint["query_parameters"]) | set(_query_names(normalized)))
        endpoint["header_names"] = sorted(set(endpoint["header_names"]) | set(headers or []), key=str.lower)
        if graphql_operation:
            endpoint["graphql_operations"] = sorted(set(endpoint["graphql_operations"]) | {graphql_operation})
        rank = {"low": 0, "medium": 1, "high": 2, "observed": 3}
        if rank.get(confidence, 0) > rank.get(endpoint["confidence"], 0):
            endpoint["confidence"] = confidence
        evidence = {"source": source, "line": line, "column": column,
                    "discovered_by": discovered_by, "observed": observed}
        if evidence not in endpoint["evidence"]:
            endpoint["evidence"].append(evidence)

    def result(self):
        return sorted(self.items.values(), key=lambda item: (item["url_pattern"], item["method"] or "", item["kind"]))

    def merge(self, endpoint):
        evidence = endpoint.get("evidence") or [{}]
        operations = endpoint.get("graphql_operations") or [None]
        for item in evidence:
            for operation in operations:
                self.add(endpoint.get("url_pattern"), "", method=endpoint.get("method"), kind=endpoint.get("kind", "http-api"),
                         dynamic=endpoint.get("dynamic", False), parameters=endpoint.get("parameters"),
                         headers=endpoint.get("header_names"), source=item.get("source", ""), line=item.get("line"),
                         column=item.get("column"), discovered_by=item.get("discovered_by", ""),
                         observed=item.get("observed", False), confidence=endpoint.get("confidence", "high"),
                         graphql_operation=operation)


def _method_from_node(body, node, env):
    value, _, _ = _pattern(body, node, env)
    return value.upper() if isinstance(value, str) and value.upper() in HTTP_METHODS else None


def _config(body, node, env):
    props = _properties(body, node)
    method = _method_from_node(body, props.get("method") or props.get("type"), env)
    return method, _headers(body, props.get("headers")), props


def analyze_javascript(body, source_url, endpoints):
    tree = parser().parse(body)
    env, axios_bases, xhr_vars = {}, {}, set()

    # Collect simple constants and client configuration before examining calls.
    for node in walk(tree.root_node):
        if node.type != "variable_declarator":
            continue
        name_node, value_node = _field(node, "name"), _field(node, "value")
        if name_node is None or name_node.type != "identifier" or value_node is None:
            continue
        name = _text(body, name_node)
        value = _pattern(body, value_node, env)
        if value[0] is not None:
            env[name] = value
            if re.search(r"(?:api.*(?:base|url)|base.*url|endpoint)", name, re.I):
                endpoints.add(value[0], source_url, kind="base-url", dynamic=value[1], parameters=value[2],
                              source=source_url, line=node.start_point.row + 1, column=node.start_point.column + 1,
                              discovered_by="api-base-variable", confidence="medium")
        if value_node.type == "new_expression" and _text(body, _field(value_node, "constructor")) in {"XMLHttpRequest", "window.XMLHttpRequest"}:
            xhr_vars.add(name)
        if value_node.type == "call_expression":
            parts = _member_parts(body, _field(value_node, "function"))
            args = _field(value_node, "arguments")
            if parts and parts[-2:] == ("axios", "create") and args and args.named_children:
                props = _properties(body, args.named_children[0])
                base_value = _pattern(body, props.get("baseURL"), env)
                if base_value[0]:
                    axios_bases[name] = base_value
                    endpoints.add(base_value[0], source_url, kind="base-url", dynamic=base_value[1],
                                  parameters=base_value[2], source=source_url, line=node.start_point.row + 1,
                                  column=node.start_point.column + 1, discovered_by="axios-base-url")

    for node in walk(tree.root_node):
        if node.type not in {"call_expression", "new_expression"}:
            continue
        function = _field(node, "function") if node.type == "call_expression" else _field(node, "constructor")
        args = _field(node, "arguments")
        arguments = args.named_children if args else []
        parts = _member_parts(body, function)
        name = ".".join(parts or ())
        line, column = node.start_point.row + 1, node.start_point.column + 1

        def add_argument(index, method=None, kind="http-api", discovered_by="javascript-call", config_node=None, base=source_url):
            if len(arguments) <= index:
                return
            pattern, dynamic, params = _pattern(body, arguments[index], env, True)
            config_method, headers, _ = _config(body, config_node, env) if config_node else (None, [], {})
            if discovered_by == "axios-instance":
                pattern, base = _combine_base(base, pattern), source_url
            endpoints.add(pattern, base, method=config_method or method, kind=kind, dynamic=dynamic,
                          parameters=params, headers=headers, source=source_url, line=line, column=column,
                          discovered_by=discovered_by)

        if node.type == "call_expression" and (name in {"fetch", "window.fetch", "globalThis.fetch"}):
            add_argument(0, method="GET", discovered_by="fetch", config_node=arguments[1] if len(arguments) > 1 else None)
        elif node.type == "call_expression" and parts and parts[0] == "axios":
            if len(parts) == 1 and arguments:
                method, headers, props = _config(body, arguments[0], env)
                value_node = props.get("url")
                pattern, dynamic, params = _pattern(body, value_node, env, True)
                endpoints.add(pattern, source_url, method=method, headers=headers, dynamic=dynamic,
                              parameters=params, source=source_url, line=line, column=column, discovered_by="axios")
            elif parts[-1] in AXIOS_METHODS:
                add_argument(0, method=AXIOS_METHODS[parts[-1]], discovered_by="axios",
                             config_node=arguments[1] if len(arguments) > 1 else None)
        elif node.type == "call_expression" and parts and parts[0] in axios_bases and parts[-1] in AXIOS_METHODS:
            config_index = 1 if parts[-1] in {"get", "delete", "head", "options"} else 2
            add_argument(0, method=AXIOS_METHODS[parts[-1]], discovered_by="axios-instance",
                         config_node=arguments[config_index] if len(arguments) > config_index else None,
                         base=_normalize(axios_bases[parts[0]][0], source_url, "base-url") + "/")
        elif node.type == "call_expression" and parts and parts[-1] == "open" and (parts[0] in xhr_vars or "XMLHttpRequest" in name):
            method = _method_from_node(body, arguments[0], env) if arguments else None
            add_argument(1, method=method, discovered_by="xml-http-request")
        elif node.type == "call_expression" and name in {"$.ajax", "jQuery.ajax"} and arguments:
            method, headers, props = _config(body, arguments[0], env)
            pattern, dynamic, params = _pattern(body, props.get("url"), env, True)
            endpoints.add(pattern, source_url, method=method or "GET", dynamic=dynamic, parameters=params,
                          headers=headers, source=source_url, line=line, column=column, discovered_by="jquery-ajax")
        elif node.type == "call_expression" and parts and parts[-1] in {"get", "post"} and parts[0] in {"$", "jQuery"}:
            add_argument(0, method=parts[-1].upper(), discovered_by="jquery-ajax")
        elif node.type == "call_expression" and name in {"navigator.sendBeacon", "window.navigator.sendBeacon"}:
            add_argument(0, method="POST", discovered_by="send-beacon")
        elif node.type == "call_expression" and name in {"navigate", "redirect", "router.push", "router.replace",
                                                           "history.push", "history.replace", "location.assign"}:
            add_argument(0, method="GET", kind="route", discovered_by="javascript-route")
        elif node.type == "new_expression" and name in {"WebSocket", "window.WebSocket"}:
            add_argument(0, method="GET", kind="websocket", discovered_by="websocket")
        elif node.type == "new_expression" and name in {"EventSource", "window.EventSource"}:
            add_argument(0, method="GET", kind="sse", discovered_by="event-source")
        elif node.type == "new_expression" and name in {"GraphQLClient", "ApolloClient", "HttpLink"} and arguments:
            props = _properties(body, arguments[0])
            target = props.get("uri") or props.get("url")
            if name == "GraphQLClient" and target is None:
                target = arguments[0]
            pattern, dynamic, params = _pattern(body, target, env, True)
            endpoints.add(pattern, source_url, method="POST", kind="graphql", dynamic=dynamic,
                          parameters=params, headers=_headers(body, props.get("headers")), source=source_url,
                          line=line, column=column, discovered_by="graphql-client")

    for node in walk(tree.root_node):
        if node.type != "pair":
            continue
        key, value_node = _field(node, "key"), _field(node, "value")
        key_name = literal(key, body) if key else None
        if key_name is None and key is not None:
            key_name = _text(body, key)
        if key_name not in {"path", "route"}:
            continue
        pattern, dynamic, parameters = _pattern(body, value_node, env, True)
        if isinstance(pattern, str) and pattern.startswith("/") and _valid_route(_normalize(pattern, source_url, "route")):
            endpoints.add(pattern, source_url, method="GET", kind="route", dynamic=dynamic, parameters=parameters,
                          source=source_url, line=node.start_point.row + 1, column=node.start_point.column + 1,
                          discovered_by="javascript-route-config", confidence="medium")


def _analyze_payload(body, source_url):
    endpoints = EndpointSet()
    analyze_javascript(body, source_url, endpoints)
    return endpoints.result()


class EndpointHTMLParser(HTMLParser):
    def __init__(self, text, source_url, endpoints):
        super().__init__(convert_charrefs=True)
        self.source_url, self.base, self.endpoints = source_url, source_url, endpoints
        self.inline = None
        self.inline_scripts = []
        self.feed(text)
        self.close()

    def handle_starttag(self, tag, attributes):
        attrs = dict(attributes)
        line, column = self.getpos()
        if tag == "base" and attrs.get("href"):
            self.base = urljoin(self.base, attrs["href"])
        elif tag == "form" and attrs.get("action"):
            self.endpoints.add(attrs["action"], self.base, method=(attrs.get("method") or "GET").upper(), kind="form",
                               source=self.source_url, line=line, column=column + 1, discovered_by="html-form")
        elif tag == "a" and attrs.get("href"):
            self.endpoints.add(attrs["href"], self.base, method="GET", kind="route", confidence="medium",
                               source=self.source_url, line=line, column=column + 1, discovered_by="html-anchor")
        elif tag == "iframe" and attrs.get("src"):
            self.endpoints.add(attrs["src"], self.base, method="GET", kind="document", confidence="medium",
                               source=self.source_url, line=line, column=column + 1, discovered_by="html-iframe")
        elif tag == "meta" and (attrs.get("http-equiv") or "").lower() == "refresh":
            match = re.search(r"url\s*=\s*([^;]+)$", attrs.get("content") or "", re.I)
            if match:
                self.endpoints.add(match.group(1).strip(" '\""), self.base, method="GET", kind="route",
                                   source=self.source_url, line=line, column=column + 1, discovered_by="html-meta-refresh")
        if tag == "script" and not attrs.get("src") and (attrs.get("type") or "").lower() in {"", "module", "text/javascript", "application/javascript"}:
            self.inline = []

    def handle_data(self, data):
        if self.inline is not None:
            self.inline.append(data)

    def handle_endtag(self, tag):
        if tag == "script" and self.inline is not None:
            self.inline_scripts.append(("".join(self.inline).encode(), self.source_url + "#inline"))
            self.inline = None


def _graphql_operation(post_data):
    if not post_data:
        return None
    try:
        value = json.loads(post_data)
        if isinstance(value, dict) and isinstance(value.get("operationName"), str):
            return value["operationName"]
        query = value.get("query", "") if isinstance(value, dict) else ""
    except (ValueError, TypeError):
        query = post_data
    match = re.search(r"\b(?:query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)", query)
    return match.group(1) if match else None


def _fallback_javascript(body, source_url):
    """Recover common endpoint calls without native parsing for hostile bundles."""
    text = body.decode("utf-8", errors="replace")
    endpoints = EndpointSet()
    quoted = r"(?:'([^'\\]*(?:\\.[^'\\]*)*)'|\"([^\"\\]*(?:\\.[^\"\\]*)*)\"|`([^`\\]*(?:\\.[^`\\]*)*)`)"

    def value(match):
        raw = next((group for group in match.groups()[-3:] if group is not None), "")
        names = []
        def replace(item):
            name = re.sub(r"[^A-Za-z0-9_$.-]+", "_", item.group(1)).strip("_") or "value"
            names.append(name)
            return "{" + name + "}"
        return re.sub(r"\$\{(.*?)\}", replace, raw), bool(names), names

    patterns = [
        (rf"(?:window\.|globalThis\.)?fetch\s*\(\s*{quoted}", "GET", "http-api", "fetch-fallback"),
        (rf"axios\s*\.\s*(get|post|put|patch|delete|head|options)\s*\(\s*{quoted}", None, "http-api", "axios-fallback"),
        (rf"\.open\s*\(\s*['\"](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['\"]\s*,\s*{quoted}", None, "http-api", "xhr-fallback"),
        (rf"new\s+(?:window\.)?WebSocket\s*\(\s*{quoted}", "GET", "websocket", "websocket-fallback"),
        (rf"new\s+(?:window\.)?EventSource\s*\(\s*{quoted}", "GET", "sse", "event-source-fallback"),
        (rf"(?:navigator\.)?sendBeacon\s*\(\s*{quoted}", "POST", "http-api", "send-beacon-fallback"),
    ]
    for expression, fixed_method, kind, discovered_by in patterns:
        for match in re.finditer(expression, text, re.I | re.S):
            groups_before_url = len(match.groups()) - 3
            prefix_groups = match.groups()[:groups_before_url]
            pattern, dynamic, parameters = value(match)
            method = fixed_method
            if discovered_by == "axios-fallback" and prefix_groups:
                method = prefix_groups[-1].upper()
            elif discovered_by == "xhr-fallback" and prefix_groups:
                method = prefix_groups[-1].upper()
            window = text[match.end():match.end() + 600]
            configured = re.search(r"\b(?:method|type)\s*:\s*['\"](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['\"]", window, re.I)
            if configured and discovered_by == "fetch-fallback":
                method = configured.group(1).upper()
            header_match = re.search(r"\bheaders\s*:\s*\{([^{}]{0,1000})\}", window, re.I | re.S)
            headers = sorted(set(re.findall(r"(?:^|,)\s*(?:['\"]([^'\"]+)['\"]|([A-Za-z_$][\w$-]*))\s*:", header_match.group(1)))) if header_match else []
            headers = [left or right for left, right in headers]
            endpoints.add(pattern, source_url, method=method, kind=kind, dynamic=dynamic, parameters=parameters,
                          headers=headers, source=source_url, line=text.count("\n", 0, match.start()) + 1,
                          column=None, discovered_by=discovered_by, confidence="medium")

    for match in re.finditer(rf"\bbaseURL\s*:\s*{quoted}", text, re.I):
        pattern, dynamic, parameters = value(match)
        endpoints.add(pattern, source_url, kind="base-url", dynamic=dynamic, parameters=parameters,
                      source=source_url, line=text.count("\n", 0, match.start()) + 1,
                      discovered_by="api-base-fallback", confidence="medium")
    return endpoints.result()


def _valid_route(url):
    if not isinstance(url, str) or not url:
        return False
    try:
        path = urlsplit(url).path
    except ValueError:
        return False
    lowered = path.lower()
    if lowered.endswith(ASSET_SUFFIXES) or lowered.startswith("/_next/") or lowered in {"/_app", "/_error"}:
        return False
    return not any(token in url for token in ("\\", "(?", "(?<", "(.+", "([^", "^", "$", "|"))


def _workspace_fingerprint(workspace):
    digest = sha256(str(ANALYZER_VERSION).encode())
    paths = [workspace / "metadata/assets.json", workspace / "metadata/source-files.json",
             workspace / "metadata/route-candidates.json",
             workspace / "runtime/requests.json", workspace / "runtime/browser.json"]
    paths.extend(sorted((workspace / "initial").glob("*.html")) if (workspace / "initial").exists() else [])
    for path in paths:
        if path.exists():
            digest.update(str(path.relative_to(workspace)).encode())
            digest.update(path.read_bytes())
    return digest.hexdigest()


def analyze_workspace(workspace: Path, force=False, progress=None):
    workspace = workspace.resolve()
    assets_path = workspace / "metadata/assets.json"
    if not assets_path.exists():
        raise ValueError("Workspace does not contain metadata/assets.json")
    state_path, result_path = workspace / "metadata/endpoint-state.json", workspace / "metadata/endpoints.json"
    summary_path = workspace / "metadata/endpoint-summary.json"
    fingerprint = _workspace_fingerprint(workspace)
    if not force and state_path.exists() and result_path.exists() and summary_path.exists():
        state = json.loads(state_path.read_text(encoding="utf-8"))
        if state.get("fingerprint") == fingerprint and state.get("analyzer_version") == ANALYZER_VERSION:
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
            summary["cache_hit"] = True
            if progress:
                progress("endpoint-cache", endpoints=summary["total"], observed=summary["observed"], force=True)
            return json.loads(result_path.read_text(encoding="utf-8")), summary

    endpoints = EndpointSet()
    errors = []
    assets = json.loads(assets_path.read_text(encoding="utf-8"))
    variants = [(asset["url"], variant) for asset in assets for variant in asset.get("variants", [])]
    source_files_path = workspace / "metadata/source-files.json"
    if source_files_path.exists():
        for source in json.loads(source_files_path.read_text(encoding="utf-8")):
            source_url = source.get("source_url") or source.get("generated_url", "") + "#" + str(source.get("source", "source"))
            variants.append((source_url, {"local_path": source["local_path"], "sha256": source.get("sha256")}))
    payloads, fallback_payloads = [], []
    for url, variant in variants:
        local = (workspace / variant["local_path"]).resolve()
        if local.is_relative_to(workspace) and local.exists():
            body = local.read_bytes()
            if any(marker in body for marker in ENDPOINT_MARKERS):
                (fallback_payloads if len(body) > 50_000 else payloads).append((body, url))

    initial = workspace / "initial"
    if initial.exists():
        for path in initial.glob("*.html"):
            # The capture URL is recoverable from runtime/network.json where available.
            source_url = ""
            network = workspace / "runtime/network.json"
            if network.exists():
                for capture in json.loads(network.read_text(encoding="utf-8")):
                    if capture.get("content_type", "").split(";", 1)[0] in {"text/html", "application/xhtml+xml"}:
                        candidate = sha256(capture["url"].encode()).hexdigest() + ".html"
                        if candidate == path.name:
                            source_url = capture["url"]
                            break
            source_url = source_url or "https://workspace.invalid/"
            document = EndpointHTMLParser(path.read_text(encoding="utf-8", errors="replace"), source_url, endpoints)
            payloads.extend(document.inline_scripts)

    fallback_count = 0
    for body, url in fallback_payloads:
        for endpoint in _fallback_javascript(body, url):
            endpoints.merge(endpoint)
        fallback_count += 1

    # A fresh worker per source prevents tree-sitter native state from one
    # minified vendor bundle corrupting subsequent parses on Python 3.14.
    executor = ProcessPoolExecutor(max_workers=1, mp_context=get_context("spawn"), max_tasks_per_child=1)
    try:
        for index, (body, url) in enumerate(payloads, 1):
            if progress:
                progress("endpoint-analyze", assets=f"{index}/{len(payloads)}", url=url)
            try:
                for endpoint in executor.submit(_analyze_payload, body, url).result(timeout=120):
                    endpoints.merge(endpoint)
            except (BrokenProcessPool, TimeoutError, MemoryError) as exc:
                recovered = _fallback_javascript(body, url)
                for endpoint in recovered:
                    endpoints.merge(endpoint)
                fallback_count += 1
                errors.append({"source": url, "error": type(exc).__name__, "message": str(exc),
                               "fallback": "regex", "recovered_endpoints": len(recovered)})
                executor.shutdown(wait=False, cancel_futures=True)
                executor = ProcessPoolExecutor(max_workers=1, mp_context=get_context("spawn"), max_tasks_per_child=1)
    finally:
        executor.shutdown(wait=True, cancel_futures=True)

    route_path = workspace / "metadata/route-candidates.json"
    if route_path.exists():
        for route in json.loads(route_path.read_text(encoding="utf-8")):
            if not _valid_route(route.get("url")):
                continue
            endpoints.add(route.get("url"), route.get("referrer") or "", method="GET", kind="route",
                          source=route.get("referrer", ""), discovered_by=route.get("discovered_by", "route-metadata"),
                          confidence="medium")

    runtime_path = workspace / "runtime/requests.json"
    if not runtime_path.exists():
        runtime_path = workspace / "runtime/browser.json"
    if runtime_path.exists():
        for request in json.loads(runtime_path.read_text(encoding="utf-8")):
            resource = (request.get("resource_type") or "").lower()
            if resource not in {"xhr", "fetch", "eventsource", "websocket"}:
                continue
            kind = "websocket" if resource == "websocket" else "sse" if resource == "eventsource" else "graphql" if "graphql" in request.get("url", "").lower() else "http-api"
            endpoints.add(request.get("url"), request.get("url", ""), method=request.get("method"), kind=kind,
                          headers=request.get("header_names", []), source="runtime/requests.json",
                          discovered_by="browser-network", observed=True, confidence="observed",
                          graphql_operation=request.get("graphql_operation") or _graphql_operation(request.get("post_data")))

    results = endpoints.result()
    kinds, methods = Counter(item["kind"] for item in results), Counter(item["method"] or "UNKNOWN" for item in results)
    summary = {"analyzer_version": ANALYZER_VERSION, "cache_hit": False, "total": len(results),
               "observed": sum(any(e["observed"] for e in item["evidence"]) for item in results),
               "dynamic": sum(item["dynamic"] for item in results),
               "analysis_errors": len(errors), "parser_fallbacks": fallback_count,
               "by_kind": dict(sorted(kinds.items())),
               "by_method": dict(sorted(methods.items()))}
    if progress:
        progress("endpoint-save", assets=len(variants), endpoints=len(results), observed=summary["observed"], force=True)
    result_path.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    summary_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    (workspace / "metadata/endpoint-errors.json").write_text(json.dumps(errors, indent=2, ensure_ascii=False), encoding="utf-8")
    state_path.write_text(json.dumps({"analyzer_version": ANALYZER_VERSION, "fingerprint": fingerprint}, indent=2), encoding="utf-8")
    return results, summary
