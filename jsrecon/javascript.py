"""Tree-sitter matchers. No JavaScript is executed during analysis."""
import json
import re
from functools import lru_cache

from tree_sitter import Language, Parser
import tree_sitter_javascript

from .models import Reference


# Trees keep native references to their language while nodes are traversed.
# Keep one process-lifetime Language instead of constructing it in a temporary
# Parser expression; this avoids a native lifetime crash seen on Python 3.14.
_JAVASCRIPT_LANGUAGE = Language(tree_sitter_javascript.language())


def parser():
    return Parser(_JAVASCRIPT_LANGUAGE)


def walk(node):
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.named_children))


def literal(node, body=None):
    if node is None or node.type not in {"string", "template_string"}:
        return None
    if any(c.type == "template_substitution" for c in node.named_children):
        return None
    raw = body[node.start_byte:node.end_byte] if body is not None else node.text
    text = raw.decode("utf-8")
    # JSON handles double-quoted escapes; JS single quotes/templates need a small decoder.
    if text.startswith('"'):
        try:
            return json.loads(text)
        except ValueError:
            pass
    inner = text[1:-1]
    def decode(match):
        part = match.group(1)
        if part.startswith("u{"):
            return chr(int(part[2:-1], 16))
        if part.startswith(("u", "x")):
            return chr(int(part[1:], 16))
        return {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v", "0": "\0", "\n": ""}.get(part, part)
    try:
        return re.sub(r"\\(u\{[0-9a-fA-F]+\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|.)", decode, inner, flags=re.S)
    except ValueError:
        return None


@lru_cache(maxsize=1024)
def analyze(body: bytes):
    tree = parser().parse(body)
    references, unresolved = [], []

    # Reading Node.text has triggered access violations in the tree-sitter
    # Python extension on some large production bundles under Python 3.14.
    # Node byte offsets refer to this immutable input, so slicing it is both
    # equivalent and independent of the extension's Node.text accessor.
    def node_bytes(node):
        return body[node.start_byte:node.end_byte]

    def add(node, method, module=False):
        value = literal(node, body)
        # new URL('./worker.js', import.meta.url) has URL-relative semantics.
        if node is not None and node.type == "new_expression":
            constructor = node.child_by_field_name("constructor")
            args = node.child_by_field_name("arguments")
            if constructor and node_bytes(constructor) == b"URL" and args and len(args.named_children) == 2:
                if node_bytes(args.named_children[1]) == b"import.meta.url":
                    value = literal(args.named_children[0], body)
                    module = False
        if value is not None:
            references.append(Reference(value, method, module))
        elif node is not None:
            expression = node_bytes(node).decode("utf-8", errors="replace")
            unresolved.append({"type": method, "expression": expression,
                               "pattern": expression[1:-1].replace("${", "{") if node.type == "template_string" else None,
                               "resolved": False, "line": node.start_point.row + 1})

    for node in walk(tree.root_node):
        if node.type in {"import_statement", "export_statement"}:
            source_node = node.child_by_field_name("source")
            if source_node:
                add(source_node, "esm-static-import", True)
        elif node.type == "call_expression":
            function = node.child_by_field_name("function")
            args = node.child_by_field_name("arguments")
            if function is None or args is None or not args.named_children:
                continue
            name = node_bytes(function).decode("utf-8")
            if function.type == "import":
                add(args.named_children[0], "esm-dynamic-import", True)
            elif name in {"importScripts", "self.importScripts"}:
                for arg in args.named_children:
                    add(arg, "worker-import-scripts")
            elif name in {"navigator.serviceWorker.register", "window.navigator.serviceWorker.register"}:
                add(args.named_children[0], "service-worker")
        elif node.type == "new_expression":
            constructor = node.child_by_field_name("constructor")
            args = node.child_by_field_name("arguments")
            if constructor and node_bytes(constructor) in {b"Worker", b"SharedWorker", b"window.Worker", b"window.SharedWorker"} and args and args.named_children:
                add(args.named_children[0], "worker")
    if tree.root_node.has_error:
        unresolved.append({"type": "parse-error", "resolved": False,
                           "reason": "Tree-sitter reported syntax errors; partial matches retained"})
    return references, unresolved


def validate(body: bytes, content_type: str, strong: bool):
    mime = content_type.split(";", 1)[0].strip().lower()
    if mime.startswith(("image/", "audio/", "video/")) or mime in {"text/html", "application/xhtml+xml", "application/json", "text/css", "application/xml", "text/xml", "application/wasm"}:
        return False, "non-JavaScript content type"
    try:
        text = body.decode("utf-8-sig")
    except UnicodeDecodeError:
        return False, "non-UTF-8 body (encoding not supported)"
    if "\0" in text or text.lstrip().startswith("<"):
        return False, "HTML/XML or binary body"
    try:
        json.loads(text)
        return False, "JSON body"
    except ValueError:
        pass
    js_mime = mime in {"text/javascript", "application/javascript", "application/ecmascript", "text/ecmascript", "application/x-javascript"}
    tree = parser().parse(text.encode("utf-8"))
    if not (strong or js_mime):
        return False, "insufficient JavaScript context"
    if tree.root_node.has_error:
        return False, "JavaScript syntax validation failed"
    return True, "validated"
