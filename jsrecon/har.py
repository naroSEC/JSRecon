import base64
import binascii
import json
from pathlib import Path

from .models import Capture, resolve


def read_har(path: Path) -> list[Capture]:
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    captures = []
    for entry in data["log"]["entries"]:
        url = resolve("", entry.get("request", {}).get("url", ""))
        if not url:
            continue
        response = entry.get("response", {})
        content = response.get("content", {})
        headers = {h["name"].lower(): h["value"] for h in response.get("headers", [])}
        body, error = None, None
        if "text" in content:
            try:
                if content.get("encoding") == "base64":
                    body = base64.b64decode(content["text"], validate=True)
                elif content.get("encoding") in {None, ""}:
                    body = content["text"].encode("utf-8")
                else:
                    error = "unsupported HAR content encoding"
            except (ValueError, binascii.Error, AttributeError) as exc:
                error = f"invalid HAR body: {exc}"
        else:
            error = "response body absent from HAR"
        captures.append(Capture(
            url, body, content.get("mimeType") or headers.get("content-type", ""),
            response.get("status", 0), entry.get("_resourceType", ""), error,
            response.get("redirectURL", ""),
        ))
    return captures


def read_manifest(path: Path) -> list[Capture]:
    root = path.resolve().parent
    captures = []
    for entry in json.loads(path.read_text(encoding="utf-8")):
        asset = (root / entry["path"]).resolve()
        if not asset.is_relative_to(root):
            raise ValueError("Manifest file paths must remain within its directory")
        url = resolve("", entry["url"])
        if not url:
            raise ValueError("Manifest URL must be an absolute HTTP(S) URL")
        mime = entry.get("content_type", "application/javascript")
        resource = "document" if mime.split(";", 1)[0] in {"text/html", "application/xhtml+xml"} else "script"
        captures.append(Capture(url, asset.read_bytes(), mime, 200, resource, source="manifest"))
    return captures


def read_inputs(hars, manifest):
    captures = [capture for path in hars for capture in read_har(path)]
    if manifest:
        captures.extend(read_manifest(manifest))
    return captures
