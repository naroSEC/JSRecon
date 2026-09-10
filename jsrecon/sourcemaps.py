"""Evidence-based Source Map collection for JavaScript captures."""
import base64
import hashlib
import json
import re
from pathlib import Path
from urllib.parse import unquote_to_bytes

from .models import resolve


SOURCE_MAP_RE = re.compile(r"(?:\/\*[#@]|\/\/[#@])\s*sourceMappingURL\s*=\s*([^\s*]+)", re.I)
MAX_MAP_BYTES = 50_000_000
MAX_SOURCE_BYTES = 20_000_000


def reference(body):
    text = body.decode("utf-8-sig", errors="replace")
    matches = SOURCE_MAP_RE.findall(text)
    return matches[-1].strip("'\"") if matches else None


def decode_data_uri(uri):
    header, separator, payload = uri.partition(",")
    if not separator or not header.lower().startswith("data:"):
        raise ValueError("invalid Source Map data URI")
    raw = base64.b64decode(payload, validate=True) if ";base64" in header.lower() else unquote_to_bytes(payload)
    if len(raw) > MAX_MAP_BYTES:
        raise ValueError("Source Map exceeds byte limit")
    return raw


def parse_map(body):
    if len(body) > MAX_MAP_BYTES:
        raise ValueError("Source Map exceeds byte limit")
    value = json.loads(body.decode("utf-8-sig"))
    if not isinstance(value, dict) or value.get("version") != 3:
        raise ValueError("unsupported or invalid Source Map version")
    if not isinstance(value.get("sources", []), list) or not isinstance(value.get("mappings", ""), str):
        raise ValueError("invalid Source Map structure")
    contents = value.get("sourcesContent")
    if contents is not None and not isinstance(contents, list):
        raise ValueError("invalid sourcesContent")
    return value


class SourceMaps:
    def __init__(self, output: Path, allow, progress=None):
        self.output, self.allow, self.progress = output, allow, progress
        self.maps, self.sources, self.errors = [], [], []
        self.files = {}
        self.seen_generated = set()
        self.seen_map_urls = set()

    def report(self, stage, **fields):
        if self.progress:
            self.progress(stage, **fields)

    def _write(self, directory, body, suffix):
        digest = hashlib.sha256(body).hexdigest()
        relative = f"sourcemaps/{directory}/{digest}{suffix}"
        self.files.setdefault(relative, body)
        return digest, relative

    def add(self, generated_url, map_url, body):
        try:
            value = parse_map(body)
            digest, local = self._write("maps", body, ".map")
            embedded = 0
            contents = value.get("sourcesContent") or []
            for index, name in enumerate(value.get("sources", [])):
                content = contents[index] if index < len(contents) else None
                if not isinstance(content, str):
                    continue
                source_body = content.encode("utf-8")
                if len(source_body) > MAX_SOURCE_BYTES:
                    self.errors.append({"generated_url": generated_url, "source": name,
                                        "error": "embedded source exceeds byte limit"})
                    continue
                source_digest, source_local = self._write("sources", source_body, ".js")
                source_root = value.get("sourceRoot") if isinstance(value.get("sourceRoot"), str) else ""
                source_ref = source_root.rstrip("/") + "/" + str(name).lstrip("/") if source_root else str(name)
                source_url = resolve(map_url if not map_url.startswith("data:") else generated_url, source_ref)
                record = {"generated_url": generated_url, "source_map_url": map_url, "source": name,
                          "source_url": source_url, "sha256": source_digest, "local_path": source_local,
                          "byte_length": len(source_body)}
                if record not in self.sources:
                    self.sources.append(record)
                embedded += 1
            self.maps.append({"generated_url": generated_url, "url": map_url, "sha256": digest,
                              "local_path": local, "byte_length": len(body),
                              "sources_count": len(value.get("sources", [])),
                              "embedded_sources_count": embedded})
            return True
        except (ValueError, TypeError, UnicodeError) as exc:
            self.errors.append({"generated_url": generated_url, "source_map_url": map_url, "error": str(exc)})
            return False

    async def collect(self, captures, http):
        candidates = []
        for capture in captures:
            if capture.body is None or not 200 <= capture.status < 300 or capture.url in self.seen_generated:
                continue
            ref = reference(capture.body)
            if not ref:
                continue
            self.seen_generated.add(capture.url)
            candidates.append((capture.url, ref))
        for index, (generated_url, ref) in enumerate(candidates, 1):
            self.report("sourcemap", maps=f"{index}/{len(candidates)}", url=generated_url, force=True)
            if ref.lower().startswith("data:"):
                try:
                    self.add(generated_url, ref, decode_data_uri(ref))
                except (ValueError, TypeError) as exc:
                    self.errors.append({"generated_url": generated_url, "source_map_url": "inline", "error": str(exc)})
                continue
            map_url = resolve(generated_url, ref)
            if not map_url:
                self.errors.append({"generated_url": generated_url, "source_map_url": ref, "error": "invalid URL"})
                continue
            if not self.allow(map_url):
                self.errors.append({"generated_url": generated_url, "source_map_url": map_url, "error": "OUT_OF_FOCUS"})
                continue
            if map_url in self.seen_map_urls:
                continue
            self.seen_map_urls.add(map_url)
            responses = await http.fetch(map_url)
            capture = next((item for item in reversed(responses) if item.body is not None and 200 <= item.status < 300), None)
            if capture is None:
                last = responses[-1] if responses else None
                self.errors.append({"generated_url": generated_url, "source_map_url": map_url,
                                    "error": last.error if last and last.error else f"HTTP {last.status}" if last else "no response"})
                continue
            self.add(generated_url, capture.url, capture.body)
        return {"discovered": len(candidates), "collected": len(self.maps),
                "embedded_sources": len(self.sources), "failed": len(self.errors)}

    def collect_captured(self, captures):
        """Collect inline maps and external maps already present in offline captures."""
        available = {}
        for capture in captures:
            if capture.body is not None and 200 <= capture.status < 300:
                available.setdefault(capture.url, []).append(capture)
        candidates = []
        for capture in captures:
            if capture.body is None or not 200 <= capture.status < 300 or capture.url in self.seen_generated:
                continue
            ref = reference(capture.body)
            if ref:
                self.seen_generated.add(capture.url)
                candidates.append((capture.url, ref))
        for index, (generated_url, ref) in enumerate(candidates, 1):
            self.report("sourcemap", maps=f"{index}/{len(candidates)}", url=generated_url, force=True)
            if ref.lower().startswith("data:"):
                try:
                    self.add(generated_url, ref, decode_data_uri(ref))
                except (ValueError, TypeError) as exc:
                    self.errors.append({"generated_url": generated_url, "source_map_url": "inline", "error": str(exc)})
                continue
            map_url = resolve(generated_url, ref)
            if not map_url:
                self.errors.append({"generated_url": generated_url, "source_map_url": ref, "error": "invalid URL"})
                continue
            match = next((item for item in available.get(map_url, []) if item.body is not None), None)
            if match:
                self.add(generated_url, map_url, match.body)
            else:
                self.errors.append({"generated_url": generated_url, "source_map_url": map_url,
                                    "error": "not present in supplied captures"})
        return {"discovered": len(candidates), "collected": len(self.maps),
                "embedded_sources": len(self.sources), "failed": len(self.errors)}

    def save(self):
        for relative, body in self.files.items():
            path = self.output / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            if not path.exists():
                path.write_bytes(body)
        metadata = self.output / "metadata"
        metadata.mkdir(parents=True, exist_ok=True)
        (metadata / "sourcemaps.json").write_text(json.dumps(self.maps, indent=2, ensure_ascii=True), encoding="utf-8")
        (metadata / "source-files.json").write_text(json.dumps(self.sources, indent=2, ensure_ascii=True), encoding="utf-8")
        (metadata / "sourcemap-errors.json").write_text(json.dumps(self.errors, indent=2, ensure_ascii=True), encoding="utf-8")
