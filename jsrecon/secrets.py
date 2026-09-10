"""Secret and contact detection over an existing JSRecon workspace."""
from collections import Counter
import base64
import json
import math
from hashlib import sha256
from pathlib import Path
import re


ANALYZER_VERSION = 2
SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
KNOWN_PATTERNS = (
    ("aws-access-key-id", "high", "high", re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA|AIDA|AROA|AIPA|ANPA|ANVA|ASCA)[A-Z0-9]{16}(?![A-Z0-9])")),
    ("github-token", "critical", "high", re.compile(r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{40,255})")),
    ("gitlab-token", "critical", "high", re.compile(r"(?<![A-Za-z0-9_-])glpat-[A-Za-z0-9_-]{20,}")),
    ("slack-token", "critical", "high", re.compile(r"(?<![A-Za-z0-9-])xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("stripe-secret-key", "critical", "high", re.compile(r"(?<![A-Za-z0-9_])sk_live_[A-Za-z0-9]{16,}")),
    ("google-api-key", "high", "high", re.compile(r"(?<![A-Za-z0-9_-])AIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])")),
    ("npm-token", "critical", "high", re.compile(r"(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])")),
    ("openai-api-key", "critical", "high", re.compile(r"(?<![A-Za-z0-9_-])sk-(?!ant-)(?:(?:proj|svcacct)-)?[A-Za-z0-9_-]{20,}")),
    ("anthropic-api-key", "critical", "high", re.compile(r"(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{20,}")),
)
PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH) PRIVATE KEY|PGP PRIVATE KEY BLOCK|PRIVATE KEY)-----[\s\S]+?-----END (?:(?:RSA|EC|DSA|OPENSSH) PRIVATE KEY|PGP PRIVATE KEY BLOCK|PRIVATE KEY)-----")
JWT_RE = re.compile(r"(?<![A-Za-z0-9_-])([A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,})(?![A-Za-z0-9_-])")
GENERIC_RE = re.compile(
    r"(?i)(?P<name>(?:[A-Za-z0-9]+[_-])*(?:api[_-]?key|access[_-]?key|secret[_-]?access[_-]?key|client[_-]?secret|"
    r"auth[_-]?token|refresh[_-]?token|access[_-]?token|bearer[_-]?token|private[_-]?key|"
    r"password|passwd|pwd|token|secret|credential))s?\b[\s\"']*[:=]\s*"
    r"(?P<quote>[\"'`])(?P<value>[^\"'`\r\n]{6,4096})(?P=quote)")
AUTH_RE = re.compile(r"(?i)authorization[\s\"']*[:=]\s*[\"'`](?:bearer|basic)\s+(?P<value>[A-Za-z0-9._~+\-/=]{8,4096})[\"'`]")
URL_CREDENTIAL_RE = re.compile(r"https?://(?P<value>[^\s/'\"<>:@]{1,128}:[^\s/'\"<>@]{1,256})@", re.I)
ACCOUNT_KEY_RE = re.compile(r"(?i)AccountKey=(?P<value>[A-Za-z0-9+/]{20,}={0,2})")
EMAIL_RE = re.compile(r"(?<![A-Za-z0-9.!#$%&'*+/=?^_`{|}~-])(?P<value>[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+)(?![A-Za-z0-9-])")
KOREAN_MOBILE_RE = re.compile(r"(?<!\d)(?P<value>(?:\+82[-.\s]?10|010)[-.\s]?\d{3,4}[-.\s]?\d{4})(?!\d)")
E164_PHONE_RE = re.compile(r"(?<![\d+])(?P<value>\+[1-9](?:[-.\s]?\d){7,14})(?!\d)")
PLACEHOLDER_RE = re.compile(r"(?i)(?:example|sample|dummy|fake|changeme|replace[_-]?me|your[_-]?|"
                            r"insert[_-]?|placeholder|xxxx|todo|undefined|null|process\.env|import\.meta\.env|\$\{|<[^>]+>|"
                            r"same-origin|use-credentials|anonymous|\.concat\(|=>|\bfunction\b)")


def _entropy(value):
    if not value:
        return 0.0
    counts = Counter(value)
    return -sum((count / len(value)) * math.log2(count / len(value)) for count in counts.values())


def _jwt(value):
    try:
        part = value.split(".", 1)[0]
        decoded = base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
        header = json.loads(decoded)
        return isinstance(header, dict) and isinstance(header.get("alg"), str)
    except (ValueError, TypeError, UnicodeError):
        return False


def _placeholder(value):
    stripped = value.strip()
    return (not stripped or bool(PLACEHOLDER_RE.search(stripped)) or
            len(set(stripped.lower())) < 4 or stripped.lower() in {"true", "false", "none"})


def _line(text, start, end):
    line = text.count("\n", 0, start) + 1
    previous = text.rfind("\n", 0, start)
    column = start - previous
    line_end = text.find("\n", end)
    line_start, line_end = previous + 1, line_end if line_end >= 0 else len(text)
    excerpt_start = max(line_start, start - 100)
    excerpt_end = min(line_end, end + 100)
    prefix = "..." if excerpt_start > line_start else ""
    suffix = "..." if excerpt_end < line_end else ""
    return line, column, prefix + text[excerpt_start:excerpt_end].strip() + suffix


class Findings:
    def __init__(self):
        self.items = {}

    def add(self, kind, value, severity, confidence, source, role, text, start, end, rule,
            name=None, filter_placeholder=True):
        if not value or filter_placeholder and _placeholder(value):
            return
        line, column, snippet = _line(text, start, end)
        if len(snippet) > 240:
            snippet = snippet[:237] + "..."
        evidence = {"source": source, "role": role, "line": line, "column": column,
                    "rule": rule, "snippet": snippet}
        key = (kind, value)
        item = self.items.setdefault(key, {"kind": kind, "severity": severity, "confidence": confidence,
                                           "value": value, "length": len(value),
                                           "entropy": round(_entropy(value), 2), "identifier": name,
                                           "evidence": []})
        if evidence not in item["evidence"]:
            item["evidence"].append(evidence)

    def result(self):
        values = sorted(self.items.values(), key=lambda item: (-SEVERITY_ORDER[item["severity"]], item["kind"],
                                                               item["evidence"][0]["source"], item["evidence"][0]["line"]))
        for index, item in enumerate(values, 1):
            item["id"] = f"SEC-{index:04d}"
        return values


def scan_text(text, source, role, findings):
    occupied = []
    for kind, severity, confidence, pattern in KNOWN_PATTERNS:
        for match in pattern.finditer(text):
            findings.add(kind, match.group(0), severity, confidence, source, role, text,
                         match.start(), match.end(), kind)
            occupied.append((match.start(), match.end()))
    for match in PRIVATE_KEY_RE.finditer(text):
        findings.add("private-key", match.group(0), "critical", "high", source, role, text,
                     match.start(), match.end(), "pem-private-key")
        occupied.append((match.start(), match.end()))
    for match in JWT_RE.finditer(text):
        value = match.group(1)
        if _jwt(value):
            findings.add("jwt", value, "high", "high", source, role, text,
                         match.start(1), match.end(1), "jwt-structure")
            occupied.append((match.start(1), match.end(1)))
    for kind, severity, pattern, rule in (
        ("authorization-header", "critical", AUTH_RE, "literal-authorization-header"),
        ("url-credentials", "critical", URL_CREDENTIAL_RE, "url-userinfo"),
        ("cloud-account-key", "critical", ACCOUNT_KEY_RE, "connection-string-account-key"),
    ):
        for match in pattern.finditer(text):
            value = match.group("value")
            findings.add(kind, value, severity, "high", source, role, text,
                         match.start("value"), match.end("value"), rule)
            occupied.append((match.start("value"), match.end("value")))
    contact_spans = []
    for match in EMAIL_RE.finditer(text):
        value = match.group("value")
        findings.add("email-address", value, "low", "high", source, role, text,
                     match.start("value"), match.end("value"), "email-address", filter_placeholder=False)
    for pattern, rule in ((KOREAN_MOBILE_RE, "korean-mobile-number"),
                          (E164_PHONE_RE, "e164-phone-number")):
        for match in pattern.finditer(text):
            span = (match.start("value"), match.end("value"))
            if any(start <= span[0] and span[1] <= end for start, end in contact_spans):
                continue
            value = match.group("value")
            findings.add("phone-number", value, "low", "high", source, role, text,
                         span[0], span[1], rule, filter_placeholder=False)
            contact_spans.append(span)
    for match in GENERIC_RE.finditer(text):
        value, name = match.group("value"), match.group("name")
        if any(start <= match.start("value") < end for start, end in occupied):
            continue
        entropy = _entropy(value)
        password_name = bool(re.search(r"(?i)(?:^|[_-])(?:password|passwd|pwd)$", name))
        if entropy < (2.3 if password_name else 3.0):
            continue
        normalized_name = re.sub(r"[^a-z0-9]", "", name.lower()).removesuffix("s")
        normalized_value = re.sub(r"[^a-z0-9]", "", value.lower()).removesuffix("s")
        if normalized_name == normalized_value or re.search(r"\)\s*[,;]", value):
            continue
        client_identifier = bool(re.search(r"(?i)(?:^|[_-])client[_-](?:token|key)$", name))
        kind = "hardcoded-password" if password_name else "client-credential" if client_identifier else "hardcoded-credential"
        severity = "medium" if client_identifier else "high"
        findings.add(kind, value, severity, "medium", source, role, text,
                     match.start("value"), match.end("value"), "credential-assignment", name=name)


def _workspace_fingerprint(workspace):
    digest = sha256(str(ANALYZER_VERSION).encode())
    paths = [workspace / "metadata/assets.json", workspace / "metadata/source-files.json"]
    paths.extend(sorted((workspace / "initial").glob("*.html")) if (workspace / "initial").exists() else [])
    for path in paths:
        if path.exists():
            digest.update(str(path.relative_to(workspace)).encode())
            digest.update(path.read_bytes())
    corpus_paths = sorted({path for _, _, path in _corpus(workspace)}, key=str)
    for path in corpus_paths:
        digest.update(str(path.relative_to(workspace)).encode())
        digest.update(path.read_bytes())
    return digest.hexdigest()


def _corpus(workspace):
    assets_path = workspace / "metadata/assets.json"
    if not assets_path.exists():
        raise ValueError("Workspace does not contain metadata/assets.json")
    entries = []
    for asset in json.loads(assets_path.read_text(encoding="utf-8")):
        for variant in asset.get("variants", []):
            entries.append((asset["url"], variant.get("local_path"), "javascript"))
    source_files = workspace / "metadata/source-files.json"
    if source_files.exists():
        for item in json.loads(source_files.read_text(encoding="utf-8")):
            source = item.get("source_url") or item.get("generated_url", "") + "#" + str(item.get("source", "source"))
            entries.append((source, item.get("local_path"), "source-map-source"))
    initial = workspace / "initial"
    if initial.exists():
        network_map = {}
        network = workspace / "runtime/network.json"
        if network.exists():
            for capture in json.loads(network.read_text(encoding="utf-8")):
                if capture.get("url"):
                    network_map[sha256(capture["url"].encode()).hexdigest() + ".html"] = capture["url"]
        for path in initial.glob("*.html"):
            entries.append((network_map.get(path.name, "workspace://initial/" + path.name),
                            str(path.relative_to(workspace)), "html"))
    seen = set()
    for source, relative, role in entries:
        if not relative or (source, relative) in seen:
            continue
        seen.add((source, relative))
        path = (workspace / relative).resolve()
        if path.is_relative_to(workspace) and path.is_file():
            yield source, role, path


def analyze_workspace(workspace: Path, force=False, progress=None):
    workspace = workspace.resolve()
    metadata = workspace / "metadata"
    result_path, summary_path = metadata / "secrets.json", metadata / "secret-summary.json"
    state_path, errors_path = metadata / "secret-state.json", metadata / "secret-errors.json"
    fingerprint = _workspace_fingerprint(workspace)
    if not force and result_path.exists() and summary_path.exists() and state_path.exists():
        state = json.loads(state_path.read_text(encoding="utf-8"))
        if state.get("analyzer_version") == ANALYZER_VERSION and state.get("fingerprint") == fingerprint:
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
            summary["cache_hit"] = True
            if progress:
                progress("secret-cache", secrets=summary["total"], force=True)
            return json.loads(result_path.read_text(encoding="utf-8")), summary
    findings, errors, files = Findings(), [], list(_corpus(workspace))
    for index, (source, role, path) in enumerate(files, 1):
        if progress:
            progress("secret-analyze", assets=f"{index}/{len(files)}", url=source)
        try:
            scan_text(path.read_text(encoding="utf-8-sig", errors="replace"), source, role, findings)
        except (OSError, ValueError, TypeError) as exc:
            errors.append({"source": source, "error": type(exc).__name__, "message": str(exc)})
    results = findings.result()
    by_kind, by_severity = Counter(item["kind"] for item in results), Counter(item["severity"] for item in results)
    summary = {"analyzer_version": ANALYZER_VERSION, "cache_hit": False, "total": len(results),
               "files_scanned": len(files), "analysis_errors": len(errors),
               "by_severity": dict(sorted(by_severity.items())), "by_kind": dict(sorted(by_kind.items()))}
    if progress:
        progress("secret-save", assets=len(files), secrets=len(results), force=True)
    metadata.mkdir(parents=True, exist_ok=True)
    result_path.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    summary_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    errors_path.write_text(json.dumps(errors, indent=2, ensure_ascii=False), encoding="utf-8")
    state_path.write_text(json.dumps({"analyzer_version": ANALYZER_VERSION, "fingerprint": fingerprint}, indent=2), encoding="utf-8")
    return results, summary
