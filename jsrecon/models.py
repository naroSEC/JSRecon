from dataclasses import dataclass, field, asdict
from urllib.parse import urljoin, urldefrag, urlsplit


def resolve(base: str, reference: str) -> str | None:
    try:
        url = urldefrag(urljoin(base, reference))[0]
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return None
        if parsed.username is not None or parsed.password is not None:
            return None
        _ = parsed.port
        return url
    except ValueError:
        return None


@dataclass
class Reference:
    specifier: str
    method: str
    module: bool = False


@dataclass
class Capture:
    url: str
    body: bytes | None
    content_type: str
    status: int
    resource_type: str = ""
    error: str | None = None
    redirect: str = ""
    source: str = "har"


@dataclass
class Asset:
    url: str
    discovered_by: set[str] = field(default_factory=set)
    referrers: set[str] = field(default_factory=set)
    variants: list[dict] = field(default_factory=list)
    failures: list[dict] = field(default_factory=list)

    def json(self):
        result = asdict(self)
        result["discovered_by"] = sorted(self.discovered_by)
        result["referrers"] = sorted(self.referrers)
        return result
