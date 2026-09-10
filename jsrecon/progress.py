"""Small stderr progress renderer that keeps stdout machine-readable."""
import sys
import time


LABELS = {
    "starting": "Starting",
    "metadata": "Metadata",
    "browser-start": "Browser start",
    "route": "Route",
    "browser": "Browser observation",
    "download": "JavaScript download",
    "analyze": "JavaScript analysis",
    "sourcemap": "Source Map collection",
    "finalize": "Saving results",
    "endpoint-analyze": "Endpoint analysis",
    "endpoint-cache": "Endpoint cache",
    "endpoint-save": "Saving endpoints",
    "secret-analyze": "Secret analysis",
    "secret-cache": "Secret cache",
    "secret-save": "Saving secret findings",
    "complete": "Complete",
    "failed": "Failed",
}


class ConsoleProgress:
    def __init__(self, enabled=True, stream=None, interval=.15):
        self.enabled = enabled
        self.stream = stream or sys.stderr
        self.interval = interval
        self.started = time.monotonic()
        self.last_update = 0.0
        self.last_stage = None
        self.width = 0

    def __call__(self, stage, force=False, **fields):
        if not self.enabled:
            return
        now = time.monotonic()
        if not force and stage == self.last_stage and now - self.last_update < self.interval:
            return
        elapsed = now - self.started
        parts = [f"[{LABELS.get(stage, stage)}]", f"{elapsed:6.1f}s"]
        for key in ("routes", "assets", "maps", "endpoints", "secrets", "observed", "collected", "queued", "failed"):
            if key in fields:
                parts.append(f"{key}={fields[key]}")
        if fields.get("url"):
            url = str(fields["url"])
            parts.append(url if len(url) <= 80 else url[:77] + "...")
        message = " | ".join(parts)
        interactive = bool(getattr(self.stream, "isatty", lambda: False)())
        if interactive:
            self.stream.write("\r" + message.ljust(self.width))
            self.width = max(self.width, len(message))
        else:
            self.stream.write(message + "\n")
        self.stream.flush()
        self.last_update, self.last_stage = now, stage

    def finish(self, success=True, **fields):
        if not self.enabled:
            return
        self("complete" if success else "failed", force=True, **fields)
        if bool(getattr(self.stream, "isatty", lambda: False)()):
            self.stream.write("\n")
            self.stream.flush()
