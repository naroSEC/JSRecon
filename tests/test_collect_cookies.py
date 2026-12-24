"""Local integration checks for collect's cookie inputs and request scoping."""

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import subprocess
import sys
from threading import Thread
import time

import pytest


REPO = Path(__file__).resolve().parents[1]


@contextmanager
def serve(responder):
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            request = {
                "path": self.path.split("?", 1)[0],
                "cookie": self.headers.get("Cookie", ""),
                "user_agent": self.headers.get("User-Agent", ""),
            }
            requests.append(request)
            status, headers, body = responder(request, self.server.server_port)
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            for name, value in headers.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", requests
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def run_collect(tmp_path, target, *options, browser=False, source_maps=False):
    output = tmp_path / "workspace"
    command = [
        sys.executable, str(REPO / "jsrecon.py"), "collect", target,
        "--output", str(output), "--max-routes", "1", "--retries", "0",
        "--timeout", "5", "--analysis-timeout", "5", "--quiet",
    ]
    if not browser:
        command.append("--no-browser")
    if not source_maps:
        command.append("--no-source-maps")
    command.extend(options)
    completed = subprocess.run(command, cwd=REPO, text=True, capture_output=True, timeout=45)
    if browser and completed.returncode != 0 and "Executable doesn't exist" in completed.stderr:
        pytest.skip("Playwright Chromium is not installed")
    assert completed.returncode == 0, completed.stderr or completed.stdout
    return output, completed


def default_site(request, _port):
    path = request["path"]
    if path in {"/robots.txt", "/sitemap.xml"}:
        return 404, {"Content-Type": "text/plain"}, b"missing"
    if path == "/":
        return 200, {"Content-Type": "text/html"}, b'<script src="/protected.js"></script>'
    if path == "/protected.js":
        if "session=abc=123" in request["cookie"]:
            return 200, {"Content-Type": "text/javascript"}, b"const collected = true;"
        return 403, {"Content-Type": "text/plain"}, b"forbidden"
    return 404, {"Content-Type": "text/plain"}, b"missing"


def test_cli_cookie_applies_to_first_http_request_without_browser_and_is_not_saved(tmp_path):
    with serve(default_site) as (base, requests):
        output, completed = run_collect(tmp_path, base + "/", "--cookie", "session=abc=123")

    assert requests[0]["path"] == "/robots.txt"
    assert requests[0]["cookie"] == "session=abc=123"
    assert any(item["path"] == "/protected.js" and item["cookie"] == "session=abc=123"
               for item in requests)
    summary = json.loads((output / "metadata/summary.json").read_text(encoding="utf-8"))
    assert summary["collected_urls"] == 1
    assert "abc=123" not in completed.stdout + completed.stderr
    assert all(b"abc=123" not in path.read_bytes() for path in output.rglob("*") if path.is_file())


def test_cli_accepts_entire_burp_cookie_header_once(tmp_path):
    with serve(default_site) as (base, requests):
        output, _ = run_collect(
            tmp_path, base + "/", "--cookie", "Cookie: session=abc=123; locale=ko-KR"
        )

    first = requests[0]["cookie"]
    assert "session=abc=123" in first
    assert "locale=ko-KR" in first
    assert json.loads((output / "metadata/summary.json").read_text(encoding="utf-8"))["collected_urls"] == 1


@pytest.mark.parametrize("content", [
    "Cookie: session=abc=123; locale=ko-KR\n",
    "session=abc=123; locale=ko-KR\n",
])
def test_cookie_text_file_accepts_entire_header(tmp_path, content):
    cookie_file = tmp_path / "burp-cookie.txt"
    cookie_file.write_text(content, encoding="utf-8")
    with serve(default_site) as (base, requests):
        output, _ = run_collect(tmp_path, base + "/", "--cookies-file", str(cookie_file))

    first = requests[0]["cookie"]
    assert "session=abc=123" in first
    assert "locale=ko-KR" in first
    assert json.loads((output / "metadata/summary.json").read_text(encoding="utf-8"))["collected_urls"] == 1


def test_cli_cookie_is_present_on_first_browser_visit(tmp_path):
    with serve(default_site) as (base, requests):
        run_collect(tmp_path, base + "/", "--cookie",
                    "Cookie: session=abc=123; locale=ko-KR", browser=True)

    chromium_requests = [item for item in requests if "Mozilla/" in item["user_agent"]]
    assert any(item["path"] == "/" and
               "session=abc=123" in item["cookie"] and "locale=ko-KR" in item["cookie"]
               for item in chromium_requests)
    assert any(item["path"] == "/protected.js" and
               "session=abc=123" in item["cookie"] and "locale=ko-KR" in item["cookie"]
               for item in chromium_requests)


def test_server_and_browser_cookies_reach_the_other_transport(tmp_path):
    def responder(request, _port):
        path = request["path"]
        if path in {"/robots.txt", "/sitemap.xml"}:
            return 404, {"Content-Type": "text/plain"}, b"missing"
        if path == "/":
            body = (b'<script>document.cookie="late=token; path=/"</script>'
                    b'<script src="/asset.js"></script>')
            return 200, {"Content-Type": "text/html", "Set-Cookie": "gate=ok; Path=/; HttpOnly"}, body
        if path == "/asset.js":
            body = b"const collected = true;\n//# sourceMappingURL=/asset.js.map"
            return 200, {"Content-Type": "text/javascript"}, body
        if path == "/asset.js.map":
            if "late=token" in request["cookie"]:
                body = b'{"version":3,"sources":["src.js"],"mappings":""}'
                return 200, {"Content-Type": "application/json"}, body
            return 403, {"Content-Type": "text/plain"}, b"forbidden"
        return 404, {"Content-Type": "text/plain"}, b"missing"

    with serve(responder) as (base, requests):
        output, _ = run_collect(tmp_path, base + "/", browser=True, source_maps=True)

    chromium_root = [item for item in requests
                     if item["path"] == "/" and "Mozilla/" in item["user_agent"]]
    assert chromium_root and "gate=ok" in chromium_root[0]["cookie"]
    http_map = [item for item in requests
                if item["path"] == "/asset.js.map" and "JSRecon/" in item["user_agent"]]
    assert http_map and "late=token" in http_map[0]["cookie"]
    summary = json.loads((output / "metadata/summary.json").read_text(encoding="utf-8"))
    assert summary["source_maps"]["collected"] == 1


@pytest.mark.parametrize("wrapped", [False, True])
def test_cookie_file_respects_domain_path_secure_and_expiry(tmp_path, wrapped):
    def responder(request, _port):
        path = request["path"]
        if path in {"/robots.txt", "/sitemap.xml"}:
            return 404, {"Content-Type": "text/plain"}, b"missing"
        if path == "/private/":
            body = b'<script src="/private/protected.js"></script><script src="/privateer.js"></script>'
            return 200, {"Content-Type": "text/html"}, body
        if path in {"/private/protected.js", "/privateer.js"}:
            return 200, {"Content-Type": "text/javascript"}, b"const collected = true;"
        return 404, {"Content-Type": "text/plain"}, b"missing"

    with serve(responder) as (base, requests):
        cookies = [
            {"name": "session", "value": "scoped", "domain": "127.0.0.1", "path": "/private",
             "secure": False, "httpOnly": True},
            {"name": "secure_only", "value": "secret", "domain": "127.0.0.1",
             "path": "/private", "secure": True},
            {"name": "expired", "value": "old", "domain": "127.0.0.1",
             "path": "/private", "expires": time.time() - 60},
            {"name": "other_domain", "value": "other", "domain": "example.org", "path": "/"},
        ]
        path = tmp_path / "cookies.json"
        path.write_text(json.dumps({"cookies": cookies} if wrapped else cookies), encoding="utf-8")
        run_collect(tmp_path, base + "/private/", "--cookies-file", str(path))

    by_path = {item["path"]: item["cookie"] for item in requests}
    assert by_path["/private/"] == "session=scoped"
    assert by_path["/private/protected.js"] == "session=scoped"
    assert by_path["/robots.txt"] == ""
    assert by_path["/privateer.js"] == ""


def test_cli_cookie_overrides_file_cookie_with_same_scope(tmp_path):
    with serve(default_site) as (base, requests):
        cookie_file = tmp_path / "cookies.json"
        cookie_file.write_text(json.dumps([{
            "name": "session", "value": "old", "domain": "127.0.0.1", "path": "/",
        }]), encoding="utf-8")
        run_collect(tmp_path, base + "/", "--cookies-file", str(cookie_file),
                    "--cookie", "session=abc=123")

    assert all("session=old" not in item["cookie"] for item in requests)
    assert any(item["path"] == "/protected.js" and item["cookie"] == "session=abc=123"
               for item in requests)


def test_host_only_cookie_is_not_sent_after_cross_host_redirect(tmp_path):
    def responder(request, port):
        path = request["path"]
        if path in {"/robots.txt", "/sitemap.xml"}:
            return 404, {"Content-Type": "text/plain"}, b"missing"
        if path == "/start":
            return 302, {"Location": f"http://127.0.0.1:{port}/landing"}, b""
        if path == "/landing":
            return 200, {"Content-Type": "text/html"}, b"<html>redirected</html>"
        return 404, {"Content-Type": "text/plain"}, b"missing"

    with serve(responder) as (base, requests):
        localhost_base = base.replace("127.0.0.1", "localhost")
        run_collect(tmp_path, localhost_base + "/start", "--cookie", "session=abc=123")

    assert any(item["path"] == "/start" and item["cookie"] == "session=abc=123"
               for item in requests)
    assert any(item["path"] == "/landing" and item["cookie"] == "" for item in requests)


def test_cookie_options_are_rejected_in_offline_mode(tmp_path):
    manifest = tmp_path / "empty-manifest.json"
    manifest.write_text("[]", encoding="utf-8")
    command = [sys.executable, str(REPO / "jsrecon.py"), "collect", "https://example.com/",
               "--offline", "--manifest", str(manifest), "--cookie", "session=abc=123",
               "--output", str(tmp_path / "workspace"), "--quiet"]
    completed = subprocess.run(command, cwd=REPO, text=True, capture_output=True, timeout=15)
    assert completed.returncode == 2
    assert "cookie" in completed.stderr.lower()
