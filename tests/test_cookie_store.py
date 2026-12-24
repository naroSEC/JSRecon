"""Cookie rules that should hold for both collection transports."""

import json

import httpx
import pytest

from jsrecon.cookies import CookieStore


def test_cli_cookie_stays_on_target_host_and_https():
    cookies = CookieStore.from_inputs("https://app.example.com/", ["session=abc=123"])
    assert cookies.header("https://app.example.com/private") == "session=abc=123"
    assert cookies.header("https://api.example.com/private") == ""
    assert cookies.header("http://app.example.com/private") == ""


def test_http_cookie_rotation_and_deletion():
    url = "https://app.example.com/"
    cookies = CookieStore.from_inputs(url, ["session=old"])
    for header, expected in (
        ("session=new; Path=/; HttpOnly", "session=new"),
        ("session=; Max-Age=0; Path=/", ""),
    ):
        response = httpx.Response(200, headers={"set-cookie": header},
                                  request=httpx.Request("GET", url))
        cookies.update_from_http(response, url)
        assert cookies.header(url) == expected


def test_public_suffix_cookie_cannot_escape_to_another_site(tmp_path):
    url = "https://shop.example.co.uk/"
    cookies = CookieStore(url)
    response = httpx.Response(200, headers={"set-cookie": "session=private; Domain=.co.uk; Path=/"},
                              request=httpx.Request("GET", url))
    cookies.update_from_http(response, url)
    assert cookies.header("https://unrelated.co.uk/app.js") == ""

    cookie_file = tmp_path / "cookies.json"
    cookie_file.write_text(json.dumps([{"name": "session", "value": "private",
                                        "domain": ".co.uk", "path": "/"}]), encoding="utf-8")
    with pytest.raises(ValueError, match="public suffix"):
        CookieStore.from_inputs(url, file=cookie_file)


def test_url_form_cookie_uses_the_url_directory(tmp_path):
    cookie_file = tmp_path / "cookies.json"
    cookie_file.write_text(json.dumps([{"name": "session", "value": "private",
                                        "url": "https://example.com/private/page"}]), encoding="utf-8")
    cookies = CookieStore.from_inputs("https://example.com/", file=cookie_file)
    assert cookies.header("https://example.com/private/next") == "session=private"
    assert cookies.header("https://example.com/public") == ""


def test_cookie_editor_json_preserves_scope_session_and_same_site(tmp_path):
    cookie_file = tmp_path / "cookie-editor.json"
    cookie_file.write_text(json.dumps([
        {"domain": "example.com", "expirationDate": 1893456000, "hostOnly": False,
         "httpOnly": True, "name": "domain_cookie", "path": "/", "sameSite": "no_restriction",
         "secure": True, "session": False, "storeId": "0", "value": "domain-value"},
        {"domain": "app.example.com", "expirationDate": 1000, "hostOnly": True,
         "httpOnly": False, "name": "host_cookie", "path": "/", "sameSite": "unspecified",
         "secure": False, "session": True, "storeId": "0", "value": "host-value"},
        {"domain": "app.example.com", "expirationDate": 1000, "hostOnly": True,
         "httpOnly": False, "name": "expired_cookie", "path": "/", "sameSite": "lax",
         "secure": False, "session": False, "value": "expired-value"},
    ]), encoding="utf-8")

    cookies = CookieStore.from_inputs("https://app.example.com/", file=cookie_file)
    assert "domain_cookie=domain-value" in cookies.header("https://api.example.com/")
    assert "host_cookie=host-value" not in cookies.header("https://api.example.com/")
    assert "host_cookie=host-value" in cookies.header("https://app.example.com/")
    assert "expired_cookie" not in cookies.header("https://app.example.com/")
    browser = {item["name"]: item for item in cookies.playwright_cookies()}
    assert browser["domain_cookie"]["sameSite"] == "None"
    assert "sameSite" not in browser["host_cookie"]
    assert "expires" not in browser["host_cookie"]
