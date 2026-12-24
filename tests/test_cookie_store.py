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
