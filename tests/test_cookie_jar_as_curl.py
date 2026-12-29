"""The cookie engine and the ``-c`` jar as curl has them: a ``Set-Cookie`` with
an empty value."""

import pytest
from test_curl_request_headers import raw  # noqa: F401  (fixture reused)
from test_proxy_auth import _clean_env, _fallback  # noqa: F401  (autouse fixture reused)


def _reply(*cookies, status=b"200 OK", extra=b""):
    head = b"HTTP/1.1 " + status + b"\r\n" + extra
    head += b"".join(b"Set-Cookie: " + cookie + b"\r\n" for cookie in cookies)
    return head + b"Content-Length: 0\r\n\r\n"


def _rows(data):
    lines = data.decode("utf-8").splitlines()
    return [line.split("\t") for line in lines if line and (line.startswith("#HttpOnly_") or line[0] != "#")]


def _jar_after(raw, monkeypatch, capsysbinary, *cookies):
    server = raw(_reply(*cookies))
    rc, out = _fallback(monkeypatch, capsysbinary, ["-s", "-c", "-", server.url])
    assert rc == 0
    return _rows(out.out)


@pytest.mark.parametrize(
    "cookies",
    [[b"a="], [b"a=; Path=/"], [b"a=1", b"a="], [b"a=   ; Path=/"]],
    ids=["bare", "path", "replaces", "blank"],
)
def test_an_empty_value_is_kept(raw, monkeypatch, capsysbinary, cookies):
    assert _jar_after(raw, monkeypatch, capsysbinary, *cookies) == [["127.0.0.1", "FALSE", "/", "FALSE", "0", "a", ""]]


def test_an_empty_value_keeps_its_expiry_and_flags(raw, monkeypatch, capsysbinary):
    (row,) = _jar_after(raw, monkeypatch, capsysbinary, b"a=; Max-Age=100; Secure; HttpOnly")
    assert row[0] == "#HttpOnly_127.0.0.1" and row[3] == "TRUE" and int(row[4]) > 0 and row[5:] == ["a", ""]


@pytest.mark.parametrize(
    "gone",
    [b"a=; Max-Age=0", b"a=2; Max-Age=0", b"a=; Expires=Thu, 01 Jan 1970 00:00:00 GMT", b"a=; Max-Age=-1"],
    ids=["empty-max-age", "max-age", "past", "negative"],
)
def test_an_expired_cookie_is_still_removed(raw, monkeypatch, capsysbinary, gone):
    assert _jar_after(raw, monkeypatch, capsysbinary, b"a=1", gone) == []


def test_an_empty_cookie_is_sent_to_the_next_hop(raw, monkeypatch, capsysbinary):
    server = raw(_reply(b"a=", status=b"302 Found", extra=b"Location: /b\r\n"))
    _fallback(monkeypatch, capsysbinary, ["-s", "-L", "--max-redirs", "1", "-b", "", server.url])
    assert b"Cookie: a=" in server.lines()
