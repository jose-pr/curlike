"""curl reads one proxy setting for a URL -- its scheme's variable, else
``ALL_PROXY`` -- and only for a host that is not bypassed: a malformed value
anywhere else is ignored."""

import contextlib
import socket
import threading

import pytest

from test_proxy_auth import _clean_env, _fallback  # noqa: F401  (autouse fixture reused)

BAD = ["http://bad host:1", "http://h:99999", "http://[::1"]
OK = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok\n"


@contextlib.contextmanager
def _origin(reply=OK):
    """``(url, requests)`` of a server answering one connection with ``reply``."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    requests = []

    def serve():
        try:
            conn, _ = listener.accept()
        except OSError:
            return  # nothing connected
        with conn:
            data = b""
            while b"\r\n\r\n" not in data:
                data += conn.recv(65536)
            requests.append(data)
            conn.sendall(reply)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    with listener:
        yield "http://127.0.0.1:%d" % listener.getsockname()[1], requests
    thread.join(5)


@pytest.mark.parametrize("bad", BAD, ids=["space", "port", "bracket"])
@pytest.mark.parametrize("variable", ["HTTPS_PROXY", "https_proxy"])
def test_another_schemes_variable_is_ignored(capsysbinary, monkeypatch, variable, bad):
    monkeypatch.setenv(variable, bad)
    with _origin() as (url, requests):
        rc, out = _fallback(monkeypatch, capsysbinary, ["-sS", url + "/a"])
    assert (rc, out.out, out.err) == (0, b"ok\n", b"")
    assert requests[0].startswith(b"GET /a ")


@pytest.mark.parametrize("bad", BAD, ids=["space", "port", "bracket"])
def test_all_proxy_is_ignored_beside_the_schemes_own(capsysbinary, monkeypatch, bad):
    with _origin() as (url, requests):
        monkeypatch.setenv("http_proxy", url)
        monkeypatch.setenv("ALL_PROXY", bad)
        rc, out = _fallback(monkeypatch, capsysbinary, ["-sS", "http://origin.invalid/a"])
    assert (rc, out.out, out.err) == (0, b"ok\n", b"")
    assert requests[0].startswith(b"GET http://origin.invalid/a ")


@pytest.mark.parametrize("variable", ["http_proxy", "all_proxy"])
def test_the_variable_read_still_fails(capsysbinary, monkeypatch, variable):
    monkeypatch.setenv(variable, "http://h:99999")
    rc, out = _fallback(monkeypatch, capsysbinary, ["-sS", "http://origin.invalid/a"])
    assert (rc, out.out) == (5, b"")
    assert out.err.startswith(b"curl: (5) Unsupported proxy syntax in 'http://h:99999'")


@pytest.mark.parametrize(
    "options, env",
    [
        ([], {"http_proxy": "http://h:99999", "no_proxy": "127.0.0.1"}),
        (["--noproxy", "*"], {"http_proxy": "http://h:99999"}),
        (["--noproxy", "*", "-x", "http://h:99999"], {}),
        (["-x", ""], {"http_proxy": "http://h:99999"}),
    ],
    ids=["no_proxy", "noproxy-env", "noproxy-x", "x-empty"],
)
def test_no_setting_is_read_for_a_direct_transfer(capsysbinary, monkeypatch, options, env):
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    with _origin() as (url, requests):
        rc, out = _fallback(monkeypatch, capsysbinary, ["-sS"] + options + [url + "/a"])
    assert (rc, out.out, out.err) == (0, b"ok\n", b"")


def test_a_redirect_off_the_bypass_list_reads_the_setting(capsysbinary, monkeypatch):
    monkeypatch.setenv("http_proxy", "http://h:99999")
    reply = b"HTTP/1.1 302 Found\r\nLocation: http://origin.invalid/b\r\nContent-Length: 0\r\n\r\n"
    with _origin(reply) as (url, requests):
        rc, out = _fallback(monkeypatch, capsysbinary, ["-sSL", "--noproxy", "127.0.0.1", url + "/a"])
    assert (rc, out.out) == (5, b"")
    assert out.err.startswith(b"curl: (5) Unsupported proxy syntax in 'http://h:99999'")
