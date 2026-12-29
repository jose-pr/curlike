"""curl 8.23 takes only an HTTP/1.x status line from a proxy it asks to CONNECT,
no body announced by a 1xx, and sends no --proxy-header without a name."""

import socket
import threading

import pytest

from test_proxy_auth import _clean_env, _fallback  # noqa: F401  (autouse fixture reused)


def _proxy(reply):
    """A proxy answering one CONNECT with ``reply``: ``(url, heads, thread, listener)``."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    heads = []

    def serve():
        conn, _ = listener.accept()
        with conn:
            data = b""
            while b"\r\n\r\n" not in data:
                data += conn.recv(65536)
            heads.append(data)
            conn.sendall(reply)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return "http://127.0.0.1:%d" % listener.getsockname()[1], heads, thread, listener


def _ask(monkeypatch, capsysbinary, reply, extra=()):
    url, heads, thread, listener = _proxy(reply)
    with listener:
        argv = ["-sS", "-p", "-x", url, "-w", "%{http_connect}"] + list(extra) + ["http://origin.invalid/a"]
        rc, out = _fallback(monkeypatch, capsysbinary, argv)
        thread.join(5)
    return rc, out, heads


@pytest.mark.parametrize(
    "reply,code,message",
    [
        (b"\r\nHTTP/1.1 200 OK\r\n\r\n", "000", "Weird server reply"),
        (b"hello\r\nHTTP/1.1 200 OK\r\n\r\n", "000", "Invalid response header"),
        (b"X: y\r\nHTTP/1.1 200 OK\r\n\r\n", "000", "Invalid response header"),
        (b"HTTP/2 200\r\n\r\n", "000", "Invalid response header"),
        (b"HTTP/1.3 200 OK\r\n\r\n", "000", "Invalid response header"),
        (b"HTTP/1.1 2000 OK\r\n\r\n", "000", "Invalid response header"),
        (b"HTTP/1.1 101 S\r\nContent-Length: 0\r\n\r\n", "101", "Invalid Content-Length: in 101 response"),
        (b"HTTP/1.1 100 C\r\nTransfer-Encoding: chunked\r\n\r\n", "100", "Invalid Transfer-Encoding: in 100 response"),
    ],
)
def test_a_connect_reply_curl_refuses(monkeypatch, capsysbinary, reply, code, message):
    rc, out, _ = _ask(monkeypatch, capsysbinary, reply)
    assert (rc, out.err.decode().strip(), out.out.decode()) == (8, "curl: (8) " + message, code)


@pytest.mark.parametrize("header", [":x", " : x"])
def test_a_proxy_header_without_a_name_is_not_sent(monkeypatch, capsysbinary, header):
    extra = ["--proxy-header", header, "--proxy-header", "X-A: 1"]
    rc, _, heads = _ask(monkeypatch, capsysbinary, b"HTTP/1.1 502 No\r\n\r\n", extra)
    assert rc == 7
    assert heads[0].split(b"\r\n")[1:] == [b"Host: origin.invalid:80", b"X-A: 1", b"", b""]
