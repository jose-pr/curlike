"""How a body ends, as curl reads it: Transfer-Encoding over Content-Length,
and a chunked body's trailers within the head's limits."""

import socket
import threading

import pytest

from test_proxy_auth import _clean_env, _fallback  # noqa: F401  (autouse fixture reused)

HEAD = b"HTTP/1.1 200 OK\r\n"
CHUNKS = b"2\r\nab\r\n0\r\n"


def _get(monkeypatch, capsysbinary, reply, extra=()):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)

    def serve():
        conn, _ = listener.accept()
        with conn:
            data = b""
            while b"\r\n\r\n" not in data:
                data += conn.recv(65536)
            try:
                conn.sendall(reply)
            except OSError:
                pass  # the client gave up part way

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    with listener:
        url = "http://127.0.0.1:%d/" % listener.getsockname()[1]
        rc, out = _fallback(monkeypatch, capsysbinary, ["-sS"] + list(extra) + [url])
        thread.join(5)
    return rc, out


@pytest.mark.parametrize(
    "headers",
    [
        b"Transfer-Encoding: identity\r\nContent-Length: 2\r\n",
        b"Content-Length: 2\r\nTransfer-Encoding: identity\r\n",
        b"Transfer-Encoding: \r\nContent-Length: 2\r\n",
    ],
)
def test_a_transfer_encoding_outranks_the_length(monkeypatch, capsysbinary, headers):
    rc, out = _get(monkeypatch, capsysbinary, HEAD + headers + b"\r\nabcdef")
    assert (rc, out.out) == (0, b"abcdef")


@pytest.mark.parametrize(
    "headers",
    [b"Transfer-Encoding: identity, chunked\r\n", b"Transfer-Encoding: identity\r\nTransfer-Encoding: chunked\r\n"],
)
def test_chunked_among_the_codings_is_read_as_chunks(monkeypatch, capsysbinary, headers):
    rc, out = _get(monkeypatch, capsysbinary, HEAD + headers + b"\r\n" + CHUNKS + b"\r\n")
    assert (rc, out.out) == (0, b"ab")


@pytest.mark.parametrize(
    "trailers,code,message",
    [
        ((b"X-T: " + b"a" * 4000 + b"\r\n") * 100, 56, "Too large response headers: 308586 > 307200"),
        (b"X: 1\r\n" * 5000, 100, "Too many response headers, 5000 is max"),
    ],
    ids=["bytes", "count"],
)
def test_trailers_count_against_the_head_limits(monkeypatch, capsysbinary, trailers, code, message):
    reply = HEAD + b"Transfer-Encoding: chunked\r\n\r\n" + CHUNKS + trailers + b"\r\n"
    rc, out = _get(monkeypatch, capsysbinary, reply)
    assert (rc, out.out, out.err.decode().strip()) == (code, b"ab", "curl: (%d) %s" % (code, message))


def test_many_trailers_within_the_limits_are_read(monkeypatch, capsysbinary):
    reply = HEAD + b"Transfer-Encoding: chunked\r\n\r\n" + CHUNKS + b"X: 1\r\n" * 500 + b"\r\n"
    rc, out = _get(monkeypatch, capsysbinary, reply)
    assert (rc, out.out) == (0, b"ab")
