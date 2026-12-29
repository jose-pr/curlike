"""--compressed and an encoding it cannot undo: curl shows the head, fails at the
first body byte, and passes an empty body."""

import socket
import threading

import pytest

from test_proxy_auth import _clean_env, _fallback  # noqa: F401  (autouse fixture reused)


def _head(status, encoding, length):
    lines = [b"HTTP/1.1 " + status, b"Content-Encoding: " + encoding, b"Content-Length: %d" % length]
    return b"\r\n".join(lines + [b"Connection: close", b"", b""])


def _get(monkeypatch, capsysbinary, replies, extra):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    served = []

    def serve():
        for reply in replies:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            with conn:
                data = b""
                while b"\r\n\r\n" not in data:
                    data += conn.recv(65536)
                served.append(data)
                conn.sendall(reply)

    threading.Thread(target=serve, daemon=True).start()
    with listener:
        url = "http://127.0.0.1:%d/" % listener.getsockname()[1]
        argv = ["-sS", "--compressed", "-w", "[%{size_download}]"] + list(extra) + [url]
        rc, out = _fallback(monkeypatch, capsysbinary, argv)
    return rc, out, len(served)


@pytest.mark.parametrize("encoding", [b"br2", b"gzip, br2", b"br2, identity"])
def test_the_head_is_shown_and_the_body_refused(monkeypatch, capsysbinary, encoding):
    head = _head(b"200 OK", encoding, 3)
    rc, out, _ = _get(monkeypatch, capsysbinary, [head + b"abc"], ["-i"])
    assert rc == 61
    assert out.out == head + b"[0]"
    assert out.err.decode().strip() == "curl: (61) Unrecognized content encoding type"


def test_an_empty_body_passes(monkeypatch, capsysbinary):
    head = _head(b"200 OK", b"br2", 0)
    rc, out, _ = _get(monkeypatch, capsysbinary, [head], ["-i"])
    assert (rc, out.out, out.err) == (0, head + b"[0]", b"")


@pytest.mark.parametrize("encoding,body", [(b"br2", b"abc"), (b"gzip", b"not gzip")])
def test_nothing_decoded_makes_no_file(tmp_path, monkeypatch, capsysbinary, encoding, body):
    target = tmp_path / "o"
    reply = _head(b"200 OK", encoding, len(body)) + body
    rc, out, _ = _get(monkeypatch, capsysbinary, [reply], ["-o", str(target)])
    assert (rc, out.out) == (61, b"[0]")
    assert not target.exists()


def test_the_encoding_none_is_no_encoding(monkeypatch, capsysbinary):
    rc, out, _ = _get(monkeypatch, capsysbinary, [_head(b"200 OK", b"none", 3) + b"abc"], [])
    assert (rc, out.out) == (0, b"abc[3]")


def test_fail_answers_before_the_encoding(monkeypatch, capsysbinary):
    head = _head(b"404 No", b"br2", 3)
    rc, out, _ = _get(monkeypatch, capsysbinary, [head + b"abc"], ["-f"])
    assert (rc, out.out) == (22, b"[0]")


def test_a_body_that_cannot_be_decoded_is_not_retried(monkeypatch, capsysbinary):
    reply = _head(b"503 Busy", b"br2", 3) + b"abc"
    rc, _, served = _get(monkeypatch, capsysbinary, [reply, reply], ["--retry", "1", "--retry-delay", "1"])
    assert (rc, served) == (61, 1)


def test_an_empty_one_is_retried(monkeypatch, capsysbinary):
    replies = [_head(b"503 Busy", b"br2", 0), _head(b"200 OK", b"identity", 2) + b"ok"]
    rc, out, served = _get(monkeypatch, capsysbinary, replies, ["--retry", "1", "--retry-delay", "1"])
    assert (rc, served, out.out) == (0, 2, b"ok[2]")
