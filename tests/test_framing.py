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


@pytest.mark.parametrize("size", [b"2", b"02", b"2 ", b"2zz", b"2_0", b"2;a=b", b"0000000000000002"])
def test_a_chunk_size_is_the_hex_digits_its_line_starts_with(monkeypatch, capsysbinary, size):
    reply = HEAD + b"Transfer-Encoding: chunked\r\n\r\n" + size + b"\r\nab\r\n0\r\n\r\n"
    rc, out = _get(monkeypatch, capsysbinary, reply)
    assert (rc, out.out, out.err) == (0, b"ab", b"")


@pytest.mark.parametrize(
    "size,message",
    [
        (b"zz", "chunk hex-length char not a hex digit: 0x7a"),
        (b" 2", "chunk hex-length char not a hex digit: 0x20"),
        (b"+2", "chunk hex-length char not a hex digit: 0x2b"),
        (b"-2", "chunk hex-length char not a hex digit: 0x2d"),
        (b"", "chunk hex-length char not a hex digit: 0xd"),
        (b";a=b", "chunk hex-length char not a hex digit: 0x3b"),
        (b"00000000000000002", "chunk hex-length longer than 16"),
        (b"ffffffffffffffff", "invalid chunk size: 'ffffffffffffffff'"),
    ],
)
def test_a_malformed_chunk_size_is_56(monkeypatch, capsysbinary, size, message):
    reply = HEAD + b"Transfer-Encoding: chunked\r\n\r\n1\r\na\r\n" + size + b"\r\nab\r\n0\r\n\r\n"
    rc, out = _get(monkeypatch, capsysbinary, reply)
    assert (rc, out.out) == (56, b"a")
    assert out.err.decode().strip() == "curl: (56) " + message


@pytest.mark.parametrize("cut", [b"", b"2", b"0", b"2\r\n", b"2\r\na"])
def test_a_close_within_the_chunks_is_18(monkeypatch, capsysbinary, cut):
    rc, out = _get(monkeypatch, capsysbinary, HEAD + b"Transfer-Encoding: chunked\r\n\r\n" + cut)
    assert (rc, out.err.split(b" ")[1]) == (18, b"(18)")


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


@pytest.mark.parametrize(
    "line, message",
    [
        (b"Transfer-Encoding: gzip", b"Unsolicited Transfer-Encoding (gzip) found"),
        (b"Transfer-Encoding:   GZip  ", b"Unsolicited Transfer-Encoding (GZip) found"),
        (b"Transfer-Encoding: gzip, chunked", b"Unsolicited Transfer-Encoding (gzip) found"),
        (b"Transfer-Encoding: chunked;q=1", b"Unsolicited Transfer-Encoding (chunked;q=1) found"),
        (b"Transfer-Encoding:\r\n deflate", b"Unsolicited Transfer-Encoding (deflate) found"),
        (b"Transfer-Encoding: chunked, gzip", b"A Transfer-Encoding (gzip) was listed after chunked"),
        (b"Transfer-Encoding: chunked, identity", b"A Transfer-Encoding (identity) was listed after chunked"),
    ],
    ids=["gzip", "case", "before-chunked", "parameter", "folded", "after-chunked", "identity-after-chunked"],
)
def test_an_unasked_transfer_encoding_is_61_at_its_line(monkeypatch, capsysbinary, line, message):
    reply = HEAD + b"X-A: 1\r\n" + line + b"\r\nX-B: 2\r\n\r\nabc"
    rc, out = _get(monkeypatch, capsysbinary, reply, ["-i", "-w", "[%{http_code} %{size_header}]"])
    shown = HEAD + b"X-A: 1\r\n"
    assert rc == 61 and message in out.err, out.err
    assert out.out == shown + b"[200 %d]" % len(shown)


@pytest.mark.parametrize("status", [b"204 N", b"304 N"])
def test_a_response_without_a_body_names_any_transfer_encoding(monkeypatch, capsysbinary, status):
    reply = b"HTTP/1.1 " + status + b"\r\nTransfer-Encoding: gzip\r\n\r\n"
    rc, out = _get(monkeypatch, capsysbinary, reply)
    assert (rc, out.out) == (0, b"")


def test_a_head_request_takes_any_transfer_encoding(monkeypatch, capsysbinary):
    rc, out = _get(monkeypatch, capsysbinary, HEAD + b"Transfer-Encoding: gzip\r\n\r\n", ["-I"])
    assert rc == 0 and b"Transfer-Encoding: gzip" in out.out


@pytest.mark.parametrize("extra", [["-f"], ["-L"], ["--retry", "1"]], ids=" ".join)
def test_no_failure_status_redirect_or_retry_comes_before_it(monkeypatch, capsysbinary, extra):
    status = {"-f": b"404 N", "-L": b"302 F", "--retry": b"503 N"}[extra[0]]
    reply = b"HTTP/1.1 " + status + b"\r\nLocation: /b\r\nTransfer-Encoding: gzip\r\n\r\nabc"
    rc, out = _get(monkeypatch, capsysbinary, reply, extra + ["-m", "10"])
    assert (rc, out.out) == (61, b""), out.err


def test_it_makes_no_file_and_keeps_the_cookies_before_it(monkeypatch, capsysbinary, tmp_path):
    reply = HEAD + b"Set-Cookie: a=1\r\nTransfer-Encoding: gzip\r\nSet-Cookie: b=2\r\n\r\nabc"
    body, jar = tmp_path / "body", tmp_path / "jar"
    rc, _ = _get(monkeypatch, capsysbinary, reply, ["-o", str(body), "-c", str(jar)])
    text = jar.read_bytes()
    assert rc == 61 and not body.exists() and b"\ta\t1\n" in text and b"\tb\t2" not in text
