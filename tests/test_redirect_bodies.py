"""-L sends a -T upload again on 301 and 302, and a -d body only where curl
does."""

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from test_proxy_auth import _clean_env, _fallback  # noqa: F401  (autouse fixture reused)


class _Moved(BaseHTTPRequestHandler):
    """``/CODE`` answers with that status, naming ``/done``."""

    seen = []

    def _handle(self):
        length = self.headers.get("Content-Length")
        body = self.rfile.read(int(length or 0))
        _Moved.seen.append((self.command, self.path, length, body))
        if self.path != "/done":
            self.send_response(int(self.path[1:]))
            self.send_header("Location", "/done")
        else:
            self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_GET = do_PUT = do_POST = do_PATCH = _handle

    def log_message(self, *args):
        pass


@pytest.fixture()
def moved():
    _Moved.seen = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Moved)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield "http://127.0.0.1:%d" % server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


def _run(moved, monkeypatch, capsysbinary, argv, code):
    rc, out = _fallback(monkeypatch, capsysbinary, ["-sS", "-L"] + argv + ["%s/%s" % (moved, code)])
    assert (rc, out.err) == (0, b"")
    return _Moved.seen[-1]


@pytest.mark.parametrize(
    "flags,code,method,length,body",
    [
        ([], "301", "PUT", "10", b"0123456789"),
        ([], "302", "PUT", "10", b"0123456789"),
        ([], "303", "GET", None, b""),
        ([], "307", "PUT", "10", b"0123456789"),
        (["-X", "PATCH"], "302", "PATCH", "10", b"0123456789"),
        (["-X", "PATCH"], "303", "PATCH", None, b""),
        (["-X", "POST"], "301", "POST", "10", b"0123456789"),
        (["--post303"], "303", "GET", None, b""),
    ],
)
def test_an_upload_across_a_redirect(moved, tmp_path, monkeypatch, capsysbinary, flags, code, method, length, body):
    source = tmp_path / "up"
    source.write_bytes(b"0123456789")
    last = _run(moved, monkeypatch, capsysbinary, flags + ["-T", str(source)], code)
    assert last == (method, "/done", length, body)


@pytest.mark.parametrize("code", ["301", "302", "307", "308"])
def test_a_piped_upload_is_held_and_sent_again(moved, monkeypatch, capsysbinary, code):
    import io
    import sys

    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"from stdin")))
    last = _run(moved, monkeypatch, capsysbinary, ["-T", "-"], code)
    assert last == ("PUT", "/done", "10", b"from stdin")


@pytest.mark.parametrize(
    "flags,code,method,length,body",
    [
        (["-X", "PUT", "--post301"], "301", "PUT", "3", b"x=1"),
        (["-X", "PUT", "--post303"], "303", "PUT", "3", b"x=1"),
        (["-X", "GET", "--post302"], "302", "GET", "3", b"x=1"),
        (["-X", "PUT"], "301", "PUT", None, b""),
    ],
)
def test_a_body_under_a_forced_method(moved, monkeypatch, capsysbinary, flags, code, method, length, body):
    last = _run(moved, monkeypatch, capsysbinary, flags + ["-d", "x=1"], code)
    assert last == (method, "/done", length, body)
