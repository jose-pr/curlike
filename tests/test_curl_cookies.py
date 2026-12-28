"""``-c`` stores what a server may set: a ``Domain`` the host does not
domain-match is dropped (syshttp's RFC 6265 rules)."""

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from test_proxy_auth import _clean_env, _fallback  # noqa: F401  (autouse fixture reused)


class _Planter(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Set-Cookie", "own=1; Path=/")
        self.send_header("Set-Cookie", "foreign=1; Domain=example.com; Path=/")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *a):
        pass


def test_a_cookie_for_another_domain_is_not_stored(tmp_path, monkeypatch, capsysbinary):
    server = HTTPServer(("127.0.0.1", 0), _Planter)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        jar = tmp_path / "jar.txt"
        url = "http://127.0.0.1:%d/" % server.server_address[1]
        rc, _ = _fallback(monkeypatch, capsysbinary, ["-s", "-c", str(jar), url])
    finally:
        server.shutdown()
        server.server_close()
    assert rc == 0
    names = [l.split("\t")[5] for l in jar.read_text(encoding="utf-8").splitlines() if l and not l.startswith("#")]
    assert names == ["own"]


def _serving(*set_cookies):
    """A server that answers every request with these ``Set-Cookie`` values."""

    class _Sets(_Planter):
        def do_GET(self):
            self.send_response(200)
            for value in set_cookies:
                self.send_header("Set-Cookie", value)
            self.send_header("Content-Length", "0")
            self.end_headers()

    server = HTTPServer(("127.0.0.1", 0), _Sets)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _rows(jar):
    rows = [l.split("\t") for l in jar.read_text(encoding="utf-8").splitlines() if l]
    return sorted((r[0], r[2], r[3], r[5], r[6]) for r in rows if len(r) == 7)


def _from_evil_test(tmp_path, monkeypatch, capsysbinary, set_cookies, path="/", stored=()):
    """The ``-c`` rows after ``http://evil.test<path>`` answered, the jar
    holding the ``stored`` rows beforehand."""
    jar = tmp_path / "jar.txt"
    jar.write_bytes("".join("\t".join(row) + "\n" for row in stored).encode("utf-8"))
    server = _serving(*set_cookies)
    port = server.server_address[1]
    try:
        argv = ["-s", "-b", str(jar), "-c", str(jar), "--resolve", "evil.test:%d:127.0.0.1" % port]
        rc, _ = _fallback(monkeypatch, capsysbinary, argv + ["http://evil.test:%d%s" % (port, path)])
    finally:
        server.shutdown()
        server.server_close()
    assert rc == 0
    return _rows(jar)


def test_plain_http_does_not_set_a_secure_cookie(tmp_path, monkeypatch, capsysbinary):
    rows = _from_evil_test(tmp_path, monkeypatch, capsysbinary, ["s=1; Secure", "p=1", "p=2; Secure"])
    assert [(r[3], r[4]) for r in rows] == [("p", "1")]


def test_a_loopback_address_may_set_a_secure_cookie(tmp_path, monkeypatch, capsysbinary):
    jar = tmp_path / "jar.txt"
    server = _serving("s=1; Secure")
    try:
        url = "http://127.0.0.1:%d/" % server.server_address[1]
        rc, _ = _fallback(monkeypatch, capsysbinary, ["-s", "-c", str(jar), url])
    finally:
        server.shutdown()
        server.server_close()
    assert rc == 0 and [r[3] for r in _rows(jar)] == ["s"]


@pytest.mark.parametrize(
    "header",
    ["s=new", "s=new; Secure", "s=; Max-Age=0", "s=x; Max-Age=0; Secure", "s=; Expires=Thu, 01 Jan 1970 00:00:00 GMT"],
)
def test_plain_http_neither_replaces_nor_deletes_a_secure_cookie(header, tmp_path, monkeypatch, capsysbinary):
    old = ("evil.test", "FALSE", "/", "TRUE", "0", "s", "old")
    rows = _from_evil_test(tmp_path, monkeypatch, capsysbinary, [header], stored=[old])
    assert rows == [("evil.test", "/", "TRUE", "s", "old")]


@pytest.mark.parametrize("path, kept", [("/loginhelper", False), ("/other", True)])
def test_a_secure_cookie_guards_its_paths_as_curl_compares_them(path, kept, tmp_path, monkeypatch, capsysbinary):
    old = ("evil.test", "FALSE", "/login", "TRUE", "0", "s", "old")
    rows = _from_evil_test(tmp_path, monkeypatch, capsysbinary, ["s=new; Path=%s" % path], stored=[old])
    assert (("evil.test", path, "FALSE", "s", "new") in rows) is kept


def test_an_expired_secure_cookie_guards_nothing(tmp_path, monkeypatch, capsysbinary):
    old = ("evil.test", "FALSE", "/", "TRUE", "1", "s", "old")
    rows = _from_evil_test(tmp_path, monkeypatch, capsysbinary, ["s=new"], stored=[old])
    assert rows == [("evil.test", "/", "FALSE", "s", "new")]


def test_a_cookie_through_a_prefix_gateway_belongs_to_the_target(tmp_path, monkeypatch, capsysbinary):
    jar = tmp_path / "jar.txt"
    server = _serving("p=1", "s=1; Secure")
    try:
        monkeypatch.setenv("SYSHTTP_PROXY", "http://127.0.0.1:%d" % server.server_address[1])
        monkeypatch.setenv("SYSHTTP_PROXY_TYPE", "prefix:/fetch/")
        rc, _ = _fallback(monkeypatch, capsysbinary, ["-s", "-c", str(jar), "http://evil.test/"])
    finally:
        server.shutdown()
        server.server_close()
    assert rc == 0 and _rows(jar) == [("evil.test", "/", "FALSE", "p", "1")]


def test_a_cr_ends_no_row_of_a_cookie_file_and_cuts_off_the_rest_of_its_line(tmp_path, monkeypatch, capsysbinary):
    sent = []

    class _Seen(_Planter):
        def do_GET(self):
            sent.append(self.headers.get("Cookie"))
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

    row = b"127.0.0.1\tFALSE\t/\tFALSE\t0\t"
    jar = tmp_path / "jar.txt"
    # A lone CR before a second row, one inside a value, one before a row, and a CRLF end.
    jar.write_bytes(row + b"a\t1\r" + row + b"b\t2\n" + row + b"c\t3\r4\n\r" + row + b"d\t5\n" + row + b"e\t6\r\n")
    server = HTTPServer(("127.0.0.1", 0), _Seen)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = "http://127.0.0.1:%d/" % server.server_address[1]
        rc, _ = _fallback(monkeypatch, capsysbinary, ["-s", "-b", str(jar), url])
    finally:
        server.shutdown()
        server.server_close()
    assert rc == 0 and sorted(sent[0].split("; ")) == ["a=1", "c=3", "e=6"]


def test_a_cookie_without_a_path_gets_the_request_directory(tmp_path, monkeypatch, capsysbinary):
    class _NoPath(_Planter):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Set-Cookie", "dp=1")
            self.send_header("Content-Length", "0")
            self.end_headers()

    server = HTTPServer(("127.0.0.1", 0), _NoPath)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        jar = tmp_path / "jar.txt"
        url = "http://127.0.0.1:%d/a/b" % server.server_address[1]
        rc, _ = _fallback(monkeypatch, capsysbinary, ["-s", "-c", str(jar), url])
    finally:
        server.shutdown()
        server.server_close()
    rows = [l.split("\t") for l in jar.read_text(encoding="utf-8").splitlines() if l and not l.startswith("#")]
    assert rc == 0 and [(r[2], r[5]) for r in rows] == [("/a", "dp")]
