"""curl 8.23: -C refuses an upload or a body, SMB is gone, an unknown --proto
name is named, and a NUL byte in a header is spelled so."""

import socket
import threading

import pytest

from test_curl_edges import _Edge, origin  # noqa: F401  (fixture reused)
from test_proxy_auth import _clean_env, _fallback  # noqa: F401  (autouse fixture reused)

HINT = "curl: try 'curl --help' or 'curl --manual' for more information"


@pytest.mark.parametrize(
    "argv",
    [
        ["-C", "5", "-d", "x=1"],
        ["-C", "-", "-d", "x=1"],
        ["-C", "5", "-d", ""],
        ["-C", "5", "-F", "x=1"],
        ["-C", "5", "--json", "{}"],
        ["-C", "5", "-d", "x=1", "-X", "GET"],
    ],
)
def test_a_body_cannot_be_resumed(origin, monkeypatch, capsysbinary, argv):
    write_out = ["-w", "[%{exitcode} %{errormsg}]"]
    rc, out = _fallback(monkeypatch, capsysbinary, argv + write_out + [origin + "/echo"])
    assert rc == 43
    assert out.err.decode().strip() == "curl: (43) HTTP upload cannot be resumed"
    assert out.out.decode() == "[43 A libcurl function was given a bad argument]"
    assert _Edge.seen == []


@pytest.mark.parametrize("offset", ["5", "-"])
def test_an_upload_cannot_be_resumed(origin, tmp_path, monkeypatch, capsysbinary, offset):
    source = tmp_path / "up"
    source.write_bytes(b"0123456789")
    argv = ["-C", offset, "-T", str(source), "-w", "[%{errormsg} %{num_connects}]", origin + "/echo"]
    rc, out = _fallback(monkeypatch, capsysbinary, argv)
    assert rc == 43
    assert out.out.decode() == "[HTTP upload cannot be resumed 1]"
    assert _Edge.seen == []


@pytest.mark.parametrize("argv", [["-C", "0", "-d", "x=1"], ["-C", "5", "-G", "-d", "x=1"]])
def test_no_offset_and_a_query_are_not_uploads(origin, monkeypatch, capsysbinary, argv):
    rc, _ = _fallback(monkeypatch, capsysbinary, ["-s"] + argv + [origin + "/echo"])
    assert rc != 43
    assert len(_Edge.seen) == 1


@pytest.mark.parametrize("scheme", ["smb", "smbs"])
def test_smb_is_a_protocol_curl_no_longer_speaks(monkeypatch, capsysbinary, scheme):
    rc, out = _fallback(monkeypatch, capsysbinary, ["-sS", scheme + "://h.test/a"])
    assert (rc, out.err.decode().strip()) == (1, 'curl: (1) Protocol "%s" not supported' % scheme)


@pytest.mark.parametrize(
    "argv,option,name",
    [
        (["-sS", "--proto", "=smb"], "--proto", "smb"),
        (["--proto", "http, Bogus2,zz"], "--proto", " Bogus2"),
        (["--proto", "bogus", "-s"], "--proto", "bogus"),
        (["--proto", "bogus", "--proto", "http"], "--proto", "bogus"),
        (["--proto-redir", "bogus"], "--proto-redir", "bogus"),
        (["--proto", "x" * 60], "--proto", "x" * 31),
    ],
)
def test_an_unknown_protocol_name_is_named(origin, monkeypatch, capsysbinary, argv, option, name):
    rc, out = _fallback(monkeypatch, capsysbinary, argv + [origin + "/echo"])
    assert rc == 2
    assert out.err.decode().splitlines() == [
        "curl: unrecognized protocol '%s'" % name,
        "curl: option %s: is badly used here" % option,
        HINT,
    ]
    assert _Edge.seen == []


def test_silent_before_the_protocol_leaves_the_name_out(origin, monkeypatch, capsysbinary):
    rc, out = _fallback(monkeypatch, capsysbinary, ["-s", "--proto", "bogus", origin])
    assert rc == 2
    assert out.err.decode().splitlines() == ["curl: option --proto: is badly used here", HINT]


def test_a_nul_byte_in_a_header(monkeypatch, capsysbinary):
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)

    def serve():
        conn, _ = server.accept()
        conn.recv(65536)
        conn.sendall(b"HTTP/1.1 200 OK\r\nX-A: a\x00b\r\nContent-Length: 2\r\n\r\nok")
        conn.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        url = "http://127.0.0.1:%d/" % server.getsockname()[1]
        rc, out = _fallback(monkeypatch, capsysbinary, ["-sS", url])
    finally:
        thread.join(5)
        server.close()
    assert (rc, out.err.decode().strip()) == (8, "curl: (8) NUL byte in header")
