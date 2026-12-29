"""curl 8.23: --no-clobber numbers before the extension, -J obeys it and leaves
a proxy's CONNECT reply out."""

import socket
import threading

import pytest

from test_proxy_auth import _clean_env, _fallback  # noqa: F401  (autouse fixture reused)

from curlike import download

HEAD = (
    b"HTTP/1.1 200 OK\r\nContent-Disposition: attachment; filename=\"n.bin\"\r\n"
    b"Content-Length: 2\r\nConnection: close\r\n\r\n"
)
TUNNEL = b"HTTP/1.1 200 OK\r\nX-Proxy: 1\r\n\r\n"


@pytest.mark.parametrize(
    "name,present,expected",
    [
        ("a.txt", [], "a-1.txt"),
        ("a.tar.gz", ["a.tar-1.gz"], "a.tar-2.gz"),
        ("abc", ["abc.1"], "abc.2"),
        (".rc", [], ".rc.1"),
        (".rc.bak", [], ".rc-1.bak"),
        ("a..b", [], "a.-1.b"),
        ("d.x/f", [], "d.x/f.1"),
        ("d.x/.rc", [], "d.x/.rc.1"),
        ("d.x/f.y", [], "d.x/f-1.y"),
        ("a.txt", ["a-%d.txt" % n for n in range(1, 150)], "a-150.txt"),
    ],
)
def test_the_numbered_name_beside_an_existing_file(tmp_path, monkeypatch, name, present, expected):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "d.x").mkdir()
    for each in [name] + present:
        (tmp_path / each).write_bytes(b"old")
    assert download.unclobbered(name) == expected


def test_no_free_number_is_exit_23(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(download, "NO_CLOBBER_TRIES", 2)
    for each in ("a", "a.1", "a.2"):
        (tmp_path / each).write_bytes(b"old")
    with pytest.raises(download.LocalError) as caught:
        download.unclobbered("a")
    assert caught.value.code == 23


def _serve(*replies):
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)

    def serve():
        conn, _ = server.accept()
        with conn:
            for reply in replies:
                data = b""
                while b"\r\n\r\n" not in data:
                    data += conn.recv(65536)
                conn.sendall(reply)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return server, thread


def test_j_with_no_clobber_writes_the_numbered_name(tmp_path, monkeypatch, capsysbinary):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "n.bin").write_bytes(b"old")
    server, thread = _serve(HEAD + b"ok")
    with server:
        url = "http://127.0.0.1:%d/f" % server.getsockname()[1]
        rc, out = _fallback(monkeypatch, capsysbinary, ["-sS", "--no-clobber", "-O", "-J", url])
        thread.join(5)
    assert (rc, out.err) == (0, b"")
    assert (tmp_path / "n.bin").read_bytes() == b"old"
    assert (tmp_path / "n-1.bin").read_bytes() == b"ok"


@pytest.mark.parametrize("flags,shown", [(["-J"], False), ([], True)])
def test_j_leaves_the_connect_reply_out(tmp_path, monkeypatch, capsysbinary, flags, shown):
    monkeypatch.chdir(tmp_path)
    server, thread = _serve(TUNNEL, HEAD + b"ok")
    with server:
        proxy = "http://127.0.0.1:%d" % server.getsockname()[1]
        argv = ["-sS", "-p", "-x", proxy, "-O", "-D", "head"] + flags + ["http://origin.invalid/a"]
        rc, _ = _fallback(monkeypatch, capsysbinary, argv)
        thread.join(5)
    assert rc == 0
    assert (b"X-Proxy" in (tmp_path / "head").read_bytes()) is shown
