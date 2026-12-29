"""A URL or proxy that cannot be read is refused in curl 8.23's words, which
name the part at fault; a Location's control characters are percent-encoded."""

import pytest

from test_curl_edges import _Edge, origin  # noqa: F401  (fixture reused)
from test_proxy_auth import _clean_env, _fallback  # noqa: F401  (autouse fixture reused)

PORT_REASON = "Port number was not a decimal number between 0 and 65535"


@pytest.mark.parametrize(
    "url,reason",
    [
        ("http://a b/", "Bad hostname"),
        ("a b", "Bad hostname"),
        ("http://u x@h.test/", "Bad user"),
        ("http://u:p w@h.test/", "Bad password"),
        ("http://h.test:8 0/", PORT_REASON),
        ("http://h.test ", "Bad hostname"),
        (" http://h.test/", PORT_REASON),
        ("ht tp://h.test/", PORT_REASON),
        ("http://h.test/a b", "Bad path"),
        ("http://h.test/a?b c", "Bad query"),
        ("http://h.test/a#b c", "Bad fragment"),
        ("http://h.test:99999/", PORT_REASON),
        ("http://h.test:80\\a", "Found a backslash where a forward slash was expected"),
        ("http://:80/", "No host present"),
        ("http://[::1]x/", PORT_REASON),
        ("http://[zz]/", "Bad IPv6 address"),
        ("http://[fe80::1%25a!b]/", "Bad IPv6 address"),
    ],
)
def test_a_refused_url_names_its_bad_part(monkeypatch, capsysbinary, url, reason):
    rc, out = _fallback(monkeypatch, capsysbinary, ["-sS", "-g", url])
    assert (rc, out.err.decode().strip()) == (3, "curl: (3) URL rejected: " + reason)


@pytest.mark.parametrize("extra", [["--url-query", "+a b"], ["-G", "-d", "a b"]])
def test_a_space_put_in_the_query_is_a_bad_query(origin, monkeypatch, capsysbinary, extra):
    rc, out = _fallback(monkeypatch, capsysbinary, ["-sS", origin + "/echo"] + extra)
    assert (rc, out.err.decode().strip()) == (3, "curl: (3) URL rejected: Bad query")
    assert _Edge.seen == []


@pytest.mark.parametrize(
    "proxy,shown,reason",
    [
        ("not a url", "not a url", "Bad hostname"),
        ("h.test:99999", "h.test:99999", PORT_REASON),
        ("http://:80", "http://:80", "No host present"),
        ("u:secret@h .test", "***@h .test", "Bad hostname"),
        ("http://[zz]:1", "http://[zz]:1", "Bad IPv6 address"),
    ],
)
def test_a_refused_proxy_is_shown_as_typed(monkeypatch, capsysbinary, proxy, shown, reason):
    rc, out = _fallback(monkeypatch, capsysbinary, ["-sS", "-x", proxy, "http://h.test/"])
    assert rc == 5
    assert out.err.decode().strip() == "curl: (5) Unsupported proxy syntax in '%s': %s" % (shown, reason)


@pytest.mark.parametrize("byte,encoded", [("\t", "%09"), ("\x01", "%01"), ("\x7f", "%7F")])
def test_a_control_character_in_a_location_is_percent_encoded(origin, monkeypatch, capsysbinary, byte, encoded):
    _Edge.location = "/a%sb?c%sd" % (byte, byte)
    rc, _ = _fallback(monkeypatch, capsysbinary, ["-sS", "-L", origin + "/goto"])
    assert rc == 0
    assert _Edge.seen[-1][1] == "/a%sb?c%sd" % (encoded, encoded)


@pytest.mark.parametrize(
    "location,shown",
    [
        ("http://u:pw@h.test/a", "http://h.test/a"),
        ("http://u@h.test/a", "http://h.test/a"),
        ("ftp://u:pw@h.test/a", "ftp://h.test/a"),
        ("http://u:pw@h.test/a b", "http://u:pw@h.test/a b"),  # not readable: as written
        ("http://u:pw@h.test:99999/a", "http://u:pw@h.test:99999/a"),
        ("/a\tb", "{origin}/a%09b"),
        ("mailto:a@b", "mailto:a@b"),
    ],
)
def test_redirect_url_leaves_out_the_credentials(origin, monkeypatch, capsysbinary, location, shown):
    _Edge.location = location
    rc, out = _fallback(monkeypatch, capsysbinary, ["-sS", "-w", "%{redirect_url}", origin + "/goto"])
    assert (rc, out.out.decode()) == (0, shown.replace("{origin}", origin))


@pytest.mark.parametrize(
    "location,message",
    [
        ("http://a b/x", "The redirect target URL could not be parsed: Bad hostname"),
        ("//a\x01b/x", "The redirect target URL could not be parsed: Bad hostname"),
        ("http://u x@h.test/x", "URL rejected: Bad user"),
    ],
)
def test_a_location_with_an_unreadable_host_is_refused(origin, monkeypatch, capsysbinary, location, message):
    _Edge.location = location
    rc, out = _fallback(monkeypatch, capsysbinary, ["-sS", "-L", origin + "/goto"])
    assert (rc, out.err.decode().strip()) == (3, "curl: (3) " + message)
