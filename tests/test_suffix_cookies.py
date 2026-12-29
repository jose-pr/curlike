"""curl 8.23 loads a -b row for a public suffix as that host's alone."""

import pytest

from curlike.cookies import CookieArgs

ROWS = (
    ".co.uk\tTRUE\t/\tFALSE\t0\ta\t1\n"
    "co.uk\tTRUE\t/\tFALSE\t0\tb\t1\n"
    "co.uk\tFALSE\t/\tFALSE\t0\tc\t1\n"
    ".localhost\tTRUE\t/\tFALSE\t0\te\t1\n"
    ".example.co.uk\tTRUE\t/\tFALSE\t0\tf\t1\n"
    ".0.0.1\tTRUE\t/\tFALSE\t0\tg\t1\n"
)


@pytest.mark.parametrize(
    "url,header",
    [
        ("http://example.co.uk/", "f=1"),
        ("http://co.uk/", "c=1; b=1; a=1"),
        ("http://a.localhost/", None),
        ("http://localhost/", "e=1"),
    ],
)
def test_a_row_for_a_public_suffix_is_that_hosts_alone(tmp_path, url, header):
    jar = tmp_path / "jar"
    jar.write_bytes(ROWS.encode("ascii"))
    args = CookieArgs()
    args.cookie, args.cookie_jar, args.junk_session_cookies = str(jar), None, False
    assert args.cookie_header(url) == header
