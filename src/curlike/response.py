"""The response head as curl reads it: http.client's own parser with curl's
limits (100 KB a header line, 300 KB and 5000 headers a response) and curl's
refusals (a Content-Length that is not one number, a NUL in a header), and
no process-wide setting changed to get them."""

import email.parser
import http.client
import re

#: curl's limits: one header line, the whole block, and the number of headers.
MAX_HEADER_LINE = 100 * 1024
MAX_HEADER_BYTES = 300 * 1024
MAX_HEADERS = 5000
#: A chunked body's size or trailer line, http.client's own bound.
MAX_TRAILER_LINE = 65536
#: The digits a chunk size may have, and the largest one, as curl.
MAX_CHUNK_DIGITS = 16
MAX_CHUNK_SIZE = 2**63 - 1

_HEX_DIGITS = re.compile(rb'[0-9a-fA-F]*')


class ResponseRefused(http.client.HTTPException):
    """A response curl refuses: ``code`` is its exit code, ``text`` its message."""

    def __init__(self, code, text):
        http.client.HTTPException.__init__(self, text)
        self.code = code
        self.text = text


def content_length(values):
    """The one number a response's ``Content-Length`` values name (``2, 2`` is
    one), or ``None`` without any; anything else is :class:`ResponseRefused`
    (curl's 8)."""
    seen = set()
    for value in values:
        for part in value.split(','):
            part = part.strip()
            if not (part.isascii() and part.isdigit()):
                raise ResponseRefused(8, 'Invalid Content-Length: value')
            seen.add(int(part))
    if len(seen) > 1:
        raise ResponseRefused(8, 'Invalid Content-Length: value')
    return seen.pop() if seen else None


class LimitedResponse(http.client.HTTPResponse):
    """:class:`http.client.HTTPResponse` reading its head under curl's rules."""

    def _read_headers(self, consumed):
        lines = []
        while True:
            line = self.fp.readline(MAX_HEADER_LINE + 1)
            if len(line) > MAX_HEADER_LINE:
                raise http.client.LineTooLong('header line')
            consumed += len(line)
            if consumed > MAX_HEADER_BYTES:
                raise ResponseRefused(56, 'Too large response headers: %d > %d' % (consumed, MAX_HEADER_BYTES))
            if b'\0' in line:
                raise ResponseRefused(8, 'NUL byte in header')
            if line in (b'\r\n', b'\n', b''):
                self._head_size = consumed, len(lines)  # what a trailer adds to
                return lines
            if len(lines) >= MAX_HEADERS:
                raise ResponseRefused(100, 'Too many response headers, %d is max' % MAX_HEADERS)
            lines.append(line)

    def _read_next_chunk_size(self):
        """The hex digits a chunk's size line starts with, the rest of it ignored, as
        curl. A ``ValueError`` (the connection closed first) is the caller's
        ``IncompleteRead``."""
        line = self.fp.readline(MAX_TRAILER_LINE + 1)
        if len(line) > MAX_TRAILER_LINE:
            raise http.client.LineTooLong('chunk size')
        digits = _HEX_DIGITS.match(line).group().decode('ascii')
        if line and not digits:
            raise ResponseRefused(56, 'chunk hex-length char not a hex digit: 0x%x' % line[0])
        if len(digits) > MAX_CHUNK_DIGITS:
            raise ResponseRefused(56, 'chunk hex-length longer than %d' % MAX_CHUNK_DIGITS)
        if not line.endswith(b'\n'):
            raise ValueError('the connection closed in a chunk size')
        size = int(digits, 16)
        if size > MAX_CHUNK_SIZE:
            raise ResponseRefused(56, "invalid chunk size: '%s'" % digits)
        return size

    def _read_and_discard_trailer(self):
        """A chunked body's trailers, counted with the head against its limits, as curl."""
        size, count = self._head_size
        while True:
            line = self.fp.readline(MAX_TRAILER_LINE + 1)
            if len(line) > MAX_TRAILER_LINE:
                raise http.client.LineTooLong('trailer line')
            if line in (b'\r\n', b'\n', b''):
                return
            size, count = size + len(line), count + 1
            if size > MAX_HEADER_BYTES:
                raise ResponseRefused(56, 'Too large response headers: %d > %d' % (size, MAX_HEADER_BYTES))
            if count > MAX_HEADERS:
                raise ResponseRefused(100, 'Too many response headers, %d is max' % MAX_HEADERS)

    def begin(self):
        if self.headers is not None:
            return
        while True:
            version, status, reason = self._read_status()
            consumed = len(version) + len(str(status)) + len(reason.strip()) + 4  # the status line
            if status != http.client.CONTINUE:
                break
            self._read_headers(consumed)  # the 100 response's headers are skipped
        self.code = self.status = status
        self.reason = reason.strip()
        if version in ('HTTP/1.0', 'HTTP/0.9'):
            self.version = 10
        elif version.startswith('HTTP/1.'):
            self.version = 11
        else:
            raise http.client.UnknownProtocol(version)
        lines = self._read_headers(consumed)
        text = b''.join(lines).decode('iso-8859-1') + '\r\n'
        self.headers = self.msg = email.parser.Parser(_class=http.client.HTTPMessage).parsestr(text)
        encodings = self.headers.get_all('transfer-encoding')
        codings = [coding.strip().lower() for value in encodings or [] for coding in value.split(',')]
        self.chunked = 'chunked' in codings
        self.chunk_left = None
        self.will_close = self._check_close()
        self.length = None
        if not self.chunked:
            self.length = content_length(self.headers.get_all('content-length') or [])
            if encodings is not None:
                self.length = None  # curl: under any Transfer-Encoding the length is not the body's
        if (
            status in (http.client.NO_CONTENT, http.client.NOT_MODIFIED)
            or 100 <= status < 200
            or self._method == 'HEAD'
        ):
            self.length = 0
        if not self.will_close and not self.chunked and self.length is None:
            self.will_close = True


#: The only status lines curl takes from a proxy it asks to CONNECT.
_CONNECT_STATUS = re.compile(rb'HTTP/1\.[01] (\d{3})(?!\d)')


class ConnectReply(LimitedResponse):
    """A proxy's answer to CONNECT, refused (8) where curl refuses it: a first
    line that is no HTTP/1.x status, a 1xx that announces a body."""

    #: The status of the line read last, 0 before one is.
    connect_code = 0

    def _read_status(self):
        line = self.fp.readline(MAX_HEADER_LINE + 1)
        if len(line) > MAX_HEADER_LINE:
            raise http.client.LineTooLong('status line')
        if not line.endswith(b'\n'):  # the proxy went away before a whole line
            raise http.client.RemoteDisconnected('Remote end closed connection without response')
        if line in (b'\r\n', b'\n'):
            raise ResponseRefused(8, 'Weird server reply')
        match = _CONNECT_STATUS.match(line)
        if not match:
            raise ResponseRefused(8, 'Invalid response header')
        self.connect_code = int(match.group(1))
        reason = line[match.end() :].decode('iso-8859-1').strip()
        return line[:8].decode('ascii'), self.connect_code, reason

    def _read_headers(self, consumed):
        lines = LimitedResponse._read_headers(self, consumed)
        if self.connect_code < 200:
            for line in lines:
                for name in ('Content-Length:', 'Transfer-Encoding:'):
                    if line.lower().startswith(name.lower().encode('ascii')):
                        raise ResponseRefused(8, 'Invalid %s in %03d response' % (name, self.connect_code))
        return lines
