import json
from datetime import datetime, timezone
from functools import cached_property
from http.client import HTTPMessage
from urllib.parse import parse_qs, unquote

MAX_BODY = 1024 * 1024
_LINE_LIMIT = 1024


class Request:
    """One HTTP request, decoupled from the socket so rules and tests can build it directly."""

    headers: HTTPMessage

    def __init__(self, request_type: str, path: str, headers: HTTPMessage | None = None, body: str = '',
                 client_ip: str = '', dst_port: int | None = None, tls: bool = False,
                 body_truncated: bool = False) -> None:
        self.request_type = request_type.upper()
        self.path = path
        self.headers = headers if headers is not None else HTTPMessage()
        self.body = body
        self.body_truncated = body_truncated
        self.client_ip = client_ip
        self.dst_port = dst_port
        self.tls = tls
        self.ts = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')

    @classmethod
    def from_handler(cls, handler) -> 'Request':
        body, truncated = read_body(handler.rfile, handler.headers)
        return cls(
            request_type=handler.command,
            path=handler.path,
            headers=handler.headers,
            body=body.decode('latin-1'),
            client_ip=handler.client_address[0],
            dst_port=handler.server.server_address[1],
            tls=getattr(handler.server, 'tls', False),
            body_truncated=truncated,
        )

    # Lazy views used by rules. None of them raise on malformed input.

    @cached_property
    def path_only(self) -> str:
        return self.path.split('?', 1)[0]

    @cached_property
    def query_string(self) -> str:
        return self.path.split('?', 1)[1] if '?' in self.path else ''

    @cached_property
    def unquoted_path(self) -> str:
        # Undo nested encodings such as %%32%65 -> %2e -> '.'
        value = self.path
        for _ in range(3):
            decoded = unquote(value, encoding='latin-1')
            if decoded == value:
                break
            value = decoded
        return value

    @cached_property
    def query(self) -> dict[str, list[str]]:
        return parse_qs(self.query_string, keep_blank_values=True, encoding='latin-1')

    @cached_property
    def form(self) -> dict[str, list[str]]:
        return parse_qs(self.body, keep_blank_values=True, encoding='latin-1')

    @cached_property
    def json(self):
        try:
            return json.loads(self.body)
        except ValueError:
            return None

    @cached_property
    def json_strings(self) -> list[str]:
        found = []
        stack = [self.json]
        while stack:
            item = stack.pop()
            if isinstance(item, str):
                found.append(item)
            elif isinstance(item, dict):
                stack.extend(reversed(list(item.values())))
            elif isinstance(item, list):
                stack.extend(reversed(item))
        return found

    @cached_property
    def cookies(self) -> dict[str, list[str]]:
        found: dict[str, list[str]] = {}
        for header in self.headers.get_all('Cookie') or []:
            for part in header.split(';'):
                name, sep, value = part.strip().partition('=')
                if sep:
                    found.setdefault(name, []).append(value)
        return found

    def get_dict(self) -> dict:
        ret_dict = {
            'request_type': self.request_type,
            'headers': self.headers.as_string(),
            'path': self.path,
            'client_ip': self.client_ip,
            'dst_port': self.dst_port,
            'tls': self.tls,
            'ts': self.ts,
        }
        if self.body or self.request_type == 'POST':
            ret_dict['post_body'] = self.body
        if self.body_truncated:
            ret_dict['body_truncated'] = True
        return ret_dict


def read_body(rfile, headers: HTTPMessage) -> tuple[bytes, bool]:
    """Read the request body for any method. Returns (body, truncated). Never raises on bad framing."""
    try:
        if 'chunked' in (headers.get('Transfer-Encoding') or '').lower():
            return _read_chunked(rfile)

        try:
            length = int(headers.get('Content-Length') or 0)
        except ValueError:
            return b'', False
        if length <= 0:
            return b'', False
        return rfile.read(min(length, MAX_BODY)), length > MAX_BODY

    except OSError:  # Client timeout or reset mid-body: log the request without it
        return b'', False


def _read_chunked(rfile) -> tuple[bytes, bool]:
    body = bytearray()
    while True:
        size_line = rfile.readline(_LINE_LIMIT)
        try:
            size = int(size_line.split(b';', 1)[0].strip(), 16)
        except ValueError:
            break
        if size == 0:
            break
        take = min(size, MAX_BODY - len(body))
        body += rfile.read(take)
        if take < size:
            return bytes(body), True
        rfile.readline(_LINE_LIMIT)  # CRLF after each chunk
    return bytes(body), False
