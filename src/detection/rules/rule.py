"""Declarative rule format.

A rule lists `routes`. They are checked in order and the first one that matches builds the report.
Rules that need more than a regex override `extract_command()` or `parse_request()`.

    class Cve_2023_25280(Rule):
        cve = 'CVE-2023-25280'
        description = 'D-Link DIR-820 ping.ccp command injection'
        tags = ('kev', 'iot', 'rce')
        routes = (Route('POST', path='/ping.ccp', extract=Extract('form', 'ping_addr')),)
        samples = (Sample('POST', '/ping.ccp', body='ping_addr=;id;', command=';id;'),)
"""
import re
import base64
import binascii
import mimetypes
from pathlib import Path
from dataclasses import dataclass, KW_ONLY
from typing import Callable
from http.client import HTTPMessage
from urllib.parse import unquote_plus

from request import Request
from detection.report import Report, Veredict

ANY = None
FINGERPRINTING = Veredict.FINGERPRINTING
EXPLOITATION = Veredict.EXPLOITATION
LOGIN = Veredict.LOGIN
DISCARD = Veredict.DISCARD
ERROR = Veredict.ERROR

BAIT_DIR = Path(__file__).resolve().parents[2] / 'bait'

FIELD_SOURCES = ('form', 'query', 'cookie')
TEXT_SOURCES = ('path', 'unquoted_path', 'body', 'json', 'any')
DECODERS = (None, 'url', 'base64')


@dataclass(frozen=True)
class Resp:
    """Canned response. `body=None` keeps the default page; `b''` sends an empty body."""
    code: int = 200
    body: bytes | None = None
    headers: dict | None = None


@dataclass(frozen=True)
class Extract:
    """Pull a value (usually the injected command) out of the request.

    source: 'form' | 'query' | 'cookie'   -> `key` is the field name; optional `regex` narrows the value
                                             and the whole value is used when it doesn't match.
            'path' | 'unquoted_path' | 'body' | 'json' | 'any' | 'header:<Name>'
                                          -> `key` is a regex (first group wins); None takes the whole text.
                                             'json' searches every string value of the JSON body.
    decode: None | 'url' | 'base64', applied to the extracted value.
    """
    source: str
    key: str | None = None
    _: KW_ONLY
    regex: str | None = None
    decode: str | None = None

    def __post_init__(self):
        if self.source not in FIELD_SOURCES + TEXT_SOURCES and not self.source.startswith('header:'):
            raise ValueError(f'Unknown extract source: {self.source}')
        if self.source in FIELD_SOURCES and not self.key:
            raise ValueError(f'Extract source {self.source!r} needs a field name')
        if self.decode not in DECODERS:
            raise ValueError(f'Unknown decoder: {self.decode}')

    def apply(self, request: Request):
        is_field = self.source in FIELD_SOURCES
        pattern = self.regex if is_field else self.key
        for text in self._texts(request):
            value: str | None
            if pattern is None:
                value = text
            else:
                match = re.search(pattern, text, re.S)
                if match:
                    value = match.group(1) if match.groups() else match.group(0)
                else:
                    value = text if is_field else None
            if value:
                return _decode(value, self.decode)
        return None

    def _texts(self, request: Request) -> list[str]:
        if self.source == 'form':
            return request.form.get(self.key or '', [])
        if self.source == 'query':
            return request.query.get(self.key or '', [])
        if self.source == 'cookie':
            return request.cookies.get(self.key or '', [])
        if self.source == 'json':
            return request.json_strings
        if self.source == 'any':
            return [request.unquoted_path, request.headers.as_string(), request.body]
        if self.source.startswith('header:'):
            return request.headers.get_all(self.source[len('header:'):]) or []
        return [getattr(request, self.source)]


def _decode(value: str, decoder: str | None) -> str:
    if decoder == 'url':
        return unquote_plus(value, encoding='latin-1')
    if decoder == 'base64':
        try:
            return base64.b64decode(value + '=' * (-len(value) % 4)).decode('latin-1')
        except (binascii.Error, ValueError):
            return value
    return value


def _as_tuple(value) -> tuple:
    if value is None:
        return ()
    return value if isinstance(value, tuple) else (value,)


@dataclass(frozen=True)
class Route:
    """Request matcher plus what to report and answer. All given conditions must hold.

    path:     exact match on the path without query string
    prefix:   raw path (with query) starts with this
    regex:    re.search on the raw path (with query)
    contains: substring of the URL-decoded path
    when:     extra predicate, `lambda request: bool`
    extract / user / password: one Extract or a tuple tried in order (first non-empty wins)
    no_command: verdict to use when `extract` finds nothing
    """
    methods: str | tuple | None = ANY
    _: KW_ONLY
    path: str | None = None
    prefix: str | None = None
    regex: str | None = None
    contains: str | None = None
    when: Callable | None = None
    verdict: Veredict = EXPLOITATION
    extract: Extract | tuple | None = None
    user: Extract | tuple | None = None
    password: Extract | tuple | None = None
    no_command: Veredict | None = None
    response: Resp | None = None

    def __post_init__(self):
        methods = tuple(m.upper() for m in _as_tuple(self.methods))
        object.__setattr__(self, 'methods', methods or ANY)
        for name in ('extract', 'user', 'password'):
            object.__setattr__(self, name, _as_tuple(getattr(self, name)))

    def matches(self, request: Request) -> bool:
        if self.methods and request.request_type not in self.methods:
            return False
        if self.path is not None and request.path_only != self.path:
            return False
        if self.prefix is not None and not request.path.startswith(self.prefix):
            return False
        if self.regex is not None and not re.search(self.regex, request.path):
            return False
        if self.contains is not None and self.contains not in request.unquoted_path:
            return False
        if self.when is not None and not self.when(request):
            return False
        return True


@dataclass(frozen=True)
class Bait:
    """A fingerprint file a rule serves to attract scanners, read from bait/<file> at startup.

    It becomes a GET/HEAD route after the rule's own routes, so a hit is logged as FINGERPRINTING
    under the rule that owns it. Put a 'Server' entry in `headers` to imitate the device's web server.
    """
    path: str
    file: str
    _: KW_ONLY
    code: int = 200
    content_type: str | None = None
    headers: dict | None = None

    def route(self) -> Route:
        content_type = self.content_type or mimetypes.guess_type(self.file)[0] or 'text/html'
        headers = {'Content-Type': content_type, **(self.headers or {})}
        body = (BAIT_DIR / self.file).read_bytes()
        return Route(('GET', 'HEAD'), path=self.path, verdict=FINGERPRINTING,
                     response=Resp(self.code, body, headers))


def first_value(extracts: tuple, request: Request):
    for extract in extracts:
        value = extract.apply(request)
        if value:
            return value
    return None


@dataclass(frozen=True)
class Sample:
    """A real-world request replayed by the tests. `command=None` skips the command check."""
    method: str
    path: str
    _: KW_ONLY
    body: str = ''
    headers: dict | None = None
    port: int = 80
    expect: Veredict = EXPLOITATION
    command: str | None = None

    def build(self) -> Request:
        headers = HTTPMessage()
        for name, value in (self.headers or {}).items():
            headers[name] = value
        return Request(self.method, self.path, headers=headers, body=self.body,
                       client_ip='192.0.2.1', dst_port=self.port)


class Rule:

    name: str            # Defaults to the module file name; used as `rule` in the logs
    cve: str | tuple | None = None   # 'CVE-...' or a tuple of them
    title: str | None = None    # Defaults to the CVE id(s)
    exploit_ref: str | None = None   # Defaults to the CVE id(s); set it for exploits without a CVE
    description = ''
    tags: tuple = ()     # kev, iot, ot, edge, generic, rce, info
    ports: tuple | None = ANY   # Optional filter; rules see every port by default
    routes: tuple = ()
    samples: tuple = ()
    bait: tuple = ()      # Bait files this rule serves (see Bait)
    keywords: tuple = ()  # Strings hidden in the composite index page for search-engine dorks

    def __init__(self):
        # Bait routes go last so exploit routes on the same path win
        self.routes = tuple(self.routes) + tuple(bait.route() for bait in self.bait)

    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        if 'name' not in cls.__dict__:
            cls.name = cls.__module__.rsplit('.', 1)[-1]
        cve = ', '.join(_as_tuple(cls.cve)) or None
        if 'exploit_ref' not in cls.__dict__:
            cls.exploit_ref = cve
        if 'title' not in cls.__dict__:
            cls.title = cve or cls.__name__

    def parse_request(self, request: Request) -> Report | None:
        for route in self.routes:
            if route.matches(request):
                return self.build_report(request, route)
        return None

    def extract_command(self, request: Request, route: Route):
        return first_value(_as_tuple(route.extract), request)

    def build_report(self, request: Request, route: Route) -> Report:
        report = Report()
        report.veredict = route.verdict

        if route.extract:
            command = self.extract_command(request, route)
            if command:
                report.command = command
            elif route.no_command is not None:
                report.veredict = route.no_command

        if route.user or route.password:
            report.user = first_value(_as_tuple(route.user), request) or ''
            report.password = first_value(_as_tuple(route.password), request) or ''

        if route.response is not None:
            report.response_code = route.response.code
            if route.response.body is not None:
                report.response_text = route.response.body
            if route.response.headers:
                report.response_headers = dict(route.response.headers)

        return report
