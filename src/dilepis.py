import os
import ssl
import sys
import html
import json
import argparse
import threading
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

from request import Request
from detection.engine import Engine
from detection.rules.rule import Rule, Route, BAIT_DIR

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(BASE_DIR, 'config.json')
INDEX_TEMPLATE = BAIT_DIR / 'index.html'
KEYWORDS_MARKER = b'<!--KEYWORDS-->'
BANNER = """\n   _____\n /@     ~-.\n \\/ ___ .- |\n  //  //  @\n"""

ERROR_PAGE = ('<html><head><title>%(code)d %(message)s</title></head>'
              '<body><h1>%(code)d %(message)s</h1></body></html>\n')

_publish_lock = threading.Lock()


def publish(data: dict) -> None:
    """Write one detection as a JSON line on stdout. Thread-safe so lines never interleave."""
    line = json.dumps(data, default=str)
    with _publish_lock:
        sys.stdout.write(line + '\n')
        sys.stdout.flush()


def info(message: str) -> None:
    """Operational messages go to stderr so stdout stays pure JSON lines."""
    print(message, file=sys.stderr, flush=True)


class Dilepis(BaseHTTPRequestHandler):
    """Answers every HTTP method through `handle_method`."""

    timeout = 15  # Seconds; drops idle and slowloris-style clients
    error_message_format = ERROR_PAGE
    server_override: str | None = None  # Per-response Server header set by a rule or bait
    server: 'HoneypotServer'

    def setup(self):
        if self.server.ssl_context is not None:
            # Handshake runs here, in the worker thread, so a stalled client can't block accept()
            self.request.settimeout(self.timeout)
            self.request.do_handshake()
        super().setup()

    def __getattr__(self, name):
        # BaseHTTPRequestHandler dispatches to do_<METHOD>; route every verb (PUT, OPTIONS, junk...) here
        if name.startswith('do_'):
            return self.handle_method
        raise AttributeError(name)

    def version_string(self) -> str:
        return self.server_override or self.server.server_header

    def log_message(self, format, *args):
        pass

    def handle_method(self) -> None:
        request = Request.from_handler(self)
        code = 200
        headers = {'content-type': ('Content-Type', 'text/html')}
        body = self.server.default_page

        for detection in self.server.engine.scan(request):
            # If several rules answer (unlikely), the last one wins
            # Bytes are not JSON serializable and the body is not needed in the logs
            response_text = detection.pop('response_text', None)
            if response_text is not None:
                body = response_text
            if detection.get('response_code'):
                code = detection['response_code']
            for name, value in (detection.get('response_headers') or {}).items():
                headers[name.lower()] = (name, value)
            publish(detection)

        if isinstance(body, str):
            body = body.encode('latin-1')

        # send_response() adds the Server header itself, so an override must go through version_string()
        self.server_override = headers.pop('server', (None, None))[1]
        self.send_response(code)
        for name, value in headers.values():
            self.send_header(name, value)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)


class HoneypotServer(ThreadingHTTPServer):

    daemon_threads = True
    request_queue_size = 128

    def __init__(self, port: int, engine: Engine, server_header: str, default_page: bytes,
                 ssl_context: ssl.SSLContext | None = None, max_connections: int = 256):
        self.engine = engine
        self.server_header = server_header
        self.default_page = default_page
        self.ssl_context = ssl_context
        self.tls = ssl_context is not None
        self._slots = threading.BoundedSemaphore(max_connections)
        super().__init__(('', port), Dilepis)

    def get_request(self):
        sock, address = super().get_request()
        if self.ssl_context is not None:
            sock = self.ssl_context.wrap_socket(sock, server_side=True, do_handshake_on_connect=False)
        return sock, address

    def process_request(self, request, client_address):
        # Over the cap, drop the connection instead of queueing threads without limit
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()

    def handle_error(self, request, client_address):
        error = sys.exc_info()[1]
        if isinstance(error, OSError):  # Resets, timeouts and TLS failures are normal Internet noise
            return
        info(f'[!] Unexpected error with {client_address[0]}: {error!r}')


def load_config(path: str = CONFIG_PATH) -> dict:
    with open(path) as config_file:
        return json.load(config_file)


def build_ssl_context(tls_config: dict) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(os.path.join(BASE_DIR, tls_config['cert']), os.path.join(BASE_DIR, tls_config['key']))
    return context


def render_index(rules: list[Rule]) -> bytes:
    """Composite bait page: the template plus every rule's keywords, hidden for search-engine dorks."""
    keywords = dict.fromkeys(keyword for rule in rules for keyword in rule.keywords)
    spans = '\n'.join(f'<span>{html.escape(keyword)}</span>' for keyword in keywords)
    return INDEX_TEMPLATE.read_bytes().replace(KEYWORDS_MARKER, spans.encode())


def describe_route(route: Route) -> str:
    methods = ','.join(route.methods) if route.methods else 'ANY'
    matchers = [route.path or '',
                f'{route.prefix}*' if route.prefix else '',
                f'~{route.regex}' if route.regex else '',
                f'*{route.contains}*' if route.contains else '',
                '(+when)' if route.when else '']
    return f'{methods:<8} {" ".join(m for m in matchers if m):<45} {route.verdict.name}'


def print_inventory(rules: list[Rule]) -> None:
    """What each rule detects and which bait files and keywords it owns."""
    for rule in rules:
        print(f'{rule.name}  [{rule.exploit_ref or "-"}]  {", ".join(rule.tags)}')
        for route in type(rule).routes:  # Class-level routes, without the generated bait routes
            print(f'  route     {describe_route(route)}')
        for bait in rule.bait:
            print(f'  bait      GET      {bait.path:<45} bait/{bait.file}')
        if rule.keywords:
            print(f'  keywords  {", ".join(rule.keywords)}')
        print()


def build_servers(config: dict, engine: Engine) -> list[HoneypotServer]:
    default_page = render_index(engine.rules)

    ssl_context: ssl.SSLContext | None = None
    if any(options.get('tls') for options in config['ports'].values()):
        try:
            ssl_context = build_ssl_context(config['tls'])
        except (OSError, ssl.SSLError, KeyError) as why:
            info(f'[!] TLS disabled, cannot load certificate: {why}')

    servers = []
    for port, options in config['ports'].items():
        tls = bool(options.get('tls'))
        if tls and ssl_context is None:
            continue
        try:
            server = HoneypotServer(int(port), engine, config['server_header'], default_page,
                                    ssl_context if tls else None, config.get('max_connections', 256))
        except OSError as why:
            info(f'[!] Cannot listen on port {port}: {why}')
            continue
        info(f'Starting HTTP{"S" if tls else ""} server at port {port}')
        servers.append(server)
    return servers


def main():
    parser = argparse.ArgumentParser(description='Dilepis HTTP honeypot')
    parser.add_argument('--list', action='store_true', help='print rules with their routes, bait and keywords')
    args = parser.parse_args()

    engine = Engine()
    if args.list:
        print_inventory(engine.rules)
        return

    info(BANNER)
    info(f'Loaded {len(engine.rules)} rules')
    servers = build_servers(load_config(), engine)
    if not servers:
        sys.exit('No server could be started')

    threads = [threading.Thread(target=server.serve_forever, daemon=True) for server in servers]
    for thread in threads:
        thread.start()

    try:
        for thread in threads:
            thread.join()
    except KeyboardInterrupt:
        info('bye bye little reptile')


if __name__ == '__main__':
    main()
