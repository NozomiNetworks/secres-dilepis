import ssl
import sys
import json
import datetime
import threading
from request import Request
from detection import engine
from detection.report import Veredict
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

DEFAULT_PAGE_FILENAME = 'index.html'
HTTP_SERVER_PORT = 800
HTTPS_SERVER_PORT = 4430
# CERT_PATH = 'ssl/cert.pem'
CERT_PATH = 'ssl/dlink_certificate.pem'
# KEY_PEM_PATH = 'ssl/keyless.pem'
KEY_PEM_PATH = 'ssl/dlink_key.pem'
BANNER = """\n   _____\n /@     ~-.\n \\/ ___ .- |\n  //  //  @\n"""
PUBLISHER_LOCK = threading.Lock()


class Response:
    code: int
    text: str
    headers: dict

    def __init__(self) -> None:
        self.code = 200
        self.headers = {
            'Content-type': 'text/html'
        }

        with open(DEFAULT_PAGE_FILENAME, 'rb') as fi:
            self.text = fi.read()


class Dilepis(BaseHTTPRequestHandler):
    # Impersonate a common embedded httpd (consistent with the emulated
    # TP-Link/D-Link/Tenda personas) instead of leaking the stdlib banner
    # 'BaseHTTP/0.6 Python/3.x.y' on every response.
    server_version = 'Boa/0.94.13'
    sys_version = ''
    # Embedded devices answer HTTP/1.1; the stdlib default of HTTP/1.0 is a
    # honeypot tell. Keep-alive occupancy is bounded by 'timeout' below.
    protocol_version = 'HTTP/1.1'
    # Replace the distinctive stdlib Python DOCTYPE error page and its
    # 'text/html;charset=utf-8' content type with an embedded-style page.
    error_message_format = (
        '<HTML><HEAD><TITLE>%(code)d %(message)s</TITLE></HEAD>\n'
        '<BODY><H1>%(code)d %(message)s</H1>\n</BODY></HTML>\n'
    )
    error_content_type = 'text/html'
    # Bound all per-connection I/O (request line, headers, body reads and the
    # TLS handshake) so a single idle peer cannot hold a listener forever.
    timeout = 30

    def __init__(self, *args):
        super(Dilepis, self).__init__(*args)

    def version_string(self) -> str:
        # The stdlib appends sys_version after a space; return only the
        # emulated banner so a trailing space cannot leak.
        return self.server_version

    def setup(self):
        super().setup()
        if isinstance(self.connection, ssl.SSLSocket):
            # The socket timeout is already applied by super().setup(), so a
            # stalled TLS handshake aborts instead of blocking this thread.
            self.connection.do_handshake()

    @staticmethod
    def publisher(data: dict) -> None:
        if 'response_text' in data:
            # No needed for statistics and also JSON converter crashes when parsing the bytes
            del (data['response_text'])

        with PUBLISHER_LOCK:
            sys.stdout.write(json.dumps(data) + '\n')
            sys.stdout.flush()

    def prepare_response_headers(self, custom_response: Response) -> None:
        self.send_response(custom_response.code)
        # HTTP/1.1 keep-alive requires an accurate Content-Length so clients
        # can delimit the response body instead of waiting for close.
        if isinstance(custom_response.text, str):
            custom_response.text = custom_response.text.encode('latin-1', 'replace')
        if not any(hk.lower() == 'content-length' for hk in custom_response.headers):
            self.send_header('Content-Length', str(len(custom_response.text)))
        for hk, hv in custom_response.headers.items():
            self.send_header(hk, hv)
        self.end_headers()

    def process_request(self, request_type: str) -> Response:
        request = Request(self, request_type)
        resp = Response()
        for detection in self.server.detector.scan(request):
            # If multiple response_text are returned (unlikely), only last one is used
            custom_text = detection.get('response_text', None)
            if custom_text is not None:
                resp.text = custom_text

            custom_code = detection.get('response_code', None)
            if custom_code:
                resp.code = custom_code

            custom_headers = detection.get('response_headers', None)
            if custom_headers:
                resp.headers.update(custom_headers)

            self.publisher(detection)

        return resp

    # noinspection PyPep8Naming
    def do_HEAD(self):
        custom_resp = self.process_request('HEAD')
        self.prepare_response_headers(custom_resp)

    # noinspection PyPep8Naming
    def do_GET(self):
        custom_resp = self.process_request('GET')
        self.prepare_response_headers(custom_resp)
        self.wfile.write(custom_resp.text)

    # noinspection PyPep8Naming
    def do_POST(self):
        custom_resp = self.process_request('POST')
        self.prepare_response_headers(custom_resp)
        self.wfile.write(custom_resp.text)

    # noinspection PyPep8Naming
    def do_DELETE(self):
        custom_resp = self.process_request('DELETE')
        self.prepare_response_headers(custom_resp)
        self.wfile.write(custom_resp.text)

    def _drain_request_body(self) -> None:
        # Request only parses bodies for POST; consume whatever is left on
        # the socket so HTTP/1.1 keep-alive connections do not desynchronize
        # when PUT/PATCH (or any other method) carries a body.
        if self.headers.get('Transfer-Encoding'):
            # Chunked bodies are not parsed; drop the connection afterwards.
            self.close_connection = True
            return
        try:
            remaining = int(self.headers.get('Content-Length') or 0)
        except (TypeError, ValueError):
            remaining = 0
        while remaining > 0:
            chunk = self.rfile.read(min(remaining, 65536))
            if not chunk:
                self.close_connection = True
                break
            remaining -= len(chunk)

    def _do_generic(self, request_type: str) -> None:
        # Route through process_request so the probe is always logged, then
        # answer with the same device-plausible default page as do_GET.
        custom_resp = self.process_request(request_type)
        self._drain_request_body()
        self.prepare_response_headers(custom_resp)
        self.wfile.write(custom_resp.text)

    # noinspection PyPep8Naming
    def do_PUT(self):
        self._do_generic('PUT')

    # noinspection PyPep8Naming
    def do_PATCH(self):
        self._do_generic('PATCH')

    # noinspection PyPep8Naming
    def do_OPTIONS(self):
        self._do_generic('OPTIONS')

    # noinspection PyPep8Naming
    def do_TRACE(self):
        self._do_generic('TRACE')

    def send_error(self, code, message=None, explain=None):
        # Requests rejected before method dispatch (unsupported methods,
        # malformed request lines, oversized requests, ...) never reach
        # process_request; publish a detection record here so no probe
        # class goes unlogged.
        try:
            headers = getattr(self, 'headers', None)
            self.publisher({
                'rule': 'protocol_error',
                'veredict': Veredict.ERROR.name,
                'port': self.server.server_address[1],
                'response_code': code,
                'request_type': getattr(self, 'command', '') or '',
                'path': getattr(self, 'path', '') or getattr(self, 'requestline', ''),
                'headers': headers.as_string() if headers else '',
                'text': message or '',
                'client_ip': self.client_address[0],
                'ts': datetime.datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S'),
            })
        except Exception as why:
            print(f'[!] @send_error logging failed: {why}', file=sys.stderr)
        # Deliberately drop the stdlib-specific message/explain text from the
        # wire; the overridden error_message_format renders only the generic
        # status phrase (e.g. 'Not Implemented').
        super().send_error(code)


class TLSDilepisServer(ThreadingHTTPServer):
    def __init__(self, server_address, handler_class, ssl_context):
        super().__init__(server_address, handler_class)
        self.ssl_context = ssl_context

    def get_request(self):
        # Wrap without handshaking so a client that never sends a ClientHello
        # cannot stall the accept loop; the handshake runs in the handler
        # thread (Dilepis.setup) under the per-connection timeout.
        sock, addr = self.socket.accept()
        conn = self.ssl_context.wrap_socket(sock, server_side=True, do_handshake_on_connect=False)
        return conn, addr


def main():

    # print(BANNER)
    detector = engine.Engine()
    threads = []

    # ? What happens if one port has rules for HTTP and HTTPS?
    for port, https in detector.list_ports_https():
        print(f'\nStarting HTTP{"S" if https else ""} server at port {port}', file=sys.stderr)
        sys.stderr.flush()

        if https:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(certfile=CERT_PATH, keyfile=KEY_PEM_PATH)
            httpd = TLSDilepisServer(('', port), Dilepis, context)
        else:
            httpd = ThreadingHTTPServer(('', port), Dilepis)
        httpd.detector = engine.Engine(port)

        new_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        new_thread.start()
        threads.append(new_thread)

    try:
        for thread in threads:
            thread.join()

    except KeyboardInterrupt:
        print('bye bye little reptile', file=sys.stderr)

    # print('Starting HTTPS server at port %s' % HTTPS_SERVER_PORT)
    # sys.stdout.flush()
    # httpsd = HTTPServer(('', HTTPS_SERVER_PORT), Dilepis)
    # httpsd.socket = ssl.wrap_socket(httpsd.socket, keyfile=KEY_PEM_PATH, certfile=CERT_PATH, server_side=True)
    # httpsd.serve_forever()


if __name__ == '__main__':
    main()
