import ssl
import sys
import json
import datetime
import threading
from request import Request
from detection import engine
from http.server import HTTPServer, BaseHTTPRequestHandler

DEFAULT_PAGE_FILENAME = 'index.html'
HTTP_SERVER_PORT = 800
HTTPS_SERVER_PORT = 4430
# CERT_PATH = 'ssl/cert.pem'
CERT_PATH = 'ssl/dlink_certificate.pem'
# KEY_PEM_PATH = 'ssl/keyless.pem'
KEY_PEM_PATH = 'ssl/dlink_key.pem'
BANNER = """\n   _____\n /@     ~-.\n \\/ ___ .- |\n  //  //  @\n"""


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
    # Mimic an embedded device server: the stock
    # 'Server: BaseHTTP/0.6 Python/3.x' banner identifies the honeypot to any
    # scanner on the very first response
    server_version = 'Boa/0.94.13'
    sys_version = ''
    # Replace the tell-tale Python error page as well
    error_message_format = '<html><head><title>%(code)d</title></head>' \
                           '<body><h1>%(code)d %(message)s</h1></body></html>'

    def __init__(self, *args):
        super(Dilepis, self).__init__(*args)

    @staticmethod
    def publisher(data: dict) -> None:
        if 'response_text' in data:
            # No needed for statistics and also JSON converter crashes when parsing the bytes
            del (data['response_text'])

        print(json.dumps(data))
        sys.stdout.flush()

    def prepare_response_headers(self, custom_response: Response) -> None:
        self.send_response(custom_response.code)
        for hk, hv in custom_response.headers.items():
            self.send_header(hk, hv)
        self.end_headers()

    def process_request(self, request_type: str) -> Response:
        request = Request(self, request_type)
        resp = Response()
        for detection in self.server.detector.scan(request):
            # If multiple response_text are returned (unlikely), only last one is used
            custom_text = detection.get('response_text', None)
            if custom_text:
                resp.text = custom_text

            custom_code = detection.get('response_code', None)
            if custom_code:
                resp.code = custom_code

            custom_headers = detection.get('response_headers', None)
            if custom_headers:
                resp.headers.update(custom_headers)

            self.publisher(detection)

        return resp

    def respond(self, request_type: str) -> None:
        custom_resp = self.process_request(request_type)
        self.prepare_response_headers(custom_resp)
        if request_type != 'HEAD':
            self.wfile.write(custom_resp.text)

    def send_error(self, code, message=None, explain=None):
        # Requests rejected before any do_* handler runs (unsupported methods,
        # malformed request lines) must still leave a trace in the log
        try:
            self.publisher({
                'veredict': 'UNKNOWN',
                'request_type': getattr(self, 'command', None),
                'path': getattr(self, 'path', None),
                'client_ip': self.client_address[0],
                'ts': datetime.datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S'),
                'response_code': int(code),
            })
        except Exception:
            pass
        super().send_error(code, message, explain)

    # noinspection PyPep8Naming
    def do_HEAD(self):
        # Was crashing on a missing argument: every HEAD request got a bare
        # connection reset, a one-request honeypot fingerprint
        self.respond('HEAD')

    # noinspection PyPep8Naming
    def do_GET(self):
        self.respond('GET')

    # noinspection PyPep8Naming
    def do_POST(self):
        self.respond('POST')

    # noinspection PyPep8Naming
    def do_DELETE(self):
        self.respond('DELETE')

    # Methods commonly used to deliver IoT exploits were previously rejected
    # by the stdlib 501 page before any logging could happen

    # noinspection PyPep8Naming
    def do_PUT(self):
        self.respond('PUT')

    # noinspection PyPep8Naming
    def do_PATCH(self):
        self.respond('PATCH')

    # noinspection PyPep8Naming
    def do_OPTIONS(self):
        self.respond('OPTIONS')


def main():

    # print(BANNER)
    detector = engine.Engine()
    threads = []

    # ? What happens if one port has rules for HTTP and HTTPS?
    for port, https in detector.list_ports_https():
        print(f'\nStarting HTTP{"S" if https else ""} server at port {port}')
        sys.stdout.flush()

        httpd = HTTPServer(('', port), Dilepis)
        httpd.detector = engine.Engine(port)
        if https:
            httpd.socket = ssl.wrap_socket(httpd.socket, keyfile=KEY_PEM_PATH, certfile=CERT_PATH, server_side=True)

        new_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        new_thread.start()
        threads.append(new_thread)

    try:
        for thread in threads:
            thread.join()

    except KeyboardInterrupt:
        print('bye bye little reptile')

    # print('Starting HTTPS server at port %s' % HTTPS_SERVER_PORT)
    # sys.stdout.flush()
    # httpsd = HTTPServer(('', HTTPS_SERVER_PORT), Dilepis)
    # httpsd.socket = ssl.wrap_socket(httpsd.socket, keyfile=KEY_PEM_PATH, certfile=CERT_PATH, server_side=True)
    # httpsd.serve_forever()


if __name__ == '__main__':
    main()
