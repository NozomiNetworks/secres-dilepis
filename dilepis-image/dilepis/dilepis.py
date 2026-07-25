import ssl
import sys
import json
import threading
from request import Request
from detection import engine
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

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
    # A stalled client must not hold a connection (and its handler thread)
    # forever: without this, one idle socket blinds the listener
    timeout = 30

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

    # noinspection PyPep8Naming
    def do_HEAD(self):
        self.process_request('HEAD')
        self.prepare_response_headers()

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


def main():

    # print(BANNER)
    detector = engine.Engine()
    threads = []

    # ? What happens if one port has rules for HTTP and HTTPS?
    for port, https in detector.list_ports_https():
        print(f'\nStarting HTTP{"S" if https else ""} server at port {port}')
        sys.stdout.flush()

        # Threaded server: one wedged connection no longer blocks the whole port
        httpd = ThreadingHTTPServer(('', port), Dilepis)
        httpd.daemon_threads = True
        httpd.detector = engine.Engine(port)
        if https:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(certfile=CERT_PATH, keyfile=KEY_PEM_PATH)
            # do_handshake_on_connect=False moves the TLS handshake out of the
            # accept loop into the handler thread, where the socket timeout
            # applies; a client that never handshakes can no longer wedge accept()
            httpd.socket = context.wrap_socket(httpd.socket, server_side=True, do_handshake_on_connect=False)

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
