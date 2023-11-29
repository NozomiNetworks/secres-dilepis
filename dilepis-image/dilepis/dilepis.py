import ssl
import sys
import json
import datetime
import threading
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


class Request:

    def __init__(self, handler: BaseHTTPRequestHandler, request_type: str) -> None:

        self.request_type = request_type
        self.headers = handler.headers.as_string()
        self.path = handler.path
        self.client_ip = handler.client_address[0]
        self.ts = datetime.datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
        if request_type == 'POST':
            content_len = int(handler.headers.get('Content-Length'))
            post_body = handler.rfile.read(content_len)
            self.post_body = post_body.decode('latin-1')


class Dilepis(BaseHTTPRequestHandler):
    def __init__(self, *args):
        with open(DEFAULT_PAGE_FILENAME, 'rb') as fi:
            self.response = fi.read()
        super(Dilepis, self).__init__(*args)

    @staticmethod
    def publisher(data: dict) -> None:
        if 'response_text' in data:
            # No needed for statistics and also JSON converter crashes when parsing the bytes
            del (data['response_text'])

        print(json.dumps(data))
        sys.stdout.flush()

    def prepare_response_headers(self) -> None:
        self.send_response(200)
        self.send_header('Content-type', 'text/html')
        self.end_headers()

    def process_request(self, request_type: str) -> bytes:
        request = Request(self, request_type)
        response_text = None
        for detection in self.server.detector.scan(request):
            # If multiple response_text are returned (unlikely) last one is returned
            curr_response = detection.get('response_text', None)
            if curr_response:
                response_text = curr_response

            self.publisher(detection)

        return response_text

    # noinspection PyPep8Naming
    def do_HEAD(self):
        self.process_request('HEAD')
        self.prepare_response_headers()

    # noinspection PyPep8Naming
    def do_GET(self):
        custom_resp = self.process_request('GET')
        self.prepare_response_headers()
        response_text = custom_resp if custom_resp else self.response
        self.wfile.write(response_text)

    # noinspection PyPep8Naming
    def do_POST(self):
        custom_resp = self.process_request('POST')
        self.prepare_response_headers()
        response_text = custom_resp if custom_resp else self.response
        self.wfile.write(response_text)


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
