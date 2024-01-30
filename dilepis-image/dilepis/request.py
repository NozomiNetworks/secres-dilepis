import datetime
from http.client import HTTPMessage
from http.server import BaseHTTPRequestHandler


class Request:

    headers: HTTPMessage

    def __init__(self, handler: BaseHTTPRequestHandler, request_type: str) -> None:

        self.request_type = request_type
        self.headers = handler.headers
        self.path = handler.path
        self.client_ip = handler.client_address[0]
        self.ts = datetime.datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
        if request_type == 'POST':
            content_len = int(handler.headers.get('Content-Length'))
            post_body = handler.rfile.read(content_len)
            self.post_body = post_body.decode('latin-1')
