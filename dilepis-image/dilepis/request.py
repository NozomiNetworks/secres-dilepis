import datetime
from http.client import HTTPMessage
from http.server import BaseHTTPRequestHandler

# Bodies are attacker-declared: cap what is buffered in memory
MAX_BODY_SIZE = 1024 * 1024


class Request:

    headers: HTTPMessage

    def __init__(self, handler: BaseHTTPRequestHandler, request_type: str) -> None:

        self.request_type = request_type
        self.headers = handler.headers
        self.path = handler.path
        self.client_ip = handler.client_address[0]
        self.ts = datetime.datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
        if request_type in ('POST', 'PUT', 'PATCH'):
            # A missing/garbage Content-Length must never raise: the request
            # would go unlogged (log evasion). Clamp to [0, MAX_BODY_SIZE] so a
            # negative value cannot mean read-to-EOF and a huge one cannot OOM.
            try:
                content_len = int(handler.headers.get('Content-Length', 0))
            except (TypeError, ValueError):
                content_len = 0
            content_len = max(0, min(content_len, MAX_BODY_SIZE))
            post_body = handler.rfile.read(content_len) if content_len else b''
            self.post_body = post_body.decode('latin-1')

    def get_dict(self) -> dict:
        ret_dict = dict(self.__dict__)
        ret_dict['headers'] = self.headers.as_string()
        return ret_dict
