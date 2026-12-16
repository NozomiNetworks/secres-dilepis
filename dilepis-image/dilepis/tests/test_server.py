"""Starts real servers on ephemeral ports and talks to them over sockets."""
import os
import ssl
import time
import shutil
import socket
import tempfile
import threading
import subprocess
import unittest
import http.client
from unittest import mock

import dilepis
from detection.engine import Engine
from detection.rules.rule import Rule, Route, Resp, FINGERPRINTING

SERVER_HEADER = 'Boa/0.94.14rc21'


def start(ssl_context=None):
    server = dilepis.HoneypotServer(0, ENGINE, SERVER_HEADER, b'<html>default</html>', ssl_context)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


ENGINE = Engine()


class ServerTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.server = start()
        cls.port = cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.published = []
        patcher = mock.patch.object(dilepis, 'publish', self.published.append)
        patcher.start()
        self.addCleanup(patcher.stop)

    def call(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
        conn.request(method, path, body=body, headers=headers or {})
        response = conn.getresponse()
        data = response.read()
        conn.close()
        return response, data

    def test_any_method_is_answered_and_logged(self):
        for method in ('GET', 'POST', 'PUT', 'DELETE', 'OPTIONS', 'PATCH', 'FOO'):
            with self.subTest(method=method):
                self.published.clear()
                response, data = self.call(method, '/some/path', body=b'x=1')
                self.assertEqual(response.status, 200)
                self.assertEqual(data, b'<html>default</html>')
                self.assertEqual(self.published[0]['request_type'], method)
                self.assertEqual(self.published[0]['rule'], 'unknown')

    def test_head_sends_no_body(self):
        response, data = self.call('HEAD', '/')
        self.assertEqual(response.status, 200)
        self.assertEqual(data, b'')
        self.assertEqual(response.getheader('Content-Length'), str(len(b'<html>default</html>')))
        self.assertEqual(self.published[0]['rule'], 'basic')

    def test_post_without_content_length(self):
        with socket.create_connection(('127.0.0.1', self.port), timeout=5) as sock:
            sock.sendall(b'POST /ping.ccp HTTP/1.0\r\n\r\n')
            self.assertIn(b'200', sock.recv(1024))
        self.assertEqual(self.published[0]['rule'], 'CVE_2023_25280')

    def test_rule_response_and_detection(self):
        response, data = self.call('POST', '/actuator/gateway/routes/x',
                                   body=b'{"filters":[{"args":{"value":"exec(\\"id\\").getInputStream"}}]}',
                                   headers={'Content-Type': 'application/json'})
        self.assertEqual((response.status, data), (201, b'Created'))
        self.assertEqual(self.published[0]['command'], '"id"')
        self.assertNotIn('response_text', self.published[0])

    def test_no_python_fingerprint(self):
        response, _ = self.call('GET', '/')
        self.assertEqual(response.getheader('Server'), SERVER_HEADER)
        with socket.create_connection(('127.0.0.1', self.port), timeout=5) as sock:
            sock.sendall(b'GARBAGE\r\n\r\n')
            raw = sock.recv(4096)
        self.assertIn(b'400', raw)
        self.assertNotIn(b'Python', raw)
        self.assertNotIn(b'BaseHTTP', raw)

    def test_idle_client_does_not_block_others(self):
        idle = socket.create_connection(('127.0.0.1', self.port))
        idle.sendall(b'GET / HTTP/1.1\r\n')  # Never finishes the request
        try:
            started = time.monotonic()
            response, _ = self.call('GET', '/')
            self.assertEqual(response.status, 200)
            self.assertLess(time.monotonic() - started, 2)
        finally:
            idle.close()


class ServerHeaderOverrideTest(unittest.TestCase):

    def test_rule_can_override_server_header(self):
        class Camera(Rule):
            name = 'camera_test_rule'
            routes = (Route('GET', path='/cam', verdict=FINGERPRINTING,
                            response=Resp(body=b'cam', headers={'Server': 'App-webs/'})),)

        server = dilepis.HoneypotServer(0, Engine([Camera()]), SERVER_HEADER, b'')
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

        def server_header(path):
            conn = http.client.HTTPConnection('127.0.0.1', server.server_address[1], timeout=5)
            conn.request('GET', path)
            response = conn.getresponse()
            response.read()
            conn.close()
            return response.getheaders()

        with mock.patch.object(dilepis, 'publish'):
            headers = server_header('/cam')
            self.assertEqual([v for k, v in headers if k == 'Server'], ['App-webs/'])
            self.assertEqual(dict(server_header('/other'))['Server'], SERVER_HEADER)


class ConnectionCapTest(unittest.TestCase):

    def test_connections_over_the_cap_are_dropped(self):
        server = dilepis.HoneypotServer(0, ENGINE, SERVER_HEADER, b'', max_connections=1)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        port = server.server_address[1]

        with socket.create_connection(('127.0.0.1', port)) as holder:
            holder.sendall(b'GET / HTTP/1.1\r\n')  # Holds the only slot
            time.sleep(0.2)
            with socket.create_connection(('127.0.0.1', port), timeout=2) as rejected:
                rejected.sendall(b'GET / HTTP/1.0\r\n\r\n')
                try:
                    self.assertEqual(rejected.recv(1024), b'')  # Closed without an answer...
                except ConnectionResetError:
                    pass  # ...or reset, because the request was never read


@unittest.skipUnless(shutil.which('openssl'), 'openssl not available')
class TlsServerTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cert, key = os.path.join(cls.tmp, 'cert.pem'), os.path.join(cls.tmp, 'key.pem')
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                        '-subj', '/CN=localhost', '-keyout', key, '-out', cert],
                       check=True, capture_output=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        cls.server = start(context)
        cls.port = cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        shutil.rmtree(cls.tmp)

    def https_get(self, path):
        context = ssl._create_unverified_context()
        conn = http.client.HTTPSConnection('127.0.0.1', self.port, timeout=5, context=context)
        conn.request('GET', path)
        response = conn.getresponse()
        response.read()
        conn.close()
        return response

    def test_stalled_handshake_does_not_block_others(self):
        published = []
        with mock.patch.object(dilepis, 'publish', published.append):
            stalled = socket.create_connection(('127.0.0.1', self.port))  # TCP only, no ClientHello
            plain = socket.create_connection(('127.0.0.1', self.port))
            plain.sendall(b'GET / HTTP/1.0\r\n\r\n')  # Plain HTTP on a TLS port fails the handshake
            try:
                started = time.monotonic()
                self.assertEqual(self.https_get('/cgi-bin/config.exp').status, 200)
                self.assertLess(time.monotonic() - started, 2)
            finally:
                stalled.close()
                plain.close()
        self.assertEqual(published[0]['rule'], 'CVE_2019_1653')
        self.assertTrue(published[0]['tls'])


if __name__ == '__main__':
    unittest.main()
