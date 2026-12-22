import io
import unittest
from unittest import mock
from http.client import HTTPMessage

import request as request_module
from request import Request, read_body


def headers(**values) -> HTTPMessage:
    message = HTTPMessage()
    for name, value in values.items():
        message[name.replace('_', '-')] = value
    return message


class ReadBodyTest(unittest.TestCase):

    def test_content_length(self):
        self.assertEqual(read_body(io.BytesIO(b'abcdef'), headers(Content_Length='3')), (b'abc', False))

    def test_missing_or_invalid_length_is_empty(self):
        self.assertEqual(read_body(io.BytesIO(b'abc'), headers()), (b'', False))
        self.assertEqual(read_body(io.BytesIO(b'abc'), headers(Content_Length='x')), (b'', False))
        self.assertEqual(read_body(io.BytesIO(b'abc'), headers(Content_Length='-5')), (b'', False))

    def test_chunked(self):
        raw = b'4\r\nWiki\r\n5;ext=1\r\npedia\r\n0\r\n\r\n'
        self.assertEqual(read_body(io.BytesIO(raw), headers(Transfer_Encoding='chunked')), (b'Wikipedia', False))

    def test_oversize_is_truncated(self):
        with mock.patch.object(request_module, 'MAX_BODY', 4):
            self.assertEqual(read_body(io.BytesIO(b'abcdef'), headers(Content_Length='6')), (b'abcd', True))
            chunked = io.BytesIO(b'6\r\nabcdef\r\n0\r\n\r\n')
            self.assertEqual(read_body(chunked, headers(Transfer_Encoding='chunked')), (b'abcd', True))

    def test_read_error_returns_empty_body(self):
        class Broken:
            def read(self, size):
                raise TimeoutError

        self.assertEqual(read_body(Broken(), headers(Content_Length='3')), (b'', False))


class RequestTest(unittest.TestCase):

    def test_helpers(self):
        request = Request('PUT', '/a/%252e%252e/b?x=1&y=$(id)', headers=headers(Cookie='a=1; b=2=3'),
                          body='k=v%3Bw&k=2')
        self.assertEqual(request.path_only, '/a/%252e%252e/b')
        self.assertEqual(request.unquoted_path, '/a/../b?x=1&y=$(id)')
        self.assertEqual(request.query, {'x': ['1'], 'y': ['$(id)']})
        self.assertEqual(request.form, {'k': ['v;w', '2']})
        self.assertEqual(request.cookies, {'a': ['1'], 'b': ['2=3']})
        self.assertIsNone(request.json)
        self.assertEqual(request.json_strings, [])

    def test_json_strings_are_flattened_in_order(self):
        request = Request('POST', '/', body='{"a": "1", "b": [2, "3", {"c": "4"}], "d": null}')
        self.assertEqual(request.json_strings, ['1', '3', '4'])

    def test_get_dict(self):
        record = Request('PUT', '/x', body='data', dst_port=8080, tls=True).get_dict()
        self.assertEqual(record['post_body'], 'data')
        self.assertEqual((record['dst_port'], record['tls'], record['request_type']), (8080, True, 'PUT'))
        self.assertNotIn('post_body', Request('GET', '/').get_dict())
        self.assertEqual(Request('POST', '/').get_dict()['post_body'], '')


if __name__ == '__main__':
    unittest.main()
