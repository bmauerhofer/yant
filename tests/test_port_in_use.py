"""A second YANT (e.g. the demo) must not share the port of one that is still running: on Windows SO_REUSEADDR
allowed that, and the browser then showed the old instance."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from http.server import BaseHTTPRequestHandler  # noqa: E402

from switchtopo.server import _bind  # noqa: E402


class PortInUse(unittest.TestCase):
    def test_second_instance_gets_another_port(self):
        first, _ = _bind("127.0.0.1", 0, BaseHTTPRequestHandler)
        try:
            port = first.server_address[1]
            second, tried = _bind("127.0.0.1", port, BaseHTTPRequestHandler)
            try:
                self.assertNotEqual(second.server_address[1], port)
                self.assertEqual(tried[0][0], port)
            finally:
                second.server_close()
        finally:
            first.server_close()


if __name__ == "__main__":
    unittest.main()
