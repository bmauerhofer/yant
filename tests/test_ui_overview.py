"""Overview page, command bar and Devices tab: the scripts are part of the page (in the right order, served by the
server, inside the exported HTML file), and the data they read is not dropped from the exported file."""
import os
import re
import sys
import tempfile
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from switchtopo import share  # noqa: E402
from switchtopo.server import make_handler  # noqa: E402
from switchtopo.store import Store  # noqa: E402

NEW = ("overview.js", "palette.js", "devtree.js")


class TestPage(unittest.TestCase):
    def setUp(self):
        self.index = share._read("index.html")
        self.names = re.findall(r'<script src="/static/([a-z]+\.js)"', self.index)

    def test_scripts_in_order(self):
        for n in NEW:
            self.assertIn(n, self.names)
        pos = {n: self.names.index(n) for n in self.names}
        # they use findingsAll / linkSpeed (look.js), repItems (report.js), epHits (locate.js) and wrap render()
        for need in ("app.js", "look.js", "report.js", "locate.js", "views.js"):
            self.assertLess(pos[need], pos["overview.js"])
        self.assertLess(pos["overview.js"], pos["palette.js"])
        self.assertLess(pos["palette.js"], pos["devtree.js"])     # devtree.js calls palReveal

    def test_page_parts(self):
        tabs = re.findall(r'<button data-view="([a-z]+)"', self.index)
        self.assertEqual(tabs[0], "overview")                      # first tab
        for i in ("lay-tab-l", "lay-tab-d", "layers-hd", "dt-body", "ptab", "markbar", "layers-cnt"):
            self.assertIn(f'id="{i}"', self.index)
        # the devices list sits inside the panel that is dragged, the port table on the plan
        panel = self.index[self.index.index('id="layers"'):self.index.index('id="ptab"')]
        self.assertIn('id="dt-body"', panel)

    def test_command_bar_hooks(self):
        js = share._read("palette.js")
        for f in ("searchHits", "renderHits", "pickHit", "epQuery", "epHits", "render"):
            self.assertRegex(js, rf"\b{f} = function")
        for c in ("go", "vlan", "locate", "ports", "path", "fail"):
            self.assertIn(f'["{c}", ', js)

    def test_no_scan_button_in_the_file(self):
        self.assertIn('SHARED ? "" :', share._read("overview.js"))

    def test_exported_file_keeps_what_the_new_parts_read(self):
        for k in ("int_status", "ifstats", "trunks", "poe"):
            self.assertNotIn(k, share.NODE_DROP)


class TestServed(unittest.TestCase):
    def test_static_files(self):
        with tempfile.TemporaryDirectory() as d:
            store = Store(os.path.join(d, "data"), os.path.join(d, "inventory.yaml"))
            srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(store))
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                for n in NEW:
                    with urllib.request.urlopen(f"http://127.0.0.1:{srv.server_address[1]}/static/{n}") as r:
                        self.assertEqual(r.status, 200)
                        self.assertIn("javascript", r.headers["Content-Type"])
                        self.assertIn(b'"use strict";', r.read())
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
