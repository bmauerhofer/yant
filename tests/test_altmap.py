"""Displays Blocks / Tree: what was moved by hand is checked, stored apart from the plan and survives a scan;
dark mode: button, early class and script are part of the page and of the exported HTML file."""
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))
from switchtopo import share  # noqa: E402
from switchtopo.server import alt_layout, make_handler  # noqa: E402
from switchtopo.store import Store  # noqa: E402
from test_share import INV, TOPO  # noqa: E402

ALT = {"blocks": {"box": {"CORE": {"x": 10, "y": 20, "w": 400, "h": 300}}, "free": {"FW": {"x": 1, "y": 2}}, "order": {"CORE": ["B", "A"]}, "member": {"FW": "CORE"}},
       "tree": {"x": {"CORE": 50}}}


class TestAlt(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        inv = os.path.join(cls.tmp, "inv.yaml")
        with open(inv, "w", encoding="utf-8") as f:
            f.write(INV)
        cls.store = Store(os.path.join(cls.tmp, "data"), inv)
        cls.store.save_topology(json.loads(json.dumps(TOPO)))
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(cls.store))
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def post(self, path, obj):
        req = urllib.request.Request(self.base + path, data=json.dumps(obj).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req) as r:
                return r.status
        except urllib.error.HTTPError as e:
            e.read()
            return e.code

    def test_stored_apart_from_the_plan(self):
        plan = self.store.full()["positions"]
        self.assertEqual(self.post("/api/layout/alt", {"alt": ALT}), 200)
        full = self.store.full()
        self.assertEqual(full["positions"], plan)
        self.assertEqual(full["alt_layout"]["blocks"]["box"]["CORE"], {"x": 10.0, "y": 20.0, "w": 400.0, "h": 300.0})
        self.assertEqual(full["alt_layout"]["blocks"]["member"], {"FW": "CORE"})      # put into the block by hand
        self.assertEqual(full["alt_layout"]["blocks"]["order"], {"CORE": ["B", "A"]})
        self.assertEqual(full["alt_layout"]["tree"]["x"], {"CORE": 50.0})
        self.store.save_topology(json.loads(json.dumps(TOPO)))                     # a new scan
        self.assertEqual(self.post("/api/layout", {"positions": plan}), 200)       # a device moved in the plan
        self.assertEqual(self.post("/api/layout/auto", {}), 200)                   # the plan arranged automatically
        self.assertEqual(self.store.full()["alt_layout"], full["alt_layout"])

    def test_bad_values_are_refused(self):
        for bad in ({"blocks": {"box": {"A": {"x": "a", "y": 1}}}}, {"blocks": {"box": {"A": {"x": 1}}}}, {"blocks": {"order": {"A": "B"}}}, {"blocks": {"member": ["A"]}},
                    {"tree": {"x": {"A": float("inf")}}}, {"tree": {"x": {"A": float("nan")}}}, {"tree": [1]}, [1]):
            self.assertEqual(self.post("/api/layout/alt", {"alt": bad}), 400, bad)

    def test_empty_is_automatic(self):
        self.assertEqual(alt_layout(None), {"blocks": {"box": {}, "free": {}, "order": {}, "inet": {}, "member": {}}, "tree": {"x": {}, "inet": {}}})

    def test_page(self):
        with urllib.request.urlopen(self.base + "/") as r:
            page = r.read().decode("utf-8")
        for part in ('id="btn-theme"', 'classList.add("dark")', "/static/theme.js", "/static/altmap.js"):
            self.assertIn(part, page)

    def test_datacenter_block(self):
        """Core on top, branches, panels and bundled lines: the parts are there and used, also by the focus."""
        web = os.path.join(ROOT, "switchtopo", "web")
        with open(os.path.join(web, "altmap.js"), encoding="utf-8") as f:
            js = f.read()
        for part in ("function altDcCore(", "function altDcBox(", "function altTrunks(", "if (dcTree) altDcCore(",
                     "Switches on the core", "Other devices", "Management"):
            self.assertIn(part, js)
        with open(os.path.join(web, "style.css"), encoding="utf-8") as f:
            css = f.read()
        for part in (".altpanel-t", ".altpanel.mg", ".alttrunk.fx.ok"):
            self.assertIn(part, css)
        with open(os.path.join(web, "look.js"), encoding="utf-8") as f:
            self.assertIn("alttrunk.bad", f.read())             # "highlight findings" keeps faulty bundled lines visible

    def test_in_the_html_file(self):
        self.store.save_layout(dict(self.store.layout(), alt=alt_layout(ALT)))
        with urllib.request.urlopen(self.base + "/api/export/html") as r:
            page = r.read().decode("utf-8")
        self.assertNotIn('src="/static/', page)
        for part in ("function altBuild()", "function themeSet(", 'id="btn-theme"'):
            self.assertIn(part, page)
        self.assertIn("/api/layout/alt", share._read("share.js"))                  # moving there: only on the screen


if __name__ == "__main__":
    unittest.main()
