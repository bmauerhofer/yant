"""Server: an answer for every request (400/500 instead of a dropped connection), one data-changing job at a time,
origin check on every POST; draw.io: interface names anchored to the end of their line."""
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from switchtopo.server import ScanJob  # noqa: E402
from switchtopo.store import Store  # noqa: E402


class TestEndpoints(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from http.server import ThreadingHTTPServer
        from switchtopo.server import make_handler
        cls.tmp = tempfile.mkdtemp()
        cls.store = Store(os.path.join(cls.tmp, "data"), os.path.join(cls.tmp, "inv.yaml"))
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(cls.store))
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def post(self, path, data, ctype="application/json", origin=None):
        h = {"Content-Type": ctype}
        if origin:
            h["Origin"] = origin
        req = urllib.request.Request(self.base + path, data=data, headers=h, method="POST")
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")

    def test_bad_body_is_400(self):
        code, j = self.post("/api/layout", b"{not json")
        self.assertEqual(code, 400)
        self.assertIn("Invalid request body", j["error"])
        self.assertEqual(self.post("/api/override", b"[1, 2]")[0], 400)               # not an object
        self.assertEqual(self.post("/api/layout/routing", b'{"positions": {"d1": {"x": "a"}}}')[0], 400)

    def test_unexpected_error_is_500_with_message(self):
        with open(os.path.join(self.tmp, "inv.yaml"), "w", encoding="utf-8") as f:
            f.write("seeds: [unclosed\n")                                              # broken YAML
        try:
            req = urllib.request.Request(self.base + "/api/settings")
            with self.assertRaises(urllib.error.HTTPError) as cm:
                urllib.request.urlopen(req)
            self.assertEqual(cm.exception.code, 500)
            self.assertIn("Internal error", json.loads(cm.exception.read())["error"])
        finally:
            os.remove(os.path.join(self.tmp, "inv.yaml"))

    def test_about(self):
        from switchtopo import __version__
        with urllib.request.urlopen(self.base + "/api/about") as r:
            j = json.loads(r.read())
        self.assertEqual((j["name"], j["version"]), ("YANT", __version__))
        self.assertRegex(j["version"], r"^\d+\.\d+\.\d+$")
        self.assertTrue(j["python"])
        with urllib.request.urlopen(self.base + "/static/about.js") as r:
            self.assertEqual(r.status, 200)

    def test_logs_download(self):
        import io
        import zipfile
        with urllib.request.urlopen(self.base + "/api/logs") as r:
            self.assertIn("attachment", r.headers["Content-Disposition"])
            self.assertEqual(r.headers["Content-Type"], "application/zip")
            z = zipfile.ZipFile(io.BytesIO(r.read()))
        self.assertIn("version: ", z.read("about.txt").decode())

    def test_no_framing(self):
        """Clickjacking: no other page may show YANT in a frame."""
        for path in ("/", "/api/about", "/static/app.js"):
            with urllib.request.urlopen(self.base + path) as r:
                self.assertEqual(r.headers["X-Frame-Options"], "DENY", path)
                self.assertIn("frame-ancestors 'none'", r.headers["Content-Security-Policy"], path)
                self.assertEqual(r.headers["X-Content-Type-Options"], "nosniff", path)

    def test_every_post_checks_origin(self):
        body = json.dumps({"positions": {"A": {"x": 1, "y": 2}}}).encode()
        for path in ("/api/layout", "/api/discover", "/api/device-ip", "/api/config/fetch", "/api/poe/refresh"):
            self.assertEqual(self.post(path, body, ctype="text/plain")[0], 403, path)
            self.assertEqual(self.post(path, body, origin="http://evil.example")[0], 403, path)
        self.assertEqual(self.post("/api/layout", body, origin=self.base)[0], 200)
        self.assertEqual(self.store.layout()["positions"], {"A": {"x": 1, "y": 2}})


class TestJobLock(unittest.TestCase):
    def test_one_job_at_a_time(self):
        job = ScanJob()
        self.assertTrue(job.hold("A PoE refresh"))
        self.assertFalse(job._begin("full"))                     # no scan while the PoE refresh saves
        self.assertFalse(job.hold("Archiving / restoring"))
        self.assertIn("PoE refresh", job.busy_text())
        job.release()
        self.assertTrue(job._begin("full"))
        self.assertFalse(job._begin("full"))                     # double click: only one scan
        self.assertFalse(job.hold("A PoE refresh"))
        self.assertIn("scan is already running", job.busy_text())
        job._end()
        self.assertFalse(job.running)
        self.assertTrue(job.hold("x"))
        job.release()

    def test_parallel_start(self):
        job, started = ScanJob(), []
        gate = threading.Barrier(8)

        def go():
            gate.wait()
            started.append(job._begin("full"))
        ts = [threading.Thread(target=go) for _ in range(8)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(started.count(True), 1)


class TestDrawioEndLabels(unittest.TestCase):
    def test_labels_anchored_to_line_ends(self):
        from switchtopo import export_drawio as E
        mx = ET.Element("mxfile")
        p = E.Page(mx, "T", "t")
        p.node("a", "A", "", 0, 0)
        p.node("b", "B", "", 400, 0)
        p.edge("x", "a", "b", "", end_labels=[(-1, "Gi1/0/1", ""), (1, "Te1/1/1<br>10.0.0.1/30", "")],
               ends=((75, 32), (475, 32)))
        cells = {c.get("id"): c for c in mx.iter("mxCell")}
        g0 = cells["t-ex-l0"].find("mxGeometry")
        g1 = cells["t-ex-l1"].find("mxGeometry")
        self.assertEqual((g0.get("x"), g1.get("x")), ("-1", "1"))          # at the ends, not a share of the line
        o0, o1 = g0.find("mxPoint"), g1.find("mxPoint")
        self.assertGreater(int(o0.get("x")), 20)                           # from A towards B
        self.assertLess(int(o1.get("x")), -20)                             # from B towards A
        self.assertEqual((o0.get("y"), o1.get("y")), ("0", "0"))
        self.assertEqual(cells["t-ex-l0"].get("parent"), "t-ex")           # child of the line: moves with it


if __name__ == "__main__":
    unittest.main()
