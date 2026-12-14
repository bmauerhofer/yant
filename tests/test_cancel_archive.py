"""Cancel / skip during a scan, archive the network map and restore it, CSRF check of these endpoints."""
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))
from switchtopo.collector import DemoSession  # noqa: E402
from switchtopo.discovery import Discovery, ScanCancelled, RAW_FILE  # noqa: E402
from switchtopo.store import ARCHIVE_DIR, Store  # noqa: E402

DEMO = os.path.join(ROOT, "demo")


def _inv():
    with open(os.path.join(DEMO, "inventory.demo.yaml"), encoding="utf-8") as f:
        return yaml.safe_load(f)


class TestCancelSkip(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import runpy
        runpy.run_path(os.path.join(DEMO, "generate_demo.py"), run_name="__main__")

    def setUp(self):
        DemoSession._calls.clear()
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        DemoSession._calls.clear()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_cancel_mid_scan(self):
        box = {}

        def progress(msg):              # cancel as soon as the first device is done
            if msg.lstrip().startswith("✓") and "d" in box:
                box["d"].cancel()
        d = box["d"] = Discovery(_inv(), demo_dir=DEMO, progress=progress)
        with self.assertRaises(ScanCancelled):
            d.run(self.tmp)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, RAW_FILE)))      # nothing saved
        self.assertTrue(d.cancelled.is_set())
        self.assertFalse(d._open)                                               # sessions closed

    def test_skip_device(self):
        d = Discovery(_inv(), demo_dir=DEMO, progress=lambda m: None)
        d.stat["active"]["10.0.0.12"] = {"host": "ACC-SW2", "cmd": "login", "since": 0}
        self.assertTrue(d.skip("10.0.0.12"))
        self.assertFalse(d.skip("10.0.0.12"))                                   # only once
        d.stat["active"].clear()
        topo = d.run(self.tmp)
        n = {x["id"]: x for x in topo["nodes"]}
        self.assertFalse(n["ACC-SW2"].get("managed"))
        self.assertEqual(n["ACC-SW2"]["access"]["status"], "skipped")
        self.assertTrue(n["CORE-SW1"]["managed"])


class TestArchive(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.data = os.path.join(self.tmp, "data")
        self.store = Store(self.data, os.path.join(self.tmp, "inv.yaml"))
        self._fill("2026-11-24T08:05:00", ["SW1", "SW2"])

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _fill(self, generated, ids):
        with open(os.path.join(self.data, "topology.json"), "w", encoding="utf-8") as f:
            json.dump({"generated": generated, "nodes": [{"id": i, "managed": True} for i in ids] + [{"id": "AP"}],
                       "links": []}, f)
        with open(os.path.join(self.data, "layout.json"), "w") as f:
            f.write('{"positions": {"SW1": {"x": 1, "y": 2}}}')
        os.makedirs(os.path.join(self.data, "raw"), exist_ok=True)
        with open(os.path.join(self.data, "raw", "x.txt"), "w") as f:
            f.write("raw")
        with open(os.path.join(self.data, "known_hosts"), "w") as f:
            f.write("jump ssh-ed25519 AAAA")

    def test_archive_and_restore(self):
        meta = self.store.archive("  Kunde A / Standort 1  ")
        self.assertEqual(meta["name"], "Kunde A / Standort 1")
        self.assertEqual((meta["switches"], meta["devices"], meta["generated"]), (2, 3, "2026-11-24T08:05:00"))
        self.assertRegex(meta["archived_at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d$")
        self.assertFalse(self.store.has_data())
        self.assertIsNone(self.store.topology())
        self.assertTrue(os.path.exists(os.path.join(self.data, "known_hosts")))   # trusted host keys stay
        self.assertEqual([a["name"] for a in self.store.archives()], ["Kunde A / Standort 1"])
        # new scan, then restore the old map: the new one is archived first
        self._fill("2026-12-02T10:00:00", ["NEW"])
        os.remove(os.path.join(self.data, "known_hosts"))
        res = self.store.restore(meta["id"])
        self.assertEqual(res["archived_current"]["name"], "Before restoring Kunde A / Standort 1")
        self.assertEqual(self.store.topology()["generated"], "2026-11-24T08:05:00")
        self.assertTrue(os.path.exists(os.path.join(self.data, "raw", "x.txt")))
        lst = self.store.archives()                    # the restored archive stays in the list, marked as open
        self.assertEqual(sorted(a["name"] for a in lst), ["Before restoring Kunde A / Standort 1", "Kunde A / Standort 1"])
        self.assertEqual([a["name"] for a in lst if a["open"]], ["Kunde A / Standort 1"])
        self.assertEqual(self.store.opened_from(), meta["id"])
        self.assertTrue(self.store.restore(meta["id"]).get("already_open"))     # no copy over the open map

    def test_save_back_and_switch(self):
        a = self.store.archive("A")
        self._fill("2026-12-01T10:00:00", ["B1", "B2", "B3"])
        b = self.store.archive("B")
        self.store.restore(a["id"])                    # map empty: nothing archived first
        self.assertEqual(len(self.store.archives()), 2)
        # change the opened map, then open B: A is saved back (same entry, new content), no third archive
        with open(os.path.join(self.data, "layout.json"), "w") as f:
            f.write('{"positions": {"SW1": {"x": 99, "y": 2}}}')
        res = self.store.restore(b["id"])
        self.assertTrue(res["archived_current"]["updated"])
        self.assertEqual(res["archived_current"]["id"], a["id"])
        lst = {x["name"]: x for x in self.store.archives()}
        self.assertEqual(sorted(lst), ["A", "B"])
        self.assertTrue(lst["B"]["open"])
        with open(os.path.join(self.data, ARCHIVE_DIR, a["id"], "layout.json")) as f:
            self.assertIn('"x": 99', f.read())
        self.assertEqual(self.store.topology()["generated"], "2026-12-01T10:00:00")
        # a new name makes a new archive, B stays as it was
        c = self.store.archive("B – copy")
        self.assertNotEqual(c["id"], b["id"])
        self.assertFalse(c.get("updated"))
        self.assertEqual(len(self.store.archives()), 3)
        self.assertIsNone(self.store.opened_from())
        self.assertFalse(any(n.startswith(".") for n in os.listdir(os.path.join(self.data, ARCHIVE_DIR))))

    def test_delete_archive(self):
        a = self.store.archive("A")
        self._fill("2026-12-01T10:00:00", ["B1"])
        b = self.store.archive("B")
        self.store.restore(a["id"])                    # A is open
        self.assertEqual(self.store.delete_archive(b["id"])["deleted"]["name"], "B")
        self.assertEqual([x["name"] for x in self.store.archives()], ["A"])
        self.store.delete_archive(a["id"])              # the open one: the map stays, as a map of its own
        self.assertEqual(self.store.archives(), [])
        self.assertTrue(self.store.has_data())
        self.assertIsNone(self.store.opened_from())
        self.assertEqual(os.listdir(os.path.join(self.data, ARCHIVE_DIR)), [])        # nothing left behind
        for bad in ("../data", "..", ".old-x", "nope", ""):
            with self.assertRaises(ValueError):
                self.store.delete_archive(bad)

    def test_discard_data(self):
        a = self.store.archive("A")
        self.store.restore(a["id"])
        res = self.store.discard_data()
        self.assertGreater(res["deleted"], 0)
        self.assertFalse(self.store.has_data())
        self.assertIsNone(self.store.topology())
        self.assertTrue(os.path.exists(os.path.join(self.data, "known_hosts")))   # trusted host keys stay
        self.assertEqual([x["name"] for x in self.store.archives()], ["A"])         # archives stay, none open
        self.assertFalse(self.store.archives()[0]["open"])
        self.assertEqual(os.listdir(os.path.join(self.data, ARCHIVE_DIR)), [a["id"]])
        with self.assertRaises(ValueError):             # nothing left to delete
            self.store.discard_data()

    def test_invalid(self):
        with self.assertRaises(ValueError):
            self.store.archive("   ")
        for bad in ("../data", "..", "nope", ""):
            with self.assertRaises(ValueError):
                self.store.restore(bad)
        self.store.archive("x")
        with self.assertRaises(ValueError):             # nothing left to archive
            self.store.archive("y")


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

    def post(self, path, body, ctype="application/json", origin=None):
        h = {"Content-Type": ctype}
        if origin:
            h["Origin"] = origin
        req = urllib.request.Request(self.base + path, data=json.dumps(body).encode(), headers=h, method="POST")
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")

    def test_csrf_and_archive(self):
        with open(os.path.join(self.store.data_dir, "topology.json"), "w") as f:
            f.write('{"generated": "2026-12-02T09:00:00", "nodes": [], "links": []}')
        self.assertEqual(self.post("/api/archive", {"name": "a"}, ctype="text/plain")[0], 403)
        self.assertEqual(self.post("/api/archive", {"name": "a"}, origin="http://evil.example")[0], 403)
        self.assertTrue(self.store.has_data())
        code, j = self.post("/api/archive", {"name": "a"}, origin=self.base)
        self.assertEqual(code, 200, j)
        self.assertFalse(self.store.has_data())
        with urllib.request.urlopen(self.base + "/api/archives") as r:
            lst = json.loads(r.read())
        self.assertEqual(([a["name"] for a in lst["archives"]], lst["has_data"]), (["a"], False))
        self.assertEqual(self.post("/api/discover/cancel", {})[0], 409)          # no scan running
        aid = lst["archives"][0]["id"]
        self.assertEqual(self.post("/api/archive/delete", {"id": aid}, ctype="text/plain")[0], 403)
        self.assertEqual(self.post("/api/archive/delete", {"id": aid}, origin=self.base)[0], 200)
        self.assertEqual(self.store.archives(), [])
        # delete scan data: only with confirm, never from another page
        with open(os.path.join(self.store.data_dir, "topology.json"), "w") as f:
            f.write('{"generated": "2026-12-02T09:00:00", "nodes": [], "links": []}')
        self.assertEqual(self.post("/api/data/discard", {"confirm": True}, origin="http://evil.example")[0], 403)
        self.assertEqual(self.post("/api/data/discard", {})[0], 400)
        self.assertTrue(self.store.has_data())
        self.assertEqual(self.post("/api/data/discard", {"confirm": True})[0], 200)
        self.assertFalse(self.store.has_data())
        self.assertEqual(self.post("/api/data/discard", {"confirm": True})[0], 400)   # nothing left


if __name__ == "__main__":
    unittest.main()
