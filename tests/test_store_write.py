"""Safe writing (atomic, lock), inventory.yaml keeps comments, gzip answers, layout groups, routing positions."""
import gzip
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))
import yaml  # noqa: E402
from switchtopo import layout as L  # noqa: E402
from switchtopo.store import Store, atomic_write, update_inventory  # noqa: E402

HAND = """# my site
seeds:
  - 10.0.0.1   # core switch
# login
username: admin
devices:
  - hostname: FW-01   # the firewall
    ip: 10.0.0.1
    name: FW-01
# end of file
"""


class TestWrite(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def test_atomic(self):
        p = os.path.join(self.d, "x.json")
        atomic_write(p, "old")
        atomic_write(p, "new")
        self.assertEqual(open(p).read(), "new")
        self.assertEqual([f for f in os.listdir(self.d) if f.endswith(".part")], [])

    def test_inventory_keeps_comments(self):
        p = os.path.join(self.d, "inv.yaml")
        open(p, "w").write(HAND)
        cur = yaml.safe_load(HAND)
        cur["scan_mode"] = "cdp"
        cur["devices"].append({"hostname": "ACC-SW1", "tier": "core"})
        update_inventory(p, cur)
        txt = open(p).read()
        for c in ("# my site", "# core switch", "# login", "# end of file"):
            self.assertIn(c, txt)
        self.assertEqual(yaml.safe_load(txt), cur)
        # removing a key
        del cur["scan_mode"]
        update_inventory(p, cur)
        self.assertNotIn("scan_mode", open(p).read())
        self.assertEqual(yaml.safe_load(open(p).read()), cur)

    def test_inventory_fallback(self):
        p = os.path.join(self.d, "inv.yaml")
        open(p, "w").write("a: 1\na: 2\n")          # duplicate keys: written as a whole
        update_inventory(p, {"a": 3})
        self.assertEqual(yaml.safe_load(open(p).read()), {"a": 3})

    def test_parallel_saves_lose_nothing(self):
        from switchtopo.server import _set_device_ip, _set_device_tier
        shutil.copy(os.path.join(ROOT, "demo", "inventory.demo.yaml"), os.path.join(self.d, "inv.yaml"))
        st = Store(self.d, os.path.join(self.d, "inv.yaml"))
        ts = [threading.Thread(target=_set_device_tier, args=(st, f"SW{i}", "access")) for i in range(15)] + \
             [threading.Thread(target=_set_device_ip, args=(st, f"IP{i}", f"10.9.0.{i + 1}")) for i in range(15)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        names = {e.get("hostname") for e in st.inventory()["devices"]}
        self.assertTrue({f"SW{i}" for i in range(15)} <= names and {f"IP{i}" for i in range(15)} <= names)


class TestLayout(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from test_routing import demo_topo
        cls.t = demo_topo()[0]

    def test_not_polled_row(self):
        info = L.tier_info(self.t, {"x": 1})
        for i in ("DIST-OLD", "BRANCH-SW1"):
            self.assertEqual(info[i]["tier"], L.NOT_POLLED, i)
        pos = L.auto_layout(self.t, {"x": 1})
        self.assertGreater(pos["DIST-OLD"]["y"], pos["ACC-SW1"]["y"])

    def test_access_under_parent(self):
        pos = L.auto_layout(self.t, {"x": 1})
        cx = lambda i: pos[i]["x"] + L.node_width(next(n for n in self.t["nodes"] if n["id"] == i)) / 2  # noqa: E731
        # the not-polled switch hanging off ACC-SW1 stands closer to ACC-SW1 than to ACC-SW3
        self.assertLess(abs(cx("ACC-SW5") - cx("ACC-SW1")), abs(cx("ACC-SW5") - cx("ACC-SW3")))


class TestServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from switchtopo.server import make_handler, _bind
        cls.d = tempfile.mkdtemp()
        shutil.copy(os.path.join(ROOT, "demo", "inventory.demo.yaml"), os.path.join(cls.d, "inv.yaml"))
        cls.store = Store(cls.d, os.path.join(cls.d, "inv.yaml"))
        from test_routing import demo_topo
        cls.store.save_topology(demo_topo()[0])
        cls.httpd, _ = _bind("127.0.0.1", 18765, make_handler(cls.store, os.path.join(ROOT, "demo"), None))
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        shutil.rmtree(cls.d, ignore_errors=True)

    def url(self, p):
        return f"http://127.0.0.1:{self.port}{p}"

    def test_gzip(self):
        r = urllib.request.urlopen(urllib.request.Request(self.url("/api/topology"), headers={"Accept-Encoding": "gzip"}))
        self.assertEqual(r.headers.get("Content-Encoding"), "gzip")
        data = json.loads(gzip.decompress(r.read()))
        self.assertIn("nodes", data)
        r2 = urllib.request.urlopen(self.url("/api/topology"))
        self.assertIsNone(r2.headers.get("Content-Encoding"))

    def test_routing_positions_survive_scan(self):
        req = urllib.request.Request(self.url("/api/layout/routing"), data=json.dumps({"positions": {"d:ospf:0": {"x": 10, "y": 20}}}).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
        urllib.request.urlopen(req).read()
        from test_routing import demo_topo
        self.store.save_topology(demo_topo()[0])            # a new scan keeps the hand-made arrangement
        self.assertEqual(self.store.full()["routing_pos"], {"d:ospf:0": {"x": 10.0, "y": 20.0}})


if __name__ == "__main__":
    unittest.main()
