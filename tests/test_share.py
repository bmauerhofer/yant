"""Network map as one HTML file (share.py): complete without a server, read only, nothing secret inside."""
import base64
import gzip
import json
import os
import re
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from switchtopo import share  # noqa: E402
from switchtopo.server import make_handler  # noqa: E402
from switchtopo.store import Store  # noqa: E402

INV = """credentials:
- {username: scanuser, password_env: X}
jumphost: {host: 'jump.example.local:2222', username: hopper}
"""


def rib(prefix, proto="connected", ip=None, iface="Vlan1"):
    return {"prefix": prefix, "code": "C" if proto == "connected" else "S", "proto": proto, "ad": 1, "metric": 0,
            "iface": iface, "nh": [{"ip": ip, "iface": iface}]}


TOPO = {"generated": "2026-12-12T10:00:00", "source": "ssh", "seeds": ["10.0.0.2"], "scope": [], "wlc": {}, "timing": {},
        "errors": [{"ip": "10.0.0.9", "error": "via jump.example.local:2222: user scanuser rejected, hopper ok"}],
        "links": [{"id": "l1", "a": "ACC", "b": "CORE", "a_if": "GigabitEthernet1/0/1", "b_if": "GigabitEthernet1/0/2",
                   "members": []}],
        "nodes": [
            {"id": "CORE", "hostname": "CORE", "label": "CORE", "type": "switch", "ip": "10.0.0.2", "managed": True,
             "interfaces_ip": {"Vlan1": "10.0.0.2"}, "gateways": [],
             "rib": {"default": [rib("10.0.0.0/24"), rib("0.0.0.0/0", "static", "10.0.0.1", None)]},
             "arp": [["10.0.0.50", "0011.2233.4455"]], "own_macs": ["0000.0000.0001"]},
            {"id": "ACC", "hostname": "ACC", "label": "ACC </script><script>alert(1)</script>", "type": "switch", "ip": "10.0.0.11",
             "managed": True, "interfaces_ip": {"Vlan1": "10.0.0.11"}, "gateways": ["10.0.0.2"],
             "macs": {"Gi1/0/5": [["0011.2233.4455", "1"]]}},
            {"id": "X", "hostname": "X", "label": "X", "type": "switch", "ip": "10.0.0.9", "managed": False,
             "access": {"status": "auth", "text": "Login failed", "hint": "", "detail": "scanuser@10.0.0.9 via jump.example.local"}}]}


def data_of(html):
    blob = re.search(r'<script type="text/plain" id="yant-data">([^<]+)</script>', html).group(1)
    return json.loads(gzip.decompress(base64.b64decode(blob)))


class ShareTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = cls.tmp.name
        with open(os.path.join(d, "inventory.yaml"), "w", encoding="utf-8") as f:
            f.write(INV)
        cls.store = Store(os.path.join(d, "data"), os.path.join(d, "inventory.yaml"))
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(cls.store))
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.srv.server_address[1]}/api/export/html"
        try:                                        # before the first scan
            urllib.request.urlopen(cls.url)
            cls.empty = 200
        except urllib.error.HTTPError as e:
            cls.empty = e.code
            e.close()
        with open(cls.store.topo_path, "w", encoding="utf-8") as f:
            json.dump(TOPO, f)
        with urllib.request.urlopen(cls.url) as r:
            cls.head = dict(r.headers)
            cls.html = r.read().decode("utf-8")
        cls.data = data_of(cls.html)

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        cls.tmp.cleanup()

    def test_download(self):
        self.assertEqual(self.empty, 404)
        self.assertIn('filename="network-map-2026-12-12.html"', self.head["Content-Disposition"])
        self.assertTrue(self.html.startswith("<!DOCTYPE html>"))
        self.assertEqual(share.filename({"generated": '../x"y'}), "network-map.html")

    def test_one_file(self):
        """No reference to the server or to any other address, every script of the page is inside and in order."""
        self.assertNotIn("/static/", self.html)
        self.assertEqual(re.findall(r'<(?:script|link|img)[^>]*(?:src|href)="(?!data:)', self.html), [])
        index = share._read("index.html")
        names = re.findall(r'<script src="/static/([a-z]+\.js)"', index)
        self.assertNotIn("share.js", names)                     # the normal UI never loads it
        pos = [self.html.index(share._script(share._read(n)).strip()[:200]) for n in ["share.js"] + names]
        self.assertEqual(pos, sorted(pos))
        self.assertEqual(len(re.findall(r"<script\b(?![^>]*text/plain)[^>]*>\n", self.html)), len(names) + 1)
        self.assertEqual(self.html.count("</script>"), len(names) + 2 + index.count("<script>"))    # data + scripts (and the one in the head): nothing ends one early
        self.assertIn("default-src 'none'", self.html)
        self.assertNotIn("connect-src", share.CSP)

    def test_nothing_secret(self):
        txt = json.dumps(self.data)
        for w in ("scanuser", "hopper", "jump.example.local", "stp_log", "own_macs", "fixed_ips"):
            self.assertNotIn(w, txt)
        self.assertIn("10.0.0.9", txt)
        self.assertEqual(self.data["topology"]["errors"][0]["error"], "via (jumphost): user (user) rejected, (user) ok")

    def test_mask_only_whole_words(self):
        m = share._masker({"credentials": [{"username": "admin"}, {"username": "ab"}]})
        self.assertEqual(m("admin administrator ADMIN ab"), "(user) administrator (user) ab")
        self.assertEqual(share._masker({})("admin"), "admin")

    def test_data(self):
        t = self.data["topology"]
        core = next(n for n in t["nodes"] if n["id"] == "CORE")
        self.assertNotIn("rib", core)
        self.assertEqual(core["rib_count"], 2)
        self.assertEqual(t["new_nodes"], [])
        self.assertIn("analysis", t)
        self.assertTrue(t["positions"])
        r = {n["id"]: n for n in self.data["routing"]["nodes"]}
        self.assertEqual(len(r["CORE"]["rib"]["default"]), 2)
        self.assertEqual(r["X"], {"id": "X", "label": "X", "managed": False})
        self.assertEqual(self.data["routing"]["addr"]["10.0.0.2"], "CORE")
        ep = self.data["endpoints"]["items"]
        self.assertEqual([(e["hex"], e["switch"], e["ips"]) for e in ep], [("001122334455", "ACC", ["10.0.0.50"])])
        self.assertEqual(set(self.data["about"]), {"name", "version", "released"})      # no paths, no operating system

    def test_scan_is_not_changed(self):
        full, topo = self.store.full(), self.store.topology()
        before = json.dumps([full, topo], sort_keys=True)
        share.build(full, topo, self.store.inventory(), self.store.data_dir)
        self.assertEqual(json.dumps([full, topo], sort_keys=True), before)


class ReadOnlyTest(unittest.TestCase):
    def test_every_get_of_the_ui_is_known(self):
        """A request the UI sends on its own must be answered by share.js, otherwise the file shows an error."""
        js = share._read("share.js")
        for p in ("topology", "about", "settings", "discover/status", "update", "archives", "endpoints/search",
                  "routing/trace", "routing/path", "routing/table"):
            self.assertIn(f'case "/api/{p}"', js)

    def test_writing_buttons_are_hidden(self):
        css = share._read("style.css")
        block = css[css.index("html.share :is("):]
        for i in ("btn-scan", "btn-archive", "btn-auto", "btn-cfg", "btn-crt", "poe-refresh", "inv-xlsx"):
            self.assertIn("#" + i, block)


if __name__ == "__main__":
    unittest.main()
