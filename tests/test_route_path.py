"""Packet path hop by hop (routing view) and the default route summary."""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))
from switchtopo import routing as R  # noqa: E402


class TestPath(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from test_routing import demo_topo
        cls.t = demo_topo(read_routing=True)[0]
        cls.st = R.analyze(cls.t)["statics"]

    def path(self, src, dst):
        return R.path(self.t, src, dst, statics=self.st)

    def test_vlan_source_reached(self):
        p = self.path("VLAN 10", "10.95.0.10")
        self.assertEqual(p["status"], "reached")
        self.assertIn("FHRP active", p["start"])
        self.assertEqual(p["hops"][0]["node"], "CORE-SW1")            # HSRP active of VLAN 10
        self.assertEqual(p["hops"][0]["route"]["proto"], "connected")

    def test_ip_source(self):
        p = self.path("10.1.10.50", "10.1.20.5")
        self.assertEqual((p["status"], p["hops"][0]["node"]), ("reached", "CORE-SW1"))
        self.assertIn("directly connected", p["hops"][-1]["note"])

    def test_loop(self):
        p = self.path("CORE-SW1", "10.88.1.1")
        self.assertEqual(p["status"], "loop")
        self.assertEqual([h["node"] for h in p["hops"]], ["CORE-SW1", "CORE-SW2", "CORE-SW1"])
        self.assertTrue(any("loop" in i["text"].lower() for i in p["hops"][0]["issues"]))

    def test_default_and_null0(self):
        p = self.path("DC-N9K-1", "10.77.1.1")
        self.assertEqual(p["hops"][0]["route"]["prefix"], "0.0.0.0/0")
        self.assertEqual(p["hops"][0]["domain"], "ospf:0")
        self.assertEqual(p["status"], "dropped")
        # the static route that would match is not installed: shown at the hop
        self.assertTrue(any("10.77" in i["text"] for i in p["hops"][1]["issues"]))

    def test_static_overrides_protocol(self):
        p = self.path("CORE-SW2", "10.95.0.10")
        self.assertEqual(p["hops"][0]["route"]["proto"], "static")
        self.assertTrue(p["hops"][0]["issues"])

    def test_l2_switch_uses_gateway(self):
        p = self.path("ACC-SW1", "8.8.8.8")
        self.assertIn("default gateway", p["start"])
        self.assertEqual(p["status"], "left")

    def test_errors(self):
        self.assertEqual(self.path("nonsense", "10.0.0.1")["status"], "error")
        self.assertEqual(self.path("CORE-SW1", "not-an-ip")["status"], "error")

    def test_default_route_summary(self):
        d = R.default_route(self.t)
        self.assertTrue(d["entries"])
        self.assertTrue(all(e["router"] in ("CORE-SW1", "CORE-SW2") for e in d["entries"]))
        self.assertEqual({e["proto"] for e in d["entries"]}, {"static"})
        self.assertIn("default", R.analyze(self.t))


if __name__ == "__main__":
    unittest.main()
