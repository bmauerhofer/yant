"""Summary static route to a router that only knows parts of the network: only the unused rest loops (warning)."""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from switchtopo import routing as R  # noqa: E402


def rib(*entries):
    return {"default": [dict(prefix=p, code=c, proto=pr, ad=ad, metric=0, nh=[{"ip": nh, "iface": ifn}] if (nh or ifn) else [])
                        for p, c, pr, ad, nh, ifn in entries]}


def topo(sw_knows):
    gw = {"id": "GW", "label": "GW", "managed": True, "type": "router", "ip": "10.10.12.254",
          "interfaces_ip": {"Vlan12": "10.10.12.254"}, "interfaces_prefix": {"Vlan12": 24},
          "statics": [{"prefix": "0.0.0.0/0", "nh": None, "iface": "Cellular0", "vrf": "default", "ad": 1, "active": True},
                      {"prefix": "10.1.0.0/16", "nh": "10.10.12.252", "iface": None, "vrf": "default", "ad": 1, "active": True}],
          "rib": rib(("0.0.0.0/0", "S*", "static", 1, None, "Cellular0"), ("10.1.0.0/16", "S", "static", 1, "10.10.12.252", None),
                     ("10.10.12.0/24", "C", "connected", 0, None, "Vlan12"))}
    sw = {"id": "SW2", "label": "SW2", "managed": True, "type": "switch", "ip": "10.10.12.252",
          "interfaces_ip": {"Vlan12": "10.10.12.252"}, "interfaces_prefix": {"Vlan12": 24},
          "statics": [{"prefix": "0.0.0.0/0", "nh": "10.10.12.254", "iface": None, "vrf": "default", "ad": 1, "active": True}],
          "rib": rib(("0.0.0.0/0", "S*", "static", 1, "10.10.12.254", None), ("10.10.12.0/24", "C", "connected", 0, None, "Vlan12"),
                     *[(p, "C", "connected", 0, None, "Loopback1") for p in sw_knows])}
    return {"nodes": [gw, sw], "links": []}


class TestPartialLoop(unittest.TestCase):
    def test_partial(self):
        t = topo(["10.1.1.0/30", "10.1.2.0/30"])
        iss = [i for i in R.analyze(t)["statics"]["issues"] if "loop" in i["text"].lower()]
        self.assertEqual(len(iss), 1)
        self.assertEqual(iss[0]["level"], "warn")
        self.assertIn("unused part of 10.1.0.0/16", iss[0]["text"])
        self.assertIn("10.1.1.0/30, 10.1.2.0/30", iss[0]["text"])
        self.assertIn("Null0", iss[0]["text"])
        st = R.analyze(t)["statics"]
        self.assertEqual(R.path(t, "GW", "10.1.1.1", statics=st)["status"], "reached")
        self.assertEqual(R.path(t, "GW", "10.1.99.1", statics=st)["status"], "loop")

    def test_full_loop_stays_critical(self):
        iss = [i for i in R.analyze(topo([]))["statics"]["issues"] if "loop" in i["text"].lower()]
        self.assertEqual(iss[0]["level"], "crit")
        self.assertNotIn("unused part", iss[0]["text"])


if __name__ == "__main__":
    unittest.main()
