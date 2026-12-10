"""Catalyst 9800 wireless controller: polled like a switch (uplinks), HA SSO pair from show chassis / redundancy /
inventory, AP list without a WLC in the scan dialog. AireOS controllers stay skipped."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from switchtopo import parsers as P  # noqa: E402
from switchtopo.analysis import analyze_stacks, device_kind  # noqa: E402
from switchtopo.discovery import _classify_neighbor  # noqa: E402

CHASSIS = """Chassis#   Role    Mac Address     Priority Version  State                 IP
-------------------------------------------------------------------------------------
*1       Active   001e.f6f8.4b00     2      V02     Ready                169.254.10.11
 2       Standby  001e.f6f8.4c00     1      V02     Ready                169.254.10.12
"""
RED = """    Configured Redundancy Mode = sso
     Operating Redundancy Mode = sso
Current Processor Information :
        Current Software state = ACTIVE
Peer Processor Information :
        Current Software state = STANDBY HOT
"""
INV = '''NAME: "Chassis 1", DESCR: "Cisco C9800-40 Wireless Controller"
PID: C9800-40-K9       , VID: V02  , SN: TTM1

NAME: "Chassis 2", DESCR: "Cisco C9800-40 Wireless Controller"
PID: C9800-40-K9       , VID: V02  , SN: TTM2
'''


class TestParsers(unittest.TestCase):
    def test_chassis(self):
        c = P.parse_show_chassis(CHASSIS)
        self.assertEqual([(x["num"], x["role"], x["state"], x["local"]) for x in c],
                         [(1, "Active", "Ready", True), (2, "Standby", "Ready", False)])
        self.assertEqual(P.parse_show_chassis("% Invalid input detected"), [])

    def test_redundancy(self):
        self.assertEqual(P.parse_redundancy(RED)["peer_state"], "STANDBY HOT")
        self.assertEqual(P.parse_redundancy(RED)["mode"], "sso")
        r = P.parse_redundancy("Redundancy Mode (Operational) = SSO\nPeer State = 8  -STANDBY HOT\n")
        self.assertEqual((r["mode"], r["peer_state"]), ("sso", "STANDBY HOT"))

    def test_inventory(self):
        self.assertEqual(P.parse_inventory_chassis(INV), {1: {"model": "C9800-40-K9", "serial": "TTM1"},
                                                          2: {"model": "C9800-40-K9", "serial": "TTM2"}})

    def test_ha(self):
        ha = P.wlc_ha(P.parse_show_chassis(CHASSIS), P.parse_redundancy(RED), P.parse_inventory_chassis(INV))
        self.assertEqual(ha["type"], "ha")
        self.assertTrue(ha["ha"]["ok"])
        self.assertEqual([m["serial"] for m in ha["members"]], ["TTM1", "TTM2"])
        # standby not (yet) hot: shown at the member and not ok
        bad = P.wlc_ha(P.parse_show_chassis(CHASSIS), {"mode": "sso", "peer_state": "STANDBY COLD"}, {})
        self.assertFalse(bad["ha"]["ok"])
        self.assertIn("Standby Cold", bad["members"][1]["state"])
        self.assertIsNone(P.wlc_ha(P.parse_show_chassis(CHASSIS)[:1], {}, {}))     # single controller: no HA

    def test_c9800_only(self):
        self.assertTrue(P.is_c9800("C9800-40-K9"))
        self.assertTrue(P.is_c9800("C9800-CL-K9"))
        self.assertTrue(P.is_c9800(None, "cisco C9800-80-K9 (KATAR) processor"))
        self.assertFalse(P.is_c9800("AIR-CT5520-K9"))                            # AireOS: different CLI
        self.assertEqual(P.device_kind("C9800-40-K9"), "wlc")


class TestCrawlAndAnalysis(unittest.TestCase):
    def test_neighbour_is_followed(self):
        n = {"platform": "cisco C9800-40-K9", "capabilities": ["Router", "Host"]}
        self.assertEqual(_classify_neighbor(n), "wlc")
        self.assertEqual(device_kind({"type": "wlc"}), "wlc")

    def test_ha_warnings(self):
        ha = P.wlc_ha(P.parse_show_chassis(CHASSIS), {"mode": "sso", "peer_state": "STANDBY COLD"}, {})
        topo = {"nodes": [{"id": "WLC", "managed": True, "type": "wlc", "stack": ha}], "links": []}
        st = analyze_stacks(topo)["WLC"]
        self.assertEqual(st["status"], "crit")
        self.assertTrue(any("STANDBY COLD" in w["text"] for w in st["warnings"]))
        ok = P.wlc_ha(P.parse_show_chassis(CHASSIS), P.parse_redundancy(RED), {})
        st = analyze_stacks({"nodes": [{"id": "WLC", "managed": True, "type": "wlc", "stack": ok}], "links": []})["WLC"]
        self.assertEqual((st["status"], st["ha"]["ok"]), ("ok", True))


if __name__ == "__main__":
    unittest.main()
