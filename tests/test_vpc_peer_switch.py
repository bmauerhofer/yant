"""vPC peer-switch check: same STP priority on both peers and root for all VLANs / MST instances (Cisco vPC guidelines)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from switchtopo.analysis import analyze_vpc, vpc_stp_check  # noqa: E402
from switchtopo.parsers import parse_stp_summary  # noqa: E402

MAC = "0200.0000.0a10"      # invented vPC system MAC: with peer-switch both peers use it as bridge ID

SUMMARY = """Switch is in mst mode (IEEE Standard)
Root bridge for: MST0000-MST0001
Port Type Default                        is disable
Bridge Assurance                         is enabled
Loopguard Default                        is disabled
Pathcost method used                     is long
PVST Simulation                          is enabled
vPC peer-switch                          is enabled (operational)
STP-Lite                                 is enabled
"""


def _node(nid, mode="mst", prio=(4096, 4096), peer_switch="enabled (operational)", root=True, role="primary"):
    keys = ["MST0", "MST1"] if mode == "mst" else ["1", "10"]
    inst = {k: {"priority": p, "bridge_mac": MAC, "is_root": root, "root_mac": MAC if root else "0000.0000.0001",
                "ports": {}} for k, p in zip(keys, prio)}
    summ = {"mode": mode}
    if peer_switch:
        summ["peer_switch"] = peer_switch
    return {"id": nid, "managed": True, "stp": {"mode": mode, "summary": summ, "instances": inst},
            "vpc": {"enabled": True, "domain": 10, "peer_status": "peer adjacency formed ok", "keepalive": "peer is alive",
                    "consistency": "success", "type2": "success", "role": role,
                    "peer_link": {"port": "Port-channel1", "status": "up", "vlans": "1"}, "vpcs": []}}


class Parser(unittest.TestCase):
    def test_peer_switch_operational(self):
        s = parse_stp_summary(SUMMARY)
        self.assertEqual(s["mode"], "mst")
        self.assertEqual(s["peer_switch"], "enabled (operational)")

    def test_peer_switch_disabled_and_missing(self):
        self.assertEqual(parse_stp_summary("Switch is in rapid-pvst mode\nvPC peer-switch     is disabled\n")["peer_switch"],
                         "disabled")
        self.assertNotIn("peer_switch", parse_stp_summary("Switch is in rapid-pvst mode\n"))


class Check(unittest.TestCase):
    def dom(self, a, b):
        return analyze_vpc({"nodes": [a, b], "links": []})["domains"][0]

    def test_mst_different_priority_is_critical(self):
        d = self.dom(_node("N1", prio=(4096, 4096)), _node("N2", prio=(8192, 8192), role="secondary"))
        c = d["stp_check"]
        self.assertEqual((c["level"], c["label"]), ("crit", "vPC-Error"))
        self.assertEqual(d["status"], "crit")
        w = next(w for w in d["warnings"] if "peer-switch" in w["text"])
        self.assertEqual(w["level"], "crit")
        self.assertIn("a loop in all MST instances except MST0", w["text"])
        self.assertIn("vPC domain 10", w["text"])
        self.assertEqual("peer-switch operational on both · MST on both · priority 4096 vs 8192 (MST0, MST1)",
                         w["detail"]["facts"])
        self.assertIn("spanning-tree mst 0-1 priority 4096", w["detail"]["fix"])
        self.assertTrue(w["detail"]["url"].startswith("https://www.cisco.com/"))
        self.assertEqual(c["rows"]["N2"]["priority"], "8192")

    def test_rapid_pvst_different_priority_is_warning(self):
        c = vpc_stp_check("10", _node("N1", mode="rapid-pvst", prio=(4096, 4096)),
                          _node("N2", mode="rapid-pvst", prio=(8192, 8192)))
        self.assertEqual((c["level"], c["label"]), ("warn", "vPC-Warning"))
        self.assertNotIn("MST0", c["text"])
        self.assertIn("VLAN 1,10", c["diff"])

    def test_same_priority_with_mst_is_ok(self):
        d = self.dom(_node("N1"), _node("N2", role="secondary"))
        self.assertEqual(d["stp_check"]["level"], "ok")
        self.assertEqual(d["status"], "ok")
        self.assertTrue(d["stp_check"]["root_all"])

    def test_without_peer_switch_no_check(self):
        """MST with primary / secondary root and no peer-switch is the classic setup: no finding."""
        a = _node("N1", prio=(4096, 4096), peer_switch="disabled")
        b = _node("N2", prio=(8192, 8192), peer_switch=None, root=False, role="secondary")
        d = self.dom(a, b)
        self.assertIsNone(d["stp_check"])
        self.assertEqual(d["status"], "ok")

    def test_not_root_everywhere_is_warning(self):
        a, b = _node("N1"), _node("N2", role="secondary")
        for n in (a, b):
            n["stp"]["instances"]["MST1"].update(is_root=False, root_mac="0000.0000.0001")
        c = vpc_stp_check("10", a, b)
        self.assertEqual(c["level"], "warn")
        self.assertIn("not root for MST1", c["text"])
        self.assertFalse(c["root_all"])


if __name__ == "__main__":
    unittest.main()
