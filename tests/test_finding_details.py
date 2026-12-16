"""Details (facts, why, recommendation, source) for loop, STP root, FHRP and interface-error findings; LLDP note."""
import os
import unittest

import yaml

from switchtopo.analysis import analyze, analyze_lldp
from switchtopo.collector import DemoSession
from switchtopo.discovery import Discovery

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INV = yaml.safe_load(open(os.path.join(ROOT, "demo", "inventory.demo.yaml")))


class Details(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        DemoSession._calls.clear()
        cls.topo = Discovery(INV, demo_dir=os.path.join(ROOT, "demo"), progress=lambda m: None).run()
        tiers = {n["id"]: 3 if n["id"].startswith("ACC") else 1 for n in cls.topo["nodes"]}
        cls.A = analyze(cls.topo, tiers=tiers)
        DemoSession._calls.clear()

    def test_loops(self):
        areas = self.A["loops"]["areas"]
        self.assertTrue(areas)
        for a in areas:
            self.assertTrue(a["detail"]["facts"] and a["detail"]["why"] and a["detail"]["fix"])
            self.assertIn("cisco.com", a["detail"]["url"])
        vl50 = next(a for a in areas if a["title"] == "Loop in VLAN 50")
        self.assertIn("bpdufilter", vl50["detail"]["fix"])

    def test_root_on_access(self):
        rf = self.A["stp"]["root_findings"]
        self.assertEqual([w["text"] for w in rf], ["STP VLAN 69: root bridge ACC-SW3 is an access switch"])
        self.assertIn("not configured", rf[0]["detail"]["facts"])
        self.assertIn("root primary", rf[0]["detail"]["fix"])

    def test_fhrp_root(self):
        w = next(w for w in self.A["fhrp"]["warnings"] if "VLAN 35" in w["text"] and "STP root" in w["text"])
        self.assertIn("STP root CORE-SW2", w["detail"]["facts"])

    def test_errors(self):
        e = self.A["errors"]["nodes"]
        self.assertIn("duplex", e["ACC-SW2"]["detail"]["why"])
        self.assertIn("CRC", e["CORE-SW1"]["detail"]["facts"][0])
        self.assertTrue(e["CORE-SW1"]["detail"]["fix"].startswith("Replace the patch cable and check the SFP"))

    def test_lldp_note(self):
        w = self.A["lldp"]["warnings"][0]
        self.assertEqual(w["level"], "info")
        self.assertIn("CORE-SW1", self.A["lldp"]["off"])
        self.assertNotIn("WLC-9800", self.A["lldp"]["off"])        # the wireless controller is no switch
        self.assertIn("lldp run", w["detail"]["fix"])

    def test_lldp_nxos_and_none(self):
        topo = {"nodes": [{"id": "N1", "managed": True, "lldp_off": True, "os": "nxos", "type": "switch"},
                          {"id": "S1", "managed": True, "lldp_off": False}]}
        r = analyze_lldp(topo)
        self.assertEqual(r["off"], ["N1"])
        self.assertIn("feature lldp", r["warnings"][0]["detail"]["fix"])
        self.assertEqual(analyze_lldp({"nodes": []})["warnings"], [])


if __name__ == "__main__":
    unittest.main()
