"""Tier assignment (core / distribution / access) with source, confidence and reasons."""
import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))
from switchtopo import layout as L  # noqa: E402
from switchtopo.server import _set_device_tier  # noqa: E402
from switchtopo.store import Store  # noqa: E402

NO_NAMES = {"tiers": {"core": "", "distribution": "", "access": ""}}


class TestTiers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from test_routing import demo_topo
        cls.t = demo_topo()[0]

    def test_names(self):
        info = L.tier_info(self.t, {"seeds": ["x"]})
        self.assertEqual((info["CORE-SW1"]["tier"], info["CORE-SW1"]["source"], info["CORE-SW1"]["confidence"]), (1, "name", "high"))
        self.assertEqual(info["DIST-SVL"]["tier"], 2)
        self.assertEqual(info["ACC-SW1"]["tier"], 3)
        self.assertEqual(info["WAN-RTR1"]["tier"], 0)
        self.assertEqual(L.tiers(self.t, {"seeds": ["x"]})["ACC-SW2"], 3)

    def test_signals_without_names(self):
        # no naming convention: the tiers come from routing, HSRP, STP root, endpoint ports and PoE
        info = L.tier_info(self.t, NO_NAMES)
        for c in ("CORE-SW1", "CORE-SW2"):
            self.assertEqual(info[c]["tier"], 1, info[c])
            self.assertEqual(info[c]["source"], "signals")
            self.assertTrue(any("STP root" in r or "first hop" in r for r in info[c]["reasons"]))
        for a in ("ACC-SW1", "ACC-SW2", "ACC-SW3"):
            self.assertEqual(info[a]["tier"], 3, info[a])
            self.assertTrue(any("endpoint ports" in r for r in info[a]["reasons"]))
        self.assertEqual(info["DC-N9K-1"]["tier"], L.DC_TIER)       # Nexus: band "Datacenter"
        # a pure L2 distribution switch without endpoints is a guess
        self.assertEqual(info["DIST-SVL"]["tier"], 2)
        self.assertEqual(info["DIST-SVL"]["confidence"], "low")

    def test_manual_wins(self):
        inv = dict(NO_NAMES, devices=[{"hostname": "ACC-SW1", "tier": "distribution"}])
        info = L.tier_info(self.t, inv)
        self.assertEqual((info["ACC-SW1"]["tier"], info["ACC-SW1"]["source"]), (2, "manual"))
        # the value the last scan copied into the node no longer counts once the entry is gone
        t = dict(self.t, nodes=[dict(n, tier="core") if n["id"] == "ACC-SW1" else n for n in self.t["nodes"]])
        self.assertEqual(L.tier_info(t, NO_NAMES)["ACC-SW1"]["tier"], 3)
        self.assertEqual(L.tier_info(t, None)["ACC-SW1"]["tier"], 1)      # without an inventory: as before

    def test_datacenter(self):
        info = L.tier_info(self.t, {"seeds": ["x"]})
        for i in ("DC-N9K-1", "DC-N9K-2"):
            self.assertEqual(info[i]["tier"], L.DC_TIER)
            self.assertIn("Nexus", info[i]["reasons"][0])
        self.assertEqual(info["CORE-SW1"]["tier"], 1)
        # switched off, set manually, or a network of Nexus switches only: no data center band
        self.assertEqual(L.tier_info(self.t, {"datacenter_band": False})["DC-N9K-1"]["tier"], 2)
        man = L.tier_info(self.t, {"devices": [{"hostname": "DC-N9K-1", "tier": "core"}]})
        self.assertEqual((man["DC-N9K-1"]["tier"], man["DC-N9K-2"]["tier"]), (1, L.DC_TIER))
        nx = dict(self.t, nodes=[n for n in self.t["nodes"] if n.get("type") != "switch" or L.is_nexus(n)])
        self.assertNotIn(L.DC_TIER, {v["tier"] for v in L.tier_info(nx, {"x": 1}).values()})
        # the auto layout puts the data center into its own row above the core
        pos = L.auto_layout(self.t, {"x": 1})
        y = lambda i: pos[i]["y"]
        self.assertEqual(y("DC-N9K-1"), y("DC-N9K-2"))
        self.assertTrue(y("DC-N9K-1") < y("CORE-SW1") < y("DIST-SVL") < y("ACC-SW1"))

    def test_two_tier(self):
        self.assertFalse(L.two_tier(L.tier_info(self.t, {"seeds": ["x"]})))
        info = {"a": {"tier": 1}, "b": {"tier": 3}, "c": {"tier": 0}, "d": {"tier": 4}}
        self.assertTrue(L.two_tier(info))


class TestSetTier(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        shutil.copy(os.path.join(ROOT, "demo", "inventory.demo.yaml"), os.path.join(self.tmp, "inv.yaml"))
        self.store = Store(self.tmp, os.path.join(self.tmp, "inv.yaml"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def entry(self, host):
        return next((e for e in self.store.inventory().get("devices") or [] if e.get("hostname") == host), None)

    def test_set_and_remove(self):
        _set_device_tier(self.store, "ACC-SW1", "core")
        self.assertEqual(self.entry("ACC-SW1"), {"hostname": "ACC-SW1", "tier": "core"})
        _set_device_tier(self.store, "ACC-SW1", "")
        self.assertIsNone(self.entry("ACC-SW1"))
        # keeps a fixed login IP of the same device
        from switchtopo.server import _set_device_ip
        _set_device_ip(self.store, "ACC-SW2", "10.0.0.12")
        _set_device_tier(self.store, "ACC-SW2", "access")
        _set_device_tier(self.store, "ACC-SW2", "")
        self.assertEqual(self.entry("ACC-SW2"), {"hostname": "ACC-SW2", "ip": "10.0.0.12"})
        self.assertIn("FW-01", str(self.store.inventory()["devices"]))          # other entries untouched

    def test_invalid(self):
        _set_device_tier(self.store, "ACC-SW1", "datacenter")
        self.assertEqual(self.entry("ACC-SW1")["tier"], "datacenter")
        with self.assertRaises(ValueError):
            _set_device_tier(self.store, "ACC-SW1", "spine")
        with self.assertRaises(ValueError):
            _set_device_tier(self.store, "", "core")


if __name__ == "__main__":
    unittest.main()
