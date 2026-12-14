"""Devices with several IP addresses: selection, fallback, only one login per device."""
import os
import unittest

import yaml

from switchtopo.collector import DemoSession, SessionError
from switchtopo.discovery import Discovery

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INV = yaml.safe_load(open(os.path.join(ROOT, "demo", "inventory.demo.yaml")))


class Ranking(unittest.TestCase):
    def test_order(self):
        d = Discovery({"scope": ["10.0.0.0/8"], "mgmt_networks": ["10.0.0.0/24"],
                       "devices": [{"hostname": "SW-FIX", "ip": "10.9.9.9"}]})
        ips = ["10.255.1.1", "10.1.1.1", "10.0.0.7", "192.168.1.1"]
        self.assertEqual(d._rank_ips("SW", ips, {"10.1.1.1"}), ["10.0.0.7", "10.1.1.1", "10.255.1.1"])  # 192.168 outside the scope
        self.assertEqual(d._rank_ips("sw-fix", ips)[0], "10.9.9.9")          # fester Eintrag gewinnt
        self.assertEqual(Discovery({})._rank_ips("SW", ips), ips)            # without rules: as reported


class Demo(unittest.TestCase):
    def setUp(self):
        DemoSession._calls.clear()

    def tearDown(self):
        DemoSession._calls.clear()

    def run_scan(self, inv):
        msgs = []
        topo = Discovery(inv, demo_dir=os.path.join(ROOT, "demo"), progress=msgs.append).run()
        return topo, msgs

    def test_fallback_to_next_ip(self):
        topo, msgs = self.run_scan(INV)
        self.assertIn("  … DIST-SVL: 10.0.255.5 timeout, trying 10.0.0.5", msgs)
        n = next(x for x in topo["nodes"] if x["id"] == "DIST-SVL")
        self.assertEqual((n["ip"], n["managed"], n["tried_ips"]), ("10.0.0.5", True, ["10.0.255.5"]))
        self.assertNotIn("10.0.255.5", [e["ip"] for e in topo["errors"]])   # fallback is not an error

    def test_mgmt_network_first(self):
        topo, msgs = self.run_scan(dict(INV, mgmt_networks=["10.0.0.0/24"]))
        self.assertFalse(any("10.0.255.5" in m for m in msgs))

    def test_core_ips_known(self):
        topo, _ = self.run_scan(INV)
        c1 = next(x for x in topo["nodes"] if x["id"] == "CORE-SW1")
        self.assertIn("10.1.10.2", c1["ips"])
        self.assertEqual(len([x for x in topo["nodes"] if x.get("managed")]), 9)    # incl. the C9800


class Fallback(unittest.TestCase):
    """Fall back only on 'unreachable', not on wrong credentials."""

    def make(self, outcome):
        d = Discovery({"probe_timeout": 0}, progress=lambda m: None)
        calls = []

        def collect(ip, early=None, host=None):
            calls.append(ip)
            r = outcome.get(ip)
            if r:
                raise SessionError(f"{ip}: {r}", r)
            return {"ip": ip, "hostname": "SW", "version": {}}
        d.collect = collect
        return d, calls

    def test_timeout_then_ok(self):
        d, calls = self.make({"10.0.0.1": "timeout"})
        r = d._safe_collect(("SW", ["10.0.0.1", "10.0.0.2"]))
        self.assertEqual((calls, r["login_ip"]), (["10.0.0.1", "10.0.0.2"], "10.0.0.2"))

    def test_auth_stops(self):
        d, calls = self.make({"10.0.0.1": "auth"})
        self.assertIsNone(d._safe_collect(("SW", ["10.0.0.1", "10.0.0.2"])))
        self.assertEqual(calls, ["10.0.0.1"])
        self.assertEqual(d.errors[0]["reason"], "auth")

    def test_all_unreachable(self):
        d, calls = self.make({"10.0.0.1": "timeout", "10.0.0.2": "refused"})
        self.assertIsNone(d._safe_collect(("SW", ["10.0.0.1", "10.0.0.2"])))
        self.assertEqual(sorted(e["ip"] for e in d.errors), ["10.0.0.1", "10.0.0.2"])
        self.assertIn("10.0.0.1: ", d.errors[0]["error"])
        self.assertIn("; 10.0.0.2: ", d.errors[0]["error"])


class Dedupe(unittest.TestCase):
    def test_same_host_two_ips_one_login(self):
        """Neighbor with two IPs reported by two switches: only one login."""
        d = Discovery({"probe_timeout": 0}, progress=lambda m: None)
        nb = lambda ip: {"hostname": "CORE", "ip": ip, "ips": [ip], "mgmt_ips": [], "capabilities": ["Switch"],
                         "platform": "C9500", "protocol": "cdp", "local_if": "Te1/0/1", "remote_if": "Te1/0/1"}
        devs = {
            "10.0.0.11": {"ip": "10.0.0.11", "hostname": "A1", "version": {}, "cdp": [nb("10.0.1.1")], "lldp": [],
                          "interfaces_ip": {}},
            "10.0.0.12": {"ip": "10.0.0.12", "hostname": "A2", "version": {}, "cdp": [nb("10.0.2.1")], "lldp": [],
                          "interfaces_ip": {}},
            "10.0.1.1": {"ip": "10.0.1.1", "hostname": "CORE", "version": {}, "cdp": [], "lldp": [],
                         "interfaces_ip": {"Vlan1": "10.0.1.1", "Vlan2": "10.0.2.1"}},
        }
        devs["10.0.2.1"] = dict(devs["10.0.1.1"], ip="10.0.2.1")   # CORE answers on both IPs
        logins = []

        def collect(ip, early=None, host=None):
            logins.append(ip)
            if ip not in devs:
                raise SessionError("x", "timeout")
            d = dict(devs[ip])
            if early:
                early(d)
            return d
        d.collect = collect
        d._resolve_seeds = lambda: ["10.0.0.11", "10.0.0.12"]
        d.crawl()
        self.assertEqual(logins.count("10.0.1.1") + logins.count("10.0.2.1"), 1)
        self.assertEqual(sorted(x["hostname"] for x in d.devices.values()), ["A1", "A2", "CORE"])


if __name__ == "__main__":
    unittest.main()


class ScanSpeed(unittest.TestCase):
    """Work queue, neighbors first, skipped commands, timing."""

    @classmethod
    def setUpClass(cls):
        DemoSession._calls.clear()
        cls.msgs = []
        cls.topo = Discovery(INV, demo_dir=os.path.join(ROOT, "demo"), progress=cls.msgs.append).run()
        DemoSession._calls.clear()

    def test_neighbors_start_before_parent_finished(self):
        i_queued = self.msgs.index("  + ACC-SW1 (10.0.0.11) queued, seen by CORE-SW1")
        i_done = next(i for i, m in enumerate(self.msgs) if m.startswith("  ✓ CORE-SW1"))
        self.assertLess(i_queued, i_done)
        self.assertFalse(any(m.startswith("Level") for m in self.msgs))

    def test_skipped_commands(self):
        dev = self.topo["timing"]["devices"]
        self.assertIn("poe", dev["CORE-SW1"]["skipped"])                 # C9500-16X: no PoE
        self.assertIn("isis_nbr", dev["CORE-SW1"]["skipped"])            # no IS-IS running
        self.assertIn("ospf_int", dev["CORE-SW1"]["commands"])           # OSPF running
        for k in ("svl", "ospf_int", "bgp", "hsrp", "stack_ports"):
            self.assertIn(k, dev["ACC-SW1"]["skipped"])                  # access: no routing/HSRP/SVL, no stack
        self.assertIn("svl_dad", dev["DIST-SVL"]["commands"])            # StackWise Virtual active
        self.assertIn("stack_ports", dev["ACC-SW2"]["commands"])         # stack with 2 members
        self.assertGreater(self.topo["timing"]["commands_skipped"], 40)

    def test_timing_report(self):
        t = self.topo["timing"]
        self.assertEqual(len(t["devices"]), 9)
        self.assertIn("login", t["devices"]["CORE-SW1"])
        self.assertEqual(t["names"]["ip_protocols"], "show ip protocols")
        self.assertTrue(any(m.startswith("Scan finished in ") for m in self.msgs))

    def test_deterministic(self):
        DemoSession._calls.clear()
        again = Discovery(INV, demo_dir=os.path.join(ROOT, "demo"), progress=lambda m: None).run()
        DemoSession._calls.clear()
        strip = lambda t: sorted((n["id"], n.get("ip"), tuple(n.get("ips") or [])) for n in t["nodes"])
        self.assertEqual(strip(again), strip(self.topo))
