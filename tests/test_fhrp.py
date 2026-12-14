"""Gateway-Redundanz: HSRP / VRRP / GLBP."""
import os
import tempfile
import unittest

import yaml

from switchtopo import parsers as P
from switchtopo.analysis import analyze_fhrp
from switchtopo.discovery import Discovery

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Parsers(unittest.TestCase):
    def test_standby_brief(self):
        r = P.parse_standby_brief("""                     P indicates configured to preempt.
                     |
Interface   Grp  Pri P State   Active          Standby         Virtual IP
Vl10        10   110 P Active  local           10.0.10.3       10.0.10.1
Vl20        20   100   Standby 10.0.20.2       local           10.0.20.1
Gi1/0/1     5    100   Init    unknown         unknown         192.168.5.1
Vl10        16   100 P Active  local           FE80::1         FE80::A
""")
        self.assertEqual(len(r), 3)                       # IPv6 group skipped
        self.assertEqual(r[0], {"proto": "HSRP", "interface": "Vlan10", "group": 10, "priority": 110, "preempt": True,
                                "state": "active", "active": "local", "standby": "10.0.10.3", "vip": "10.0.10.1"})
        self.assertEqual((r[1]["state"], r[1]["preempt"], r[1]["standby"]), ("standby", False, "local"))
        self.assertEqual((r[2]["interface"], r[2]["active"]), ("GigabitEthernet1/0/1", None))

    def test_vrrp_both_formats(self):
        r = P.parse_vrrp_brief("""Interface          Grp Pri Time  Own Pre State   Master addr     Group addr
Vl10               10  110 3570       Y  Master  10.0.10.2       10.0.10.1
Interface          Grp  A-F Pri  Time Own Pre State   Master addr/Group addr
Vl21                21 IPv4 120     0  N   Y  MASTER  10.0.21.2(local) 10.0.21.1
""")
        self.assertEqual([(x["state"], x["priority"], x["vip"]) for x in r],
                         [("active", 110, "10.0.10.1"), ("active", 120, "10.0.21.1")])
        self.assertEqual(r[1]["active"], "local")

    def test_glbp_group_rows_only(self):
        r = P.parse_glbp_brief("""Interface   Grp  Fwd Pri State    Address         Active router   Standby router
Vl10        10   -   110 Active   10.0.10.1       local           10.0.10.3
Vl10        10   1   -   Active   0007.b400.0a01  local           -
""")
        self.assertEqual(len(r), 1)
        self.assertEqual((r[0]["proto"], r[0]["vip"], r[0]["standby"]), ("GLBP", "10.0.10.1", "10.0.10.3"))

    def test_standby_detail(self):
        r = P.parse_standby_detail("Vlan10 - Group 10 (version 2)\n  Hello time 250 msec, hold time 750 msec\n"
                                   "  Authentication MD5, key-chain \"K\"\nVlan20 - Group 20\n  Hello time 3 sec, hold time 10 sec\n")
        self.assertEqual(r["Vlan10|10"], {"version": 2, "hello": 0.25, "hold": 0.75, "auth": "MD5"})
        self.assertEqual(r["Vlan20|20"], {"version": 1, "hello": 3, "hold": 10})


class Demo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from switchtopo.collector import DemoSession
        from switchtopo.store import Store
        inv = yaml.safe_load(open(os.path.join(ROOT, "demo", "inventory.demo.yaml")))
        DemoSession._calls.clear()
        cls.st = Store(tempfile.mkdtemp(), os.path.join(ROOT, "demo", "inventory.demo.yaml"))
        cls.st.save_topology(Discovery(inv, demo_dir=os.path.join(ROOT, "demo"), progress=lambda m: None).run())
        cls.full = cls.st.full()
        cls.F = cls.full["analysis"]["fhrp"]
        DemoSession._calls.clear()

    def w(self, vlan):
        g = next(x for x in self.F["groups"] if x["vlan"] == vlan)
        return [x["level"] + ": " + x["text"] for x in g["warnings"]]

    def test_groups(self):
        self.assertEqual([g["vlan"] for g in self.F["groups"]], [10, 11, 20, 35, 36, 50, 69, 99, 100, 101])
        self.assertEqual(self.w(10), [])
        self.assertEqual(self.w(36), [])                                  # Active CORE-SW2 = Root CORE-SW2
        self.assertEqual(self.F["nodes"]["CORE-SW1"]["active"], 7)

    def test_checks(self):
        self.assertTrue(any("are both Active" in x and x.startswith("crit") for x in self.w(20)))
        self.assertTrue(any("HSRP version mismatch" in x for x in self.w(20)))
        self.assertTrue(any("STP root is CORE-SW2" in x for x in self.w(35)))
        self.assertTrue(any("6 state changes on CORE-SW2" in x for x in self.w(50)))
        self.assertTrue(any("STP root is ACC-SW3" in x for x in self.w(69)))
        self.assertTrue(any("all with priority 100" in x for x in self.w(69)))
        self.assertTrue(any("no Standby – CORE-SW2 init" in x for x in self.w(99)))

    def test_cml_carries_hsrp(self):
        from switchtopo import export_cml
        lab = yaml.safe_load(export_cml.build(self.full)[0])
        c = next(n for n in lab["nodes"] if n["label"] == "CORE-SW1")["configuration"]
        self.assertIn("interface Vlan35\n ip address 10.1.35.2 255.255.255.0\n standby version 2\n standby 35 ip 10.1.35.1\n"
                      " standby 35 priority 110\n standby 35 preempt", c)
        self.assertEqual(c.count("interface Vlan69"), 1)                 # management SVI not duplicated


class Gateway(unittest.TestCase):
    def test_vip_marks_group_as_gateway(self):
        d = Discovery({"seeds": []})
        d.devices = {
            "10.0.0.11": {"hostname": "ACC", "gateways": ["10.1.10.1"], "interfaces_ip": {}, "fhrp": []},
            "10.0.0.2": {"hostname": "C1", "gateways": [], "interfaces_ip": {"Vlan10": "10.1.10.2"},
                         "fhrp": [{"proto": "HSRP", "vip": "10.1.10.1", "interface": "Vlan10"}]},
            "10.0.0.3": {"hostname": "C2", "gateways": [], "interfaces_ip": {"Vlan10": "10.1.10.3"},
                         "fhrp": [{"proto": "HSRP", "vip": "10.1.10.1", "interface": "Vlan10"}]},
        }
        d.nodes = {k: {"id": k, "ip": ip} for ip, k in (("10.0.0.11", "ACC"), ("10.0.0.2", "C1"), ("10.0.0.3", "C2"))}
        d.links = []
        d.detect_gateways(tempfile.mkdtemp())
        self.assertEqual(sorted(d.nodes), ["ACC", "C1", "C2"])           # no additional gateway node
        self.assertEqual((d.nodes["C1"]["gateway_for"], d.nodes["C2"]["gateway_via"]), (["ACC"], "HSRP"))

    def test_external_active_is_info(self):
        r = analyze_fhrp({"nodes": [{"id": "S", "fhrp": [{"proto": "HSRP", "interface": "Vlan5", "group": 5, "priority": 90,
                                                          "preempt": True, "state": "standby", "active": "10.5.0.9",
                                                          "standby": "local", "vip": "10.5.0.1"}]}], "links": []},
                         {"groups": []})
        self.assertEqual([x["level"] for x in r["warnings"]], ["info", "info"])


if __name__ == "__main__":
    unittest.main()
