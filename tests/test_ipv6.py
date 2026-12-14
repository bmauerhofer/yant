"""IPv6 detection: 'show ipv6 interface brief' (IOS / NX-OS) and the value on the node (demo scan)."""
import os
import runpy
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from switchtopo import parsers as P  # noqa: E402
from switchtopo.discovery import Discovery  # noqa: E402

IOS = """GigabitEthernet0/0     [down/down]
    unassigned
Vlan1                  [administratively down/down]
    unassigned
Vlan10                 [up/up]
    FE80::1
    2001:DB8:10::1
    2001:DB8:11::1
Vlan20                 [up/up]
    FE80::1
Vlan30                 [down/down]
    FE80::1
    FD00:30::1
Te1/0/1                [up/up]
    unassigned
"""
NXOS = """IPv6 Interface Status for VRF "default"(1)
Interface        IPv6 Address/Link-local Address       Interface Status
                                                       prot/link/admin
Vlan10           2001:db8:10::2                        up/up/up
                 fe80::2
Eth1/1           2001:db8:99::1                        down/down/up
                 fe80::3

IPv6 Interface Status for VRF "management"(2)
Interface        IPv6 Address/Link-local Address       Interface Status
                                                       prot/link/admin
mgmt0            fe80::4                               up/up/up
"""


class TestParser(unittest.TestCase):
    def test_ios(self):
        r = P.parse_ipv6_brief(IOS)
        self.assertEqual(r, {"ok": True, "link_local": 1, "interfaces": [
            {"name": "Vlan10", "ips": ["2001:db8:10::1", "2001:db8:11::1"], "up": True},
            {"name": "Vlan30", "ips": ["fd00:30::1"], "up": False}]})

    def test_nxos(self):
        r = P.parse_ipv6_brief(NXOS)
        self.assertEqual([(i["name"], i["ips"], i["up"]) for i in r["interfaces"]],
                         [("Vlan10", ["2001:db8:10::2"], True), ("Ethernet1/1", ["2001:db8:99::1"], False)])
        self.assertEqual(r["link_local"], 1)

    def test_none_and_rejected(self):
        self.assertEqual(P.parse_ipv6_brief("Vlan1 [up/up]\n    unassigned\n"), {"ok": True, "interfaces": [], "link_local": 0})
        self.assertEqual(P.parse_ipv6_brief(""), {"ok": True, "interfaces": [], "link_local": 0})
        self.assertEqual(P.parse_ipv6_brief("          ^\n% Invalid input detected at '^' marker.\n"), {"ok": False})


class TestDemo(unittest.TestCase):
    def test_nodes(self):
        demo = os.path.join(ROOT, "demo")
        runpy.run_path(os.path.join(demo, "generate_demo.py"), run_name="__main__")
        import yaml
        with open(os.path.join(demo, "inventory.demo.yaml"), encoding="utf-8") as f:
            inv = yaml.safe_load(f)
        d = Discovery(inv, demo_dir=demo, progress=lambda m: None)
        nodes = {n["id"]: n for n in d.run()["nodes"]}
        core = nodes["CORE-SW1"]["ipv6"]
        self.assertEqual([i["name"] for i in core["interfaces"] if i["up"]], ["Vlan10", "Vlan20"])
        self.assertEqual(nodes["ACC-SW1"]["ipv6"], {"ok": True, "interfaces": [], "link_local": 1})
        self.assertEqual([i["name"] for i in nodes["DC-N9K-1"]["ipv6"]["interfaces"]], ["Loopback0"])
        self.assertEqual(nodes["CORE-SW1"]["interfaces_ip"].get("Vlan69"), "10.0.0.2")      # IPv4 unchanged


if __name__ == "__main__":
    unittest.main()
