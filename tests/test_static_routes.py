"""Static routes: parsers, collection fallback, analysis checks and the demo network."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from switchtopo import routing as R  # noqa: E402

IOS_STATIC = """Codes: M - Manual static, A - AAA download, N - IP NAT, D - DHCP,
Codes in []: A - active, N - non-active, B - BFD-tracked, D - Not Tracked, P - permanent, -T Default Track

Static local RIB for default

M  0.0.0.0/0 [1/0] via 10.0.0.1 [A]
M  0.0.0.0/0 [250/0] via 10.0.0.254 [N]
M  10.20.0.0/16 [1/0] via GigabitEthernet1/0/1 10.0.5.1 [A] name SITE-B
M  10.50.0.0/16 [1/0] via Null0 [A]
M  10.60.0.0/16 [1/0] via 10.0.6.1 [A]
                [1/0] via 10.0.7.1 [A]
M  10.70.0.0/24 [1/0] via Vlan70 [A]
"""

NX_STATIC = """Static-route for VRF "default"(1)
IPv4 Unicast Static Routes:
  Total Next-hops: 3
  10.110.0.0/24, configured nh: 10.100.0.50/32%default Vlan100
    rnh(installed in urib)
  10.111.0.0/24, configured nh: 10.100.0.51/32%default  pref:200
    rnh(not installed in urib)

Static-route for VRF "management"(2)
IPv4 Unicast Static Routes:
  0.0.0.0/0, configured nh: 10.0.0.1/32
    rnh(installed in urib)
"""


class TestParsers(unittest.TestCase):
    def test_ios(self):
        st = R.parse_static_ios(IOS_STATIC)
        self.assertEqual(len(st), 7)
        flo = [r for r in st if r["ad"] == 250][0]
        self.assertEqual((flo["prefix"], flo["nh"], flo["active"]), ("0.0.0.0/0", "10.0.0.254", False))
        fq = [r for r in st if r["prefix"] == "10.20.0.0/16"][0]
        self.assertEqual((fq["nh"], fq["iface"], fq["name"]), ("10.0.5.1", "GigabitEthernet1/0/1", "SITE-B"))
        self.assertEqual([r["iface"] for r in st if r["prefix"] == "10.50.0.0/16"], ["Null0"])
        self.assertEqual([r["nh"] for r in st if r["prefix"] == "10.60.0.0/16"], ["10.0.6.1", "10.0.7.1"])
        if_only = [r for r in st if r["prefix"] == "10.70.0.0/24"][0]
        self.assertEqual((if_only["nh"], if_only["iface"]), (None, "Vlan70"))

    def test_ios_error_is_none(self):
        self.assertIsNone(R.parse_static_ios("% Invalid input detected at '^' marker."))

    def test_nxos(self):
        st = R.parse_static_nxos(NX_STATIC)
        self.assertEqual(len(st), 3)
        a, b, c = st
        self.assertEqual((a["nh"], a["iface"], a["active"], a["ad"]), ("10.100.0.50", "Vlan100", True, None))
        self.assertEqual((b["nh"], b["active"], b["ad"]), ("10.100.0.51", False, 200))
        self.assertEqual((c["vrf"], c["prefix"], c["nh"]), ("management", "0.0.0.0/0", "10.0.0.1"))

    def test_merge_keeps_not_installed(self):
        inst = [{"vrf": "default", "prefix": "10.110.0.0/24", "ad": 1, "nh": "10.100.0.50", "iface": "Vlan100",
                 "active": True, "name": None}]
        m = R._merge_statics(inst, R.parse_static_nxos(NX_STATIC))
        self.assertEqual(len(m), 3)          # installed + not installed + management (not in the installed list)
        self.assertEqual([r["ad"] for r in m if r["prefix"] == "10.110.0.0/24"], [1])

    def test_fallback_to_show_ip_route_static(self):
        calls = []

        def run(key, cmd):
            calls.append(cmd)
            if cmd == "show ip static route":
                return "% Invalid input detected at '^' marker."
            if cmd == "show ip route static":
                return "S*    0.0.0.0/0 [1/0] via 10.0.0.1\nS        10.9.0.0/16 is directly connected, Null0\n"
            return ""
        st = R.collect_static({"os": "ios"}, run, [])
        self.assertEqual(calls, ["show ip static route", "show ip route static"])
        self.assertEqual({(r["prefix"], r["nh"], r["iface"]) for r in st},
                         {("0.0.0.0/0", "10.0.0.1", None), ("10.9.0.0/16", None, "Null0")})


def _node(nid, statics, ifs, **kw):
    return dict({"id": nid, "managed": True, "statics": statics, "interfaces_ip": {k: v[0] for k, v in ifs.items()},
                 "interfaces_prefix": {k: v[1] for k, v in ifs.items()}}, **kw)


def _st(prefix, nh=None, iface=None, ad=1, active=True, vrf="default"):
    return {"vrf": vrf, "prefix": prefix, "ad": ad, "nh": nh, "iface": iface, "active": active, "name": None}


class TestChecks(unittest.TestCase):
    def test_loop_and_proxy_arp(self):
        a = _node("A", [_st("10.9.0.0/16", "10.0.12.2"), _st("10.8.0.0/16", iface="Vlan10")],
                  {"Vlan12": ("10.0.12.1", 30), "Vlan10": ("10.0.10.1", 24)})
        b = _node("B", [_st("10.9.0.0/16", "10.0.12.1")], {"Vlan12": ("10.0.12.2", 30)})
        res = R.analyze_static({"nodes": [a, b]})
        txt = [i["text"] for i in res["issues"]]
        self.assertTrue(any(t.startswith("Routing loop for 10.9.0.0/16") for t in txt), txt)
        self.assertTrue(any("proxy ARP" in t for t in txt), txt)
        self.assertEqual({r["to"] for r in res["routes"] if r["prefix"] == "10.9.0.0/16"}, {"A", "B"})

    def test_unreachable_next_hop(self):
        a = _node("A", [_st("10.9.0.0/16", "192.168.7.1")], {"Vlan12": ("10.0.12.1", 30)})
        res = R.analyze_static({"nodes": [a]})
        self.assertEqual(res["counts"]["warn"], 1)          # no routing table, no protocol: warning
        a["rib"] = {"default": []}
        self.assertEqual(R.analyze_static({"nodes": [a]})["counts"]["crit"], 1)   # routing table read: certain

    def test_recursive_is_fine(self):
        a = _node("A", [_st("10.9.0.0/16", "192.168.7.1"), _st("192.168.7.0/24", "10.0.12.2")],
                  {"Vlan12": ("10.0.12.1", 30)})
        res = R.analyze_static({"nodes": [a]})
        self.assertEqual(res["counts"]["warn"] + res["counts"]["crit"], 0)
        self.assertIn("recursive", " ".join(res["routes"][0]["notes"]))

    def test_floating(self):
        a = _node("A", [_st("0.0.0.0/0", "10.0.12.2"), _st("0.0.0.0/0", "10.0.12.3", ad=250, active=False)],
                  {"Vlan12": ("10.0.12.1", 29)})
        res = R.analyze_static({"nodes": [a]})
        self.assertEqual([r["floating"] for r in res["routes"]], [False, True])
        self.assertEqual(res["issues"], [])

    def test_fhrp_pair_difference(self):
        f = [{"proto": "hsrp", "interface": "Vlan10", "group": 10, "vip": "10.0.10.1"}]
        a = _node("A", [_st("0.0.0.0/0", "10.0.10.254"), _st("10.5.0.0/16", "10.0.10.9")],
                  {"Vlan10": ("10.0.10.2", 24)}, fhrp=f)
        b = _node("B", [_st("0.0.0.0/0", "10.0.10.254")], {"Vlan10": ("10.0.10.3", 24)}, fhrp=f)
        res = R.analyze_static({"nodes": [a, b]})
        w = [i for i in res["issues"] if "FHRP pair" in i["text"]]
        self.assertEqual(len(w), 1)
        self.assertIn("only on A: 10.5.0.0/16", w[0]["text"])

    def test_target_is_fhrp_vip(self):
        f = [{"proto": "hsrp", "interface": "Vlan10", "group": 10, "vip": "10.0.10.1"}]
        a = _node("A", [_st("0.0.0.0/0", "10.0.10.1")], {"Vlan10": ("10.0.10.5", 24)})
        c = _node("C", [], {"Vlan10": ("10.0.10.2", 24)}, fhrp=f)
        res = R.analyze_static({"nodes": [a, c]})
        self.assertEqual(res["routes"][0]["to"], "vip:10.0.10.1")
        self.assertEqual(res["targets"]["vip:10.0.10.1"]["nodes"], ["C"])


class TestDemo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from test_routing import demo_topo
        from switchtopo import analysis
        cls.with_rib = analysis.analyze(demo_topo()[0])["routing"]["statics"]
        cls.without = analysis.analyze(demo_topo(read_routing=False)[0])["routing"]["statics"]

    def test_read_without_scan_option(self):
        for st in (self.with_rib, self.without):
            self.assertEqual(st["polled"], ["CORE-SW1", "CORE-SW2", "DC-N9K-1", "DC-N9K-2"])
            # 15 global + the default route of the guest VRF; not the 2 of the management VRF (Nexus)
            self.assertEqual(len(st["routes"]), 16)
            self.assertFalse(any(r["vrf"] == "management" for r in st["routes"]))

    def test_demo_findings(self):
        for st in (self.with_rib, self.without):
            txt = " | ".join(i["text"] for i in st["issues"])
            self.assertIn("Routing loop for 10.88.0.0/16", txt)
            self.assertIn("10.1.77.1", txt)
            self.assertIn("10.95.0.0/24 (AD 1) overrides the route from OSPF area 0", txt)
            self.assertIn("proxy ARP", txt)
            self.assertIn("CORE-SW1 / CORE-SW2 (FHRP pair)", txt)
            self.assertNotIn("DC-N9K-1 / DC-N9K-2", txt)     # same static routes on the Nexus pair

    def test_default_routes_to_firewall(self):
        d = [r for r in self.with_rib["routes"] if r["default"] and not r["floating"] and r["vrf"] == "default"]
        self.assertEqual(len(d), 2)
        g = [r for r in self.with_rib["routes"] if r["vrf"] == "GUEST"]       # guests: own firewall, not polled
        self.assertEqual([(r["node"], r["nh"], r["default"]) for r in g], [("CORE-SW1", "10.80.255.6", True)])
        self.assertTrue(all(r["to"] == "Fortinet 10.0.0.1" for r in d), [r["to"] for r in d])
        nx_floating = [r for r in self.with_rib["routes"] if r["node"] == "DC-N9K-1" and r["prefix"] == "10.111.0.0/24"]
        self.assertTrue(nx_floating[0]["floating"])


if __name__ == "__main__":
    unittest.main()
