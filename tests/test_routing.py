"""Routing tables (scan option), Routing view analysis, origin trace and kept-open SSH sessions."""
import os
import sys
import tempfile
import unittest

import yaml

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
from switchtopo import routing as R  # noqa: E402
from switchtopo.collector import DemoSession  # noqa: E402

IOS = """Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP
       D - EIGRP, EX - EIGRP external, O - OSPF, IA - OSPF inter area

Gateway of last resort is 10.0.0.1 to network 0.0.0.0

S*    0.0.0.0/0 [1/0] via 10.0.0.1
      10.0.0.0/8 is variably subnetted, 9 subnets, 4 masks
C        10.0.0.0/24 is directly connected, Vlan69
L        10.0.0.2/32 is directly connected, Vlan69
O IA     10.20.0.0/22 [110/3] via 10.255.4.2, 1d02h, TenGigabitEthernet1/0/5
O E2     10.30.13.0/24 [110/20] via 10.255.9.2, 00:10:12, Vlan900
                       [110/20] via 10.255.3.2, 00:10:12, TenGigabitEthernet1/0/22
D EX     10.30.12.0/24
           [170/3072] via 10.255.3.2, 00:10:12, TenGigabitEthernet1/0/22
O*E2     10.40.0.0/16 [110/1] via 10.255.1.2, 1w2d, Te1/0/23
S        10.50.0.0/16 is directly connected, Null0
B        172.20.0.0/16 [20/0] via 203.0.113.1, 1w2d
i L2     10.60.0.0/24 [115/20] via 10.255.7.2, 00:01:00, GigabitEthernet0/0/1
"""

OLD_IOS = """Gateway of last resort is not set

     192.168.1.0/24 is subnetted, 2 subnets
C       192.168.1.0 is directly connected, FastEthernet0/0
R       192.168.1.64 [120/1] via 192.168.1.2, 00:00:12, FastEthernet0/0

Routing Table: GUEST
C        172.31.0.0/24 is directly connected, Vlan300
"""

NXOS = '''IP Route Table for VRF "default"
'*' denotes best ucast next-hop

0.0.0.0/0, ubest/mbest: 1/0
    *via 10.255.4.1, Eth1/53, [110/1], 17w1d, ospf-1, type-2
10.10.10.0/24, ubest/mbest: 2/0
    *via 10.255.4.1, Eth1/53, [110/2], 1d02h, ospf-1, intra
    *via 10.255.5.1, Eth1/54, [110/2], 1d02h, ospf-1, intra
10.20.0.0/22, ubest/mbest: 1/0, attached
    *via 10.20.0.2, Vlan120, [0/0], 1d02h, direct
10.20.0.1/32, ubest/mbest: 1/0, attached
    *via 10.20.0.1, Vlan120, [0/0], 1d02h, hsrp
10.30.0.0/16, ubest/mbest: 1/0
    *via 10.255.4.1, Eth1/53, [170/3072], 1d, eigrp-100, external
172.20.0.0/16, ubest/mbest: 1/0
    *via 192.0.2.1, [20/0], 1d, bgp-65001, external, tag 65100

IP Route Table for VRF "management"
0.0.0.0/0, ubest/mbest: 1/0
    *via 10.0.0.1, [1/0], 17w1d, static
'''


class TestParsers(unittest.TestCase):
    def test_ios(self):
        rib = R.parse_route_table(IOS)["default"]
        by = {e["prefix"]: e for e in rib}
        self.assertEqual(by["0.0.0.0/0"]["code"], "S")
        self.assertTrue(by["0.0.0.0/0"]["default"])
        self.assertEqual(by["10.0.0.0/24"]["proto"], "connected")
        self.assertEqual(by["10.0.0.0/24"]["iface"], "Vlan69")
        self.assertEqual(by["10.0.0.2/32"]["proto"], "local")
        self.assertEqual((by["10.20.0.0/22"]["code"], by["10.20.0.0/22"]["sub"]), ("O IA", "inter"))
        e2 = by["10.30.13.0/24"]
        self.assertEqual([h["ip"] for h in e2["nh"]], ["10.255.9.2", "10.255.3.2"])     # ECMP continuation line
        self.assertEqual(e2["nh"][1]["iface"], "TenGigabitEthernet1/0/22")
        dex = by["10.30.12.0/24"]                                                         # wrapped line
        self.assertEqual((dex["code"], dex["ad"], dex["metric"], dex["nh"][0]["ip"]), ("D EX", 170, 3072, "10.255.3.2"))
        self.assertEqual((by["10.40.0.0/16"]["code"], by["10.40.0.0/16"]["nh"][0]["iface"]), ("O E2", "TenGigabitEthernet1/0/23"))
        self.assertEqual(by["10.50.0.0/16"]["proto"], "static")
        self.assertEqual(by["172.20.0.0/16"]["nh"][0], {"ip": "203.0.113.1", "iface": None})
        self.assertEqual(by["10.60.0.0/24"]["proto"], "isis")

    def test_old_ios_classful_and_vrf(self):
        t = R.parse_route_table(OLD_IOS)
        self.assertEqual([e["prefix"] for e in t["default"]], ["192.168.1.0/24", "192.168.1.64/24"])
        self.assertEqual(t["default"][1]["proto"], "rip")
        self.assertEqual(t["GUEST"][0]["prefix"], "172.31.0.0/24")

    def test_nxos(self):
        t = R.parse_route_table_nxos(NXOS)
        by = {e["prefix"]: e for e in t["default"]}
        self.assertEqual(by["0.0.0.0/0"]["code"], "O E2")
        self.assertEqual(len(by["10.10.10.0/24"]["nh"]), 2)
        self.assertEqual((by["10.20.0.0/22"]["code"], by["10.20.0.0/22"]["iface"]), ("C", "Vlan120"))
        self.assertNotIn("10.20.0.1/32", by)                    # HSRP VIP is not a routing entry
        self.assertEqual(by["10.30.0.0/16"]["code"], "D EX")
        self.assertEqual((by["172.20.0.0/16"]["code"], by["172.20.0.0/16"]["nh"][0]["ip"]), ("B", "192.0.2.1"))
        self.assertEqual(t["management"][0]["code"], "S")

    def test_summary_vrfs(self):
        self.assertEqual(R.parse_route_summary("Route Source    Networks    Subnets\nconnected 0 8\nTotal           1           40          0"), 41)
        self.assertEqual(R.parse_route_summary_nxos("Total number of routes: 31\n...\nTotal number of routes: 2\n"), 33)
        self.assertEqual(R.parse_vrfs("  Name                             Default RD            Protocols   Interfaces\n"
                                      "  Mgmt-vrf                         <not set>             ipv4,ipv6   Gi0/0\n"
                                      "  GUEST                            65000:300             ipv4        Vl300\n"
                                      "  V6ONLY                           65000:600             ipv6        Vl600\n"
                                      "                                                                    Vl601\n"),
                         ["Mgmt-vrf", "GUEST"])
        self.assertEqual(R.parse_vrfs("% Invalid input detected at '^' marker."), [])

    def test_ip_protocols(self):
        import runpy
        mod = runpy.run_path(os.path.join(ROOT, "demo", "routing_demo.py"))
        p = R.parse_ip_protocols(mod["ip_protocols"]("c1"))
        o = p["ospf 1"]
        self.assertEqual((o["rid"], o["asbr"]), ("10.0.0.2", True))
        self.assertEqual([(r["proto"], r["id"], r["route_map"]) for r in o["redistribute"]],
                         [("connected", None, "RM-CONN"), ("eigrp", "100", None), ("bgp", "65000", "RM-WAN")])
        self.assertEqual(p["eigrp 100"]["rid"], "10.0.0.2")
        p2 = R.parse_ip_protocols(mod["ip_protocols"]("c2"))
        self.assertEqual(p2["eigrp 100"]["redistribute"], [{"proto": "static", "id": None, "route_map": None}])
        self.assertEqual(R.parse_ip_protocols('Routing Protocol is "eigrp 1"\n  Redistributing: ospf 1 (internal, external 1 & 2), static route-map X\n')
                         ["eigrp 1"]["redistribute"], [{"proto": "ospf", "id": "1", "route_map": None},
                                                       {"proto": "static", "id": None, "route_map": "X"}])
        nx = R.parse_ospf_nxos(mod["nx_ospf"]("10.0.255.31"))
        self.assertEqual(nx["ospf 1"]["redistribute"][0]["route_map"], "RM-DIRECT")

    def test_ospf_external(self):
        import runpy
        mod = runpy.run_path(os.path.join(ROOT, "demo", "routing_demo.py"))
        x = R.parse_ospf_external(mod["ospf_external"]("10.0.0.2"))
        self.assertIn({"prefix": "10.30.0.0/16", "adv_router": "10.0.0.2", "metric_type": 2, "metric": 20}, x)


def demo_topo(**inv_extra):
    import runpy
    runpy.run_path(os.path.join(ROOT, "demo", "generate_demo.py"), run_name="__main__")
    from switchtopo.discovery import Discovery
    inv = yaml.safe_load(open(os.path.join(ROOT, "demo", "inventory.demo.yaml")))
    inv.update(inv_extra)
    DemoSession._calls.clear()
    d = Discovery(inv, demo_dir=os.path.join(ROOT, "demo"), progress=lambda m: None)
    return d.run(tempfile.mkdtemp()), d


class TestDemo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        DemoSession.logins = 0
        cls.topo, cls.disc = demo_topo()
        cls.logins = DemoSession.logins
        cls.nodes = {n["id"]: n for n in cls.topo["nodes"]}
        from switchtopo.store import Store
        st = Store(tempfile.mkdtemp(), os.path.join(ROOT, "demo", "inventory.demo.yaml"))
        st.save_topology(cls.topo)
        cls.full = st.full()

    def test_ribs_read_only_on_routers(self):
        self.assertEqual(sorted(n for n, x in self.nodes.items() if x.get("rib") is not None),
                         ["CORE-SW1", "CORE-SW2", "DC-N9K-1", "DC-N9K-2"])
        self.assertIn("routing_table", self.topo["timing"]["devices"]["ACC-SW1"]["skipped"])
        # the management VRF of the management ports is left out
        self.assertEqual(self.nodes["DC-N9K-1"]["rib_info"]["vrfs"], ["default"])
        self.assertEqual(sorted(self.nodes["DC-N9K-1"]["rib"]), ["default"])
        self.assertEqual(sorted(self.nodes["CORE-SW1"]["rib"]), ["GUEST", "default"])

    def test_domains_and_borders(self):
        A = self.full["analysis"]["routing"]
        d = {x["id"]: x for x in A["domains"]}
        self.assertEqual(set(d), {"ospf:0", "eigrp:100", "bgp:65000", "bgp:65100"})
        self.assertTrue(d["bgp:65100"]["external"])
        self.assertIn("Juniper 10.255.0.9", d["ospf:0"]["routers"])        # not polled: from the adjacency
        b = {x["node"]: x for x in A["borders"]}
        self.assertIn("ASBR", b["CORE-SW1"]["roles"])
        self.assertEqual(b["DC-N9K-1"]["roles"], ["ASBR"])                  # redistribute direct, only area 0
        self.assertEqual(b["DC-N9K-1"]["redistribute"][0]["route_map"], "RM-DIRECT")
        segs = {s["prefix"]: s for s in d["ospf:0"]["segments"]}
        self.assertFalse(segs["10.1.99.0/24"]["announced"])                 # only connected on CORE-SW1
        self.assertTrue(segs["10.1.10.0/24"]["announced"])
        self.assertFalse(segs["10.1.10.0/24"]["in_protocol"])               # redistributed connected
        self.assertEqual(segs["10.255.9.0/29"]["kind"], "shared")

    def test_trace_static_eigrp_ospf(self):
        t = R.trace(self.topo, "10.30.5.1")
        self.assertEqual(t["prefix"], "10.30.0.0/16")
        n = {x["id"]: x for x in t["nodes"]}
        self.assertTrue(n["nh:10.1.50.250"]["origin"])
        self.assertEqual(n["CORE-SW2"]["code"], "S")
        self.assertEqual(n["CORE-SW2"]["redistribution"], "S → D EX")
        self.assertEqual(n["CORE-SW1"]["redistribution"], "D EX → O E2")      # ASBR from the type-5 LSA
        self.assertIn({"from": "CORE-SW2", "to": "CORE-SW1", "code": "D EX", "proto": "eigrp",
                       "via": "TenGigabitEthernet1/0/22"}, t["edges"])
        self.assertEqual((n["DC-N9K-1"]["depth"], n["DC-N9K-2"]["depth"]), (3, 2))
        self.assertEqual(t["steps"], 3)

    def test_trace_bgp_and_default(self):
        t = R.trace(self.topo, "172.20.0.0/16")
        n = {x["id"]: x for x in t["nodes"]}
        self.assertEqual(t["origin"], ["WAN-RTR1"])
        self.assertEqual(n["CORE-SW1"]["redistribution"], "B → O E2")
        t = R.trace(self.topo, "8.8.8.8")
        self.assertEqual(t["prefix"], "0.0.0.0/0")
        n = {x["id"]: x for x in t["nodes"]}
        self.assertEqual({k for k, x in n.items() if x.get("redistribution")}, {"CORE-SW1", "CORE-SW2"})

    def test_trace_not_announced_and_unknown(self):
        t = R.trace(self.topo, "10.1.99.5")
        self.assertEqual(t["prefix"], "10.1.99.0/24")
        self.assertEqual(t["origin"], ["CORE-SW1"])
        # the others only have a less specific route: CORE-SW2 the Null0 summary 10.0.0.0/8, the Nexus the default
        self.assertEqual([c["prefix"] for c in t["covered"]], ["10.0.0.0/8", "0.0.0.0/0", "0.0.0.0/0"])
        self.assertIsNone(R.trace(self.topo, "no-ip")["prefix"])
        self.assertEqual(R.trace(self.topo, "10.80.0.0/24", vrf="GUEST")["nodes"][0]["code"], "C")
        self.assertEqual(R.trace(self.topo, "10.0.0.0/24", vrf="management")["nodes"], [])

    def test_sessions_kept_open(self):
        # one login per reachable device (+ the failed ones) – the lookups after the crawl reuse the sessions
        polled = len(self.disc.devices)
        failed = len({e["ip"] for e in self.disc.errors})
        self.assertLessEqual(self.logins, polled + failed + 3)
        self.assertEqual(self.disc._open, {})               # closed at the end
        DemoSession.logins = 0
        demo_topo(keep_sessions=False)
        self.assertGreater(DemoSession.logins, self.logins * 2)

    def test_ui_strip(self):
        n = R.strip_for_ui(self.nodes["CORE-SW1"])
        self.assertNotIn("rib", n)
        self.assertEqual(n["rib_count"], 33)          # 30 global + 3 of the guest VRF
        self.assertIn("10.1.99.0/24", n["rib_connected"])

    def test_quick_scan_keeps_old_tables(self):
        from switchtopo.discovery import Discovery
        inv = yaml.safe_load(open(os.path.join(ROOT, "demo", "inventory.demo.yaml")))
        inv["read_routing"] = False
        prev = dict(self.topo, generated="2026-11-26T09:14:00")
        t = Discovery(inv, demo_dir=os.path.join(ROOT, "demo"), progress=lambda m: None, previous=prev).run(tempfile.mkdtemp())
        n = {x["id"]: x for x in t["nodes"]}
        self.assertEqual(n["CORE-SW1"]["rib"], self.nodes["CORE-SW1"]["rib"])
        self.assertEqual(n["CORE-SW1"]["rib_info"]["from"], "2026-11-26T09:14:00")
        full = Discovery(inv, demo_dir=os.path.join(ROOT, "demo"), progress=lambda m: None).run(tempfile.mkdtemp())
        self.assertIsNone({x["id"]: x for x in full["nodes"]}["CORE-SW1"].get("rib"))

    def test_limit(self):
        topo, _ = demo_topo(routing_limit=10)
        n = {x["id"]: x for x in topo["nodes"]}
        self.assertIsNone(n["CORE-SW1"].get("rib"))
        self.assertIn("more than the limit of 10", n["CORE-SW1"]["rib_info"]["reason"])


class TestWithoutRoutingTables(unittest.TestCase):
    """The normal scan (no 'Read routing tables'): show ip protocols and all interface prefixes."""

    @classmethod
    def setUpClass(cls):
        cls.topo, cls.disc = demo_topo(read_routing=False)
        cls.nodes = {n["id"]: n for n in cls.topo["nodes"]}
        from switchtopo.analysis import analyze_l3
        cls.A = R.analyze(cls.topo, analyze_l3(cls.topo))

    def test_prefix_all(self):
        from switchtopo import parsers as P
        self.assertEqual(P.parse_ip_interface_all(
            "Vlan1 is administratively down, line protocol is down\n  Internet protocol processing disabled\n"
            "Vlan10 is up, line protocol is up\n  Internet address is 10.1.10.2/24\n"
            "Te1/0/22 is up, line protocol is up\n  Internet address is 10.255.3.1/30\n"
            "GigabitEthernet1/0/1 is up, line protocol is up\n"), {"Vlan10": 24, "TenGigabitEthernet1/0/22": 30})
        c1 = self.nodes["CORE-SW1"]
        self.assertEqual(c1["interfaces_prefix"]["Vlan10"], 24)              # SVIs too
        self.assertEqual(c1["mgmt"]["prefix"], 24)
        t = self.topo["timing"]["devices"]
        self.assertIn("ip_prefix_all", t["CORE-SW1"]["commands"])
        self.assertNotIn("ip_prefix", t["CORE-SW1"]["commands"])            # one command instead of several
        self.assertIn("ip_prefix", t["ACC-SW1"]["commands"])                # only the management SVI

    def test_asbr_without_tables(self):
        self.assertIsNone(self.nodes["CORE-SW1"].get("rib"))
        b = {x["node"]: x for x in self.A["borders"]}
        self.assertEqual(b["CORE-SW1"]["roles"], ["ASBR"])
        self.assertIn({"into": "ospf 1", "from": "bgp 65000", "route_map": "RM-WAN"}, b["CORE-SW1"]["redistribute"])
        self.assertEqual(b["DC-N9K-1"]["redistribute"][0]["route_map"], "RM-DIRECT")   # NX-OS: show ip ospf vrf all
        segs = {x["prefix"]: x for x in next(d for d in self.A["domains"] if d["id"] == "ospf:0")["segments"]}
        self.assertEqual(segs["10.1.10.0/24"]["redistributed"], ["RM-CONN"])
        self.assertIsNone(segs["10.1.10.0/24"]["announced"])

    def test_guess_not_announced(self):
        topo = {"nodes": [
            {"id": "R1", "managed": True, "routing_protos": ["ospf"], "interfaces_ip": {"Vlan5": "10.5.0.1", "Te1/1": "10.9.0.1"},
             "interfaces_prefix": {"Vlan5": 24, "Te1/1": 30}, "ip_protocols": {"ospf 1": {"proto": "ospf", "redistribute": []}},
             "routing": {"ospf_int": {"Te1/1": {"pid": "1", "area": "0", "prefix": 30}}}}], "links": []}
        segs = {x["prefix"]: x for x in R.analyze(topo)["domains"][0]["segments"]}
        self.assertTrue(segs["10.9.0.0/30"]["in_protocol"])
        self.assertEqual((segs["10.5.0.0/24"]["announced"], segs["10.5.0.0/24"]["guess"]), (False, True))


class TestServer(unittest.TestCase):
    def test_scan_params(self):
        from switchtopo.server import _scan_params

        class Store:
            def inventory(self):
                return {"seeds": ["10.0.0.1"]}
        inv, _ = _scan_params(Store(), {"seeds": "10.0.0.1", "read_routing": True, "username": "u", "password": "p"}, None)
        self.assertTrue(inv["read_routing"])
        inv, _ = _scan_params(Store(), {"seeds": "10.0.0.1", "read_routing": False, "username": "u", "password": "p"}, None)
        self.assertFalse(inv["read_routing"])


if __name__ == "__main__":
    unittest.main()
