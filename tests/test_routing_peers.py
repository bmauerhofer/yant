"""Routing neighbours without a CDP/LLDP link (SVI, third-party router, tunnel) and the VTP primary server."""
import os
import sys
import tempfile
import unittest

import yaml

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
from switchtopo import analysis as A  # noqa: E402
from switchtopo import parsers as P  # noqa: E402
from switchtopo.ifnames import normalize  # noqa: E402


def sw(nid, ips, ospf_int=None, ospf_nbr=None, bgp=None, managed=True):
    return {"id": nid, "managed": managed, "interfaces_ip": ips, "interfaces_prefix": {},
            "routing": {"ospf_int": ospf_int or {}, "ospf_nbr": ospf_nbr or [], "bgp": bgp or {}}}


def oi(prefix, area="0"):
    return {"pid": "1", "area": area, "cost": 1, "count": 1, "prefix": prefix}


def nbr(rid, addr, ifn, state="FULL", role="DR"):
    return {"router_id": rid, "address": addr, "interface": ifn, "state": state, "role": role}


def trunk(lid, a, b):
    return {"id": lid, "a": a, "a_if": "Port-channel1", "b": b, "b_if": "Port-channel1",
            "members": [["Te1/0/1", "Te1/0/1"], ["Te1/0/2", "Te1/0/2"]]}


class TestSviAdjacency(unittest.TestCase):
    def test_svi_between_polled_switches_labels_the_trunk(self):
        a = sw("A", {"Vlan900": "10.9.0.1"}, {"Vlan900": oi(29)}, [nbr("2.2.2.2", "10.9.0.2", "Vlan900")])
        b = sw("B", {"Vlan900": "10.9.0.2"}, {"Vlan900": oi(29)}, [nbr("1.1.1.1", "10.9.0.1", "Vlan900")])
        r = A.analyze_l3({"nodes": [a, b], "links": [trunk("l0", "A", "B")]})
        self.assertEqual(r["links"], {})                 # the trunk itself stays Layer 2 (STP, CML)
        self.assertIn("l0", r["svi_links"])
        self.assertEqual(r["svi_links"]["l0"]["tags"][0]["text"], "OSPF 1/A0.0.0.0 · Vl900")
        self.assertEqual(r["virtual"], [])
        self.assertEqual([e["link"] for e in r["adjacencies"]["A"]], ["l0"])
        self.assertEqual(r["counts"], {"OSPF": 1})       # counted once, not per side

    def test_area_mismatch_on_svi(self):
        a = sw("A", {"Vlan900": "10.9.0.1"}, {"Vlan900": oi(29, "0")}, [nbr("2.2.2.2", "10.9.0.2", "Vlan900", "INIT")])
        b = sw("B", {"Vlan900": "10.9.0.2"}, {"Vlan900": oi(29, "1")}, [])
        r = A.analyze_l3({"nodes": [a, b], "links": [trunk("l0", "A", "B")]})
        w = r["svi_links"]["l0"]["warnings"]
        self.assertTrue(any("area mismatch" in x for x in w))
        self.assertTrue(any("stuck in INIT" in x for x in w))
        self.assertFalse(r["adjacencies"]["A"][0]["ok"])

    def test_no_direct_link_is_virtual(self):
        # A and C are connected via B (Layer 2 only) – the adjacency gets its own dashed line
        a = sw("A", {"Vlan900": "10.9.0.1"}, {"Vlan900": oi(29)}, [nbr("3.3.3.3", "10.9.0.3", "Vlan900")])
        b = sw("B", {})
        c = sw("C", {"Vlan900": "10.9.0.3"}, {"Vlan900": oi(29)}, [nbr("1.1.1.1", "10.9.0.1", "Vlan900")])
        r = A.analyze_l3({"nodes": [a, b, c], "links": [trunk("l0", "A", "B"), trunk("l1", "B", "C")]})
        self.assertEqual(len(r["virtual"]), 1)
        v = r["virtual"][0]
        self.assertEqual({v["a"], v["b"]}, {"A", "C"})
        self.assertEqual(r["svi_links"], {})

    def test_unpolled_neighbour_known_by_ip(self):
        a = sw("A", {"Vlan50": "10.5.0.1"}, {"Vlan50": oi(24)}, [nbr("9.9.9.9", "10.5.0.9", "Vlan50")])
        x = {"id": "RTR", "managed": False, "ip": "192.168.1.1", "routing_ips": ["10.5.0.9"]}
        r = A.analyze_l3({"nodes": [a, x], "links": []})
        self.assertEqual(r["virtual"][0]["b"], "RTR")
        self.assertEqual(r["adjacencies"]["RTR"][0]["peer"], "A")
        self.assertTrue(r["adjacencies"]["RTR"][0]["remote"])

    def test_routed_link_is_not_repeated(self):
        a = sw("A", {"Te1/0/1": "10.0.0.1"}, {"Te1/0/1": oi(30)}, [nbr("2.2.2.2", "10.0.0.2", "Te1/0/1")])
        b = sw("B", {"Te1/0/1": "10.0.0.2"}, {"Te1/0/1": oi(30)}, [nbr("1.1.1.1", "10.0.0.1", "Te1/0/1")])
        r = A.analyze_l3({"nodes": [a, b], "links": [{"id": "l0", "a": "A", "a_if": "Te1/0/1", "b": "B",
                                                        "b_if": "Te1/0/1", "members": [["Te1/0/1", "Te1/0/1"]]}]})
        self.assertIn("l0", r["links"])
        self.assertEqual(r["virtual"], [])
        self.assertEqual(r["svi_links"], {})

    def test_bgp_only_connected_neighbours(self):
        d = {"interfaces_ip": {"Vlan10": "10.1.0.1"}, "interfaces_prefix": {"Vlan10": 24},
             "routing": {"bgp": {"neighbors": [{"address": "10.1.0.7", "state": "Established"},
                                               {"address": "192.0.2.1", "state": "Established"}]}}}
        self.assertEqual([x[2] for x in A.routing_neighbors(d)], ["10.1.0.7"])

    def test_tunnel_names(self):
        self.assertEqual(normalize("Tu10"), "Tunnel10")
        self.assertEqual(P.parse_ospf_interface_brief(
            "Tu10         1     0               172.16.10.1/30     1000  P2P   1/1\n")["Tunnel10"]["cost"], 1000)


class TestDemoRoutingPeers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import runpy
        runpy.run_path(os.path.join(ROOT, "demo", "generate_demo.py"), run_name="__main__")
        from switchtopo.discovery import Discovery
        from switchtopo.store import Store
        inv = yaml.safe_load(open(os.path.join(ROOT, "demo", "inventory.demo.yaml")))
        topo = Discovery(inv, demo_dir=os.path.join(ROOT, "demo"), progress=lambda m: None).run()
        st = Store(tempfile.mkdtemp(), os.path.join(ROOT, "demo", "inventory.demo.yaml"))
        st.save_topology(topo)
        cls.full = st.full()
        cls.L = cls.full["analysis"]["l3"]
        cls.nodes = {n["id"]: n for n in cls.full["nodes"]}

    def test_third_party_router_via_svi(self):
        n = self.nodes["Juniper 10.255.0.9"]
        self.assertEqual((n["type"], n["ip"], n["router_id"]), ("router", "10.95.0.10", "10.255.0.9"))
        link = next(l for l in self.full["links"] if l["b"] == n["id"])
        self.assertEqual((link["a"], link["a_if"], link["vlan"]), ("ACC-SW1", "GigabitEthernet1/0/47", 950))
        v = next(v for v in self.L["virtual"] if n["id"] in (v["a"], v["b"]))
        self.assertEqual(v["a"], "CORE-SW1")
        self.assertIn("Vl950", v["tags"][0]["text"])

    def test_tunnel_router_without_link(self):
        n = self.nodes["Router 10.255.0.20"]
        self.assertFalse(any(n["id"] in (l["a"], l["b"]) for l in self.full["links"]))
        v = next(v for v in self.L["virtual"] if n["id"] in (v["a"], v["b"]))
        self.assertEqual(v["tags"][0]["text"], "OSPF 1/A0.0.0.0 · Tu10")

    def test_core_transit_vlan(self):
        x = [x for x in self.L["svi_links"].values() if "Vl900" in x["label"]]
        self.assertEqual(len(x), 1)
        self.assertEqual({e["node"] for e in x[0]["ends"]}, {"CORE-SW1", "CORE-SW2"})

    def test_every_adjacency_has_a_peer(self):
        for nid, lst in self.L["adjacencies"].items():
            for e in lst:
                self.assertTrue(e["peer"] and e["link"], (nid, e))


V3 = """VTP Version capable             : 1 to 3
VTP version running             : 3
VTP Domain Name                 : CORP
VTP Pruning Mode                : Disabled
Device ID                       : {dev}

Feature VLAN:
--------------
VTP Operating Mode                : {mode}
Number of existing VLANs          : 12
Configuration Revision            : {rev}
Primary ID                        : {pid}
Primary Description               : SW1
MD5 digest                        : 0x5E 0x11

Feature MST:
--------------
VTP Operating Mode                : Transparent
"""


def vtp_node(nid, mode, rev=5, dev="aaaa.bbbb.0001", pid="aaaa.bbbb.0001"):
    return {"id": nid, "managed": True, "vtp": P.parse_vtp_status(V3.format(mode=mode, rev=rev, dev=dev, pid=pid))}


class TestVtpPrimary(unittest.TestCase):
    def test_parse_v3_takes_vlan_feature(self):
        v = P.parse_vtp_status(V3.format(mode="Primary Server", rev=7, dev="aaaa.bbbb.0001", pid="aaaa.bbbb.0001"))
        self.assertEqual((v["mode"], v["revision"], v["version"]), ("primary server", 7, "3"))

    def test_primary_by_mode_and_by_id(self):
        r = A.analyze_vtp({"nodes": [vtp_node("S1", "Primary Server"),
                                     vtp_node("S2", "Server", dev="aaaa.bbbb.0002"),
                                     vtp_node("S3", "Server", dev="AAAA.BBBB.0001")]})   # own ID = primary ID
        self.assertTrue(r["nodes"]["S1"]["primary"])
        self.assertFalse(r["nodes"]["S2"]["primary"])
        self.assertTrue(r["nodes"]["S3"]["primary"])
        self.assertTrue(any("several VTPv3 primary servers" in w for w in r["warnings"]))

    def test_no_primary_warning(self):
        z = "0000.0000.0000"
        r = A.analyze_vtp({"nodes": [vtp_node("S1", "Server", dev="aaaa.bbbb.0001", pid=z),
                                     vtp_node("C1", "Client", dev="aaaa.bbbb.0002", pid=z)]})
        self.assertTrue(any("without a primary server" in w for w in r["warnings"]))

    def test_other_primary_is_not_risky(self):
        r = A.analyze_vtp({"nodes": [vtp_node("S1", "Primary Server", rev=5),
                                     vtp_node("C1", "Client", rev=30, dev="aaaa.bbbb.0002", pid="cccc.dddd.0009"),
                                     vtp_node("C2", "Client", rev=30, dev="aaaa.bbbb.0003")]})
        self.assertEqual(r["risky"], ["C2"])             # same primary: higher revision can overwrite
        self.assertTrue(any(w.startswith("C1 knows a different VTPv3 primary") for w in r["warnings"]))

    def test_cml_primary(self):
        from switchtopo import export_cml
        import runpy
        runpy.run_path(os.path.join(ROOT, "demo", "generate_demo.py"), run_name="__main__")
        from switchtopo.discovery import Discovery
        from switchtopo.store import Store
        inv = yaml.safe_load(open(os.path.join(ROOT, "demo", "inventory.demo.yaml")))
        topo = Discovery(inv, demo_dir=os.path.join(ROOT, "demo"), progress=lambda m: None).run()
        st = Store(tempfile.mkdtemp(), os.path.join(ROOT, "demo", "inventory.demo.yaml"))
        st.save_topology(topo)
        full = st.full()
        self.assertTrue(full["analysis"]["vtp"]["nodes"]["CORE-SW1"]["primary"])
        y, _ = export_cml.build(full)
        lab = yaml.safe_load(y)
        core = next(n for n in lab["nodes"] if n["label"] == "CORE-SW1")
        self.assertIn("vtp mode server", core["configuration"])
        self.assertIn("run 'vtp primary'", lab["lab"]["notes"])


if __name__ == "__main__":
    unittest.main()
