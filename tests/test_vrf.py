"""VRFs: interfaces per VRF (IOS 'show vrf', NX-OS 'show ip interface vrf all'), routing protocols of a VRF, routing
domains split by VRF, and the internet exit of a VRF with a default route of its own (e.g. guests).
All names and addresses are invented."""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from switchtopo import analysis, internet as I, nxos, routing  # noqa: E402

SHOW_VRF = """  Name                             Default RD            Protocols   Interfaces
  GUEST                            65000:80              ipv4        Vl800
                                                                     Gi1/0/48
  LAB                              <not set>             ipv4,ipv6
  Mgmt-vrf                         <not set>             ipv4,ipv6   Gi0/0
"""
SHOW_IP_VRF = """  Name                             Default RD          Interfaces
  GUEST                            65000:80            Vl800
                                                       Vl801
"""
NX_IP = '''IP Interface Status for VRF "default"(1)
Vlan10, Interface status: protocol-up/link-up/admin-up, iod: 75,
  IP address: 10.10.0.2, IP subnet: 10.10.0.0/24 route-preference: 0, tag: 0
IP Interface Status for VRF "management"(2)
mgmt0, Interface status: protocol-up/link-up/admin-up, iod: 2,
  IP address: 10.9.0.31, IP subnet: 10.9.0.0/24 route-preference: 0, tag: 0
IP Interface Status for VRF "GUEST"(3)
Vlan800, Interface status: protocol-up/link-up/admin-up, iod: 80,
  IP address: 10.80.0.2, IP subnet: 10.80.0.0/24 route-preference: 0, tag: 0
'''
NX_BGP = """BGP summary information for VRF default, address family IPv4 Unicast
BGP router identifier 10.0.255.31, local AS number 65000
Neighbor        V    AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd
10.255.4.1      4 65000    1200    1100       50    0    0    5w2d   12

BGP summary information for VRF GUEST, address family IPv4 Unicast
BGP router identifier 10.80.255.2, local AS number 65000
Neighbor        V    AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd
10.80.255.6     4 64999     300     310       20    0    0    1w0d   1
"""
NX_OSPF = """ OSPF Process ID 1 VRF default
 Total number of interface: 1
 Interface               ID     Area            Cost   State    Neighbors Status
 Vlan10                  1      0.0.0.0         1      DR       1         up
 OSPF Process ID 20 VRF GUEST
 Total number of interface: 1
 Interface               ID     Area            Cost   State    Neighbors Status
 Vlan800                 1      0.0.0.0         1      DR       1         up
"""
PROTO_GUEST = '''*** IP Routing is NSF aware ***

Routing Protocol is "ospf 20"
  Outgoing update filter list for all interfaces is not set
  Router ID 10.80.255.1
  Number of areas in this router is 1. 1 normal 0 stub 0 nssa
Routing Protocol is "bgp 65000"
  Outgoing update filter list for all interfaces is not set
'''
BGP_GUEST = """BGP router identifier 10.80.255.1, local AS number 65000
Neighbor        V           AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd
10.80.255.6     4        64999     300     310       20    0    0 1w0d            1
"""
OSPF_BRIEF = """Interface    PID   Area            IP Address/Mask    Cost  State Nbrs F/C
Vl10         1     0               10.10.0.1/24       1     DR    1/1
Vl800        20    0               10.80.0.1/24       1     DR    1/1
"""


class TestParsers(unittest.TestCase):
    def test_show_vrf(self):
        self.assertEqual(routing.parse_vrf_interfaces(SHOW_VRF),
                         {"Vlan800": "GUEST", "GigabitEthernet1/0/48": "GUEST", "GigabitEthernet0/0": "Mgmt-vrf"})
        self.assertEqual(routing.parse_vrf_interfaces(SHOW_IP_VRF), {"Vlan800": "GUEST", "Vlan801": "GUEST"})
        self.assertEqual(routing.parse_vrf_interfaces("% Invalid input detected at '^' marker."), {})
        self.assertTrue(routing.is_mgmt_vrf("Mgmt-vrf") and routing.is_mgmt_vrf("management"))
        self.assertFalse(routing.is_mgmt_vrf("GUEST"))

    def test_nxos(self):
        self.assertEqual(nxos.parse_ip_vrf(NX_IP), {"mgmt0": "management", "Vlan800": "GUEST"})
        glob, per = nxos.parse_bgp_summary_vrfs(NX_BGP)
        self.assertEqual([x["address"] for x in glob["neighbors"]], ["10.255.4.1"])
        self.assertEqual(list(per), ["GUEST"])
        self.assertEqual((per["GUEST"]["local_as"], per["GUEST"]["neighbors"][0]["remote_as"]), ("65000", "64999"))
        o = nxos.parse_ospf_interface_brief(NX_OSPF)
        self.assertEqual({k: (v["pid"], v["vrf"]) for k, v in o.items()}, {"Vlan10": ("1", "default"), "Vlan800": ("20", "GUEST")})
        # a plain summary without VRF sections stays the global one
        glob, per = nxos.parse_bgp_summary_vrfs(NX_BGP.split("\n\n")[0])
        self.assertEqual((len(glob["neighbors"]), per), (1, {}))


class TestCollect(unittest.TestCase):
    def run_collect(self, protos, prev=None):
        ran = []
        out = {"show ip protocols vrf GUEST": PROTO_GUEST, "show ip ospf interface brief": OSPF_BRIEF,
               "show ip ospf neighbor": "", "show ip bgp vpnv4 vrf GUEST summary": BGP_GUEST}

        def run(key, cmd=None):
            ran.append(cmd)
            return out.get(cmd, "% Invalid input detected at '^' marker.")
        d = {"routing_protos": protos, "ip_protocols": {}, "if_vrf": routing.parse_vrf_interfaces(SHOW_VRF),
             "routing": {"ospf_int": {}, "ospf_nbr": [], "eigrp_int": {}, "eigrp_nbr": [], "bgp": {}}}
        skip = []
        routing._collect_vrf_protocols(d, run, ["GUEST"], prev, skip)
        routing.tag_vrfs(d)
        return d, ran

    def test_protocols_of_a_vrf(self):
        d, ran = self.run_collect([])
        self.assertEqual(d["vrf_protos"], {"GUEST": ["bgp", "ospf"]})
        self.assertEqual(d["routing_protos"], ["bgp", "ospf"])
        # OSPF runs only in the VRF: the OSPF commands are read now (they list every VRF)
        self.assertIn("show ip ospf interface brief", ran)
        self.assertEqual(d["routing"]["ospf_int"]["Vlan800"]["vrf"], "GUEST")
        self.assertEqual(d["routing"]["ospf_int"]["Vlan10"]["vrf"], "default")
        self.assertEqual(d["routing"]["bgp_vrf"]["GUEST"]["neighbors"][0]["address"], "10.80.255.6")
        self.assertEqual(d["ip_protocols"]["ospf 20"]["vrf"], "GUEST")
        self.assertNotIn("show ip eigrp vrf GUEST interfaces", ran)

    def test_global_ospf_already_read(self):
        d, ran = self.run_collect(["ospf"])
        self.assertNotIn("show ip ospf interface brief", ran)

    def test_quick_scan_keeps_the_protocols(self):
        d, ran = self.run_collect([], prev={"vrf_protos": {"GUEST": ["bgp"]}})
        self.assertNotIn("show ip protocols vrf GUEST", ran)
        self.assertIn("show ip bgp vpnv4 vrf GUEST summary", ran)


def router(nid, ip, ospf, if_vrf, bgp_vrf=None):
    """ospf: {iface: (area, vrf, prefix)}"""
    ifs = {i: a for i, (a, _, _) in ospf.items()}
    return {"id": nid, "type": "switch", "managed": True, "ip": ip, "interfaces_ip": ifs,
            "interfaces_prefix": {i: p for i, (_, _, p) in ospf.items()}, "if_vrf": if_vrf,
            "routing": {"ospf_int": {i: {"pid": "1" if v == "default" else "20", "area": "0", "vrf": v, "cost": 1,
                                         "count": 1, "prefix": p} for i, (_, v, p) in ospf.items()},
                        "ospf_nbr": [], "eigrp_int": {}, "eigrp_nbr": [], "bgp": {},
                        **({"bgp_vrf": bgp_vrf} if bgp_vrf else {})},
            "ip_protocols": {}, "routing_protos": ["ospf"]}


class TestDomains(unittest.TestCase):
    def setUp(self):
        guest = {"Vlan800": "GUEST", "Vlan801": "GUEST"}
        self.topo = {"links": [], "nodes": [
            router("R1", "10.10.0.1", {"Vlan10": ("10.10.0.1", "default", 24), "Vlan800": ("10.80.0.1", "GUEST", 24)}, guest,
                   bgp_vrf={"GUEST": {"local_as": "65000", "neighbors": [{"address": "10.80.0.6", "remote_as": "64999",
                                                                           "state": "Established"}]}}),
            router("R2", "10.10.0.2", {"Vlan10": ("10.10.0.2", "default", 24), "Vlan800": ("10.80.0.2", "GUEST", 24)}, guest)]}

    def test_same_area_in_two_vrfs(self):
        ra = routing.analyze(self.topo, analysis.analyze_l3(self.topo))
        doms = {d["id"]: d for d in ra["domains"]}
        self.assertIn("ospf:0", doms)
        self.assertIn("ospf:0@GUEST", doms)
        self.assertEqual(doms["ospf:0@GUEST"]["label"], "OSPF area 0.0.0.0 · VRF GUEST")
        self.assertEqual(doms["ospf:0@GUEST"]["vrf"], "GUEST")
        self.assertEqual([s["prefix"] for s in doms["ospf:0@GUEST"]["segments"]], ["10.80.0.0/24"])
        self.assertEqual([s["prefix"] for s in doms["ospf:0"]["segments"]], ["10.10.0.0/24"])
        # area 0 in two VRFs does not make an area border router; the eBGP peer of the VRF is its own AS
        self.assertFalse(any("ABR" in b["roles"] for b in ra["borders"]))
        self.assertIn("bgp:64999", doms)

    def test_bgp_neighbour_of_a_vrf(self):
        n = self.topo["nodes"][0]
        e = analysis._end(n, "Vlan800")
        self.assertEqual((e["vrf"], [p["proto"] for p in e["protocols"]]), ("GUEST", ["OSPF", "BGP"]))
        self.assertEqual([p["proto"] for p in analysis._end(n, "Vlan10")["protocols"]], ["OSPF"])
        self.assertIn(("BGP", "10.80.0.6", "10.80.0.6", "Vlan800", "Established"), analysis.routing_neighbors(n))


def core(rib_guest=True):
    def dflt(nh):
        return [{"prefix": "0.0.0.0/0", "code": "S", "proto": "static", "iface": None, "nh": [{"ip": nh, "iface": None}]}]
    rib = {"default": dflt("10.0.0.1"), "Mgmt-vrf": dflt("10.9.0.1")}
    if rib_guest:
        rib["GUEST"] = dflt("10.80.255.6")
    return {"id": "CORE", "type": "switch", "ip": "10.0.0.2", "managed": True, "gateways": [],
            "interfaces_ip": {"Vlan69": "10.0.0.2", "Vlan801": "10.80.255.1", "GigabitEthernet0/0": "10.9.0.2"},
            "if_vrf": {"Vlan801": "GUEST", "GigabitEthernet0/0": "Mgmt-vrf"}, "rib": rib}


def net(**k):
    return {"generated": "2026-12-12T10:00:00", "links": [],
            "nodes": [core(**k), {"id": "FW", "type": "firewall", "ip": "10.0.0.1", "managed": False},
                      {"id": "GUEST-FW", "type": "firewall", "ip": "10.80.255.6", "managed": False}]}


def trace(*hops, vrf=None):
    t = {"from": "CORE", "target": "8.8.8.8", "command": "traceroute", "at": "2026-12-13T10:00:00",
         "hops": [{"n": i + 1, "ips": [h], "ms": 1.0, "flag": None} for i, h in enumerate(hops)]}
    return dict(t, vrf=vrf) if vrf else t


class TestInternet(unittest.TestCase):
    def test_exit_per_vrf(self):
        b = I.build(net())
        ex = {e["node"]: e for e in b["exits"]}
        self.assertEqual(set(ex), {"FW", "GUEST-FW"})              # not the management gateway
        self.assertEqual((ex["FW"]["vrfs"], ex["GUEST-FW"]["vrfs"]), (["default"], ["GUEST"]))
        self.assertTrue(ex["GUEST-FW"]["text"][0].startswith("VRF GUEST: "))
        fw = {f["node"]: f for f in b["firewalls"]}
        self.assertEqual(fw["GUEST-FW"]["vrfs"], ["GUEST"])
        self.assertEqual(b["vrfs"], [{"vrf": "GUEST", "starts": ["CORE"], "start": "CORE", "default_route": True}])
        # without the routing table of the VRF: only the global exit; the VRF can still be chosen for a traceroute
        b = I.build(net(rib_guest=False))
        self.assertEqual([e["node"] for e in b["exits"]], ["FW"])
        self.assertEqual(b["vrfs"][0]["default_route"], False)

    def test_traceroute_in_a_vrf(self):
        st = I.with_trace({}, trace("10.0.0.1", "62.1.2.3"), net())
        st = I.with_trace(st, trace("10.80.255.6", "81.2.3.4", vrf="GUEST"), net())
        self.assertEqual(st["good"]["from"], "CORE")                    # the guests do not replace the global one
        self.assertEqual(st["good_vrf"]["GUEST"]["vrf"], "GUEST")
        b = I.build(net(), st)
        ex = {e["node"]: e for e in b["exits"]}
        self.assertEqual((ex["FW"]["status"], ex["GUEST-FW"]["status"]), ("confirmed", "confirmed"))
        self.assertEqual(b["trace"]["vrf"], "GUEST")
        # saved state survives a round trip through clean(); a bad VRF name is dropped
        self.assertEqual(I.clean(st)["good_vrf"]["GUEST"]["vrf"], "GUEST")
        bad = dict(st, trace=dict(st["trace"], vrf="x; reload"))
        self.assertNotIn("vrf", I.clean(bad)["trace"])

    def test_vrf_of_the_command(self):
        n = core()
        self.assertIsNone(I.check_vrf("", n))
        self.assertEqual(I.check_vrf("GUEST", n), "GUEST")
        for bad in ("Mgmt-vrf", "OTHER", "GUEST\nreload", "GUEST; x"):
            with self.assertRaises(ValueError):
                I.check_vrf(bad, n)
        self.assertEqual(I.commands("8.8.8.8", False, "GUEST")[0][0],
                         "traceroute vrf GUEST 8.8.8.8 numeric timeout 1 probe 1 ttl 1 15")
        self.assertEqual(I.commands("8.8.8.8", True, "GUEST"), [("traceroute 8.8.8.8 vrf GUEST", I.DEADLINE_SLOW)])
        with self.assertRaises(ValueError):
            I.commands("8.8.8.8", False, "a b")


if __name__ == "__main__":
    unittest.main()
