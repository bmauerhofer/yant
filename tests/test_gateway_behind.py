"""Gateways behind a switch without CDP/LLDP: drawn behind it; a gateway with a virtual MAC (VRRP/HSRP/GLBP) that
aged out of the MAC address tables is located via the other devices of its VLAN."""
import copy
import re
import unittest

from switchtopo import export_drawio
from switchtopo.analysis import analyze
from switchtopo.inference import infer, merge, virtual_group

P1, P2, P8 = "GigabitEthernet1/0/1", "GigabitEthernet1/0/2", "GigabitEthernet1/0/8"
VMAC, R1, R2 = "0000.5e00.0107", "a4b1.c100.0001", "a4b1.c100.0002"
GW = "Gateway 192.0.2.1"
BOX = "inf:RTR1:Gi1/0/1"


def topo(linked=False, mac=VMAC):
    """RTR1: default gateway 192.0.2.1 in VLAN 31; the provider routers .2 and .3 are on Gi1/0/1."""
    rt = {"id": "RTR1", "hostname": "RTR1", "type": "router", "managed": True, "gateways": ["192.0.2.1"],
          "interfaces_ip": {"Vlan31": "192.0.2.10"}, "own_macs": ["a4b1.c1ff.0001"], "portchannels": {},
          "arp": [["192.0.2.1", mac, "Vlan31"], ["192.0.2.2", R1, "Vlan31"], ["192.0.2.3", R2, "Vlan31"],
                  ["198.51.100.7", "a4b1.c100.0077", "Vlan1"]],
          "trunks": {P1: {"allowed": "1-4094"}, P8: {"allowed": "1-4094"}},
          "int_status": {p: {"status": "connected", "duplex": "a-full", "speed": "a-1000", "vlan": "trunk"}
                         for p in (P1, P2, P8)},
          "macs": {P1: [[R1, "31"], [R2, "31"], ["0000.5e00.0209", "31"]], P2: [["a4b1.c100.0077", "1"]]}}
    gw = {"id": GW, "hostname": GW, "type": "gateway", "ip": "192.0.2.1", "mac": mac, "managed": False,
          "source": "gateway", "detected_via": "default gateway + ARP + MAC address table"}
    links = [{"id": "l0", "a": "RTR1", "a_if": P1, "b": GW, "b_if": "?", "members": [[P1, "?"]],
              "protocols": ["mac"], "vlan": 31, "warnings": []}] if linked else []
    return {"nodes": [rt, gw], "links": links}


def add(t, nid, typ, port, **kw):
    t["nodes"].append(dict({"id": nid, "hostname": nid, "type": typ, "managed": False}, **kw))
    t["links"].append({"id": f"x-{nid}", "a": "RTR1", "a_if": port, "b": nid, "b_if": "Gi0/1",
                       "members": [[port, "Gi0/1"]], "protocols": ["cdp"], "warnings": []})
    return t


def way(t, **kw):
    """Ends of the gateway link in the finished map: [(near side, port)]"""
    m = merge(t, infer(t, **kw))
    return [(l["a"], l["a_if"]) for l in m["links"] if l["b"] == GW]


class ViaVlan(unittest.TestCase):
    def test_behind_the_switch_on_the_port(self):
        t = topo()
        before = copy.deepcopy(t)
        m = merge(t, infer(t))
        self.assertEqual(way(t), [(BOX, "?")])
        gw = next(n for n in m["nodes"] if n["id"] == GW)
        self.assertIn("192.0.2.2, 192.0.2.3", gw["evidence"][1])
        link = next(l for l in m["links"] if l["b"] == GW)
        self.assertTrue(link["inferred"])
        self.assertEqual(link["behind"], {"node": BOX, "switch": "RTR1", "port": P1})
        self.assertEqual(t, before)                       # the scan data stays as it is

    def test_straight_to_the_port_without_a_switch(self):
        t = topo()
        t["nodes"][0]["macs"][P1] = [[R1, "31"], [R2, "31"]]      # below the limit of 3 MACs
        self.assertEqual(way(t), [("RTR1", P1)])
        self.assertEqual(way(topo(), overrides={BOX: "ignore"}), [("RTR1", P1)])

    def test_access_point_does_not_count(self):
        t = add(topo(), "AP1", "ap", P8)
        t["nodes"][0]["macs"][P8] = [["a4b1.c100.0050", "31"]]
        self.assertEqual(way(t), [(BOX, "?")])

    def test_in_doubt_nothing(self):
        t = topo()
        t["nodes"][0]["macs"][P2].append(["a4b1.c100.0009", "31"])        # second port in the VLAN
        self.assertEqual(way(t), [])
        t = topo()
        t["nodes"][0]["arp"].append(["192.0.2.4", "a4b1.c100.0004", "Vlan31"])   # not located
        self.assertEqual(way(t), [])
        self.assertEqual(way(add(topo(), "SW9", "switch", P8)), [])       # not polled, carries the VLAN
        t = add(topo(), "SW9", "switch", P8)
        t["nodes"][0]["trunks"][P8]["allowed"] = "1-30"                   # … does not carry it
        self.assertEqual(way(t), [(BOX, "?")])
        t = topo()
        t["nodes"][0]["portchannels"] = {"Port-channel1": [P8]}           # its MACs are not in the scan
        self.assertEqual(way(t), [])
        self.assertEqual(way(topo(mac="a4b1.c100.0099")), [])             # a real MAC does not age out like that
        t = topo()
        t["nodes"][0]["arp"] = None
        self.assertEqual(way(t), [])


class BehindSwitch(unittest.TestCase):
    def test_link_moves_behind_the_switch(self):
        t = topo(linked=True)
        t["nodes"][0]["macs"][P1].append([VMAC, "31"])
        m = merge(t, infer(t))
        self.assertEqual(way(t), [(BOX, "?")])
        self.assertEqual(len([l for l in m["links"] if l["a"] == "RTR1" and l["a_if"] == P1]), 1)
        self.assertEqual(way(t, overrides={BOX: "ignore"}), [("RTR1", P1)])

    def test_gateway_alone_stays_on_the_port(self):
        fw = "a4b1.c100.0099"
        t = topo(linked=True, mac=fw)
        t["nodes"][0]["macs"][P1] = [[fw, "31"], [R1, "31"], [R2, "31"]]          # too few others
        self.assertEqual(way(t), [("RTR1", P1)])
        t["nodes"][0]["macs"][P1] = [[fw, "31"]] + [[f"0000.5e00.01{i:02x}", str(i)] for i in range(10, 20)]
        self.assertEqual(way(t), [("RTR1", P1)])          # many virtual MACs: one router, no switch

    def test_spanning_tree_on_the_port(self):
        t = topo(linked=True)
        t["nodes"][0]["macs"][P1].append([VMAC, "31"])
        t["nodes"][0]["stp"] = {"instances": {"VLAN0031": {"ports": {P1: {"bpdu_received": 5}}}}}
        self.assertEqual(way(t), [("RTR1", P1)])          # the gateway itself may send them

    def test_drawio_without_inferred_devices(self):
        t = topo()
        m = merge(t, infer(t))
        m["positions"] = {n["id"]: {"x": 0, "y": 200 * i} for i, n in enumerate(m["nodes"])}
        m["analysis"] = analyze(m, {"RTR1": 1})
        for on, lines in ((True, 2), (False, 1)):         # without the box: the line goes to the switch port
            xml = export_drawio.build(m, include_inferred=on)
            self.assertEqual(len(re.findall('id="topo-eil-[^>]*edge="1"', xml)), lines)


class RouterGroup(unittest.TestCase):
    def group(self, t, **kw):
        return next(n for n in merge(t, infer(t, **kw))["nodes"] if n["id"] == GW).get("gw_group")

    def test_group_in_the_mac(self):
        for mac, want in (("0000.5e00.010c", ("VRRP", 12)), ("0000.0c07.ac0a", ("HSRP", 10)),
                          ("0000.0c9f.f12c", ("HSRP", 300)), ("0007.b400.0a01", ("GLBP", 10)),
                          ("0007.b401.2c02", ("GLBP", 300)), ("0000.5e00.0204", None), ("a4b1.c100.0001", None), (None, None)):
            self.assertEqual(virtual_group(mac), want, mac)

    def test_presumed_members(self):
        linked = topo(linked=True)
        linked["nodes"][0]["macs"][P1].append([VMAC, "31"])
        for t in (topo(), linked):
            g = self.group(t)
            self.assertEqual((g["proto"], g["group"], g["vlan"], g["switch"], g["port"]), ("VRRP", 7, 31, "RTR1", P1))
            self.assertEqual([(m["ip"], m["mac"]) for m in g["members"]], [("192.0.2.2", R1), ("192.0.2.3", R2)])

    def test_only_2_to_4_on_the_port(self):
        t = topo()
        t["nodes"][0]["arp"].pop(2)                       # only one left
        self.assertEqual(self.group(t)["members"], [])
        t = topo()
        for i in range(10, 13):
            t["nodes"][0]["arp"].append([f"192.0.2.{i}", f"a4b1.c100.00{i}", "Vlan31"])
            t["nodes"][0]["macs"][P1].append([f"a4b1.c100.00{i}", "31"])
        g = self.group(t)                                 # five: a network with end devices
        self.assertEqual((g["proto"], g["members"]), ("VRRP", []))

    def test_rejected_and_real_mac(self):
        g = self.group(topo(), overrides={f"grp:{GW}": "ignore"})
        self.assertEqual((g["members"], g["rejected"]), ([], True))
        self.assertIsNone(self.group(topo(linked=True, mac="a4b1.c100.0099")))


if __name__ == "__main__":
    unittest.main()
