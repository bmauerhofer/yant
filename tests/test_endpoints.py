"""End devices via LLDP/CDP are left out; servers/storage are kept as 'server'; several end devices on one port
become an unmanaged switch; hubs and unmanaged switches from the MAC table stay."""
import unittest

from switchtopo import endpoints
from switchtopo.export_drawio import _visible
from switchtopo.inference import infer


def mac(i):
    return f"a4b1.c1{i // 65536 % 256:02x}.{i // 256 % 256:02x}{i % 256:02x}"


def topo():
    macs = {"GigabitEthernet1/0/1": [(mac(1), "10")],                         # PC
            "GigabitEthernet1/0/2": [(mac(2), "10"), (mac(3), "10")],         # camera + 1
            "GigabitEthernet1/0/3": [(mac(10 + i), "10") for i in range(20)],  # "PC" with 20 MACs behind it
            "GigabitEthernet1/0/4": [(mac(40), "10"), (mac(41), "10")],       # two PCs -> desk switch
            "GigabitEthernet1/0/5": [(mac(50 + i), "10") for i in range(8)]}  # unmanaged switch, no LLDP
    sw = {"id": "SW1", "type": "switch", "managed": True, "macs": macs}
    nodes = [sw, {"id": "SW2", "type": "switch", "managed": True},
             {"id": "UCL1", "type": "unknown", "caps": []},
             {"id": "CAM1", "type": "unknown", "caps": ["Station"], "platform": "FLEXIDOME IP 7000"},
             {"id": "UCL2", "type": "unknown", "caps": []},
             {"id": "UCL3", "type": "unknown", "caps": []}, {"id": "UCL4", "type": "unknown", "caps": ["Station"]},
             {"id": "nas1", "type": "unknown", "caps": ["Host"], "platform": "AFF-A400"},
             {"id": "srv-nic", "type": "unknown", "caps": ["Station"], "platform": "BCM57412 OCP3 Adapter"},
             {"id": "MANY", "type": "unknown", "caps": []},
             {"id": "KEEP-ME", "type": "unknown", "caps": []}]
    links = [{"id": "L0", "a": "SW1", "a_if": "TenGigabitEthernet1/1/1", "b": "SW2", "b_if": "Te1/1/1", "members": []}]

    def ln(i, dev, port):
        links.append({"id": f"L{i}", "a": "SW1", "a_if": port, "b": dev, "b_if": "eth0", "members": []})
    ln(1, "UCL1", "GigabitEthernet1/0/1"); ln(2, "CAM1", "GigabitEthernet1/0/2")
    ln(3, "UCL2", "GigabitEthernet1/0/3"); ln(4, "UCL3", "GigabitEthernet1/0/4"); ln(5, "UCL4", "GigabitEthernet1/0/4")
    ln(6, "nas1", "TenGigabitEthernet1/0/10"); ln(7, "nas1", "TenGigabitEthernet1/0/11")
    ln(8, "srv-nic", "TenGigabitEthernet1/0/12")
    for k in range(5):
        ln(20 + k, "MANY", f"GigabitEthernet1/0/{20 + k}")
    ln(30, "KEEP-ME", "GigabitEthernet1/0/30")
    return {"nodes": nodes, "links": links}


class Classify(unittest.TestCase):
    def test_classes(self):
        c = endpoints.classify(topo(), {"devices": [{"hostname": "KEEP-ME", "tier": "access"}]})
        self.assertEqual(c["endpoints"], ["CAM1", "UCL1", "UCL3", "UCL4"])
        self.assertEqual(c["servers"], ["nas1", "srv-nic"])
        self.assertEqual(c["ports"], {("SW1", "GigabitEthernet1/0/4"): ["UCL3", "UCL4"]})

    def test_apply(self):
        t = topo()
        out = endpoints.apply(t, {"devices": [{"hostname": "KEEP-ME", "tier": "access"}]})
        ids = {n["id"] for n in out["nodes"]}
        self.assertFalse({"UCL1", "CAM1", "UCL3", "UCL4"} & ids)
        self.assertTrue({"UCL2", "MANY", "KEEP-ME", "nas1"} <= ids)       # 20 MACs, 5 ports: not a plain end device
        self.assertEqual(next(n for n in out["nodes"] if n["id"] == "nas1")["type"], "server")
        self.assertEqual(out["endpoints"]["count"], 4)
        self.assertEqual(endpoints.apply(topo(), {})["endpoints"]["count"], 5)   # KEEP-ME too without the entry
        self.assertEqual(len(t["nodes"]), 11)                              # the input stays as it is

    def test_switched_off(self):
        t = topo()
        self.assertIs(endpoints.apply(t, {"endpoints": {"filter": False}}), t)


class FabricInterconnect(unittest.TestCase):
    def test_shown_with_the_servers(self):
        t = topo()
        t["nodes"].append({"id": "FI-A", "type": "switch", "managed": False, "platform": "UCS-FI-6454", "caps": ["Switch"]})
        t["nodes"].append({"id": "SW3", "type": "switch", "managed": False, "platform": "C9300-48P", "caps": ["Switch"]})
        for inv in ({}, {"endpoints": {"filter": False}}):
            by = {n["id"]: n for n in endpoints.apply(t, inv)["nodes"]}
            self.assertEqual(by["FI-A"]["type"], "switch")           # still a switch for the checks
            self.assertEqual([i for i in ("FI-A", "SW1", "SW3") if endpoints.is_server(by[i])], ["FI-A"])
            full = {"nodes": list(by.values())}
            self.assertNotIn("FI-A", [n["id"] for n in _visible(full, False)])
            self.assertIn("FI-A", [n["id"] for n in _visible(full, True)])
            self.assertIn("SW3", [n["id"] for n in _visible(full, False)])
        self.assertNotIn("server_side", t["nodes"][-2])              # the input stays as it is


class Inference(unittest.TestCase):
    def test_desk_switch_shown_pc_ports_quiet(self):
        inf = infer(endpoints.apply(topo(), {}), {}, {}, "data")
        kinds = {n["attached"]["port"]: n["type"] for n in inf["nodes"]}
        self.assertEqual(kinds.get("GigabitEthernet1/0/4"), "unmanaged")     # two PCs on one port
        self.assertEqual(kinds.get("GigabitEthernet1/0/5"), "unmanaged")     # MAC table, unchanged
        self.assertNotIn("GigabitEthernet1/0/1", kinds)                      # the PC's port: nothing
        self.assertNotIn("GigabitEthernet1/0/2", kinds)


if __name__ == "__main__":
    unittest.main()
