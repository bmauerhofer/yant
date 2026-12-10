"""Endpoint search (locate.py), Host header check against DNS rebinding, server NICs vs. desktop NICs."""
import unittest

from switchtopo import locate
from switchtopo.endpoints import SERVER_RX
from switchtopo.server import host_allowed


def topo():
    pc, ap_client, behind_hub = "a4b1.c100.0001", "a4b1.c100.0002", "a4b1.c100.0003"
    acc = {"id": "ACC", "managed": True, "own_macs": ["0011.2233.4401"],
           "macs": {"GigabitEthernet1/0/5": [[pc, "10"], ["0011.2233.4401", "10"]],
                    "GigabitEthernet1/0/7": [["a0b4.3922.0101", "69"], [ap_client, "20"]],
                    "GigabitEthernet1/0/9": [[behind_hub, "10"]] + [[f"a4b1.c1aa.00{i:02x}", "10"] for i in range(5)],
                    "TenGigabitEthernet1/1/1": [["0011.2233.44ff", "10"]]},
           "int_status": {"GigabitEthernet1/0/5": {"name": "Room 2.14", "status": "connected", "vlan": "10",
                                                   "speed": "a-1000", "duplex": "a-full"}},
           "poe": {"ports": [{"interface": "GigabitEthernet1/0/7", "oper": "on", "power": 15.4, "device": "AIR-AP"}]}}
    core = {"id": "CORE", "managed": True, "own_macs": [],
            "interfaces_ip": {"Vlan10": "10.10.0.1", "Vlan20": "10.20.0.1"},
            "macs": {"TenGigabitEthernet1/0/1": [[pc, "10"], [ap_client, "20"], [behind_hub, "10"]]},
            "arp": [["10.10.0.55", pc, "Vlan10"], ["10.20.0.66", ap_client, "Vlan20"]]}
    ap = {"id": "AP-1", "type": "ap", "platform": "C9120AXI", "mac": "a0b4.3922.0101"}
    links = [{"id": "L1", "a": "ACC", "a_if": "TenGigabitEthernet1/1/1", "b": "CORE", "b_if": "TenGigabitEthernet1/0/1",
              "members": []},
             {"id": "L2", "a": "ACC", "a_if": "GigabitEthernet1/0/7", "b": "AP-1", "b_if": "Gi0", "members": []}]
    return {"nodes": [acc, core, ap], "links": links, "generated": "2026-12-08T10:00:00"}


class Locate(unittest.TestCase):
    def setUp(self):
        self.ix = locate.build(topo(), "nonexistent-dir")
        self.by = {i["mac"]: i for i in self.ix["items"]}

    def test_access_port_not_uplink(self):
        pc = self.by["a4b1.c100.0001"]
        self.assertEqual((pc["switch"], pc["port_short"], pc["vlan"]), ("ACC", "Gi1/0/5", "10"))
        self.assertEqual(pc["ips"], ["10.10.0.55"])
        self.assertEqual(pc["desc"], "Room 2.14")
        self.assertFalse(pc["uplink_only"])
        self.assertTrue(self.by["0011.2233.44ff"]["uplink_only"])   # seen on an uplink only
        self.assertNotIn("0011.2233.4401", self.by)                  # the switch's own MAC is not an endpoint

    def test_behind_ap_and_shared_port(self):
        c = self.by["a4b1.c100.0002"]
        self.assertEqual(c["behind"]["id"], "AP-1")
        self.assertEqual(c["poe"]["power"], 15.4)
        self.assertEqual(self.by["a4b1.c100.0003"]["macs_on_port"], 6)
        apm = self.by["a0b4.3922.0101"]                     # the AP itself: its name, not 'behind the AP'
        self.assertEqual((apm["name"], apm["behind"]), ("AP-1", None))

    def test_search(self):
        for q in ("a4b1.c100.0001", "A4-B1-C1-00-00-01", "a4b1c1000001", "10.10.0.55", "Room 2"):
            r = locate.search(self.ix, q)["results"]
            self.assertTrue(r and r[0]["mac"] == "a4b1.c100.0001", q)
        self.assertEqual(locate.search(self.ix, "10.20")["results"][0]["mac"], "a4b1.c100.0002")
        self.assertEqual(locate.search(self.ix, "a4b1.c1aa")["total"], 5)
        self.assertEqual(locate.search(self.ix, "")["total"], 0)
        self.assertTrue(self.ix["arp"])


class HostHeader(unittest.TestCase):
    def test_allowed(self):
        for h in ("127.0.0.1:8080", "localhost:8080", "[::1]:8080", "10.1.2.3", "LOCALHOST", "", None):
            self.assertTrue(host_allowed(h), h)

    def test_refused(self):
        for h in ("evil.example:8080", "evil.127.0.0.1.nip.io", "attacker.com"):
            self.assertFalse(host_allowed(h), h)


class ServerNics(unittest.TestCase):
    def test_desktop_nics_are_not_servers(self):
        for t in ("Intel(R) Ethernet Connection (7) I219-LM", "Intel(R) Ethernet Controller I225-V",
                  "Broadcom NetLink BCM57780"):
            self.assertIsNone(SERVER_RX.search(t), t)
        for t in ("Intel(R) Ethernet Controller X710 for 10GbE SFP+", "BCM57412 OCP3 Adapter",
                  "Intel(R) Ethernet Server Adapter I350-T4", "Broadcom NetXtreme-E"):
            self.assertIsNotNone(SERVER_RX.search(t), t)


if __name__ == "__main__":
    unittest.main()
