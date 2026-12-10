"""Cases from a real network: FlexConnect APs, router as default gateway."""
import unittest

from switchtopo import parsers as P
from switchtopo.analysis import analyze_loops
from switchtopo.discovery import Discovery, _classify_neighbor

VER_897 = """Cisco IOS Software, C800 Software (C800-UNIVERSALK9-M), Version 15.9(3)M4, RELEASE SOFTWARE (fc1)
LTE-MAU uptime is 3 weeks, 2 days, 4 hours, 1 minute
Cisco C897VAG-LTE-GA-K9 (revision 1.0) with 488524K/35763K bytes of memory.
Processor board ID FGL2140123A
"""
VER_AP = """Cisco AP Software, (ap1g7), C9120, RELEASE SOFTWARE
Technical Support: http://www.cisco.com/techsupport
AP-OFFICE uptime is 1 days, 2 hours, 3 minutes
cisco C9120AXI-E ARMv8 Processor with 1780112/958204K bytes of memory.
Processor board ID FJC23451ABC
AP Running Image     : 17.9.4.27
"""
LLDP_AP = """------------------------------------------------
Local Intf: Gi0/1
Chassis id: a0b4.3922.0701
Port id: Gi0
Port Description: GigabitEthernet0
System Name: AP-OFFICE

System Description:
Cisco AP Software, ap1g7-k9w8 Version: 17.9.4.27
Technical Support: http://www.cisco.com/techsupport

Time remaining: 108 seconds
System Capabilities: B,R
Enabled Capabilities: B
Management Addresses:
    IP: 10.10.10.4
"""


class RealNet(unittest.TestCase):
    def test_router_version(self):
        v = P.parse_show_version(VER_897)
        self.assertEqual(v["model"], "C897VAG-LTE-GA-K9")
        self.assertEqual(v["kind"], "router")
        self.assertEqual(v["hostname"], "LTE-MAU")

    def test_ap_version(self):
        v = P.parse_show_version(VER_AP)
        self.assertEqual(v["model"], "C9120AXI-E")
        self.assertEqual(v["kind"], "ap")

    def test_switch_version_stays_switch(self):
        self.assertEqual(P.device_kind("WS-C3850-24T"), "switch")
        self.assertEqual(P.device_kind("C9300-48P"), "switch")
        self.assertEqual(P.device_kind("C1000-24P-4G-L"), "switch")
        self.assertEqual(P.device_kind("C1111-8PLTEEA"), "router")
        self.assertEqual(P.device_kind("ISR4331/K9"), "router")

    def test_lldp_ap_is_ap(self):
        n = P.parse_lldp_neighbors_detail(LLDP_AP)[0]
        self.assertEqual(n["capabilities"], ["Switch"])          # B -> Bridge -> Switch
        self.assertEqual(_classify_neighbor(n), "ap")              # trotzdem AP
        d = Discovery({"seeds": []})
        self.assertEqual(d._neighbor_ips({"cdp": [], "lldp": [n]}), [])   # not logged in

    def _topo(self, ring=False):
        flap = lambda a, b: {"mnemonic": "MACFLAP_NOTIF", "timestamp": "Nov 24 10:00:00",
                             "message": f"Host 3c22.fb11.2233 in vlan 10 is flapping between port {a} and port {b}"}
        nodes = [
            {"id": "SW-MAU-01", "type": "switch", "managed": True,
             "stp_log": [flap("Gi0/1", "Gi0/2"), flap("Gi0/2", "Gi0/26"), flap("Gi0/1", "Gi0/26")]},
            {"id": "AP-OFFICE", "type": "ap"}, {"id": "AP-LAUNDRY", "type": "ap"},
            {"id": "LTE-MAU", "type": "router", "managed": True, "stp_log": []},
            {"id": "AP-SPEIS", "type": "ap"},
        ]
        links = [
            {"id": "l1", "a": "SW-MAU-01", "a_if": "GigabitEthernet0/1", "b": "AP-OFFICE", "b_if": "GigabitEthernet0", "members": []},
            {"id": "l2", "a": "SW-MAU-01", "a_if": "GigabitEthernet0/2", "b": "AP-LAUNDRY", "b_if": "GigabitEthernet0", "members": []},
            {"id": "l3", "a": "SW-MAU-01", "a_if": "GigabitEthernet0/26", "b": "LTE-MAU", "b_if": "GigabitEthernet7", "members": []},
            {"id": "l4", "a": "LTE-MAU", "a_if": "GigabitEthernet5", "b": "AP-SPEIS", "b_if": "GigabitEthernet0", "members": []},
        ]
        if ring:   # second path between Gi0/1 and Gi0/26 -> real loop possible
            links.append({"id": "l5", "a": "LTE-MAU", "a_if": "GigabitEthernet6", "b": "AP-OFFICE", "b_if": "GigabitEthernet1", "members": []})
        return {"nodes": nodes, "links": links}

    def test_flexconnect_roaming_is_no_loop(self):
        r = analyze_loops(self._topo(), {"groups": []})
        self.assertEqual([a for a in r["areas"] if a["level"] == "loop"], [])
        self.assertEqual(len(r["roaming"]), 3)
        self.assertNotIn("AP-OFFICE", r["nodes"])

    def test_flap_with_second_path_stays_loop(self):
        r = analyze_loops(self._topo(ring=True), {"groups": []})
        self.assertTrue(any(a["level"] == "loop" for a in r["areas"]))

    def test_self_loop_other_evidence(self):
        lg = lambda ts, mn, msg: {"timestamp": ts, "mnemonic": mn, "message": msg}
        sw = {"id": "SW1", "type": "switch", "managed": True, "clock": "2026-11-24T10:00:00",
              "own_macs": ["0011.2233.4455"], "macs": {"GigabitEthernet1/0/9": [("0011.2233.4455", 10)]},
              "errdisabled": {"GigabitEthernet1/0/5": "bpduguard", "GigabitEthernet1/0/6": "bpduguard"},
              "stp_log": [
                  lg("Nov 24 09:58:01.100", "ERR_DISABLE", "bpduguard error detected on Gi1/0/5, putting Gi1/0/5 in err-disable state"),
                  lg("Nov 24 09:58:01.300", "ERR_DISABLE", "bpduguard error detected on Gi1/0/6, putting Gi1/0/6 in err-disable state"),
                  lg("Nov 21 08:00:00.000", "LOOP_BACK_DETECTED", "Loop-back detected on GigabitEthernet1/0/12."),
              ]}
        r = analyze_loops({"nodes": [sw], "links": []}, {"groups": []})
        ev = " ".join(e for a in r["areas"] for e in a["evidence"])
        self.assertIn("err-disabled by BPDU guard within the", ev)
        self.assertIn("own MAC 0011.2233.4455", ev)
        old = [h for h in r["history"] if "Gi1/0/12" in h["title"]]
        self.assertEqual(old[0]["state"], "resolved")         # loopback 3 days ago
        ports = sorted(tuple(x["ports"]) for x in r["self_loops"])
        self.assertIn(("GigabitEthernet1/0/5", "GigabitEthernet1/0/6"), ports)


if __name__ == "__main__":
    unittest.main()
