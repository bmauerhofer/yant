"""NX-OS: parsers, log translation, driver selection per device and vPC analysis."""
import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from switchtopo import nxos, parsers as P  # noqa: E402
from switchtopo.analysis import analyze_vpc  # noqa: E402
from switchtopo.collector import driver_for  # noqa: E402
from switchtopo.discovery import Discovery  # noqa: E402

VERSION = """Cisco Nexus Operating System (NX-OS) Software
TAC support: http://www.cisco.com/tac
Software
  BIOS: version 05.45
  NXOS: version 10.2(5)
Hardware
  cisco Nexus9000 C9336C-FX2 Chassis
  Intel(R) Xeon(R) CPU E5-2403 v2 @ 1.80GHz with 24632060 kB of memory.
  Processor Board ID FDO24151XYZ

  Device name: SPINE-1
  bootflash: 115805708 kB
Kernel uptime is 45 day(s), 1 hour(s), 2 minute(s), 3 second(s)
"""

LLDP = """Capability codes:
  (R) Router, (B) Bridge, (T) Telephone, (C) DOCSIS Cable Device
Device ID            Local Intf      Hold-time  Capability  Port ID

Chassis id: 00de.fb12.3402
Port id: Ethernet1/49
Local Port id: Eth1/49
Port Description: vPC peer-link
System Name: LEAF-2.corp.local
System Description: Cisco Nexus Operating System (NX-OS) Software 10.2(5)
TAC support: http://www.cisco.com/tac
Time remaining: 101 seconds
System Capabilities: B, R
Enabled Capabilities: B, R
Management Address: 10.0.0.42
Management Address IPV6: not advertised
Vlan ID: 1

Chassis id: 9c57.ad11.2233
Port id: Gi0
Local Port id: Eth1/10
System Name: AP-1
System Description: Cisco AP Software, ap3g3-k9w8 Version: 17.9.4
Enabled Capabilities: B, W
Management Address: 10.0.20.11

Total entries displayed: 2
"""

STP = """ VLAN0010 is executing the rstp compatible Spanning Tree protocol
  Bridge Identifier has priority 32768, sysid 10, address 00de.fb12.3402
  Current root has priority 4106, address 00de.fb12.3401
  Root port is 4096 (port-channel1, vPC Peer-link), cost of root path is 1
  Number of topology changes 3 last change occurred 2:01:00 ago
          from port-channel1

 Port 4096 (port-channel1, vPC Peer-link) of VLAN0010 is root forwarding
   Port path cost 1, Port priority 128, Port Identifier 128.4096
   The port type is network by default
   BPDU: sent 10, received 4000

 Port 4105 (port-channel10, vPC) of VLAN0010 is designated forwarding
   Port path cost 1, Port priority 128, Port Identifier 128.4105
   The port type is edge trunk
   BPDU: sent 4000, received 0
"""

INTERFACES = """Ethernet1/5 is down (BPDUGuard errDisable)
admin state is up, Dedicated Interface
  Hardware: 100/1000/10000/25000 Ethernet, address: 00de.fb12.3405 (bia 00de.fb12.3405)
  full-duplex, 10 Gb/s, media type is 10G
  Last clearing of "show interface" counters never
  3 interface resets
  RX
    1000 input packets  64000 bytes
    2 runts  0 giants  17 CRC  0 no buffer
    19 input error  0 short frame  0 overrun   0 underrun  0 ignored
    0 input with dribble  5 input discard
  TX
    2000 output packets  128000 bytes
    0 output error  0 collision  0 deferred  0 late collision
    0 lost carrier  0 no carrier  0 babble  44 output discard

Vlan10 is up, line protocol is up, autostate enabled
  Hardware is EtherSVI, address is  00de.fb12.3401

port-channel1 is up
admin state is up,
  full-duplex, 100 Gb/s
"""

HSRP = """Vlan10 - Group 10 (HSRP-V2) (IPv4)
  Local state is Standby, priority 100 (Cfged 100)
  Hellotime 1 sec, holdtime 3 sec
  Virtual IP address is 10.10.0.1 (Cfged)
  Active router is 10.10.0.2, priority 110 expires in 2.1 sec(s)
  Standby router is local
  Authentication text "cisco"

Vlan10 - Group 10 (HSRP-V2) (IPv6)
  Local state is Standby, priority 100 (Cfged 100)
  Virtual IP address is fe80::5:73ff:fea0:a (Implicit)
"""

VPC = """vPC domain id                     : 20
Peer status                       : peer link is down
vPC keep-alive status             : peer is not reachable through peer-keepalive
Configuration consistency status  : failed
Type-2 inconsistency reason       : SVI type-2 configuration incompatible
vPC role                          : primary, operational secondary

vPC Peer-link status
---------------------------------------------------------------------
id    Port   Status Active vlans
--    ----   ------ -------------------------------------------------
1     Po1    down   -

vPC status
----------------------------------------------------------------------------
Id    Port          Status Consistency Reason                Active vlans
--    ------------  ------ ----------- ------                ---------------
10    Po10          down*  failed      Consistency Check Not -
                                       Performed
"""

LOG = """2026 Nov 24 08:12:01 LEAF-1 %STP-2-BLOCK_BPDUGUARD: Received BPDU on port Ethernet1/5 with BPDU Guard enabled. Disabling port.
2026 Nov 24 08:12:01 LEAF-1 %ETHPORT-2-IF_DOWN_ERROR_DISABLED: Interface Ethernet1/5 is down (Error disabled. Reason:BPDUGuard)
2026 Nov 24 09:00:00 LEAF-1 %L2FM-4-L2FM_MAC_MOVE: Mac 0011.2233.4455 in vlan 10 has moved from Eth1/1 to Eth1/2
2026 Nov 24 09:01:00 LEAF-1 %ETHPORT-5-IF_UP: Interface Ethernet1/53 is up in mode routed
"""


class Parsers(unittest.TestCase):
    def test_version(self):
        v = P.parse_show_version(VERSION)
        self.assertEqual((v["hostname"], v["version"], v["model"], v["serial"], v["os"]),
                         ("SPINE-1", "10.2(5)", "N9K-C9336C-FX2", "FDO24151XYZ", "nxos"))
        self.assertEqual(P.uptime_seconds(v["uptime"]), 45 * 86400 + 3600 + 123)

    def test_lldp(self):
        nb = P.parse_lldp_neighbors_detail(LLDP)
        self.assertEqual([(n["hostname"], n["local_if"], n["remote_if"], n["ip"]) for n in nb],
                         [("LEAF-2", "Ethernet1/49", "Ethernet1/49", "10.0.0.42"),
                          ("AP-1", "Ethernet1/10", "GigabitEthernet0", "10.0.20.11")])
        self.assertIn("Switch", nb[0]["capabilities"])
        self.assertIn("NX-OS", nb[0]["description"])

    def test_stp_vpc_ports(self):
        i = P.parse_stp_detail(STP)[10]
        self.assertEqual(i["root_port"], "Port-channel1")
        self.assertEqual(i["root_cost"], 1)
        self.assertEqual(i["tc_from"], "Port-channel1")
        self.assertEqual(i["ports"]["Port-channel1"]["role"], "root")
        self.assertTrue(i["ports"]["Port-channel10"]["portfast"])
        self.assertFalse(i["ports"]["Port-channel1"]["portfast"])

    def test_port_channel_summary(self):
        txt = ("Group Port-       Type     Protocol  Member Ports\n      Channel\n"
               "--------------------------------------------------------------------------------\n"
               "1     Po1(SU)     Eth      LACP      Eth1/49(P)   Eth1/50(P)\n"
               "12    Po12(SD)    Eth      LACP      Eth1/3(D)\n")
        self.assertEqual(P.parse_etherchannel_summary(txt),
                         {"Port-channel1": ["Ethernet1/49", "Ethernet1/50"], "Port-channel12": ["Ethernet1/3"]})

    def test_interfaces(self):
        st, errd = nxos.parse_interfaces(INTERFACES)
        e = st["Ethernet1/5"]
        self.assertEqual((e["status"], e["crc"], e["runts"], e["input_errors"], e["output_drops"], e["input_drops"],
                          e["packets_in"], e["packets_out"], e["resets"], e["speed"], e["mac"]),
                         ("down", 17, 2, 19, 44, 5, 1000, 2000, 3, "10Gb/s", "00de.fb12.3405"))
        self.assertEqual(errd, {"Ethernet1/5": "bpduguard"})
        self.assertEqual(st["Vlan10"]["protocol"], "up")
        self.assertIn("Port-channel1", st)

    def test_status_and_counters(self):
        s = P.parse_interfaces_status(
            "Port          Name               Status    Vlan      Duplex  Speed   Type\n"
            "Eth1/1        ESX-01             connected trunk     full    10G     10Gbase-SR\n"
            "Eth1/3        --                 notconnec 1         auto    auto    10Gbase-SR\n"
            "Eth1/5        --                 err-disab 1         auto    auto    10Gbase-SR\n")
        self.assertEqual({k: (v["name"], v["status"]) for k, v in s.items()},
                         {"Ethernet1/1": ("ESX-01", "connected"), "Ethernet1/3": ("", "notconnect"),
                          "Ethernet1/5": ("", "err-disabled")})
        c = P.parse_counters_errors(
            "Port          Align-Err    FCS-Err   Xmit-Err    Rcv-Err  UnderSize OutDiscards\n"
            "mgmt0         --           --        --          --       --        --\n"
            "Eth1/1        0            3         0           3        0         0\n"
            "Port         Single-Col  Multi-Col   Late-Col  Exces-Col  Carri-Sen      Runts\n"
            "Eth1/1        0           0           2         0          0          0\n"
            "Port          Giants SQETest-Err Deferred-Tx IntMacTx-Er IntMacRx-Er Symbol-Err\n"
            "Eth1/1        9           0         0           0           0          0\n")
        self.assertEqual(c["Ethernet1/1"]["fcs"], 3)
        self.assertEqual(c["Ethernet1/1"]["late_col"], 2)     # not overwritten by the Giants table
        self.assertNotIn("mgmt0", c)

    def test_ip_and_features(self):
        b = nxos.parse_ip_brief('IP Interface Status for VRF "default"(1)\nInterface            IP Address      Interface Status\n'
                                "Vlan10               10.10.0.3       protocol-up/link-up/admin-up\n"
                                "Eth1/53              10.255.4.2      protocol-down/link-down/admin-up\n\n"
                                'IP Interface Status for VRF "management"(2)\nmgmt0                10.0.0.42       protocol-up/link-up/admin-up\n')
        self.assertEqual(b, {"Vlan10": "10.10.0.3", "Ethernet1/53": "10.255.4.2", "mgmt0": "10.0.0.42"})
        d = nxos.parse_ip_detail("Vlan10, Interface status: protocol-up/link-up/admin-up, iod: 5,\n"
                                 "  IP address: 10.10.0.3, IP subnet: 10.10.0.0/24 route-preference: 0, tag: 0\n"
                                 "  IP address: 10.11.0.3, IP subnet: 10.11.0.0/24 secondary route-preference: 0, tag: 0\n")
        self.assertEqual(d, {"Vlan10": 24})
        f = nxos.parse_features("Feature Name          Instance  State\n--------  ------  -----\nbgp   1   disabled\n"
                                "hsrp_engine           1         enabled\nospf                  1         enabled\n")
        self.assertEqual(f, {"hsrp_engine", "ospf"})
        self.assertIsNone(nxos.parse_features("% Invalid command at '^' marker."))

    def test_hsrp(self):
        h = nxos.parse_hsrp(HSRP)
        self.assertEqual(len(h), 1)       # IPv6 group skipped
        self.assertEqual({k: h[0][k] for k in ("interface", "group", "version", "priority", "preempt", "state", "active",
                                               "standby", "vip", "hello", "hold", "auth")},
                         {"interface": "Vlan10", "group": 10, "version": 2, "priority": 100, "preempt": False,
                          "state": "standby", "active": "10.10.0.2", "standby": "local", "vip": "10.10.0.1",
                          "hello": 1, "hold": 3, "auth": "text"})

    def test_vpc(self):
        v = nxos.parse_vpc(VPC)
        self.assertEqual((v["domain"], v["peer_status"], v["consistency"], v["role"]),
                         (20, "peer link is down", "failed", "primary, operational secondary"))
        self.assertEqual(v["peer_link"], {"port": "Port-channel1", "status": "down", "vlans": "-"})
        self.assertEqual(v["vpcs"][0]["reason"], "Consistency Check Not Performed")
        self.assertFalse(nxos.parse_vpc("% Invalid command")["enabled"])

    def test_cpu_and_ospf(self):
        self.assertEqual(nxos.parse_cpu("CPU states  :   55.00% user,   30.50% kernel,   14.50% idle")["5s"], 86)
        o = nxos.parse_ospf_interface_brief(
            " OSPF Process ID 10 VRF default\n Interface               ID     Area            Cost   State    Neighbors Status\n"
            " Eth1/53                 1      0.0.0.10        4      P2P      1         up\n")
        self.assertEqual((o["Ethernet1/53"]["pid"], o["Ethernet1/53"]["area"], o["Ethernet1/53"]["count"]), ("10", "10", 1))
        n = P.parse_ospf_neighbors(" Neighbor ID     Pri State            Up Time  Address         Interface\n"
                                   " 10.0.0.2          1 FULL/ -          3w2d     10.255.4.1      Eth1/53\n")
        self.assertEqual((n[0]["state"], n[0]["interface"]), ("FULL", "Ethernet1/53"))
        self.assertEqual(P.ospf_area("0.0.0.0"), "0")
        self.assertEqual([P.area_dotted(a) for a in ("0", "10", "16777226", "backbone")],
                         ["0.0.0.0", "0.0.0.10", "1.0.0.10", "backbone"])
        self.assertEqual(P.parse_arp("10.0.0.1        00:12:01  0009.0f11.2201  Vlan69\n")[0]["mac"], "0009.0f11.2201")

    def test_log_translation(self):
        msgs = P.parse_stp_log(nxos.log_to_ios(LOG))
        mn = [m["mnemonic"] for m in msgs]
        self.assertEqual(mn, ["BLOCK_BPDUGUARD", "ERR_DISABLE", "MACFLAP_NOTIF"])
        self.assertEqual(msgs[0]["facility"], "SPANTREE")
        self.assertIn("bpduguard error detected on Ethernet1/5", msgs[1]["message"])
        self.assertIn("between port Ethernet1/1 and port Ethernet1/2", msgs[2]["message"])
        self.assertEqual(msgs[0]["timestamp"], "Nov 24 2026 08:12:01")


class Driver(unittest.TestCase):
    def test_driver_for(self):
        self.assertEqual(driver_for("N9K-C93180YC-FX"), "cisco_nxos")
        self.assertEqual(driver_for("", "Cisco Nexus Operating System (NX-OS) Software 9.3(8)"), "cisco_nxos")
        self.assertEqual(driver_for("C9300-48P"), "cisco_ios")
        self.assertEqual(driver_for("N9K-C93180YC-FX", override="cisco_ios"), "cisco_ios")

    def test_discovery_hints_and_override(self):
        inv = {"devices": [{"hostname": "LEAF-9", "device_type": "cisco_ios"}], "probe_timeout": 0}
        d = Discovery(inv, progress=lambda m: None)
        d._hints["leaf-1"] = "N9K-C9336C-FX2"
        self.assertEqual(d.driver("10.0.0.1", "LEAF-1"), "cisco_nxos")
        d._hints["leaf-9"] = "N9K-C9336C-FX2"
        self.assertEqual(d.driver("10.0.0.9", "LEAF-9"), "cisco_ios")     # fixed entry wins
        self.assertEqual(d.driver("10.0.0.2"), "cisco_ios")                # seed without hint
        prev = {"nodes": [{"id": "LEAF-3", "ip": "10.0.0.3", "managed": True, "platform": "N9K-C93180YC-FX", "os": "nxos"}]}
        d2 = Discovery({}, progress=lambda m: None, previous=prev)
        self.assertEqual(d2.driver("10.0.0.3", "LEAF-3"), "cisco_nxos")   # quick scan: from the last scan

    def test_neighbor_targets_carry_platform(self):
        d = Discovery({"probe_timeout": 0}, progress=lambda m: None)
        nb = {"hostname": "LEAF-1", "ip": "10.0.0.41", "ips": ["10.0.0.41"], "mgmt_ips": [], "capabilities": ["Switch"],
              "platform": "N9K-C9336C-FX2", "protocol": "cdp", "local_if": "Te1/0/1", "remote_if": "Ethernet1/1"}
        t = d._neighbor_targets({"cdp": [nb], "lldp": []})
        self.assertEqual(t[0][0], "LEAF-1")
        self.assertIn("N9K", t[0][3])


def _vpc_node(nid, role="primary", **kw):
    v = {"enabled": True, "domain": 10, "peer_status": "peer adjacency formed ok", "keepalive": "peer is alive",
         "consistency": "success", "type2": "success", "role": role,
         "peer_link": {"port": "Port-channel1", "status": "up", "vlans": "1"},
         "vpcs": [{"id": 10, "port": "Port-channel10", "status": "up", "local_down": False, "consistency": "success",
                   "reason": "success"}]}
    v.update(kw)
    return {"id": nid, "managed": True, "vpc": v}


class Vpc(unittest.TestCase):
    def topo(self, a, b):
        return {"nodes": [a, b], "links": [{"id": "l0", "a": a["id"], "a_if": "Port-channel1", "b": b["id"],
                                            "b_if": "Port-channel1", "members": [["Ethernet1/49", "Ethernet1/49"]]}]}

    def test_ok(self):
        r = analyze_vpc(self.topo(_vpc_node("N1"), _vpc_node("N2", "secondary")))
        self.assertEqual(r["domains"][0]["status"], "ok")
        self.assertEqual(r["peer_links"], ["l0"])
        self.assertEqual(r["nodes"]["N1"], {"domain": "10", "role": "primary", "status": "ok", "peer": "N2"})

    def test_problems(self):
        b = _vpc_node("N2", "secondary", keepalive="peer is not reachable through peer-keepalive",
                      peer_link={"port": "Port-channel1", "status": "down", "vlans": "-"})
        r = analyze_vpc(self.topo(_vpc_node("N1"), b))
        txt = " | ".join(w["text"] for w in r["domains"][0]["warnings"])
        self.assertIn("peer-keepalive", txt)
        self.assertIn("peer-link Po1 is down", txt)
        self.assertEqual(r["domains"][0]["status"], "crit")

    def test_dual_active_and_vpc_down(self):
        a = _vpc_node("N1")
        b = _vpc_node("N2", "primary")
        for n in (a, b):
            n["vpc"]["vpcs"][0].update(status="down", consistency="failed", reason="Compatibility check failed for MTU")
        r = analyze_vpc(self.topo(a, b))
        txt = [w["text"] for w in r["domains"][0]["warnings"]]
        self.assertTrue(any("both peers report the role primary" in t for t in txt))
        self.assertEqual(sum("vPC 10 (Po10) down on N1, N2" in t for t in txt), 1)     # combined, not twice

    def test_operational_role(self):
        a = _vpc_node("N1", "primary, operational secondary")
        b = _vpc_node("N2", "secondary, operational primary")
        r = analyze_vpc(self.topo(a, b))
        self.assertEqual(r["nodes"]["N1"]["role"], "secondary")
        self.assertEqual(r["domains"][0]["status"], "ok")

    def test_single_peer(self):
        r = analyze_vpc({"nodes": [_vpc_node("N1")], "links": []})
        self.assertTrue(any("not polled" in w["text"] for w in r["domains"][0]["warnings"]))


if __name__ == "__main__":
    unittest.main()
