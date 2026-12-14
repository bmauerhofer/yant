"""Tests for parsers, analysis and exports.  Usage:  python -m unittest discover tests"""
import os
import sys
import unittest
import xml.etree.ElementTree as ET

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from switchtopo import parsers as P  # noqa: E402
from switchtopo.ifnames import normalize, short  # noqa: E402

PVST_CLASSIC = """
 VLAN0001 is executing the ieee compatible Spanning Tree protocol
  Bridge Identifier has priority 32768, sysid 1, address 0019.e86a.6f80
  Configured hello time 2, max age 20, forward delay 15
  Current root has priority 24577, address 0019.0617.6600
  Root port is 25 (GigabitEthernet0/1), cost of root path 4
  Topology change flag not set, detected flag not set
  Number of topology changes 12 last change occurred 1d02h ago
          from GigabitEthernet0/2
  Times:  hold 1, topology change 35, notification 2

 Port 25 (GigabitEthernet0/1) of VLAN0001 is forwarding
   Port path cost 4, Port priority 128, Port Identifier 128.25.
   Designated root has priority 24577, address 0019.0617.6600

 Port 26 (GigabitEthernet0/2) of VLAN0001 is blocking
   Port path cost 4, Port priority 128, Port Identifier 128.26.

 Port 3 (FastEthernet0/3) of VLAN0001 is forwarding
   Port path cost 19, Port priority 128, Port Identifier 128.3.
   The port is in the portfast mode
"""

MST = """
##### MST0    vlans mapped:   1-9,43-4094
Bridge        address a0b4.3911.1101  priority      32768 (32768 sysid 0)
Root          address a0b4.3911.0201  priority      4096  (4096 sysid 0)
              port    Te1/1/1         path cost     2000
Operational   hello time 2 , forward delay 15, max age 20, txholdcount 6

TenGigabitEthernet1/1/1 of MST0 is root forwarding
Port info             port id         128.57  priority    128  cost       2000
Designated root       address a0b4.3911.0201  priority   4096  cost          0

TenGigabitEthernet1/1/2 of MST0 is alternate blocking
Port info             port id         128.58  priority    128  cost       2000

##### MST1    vlans mapped:   10-34
Bridge        address a0b4.3911.1101  priority      32769 (32768 sysid 1)
Root          this switch for MST1
"""

LLDP = """
------------------------------------------------
Local Intf: Gi1/0/48
Chassis id: 704c.a511.2233
Port id: port3
Port Description: internal
System Name: FGT-EDGE-01

System Description:
FortiGate-100F v7.2.8,build1639,240313 (GA.M)

Time remaining: 101 seconds
System Capabilities: B,R
Enabled Capabilities: R
Management Addresses:
    IP: 10.0.0.1
Auto Negotiation - not supported

Total entries displayed: 1
"""

CDP_NXOS = """
----------------------------------------
Device ID:N9K-CORE-1(FDO21120U8N)
System Name: N9K-CORE-1

Interface address(es):
    IPv4 Address: 10.1.1.1
Platform: N9K-C93180YC-EX, Capabilities: Router Switch IGMP Filtering Supports-STP-Dispute
Interface: Ethernet1/49, Port ID (outgoing port): Ethernet1/1
Holdtime: 170 sec

Native VLAN: 1
Duplex: full

Mgmt address(es):
    IPv4 Address: 10.99.0.1
"""


POE_CLASSIC = """Available:370.0(w)  Used:15.4(w)  Remaining:354.6(w)

Interface Admin  Oper       Power   Device              Class Max
                            (Watts)
--------- ------ ---------- ------- ------------------- ----- ----
Fa0/1     auto   on         15.4    IP Phone 7962       3     15.4
Fa0/2     auto   off        0.0     n/a                 n/a   15.4
"""

POE_XE_STACK = """Module   Available     Used     Remaining
          (Watts)     (Watts)    (Watts)
------   ---------   --------   ---------
1          1100.0       84.5      1015.5
2           715.0       20.1       694.9
Interface Admin  Oper       Power   Device              Class Max
                            (Watts)
--------- ------ ---------- ------- ------------------- ----- ----
Gi1/0/5   auto   on         25.5    C9120AXI-E          4     30.0
Gi2/0/3   auto   power-deny 0.0     Ieee PD             4     30.0
Tw1/0/1   auto   on         45.2    AIR-AP4800-E-K9     6     60.0
"""


class TestPoeParser(unittest.TestCase):
    def test_classic(self):
        r = P.parse_power_inline(POE_CLASSIC)
        self.assertTrue(r["supported"])
        self.assertEqual(r["modules"][0]["available"], 370.0)
        self.assertEqual(r["ports"][0]["interface"], "FastEthernet0/1")
        self.assertEqual(r["ports"][1]["device"], "")

    def test_stack(self):
        r = P.parse_power_inline(POE_XE_STACK)
        self.assertEqual([m["module"] for m in r["modules"]], ["1", "2"])
        self.assertEqual(r["ports"][1]["oper"], "power-deny")
        self.assertEqual(r["ports"][2]["interface"], "TwoGigabitEthernet1/0/1")
        self.assertEqual(r["ports"][2]["max"], 60.0)

    def test_not_supported(self):
        self.assertFalse(P.parse_power_inline("% Invalid input detected at '^' marker.")["supported"])


class TestRoutingParser(unittest.TestCase):
    def test_ospf(self):
        i = P.parse_ospf_interface_brief("Interface    PID   Area            IP Address/Mask    Cost  State Nbrs F/C\n"
                                         "Gi0/1        10    0.0.0.1         10.1.1.1/31        10    P2P   1/1\n")
        self.assertEqual(i["GigabitEthernet0/1"]["area"], "1")   # dotted areas are normalized to decimal
        n = P.parse_ospf_neighbors("10.9.9.9          1   2WAY/DROTHER    00:00:35    10.1.1.5        Vlan10\n")
        self.assertEqual((n[0]["state"], n[0]["role"], n[0]["interface"]), ("2WAY", "DROTHER", "Vlan10"))

    def test_bgp(self):
        b = P.parse_bgp_summary("BGP router identifier 1.1.1.1, local AS number 65000\n"
                                "Neighbor        V           AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd\n"
                                "10.0.0.2        4        65000     100     100       12    0    0 1w2d           5\n"
                                "10.0.0.6        4        65001       0       0        1    0    0 never    Idle\n")
        self.assertEqual(b["neighbors"][0]["state"], "Established")
        self.assertEqual(b["neighbors"][1]["state"], "Idle")

    def test_eigrp_named(self):
        e = P.parse_eigrp_interfaces("EIGRP-IPv4 VR(CORP) Address-Family Interfaces for AS(200)\n"
                                     "Interface              Peers  Un/Reliable  Un/Reliable  SRTT   Un/Reliable   Flow Timer   Routes\n"
                                     "Te1/1/1                  0        0/0       0/0           0       0/0            0           0\n")
        self.assertEqual(e["TenGigabitEthernet1/1/1"], {"as": "200", "peers": 0})


class TestNames(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(normalize("Te1/0/1"), "TenGigabitEthernet1/0/1")
        self.assertEqual(normalize("Gi0/1"), "GigabitEthernet0/1")
        self.assertEqual(normalize("Po12"), "Port-channel12")
        self.assertEqual(normalize("Twe1/0/25"), "TwentyFiveGigE1/0/25")
        self.assertEqual(normalize("Hu1/0/49"), "HundredGigE1/0/49")
        self.assertEqual(short("TenGigabitEthernet1/1/1"), "Te1/1/1")

    def test_age(self):
        self.assertEqual(P.parse_age("00:02:14"), 134)
        self.assertEqual(P.parse_age("1d02h"), 93600)
        self.assertEqual(P.parse_age("5w2d"), 5 * 604800 + 2 * 86400)

    def test_ranges(self):
        self.assertEqual(P.compress_ranges([1, 10, 11, 12, 20]), "1,10-12,20")
        self.assertEqual(P.expand_ranges("1,10-12"), [1, 10, 11, 12])


class TestParsers(unittest.TestCase):
    def test_pvst_classic_roles(self):
        r = P.parse_stp_detail(PVST_CLASSIC)[1]
        self.assertEqual(r["root_port"], "GigabitEthernet0/1")
        self.assertEqual(r["ports"]["GigabitEthernet0/1"]["role"], "root")
        self.assertEqual(r["ports"]["GigabitEthernet0/2"]["role"], "alternate")
        self.assertEqual(r["ports"]["FastEthernet0/3"]["role"], "designated")
        self.assertTrue(r["ports"]["FastEthernet0/3"]["portfast"])
        self.assertEqual(r["tc_from"], "GigabitEthernet0/2")
        self.assertEqual(r["root_mac"], "0019.0617.6600")

    def test_mst(self):
        r = P.parse_stp_mst_detail(MST)
        self.assertEqual(r["MST0"]["root_port"], "TenGigabitEthernet1/1/1")
        self.assertEqual(r["MST0"]["ports"]["TenGigabitEthernet1/1/2"]["role"], "alternate")
        self.assertEqual(r["MST0"]["ports"]["TenGigabitEthernet1/1/1"]["cost"], 2000)
        self.assertTrue(r["MST1"]["is_root"])
        self.assertEqual(r["MST1"]["vlans"], list(range(10, 35)))
        self.assertEqual(r["MST1"]["priority"], 32768)

    def test_lldp_firewall(self):
        n = P.parse_lldp_neighbors_detail(LLDP)[0]
        self.assertEqual(n["hostname"], "FGT-EDGE-01")
        self.assertEqual(n["ip"], "10.0.0.1")
        self.assertEqual(n["local_if"], "GigabitEthernet1/0/48")
        from switchtopo.discovery import _classify_neighbor
        self.assertEqual(_classify_neighbor(n), "firewall")

    def test_cdp_nxos(self):
        n = P.parse_cdp_neighbors_detail(CDP_NXOS)[0]
        self.assertEqual(n["hostname"], "N9K-CORE-1")
        self.assertEqual(n["ip"], "10.99.0.1")
        self.assertEqual(n["local_if"], "Ethernet1/49")
        self.assertIn("Switch", n["capabilities"])

    def test_errors_are_empty(self):
        self.assertEqual(P.parse_cdp_neighbors_detail("% CDP is not enabled"), [])
        self.assertEqual(P.parse_lldp_neighbors_detail("% LLDP is not enabled"), [])
        self.assertEqual(P.parse_stp_detail("% Invalid input detected at '^' marker."), {})


class TestDemoEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import tempfile
        import runpy
        runpy.run_path(os.path.join(ROOT, "demo", "generate_demo.py"), run_name="__main__")
        from switchtopo.discovery import Discovery
        from switchtopo.store import Store
        inv = yaml.safe_load(open(os.path.join(ROOT, "demo", "inventory.demo.yaml")))
        topo = Discovery(inv, demo_dir=os.path.join(ROOT, "demo"), progress=lambda m: None).run()
        cls.store = Store(tempfile.mkdtemp(), os.path.join(ROOT, "demo", "inventory.demo.yaml"))
        cls.store.save_topology(topo)
        cls.full = cls.store.full()

    def test_topology(self):
        managed = [n for n in self.full["nodes"] if n.get("managed")]
        self.assertEqual(len(managed), 9)   # incl. DIST-SVL (StackWise Virtual), the Nexus vPC pair and the C9800
        po = [l for l in self.full["links"] if l["a_if"].startswith("Port-channel")]
        self.assertEqual(len(po), 2)        # core Po1 and the vPC peer-link
        self.assertTrue(all(len(x["members"]) == 2 for x in po))
        fw = [n for n in self.full["nodes"] if n["type"] == "firewall"]
        self.assertEqual(fw[0]["label"], "FW-01")
        self.assertEqual(fw[0]["vendor"], "Fortinet")

    def test_stp_groups(self):
        g = {x["label"]: x for x in self.full["analysis"]["stp"]["groups"]}
        self.assertEqual(set(g), {"1,10-34", "35-42", "50", "69", "100-101"})
        self.assertEqual(g["100-101"]["root"], "DC-N9K-1")
        self.assertEqual(g["1,10-34"]["root"], "CORE-SW1")
        self.assertEqual(g["35-42"]["root"], "CORE-SW2")
        self.assertEqual(g["69"]["root"], "ACC-SW3")
        self.assertIn("ACC-SW2", g["1,10-34"]["hot"])
        self.assertTrue(any("No root priority" in w for w in g["69"]["warnings"]))

    def test_vtp(self):
        self.assertEqual(self.full["analysis"]["vtp"]["risky"], ["ACC-SW3"])
        self.assertTrue(any("additional 70-71" in w for w in self.full["analysis"]["vtp"]["warnings"]))

    def test_poe(self):
        p = self.full["analysis"]["poe"]
        self.assertEqual(set(p["no_poe"]), {"CORE-SW1", "CORE-SW2", "DIST-SVL", "DC-N9K-1", "DC-N9K-2", "WLC-9800"})
        sw = {x["id"]: x for x in p["switches"]}
        self.assertEqual(sw["ACC-SW1"]["status"], "warn")
        self.assertEqual(len(sw["ACC-SW3"]["modules"]), 2)
        self.assertEqual(sw["ACC-SW3"]["problems"], 2)
        self.assertTrue(sw["ACC-SW3"]["ports"][0]["problem"])
        ap = [x for x in sw["ACC-SW1"]["ports"] if x["interface"] == "GigabitEthernet1/0/5"][0]
        self.assertEqual(ap["neighbor"], "AP-OG1-01")
        self.assertEqual(ap["type"], "Access Point")
        self.assertEqual(len(self.full["poe_history"]), 1)

    def test_l3(self):
        L = self.full["analysis"]["l3"]["links"]
        lab = {v["label"]: v for v in L.values()}
        self.assertIn("EIGRP 100", lab)
        self.assertEqual(len(L), 5)        # EIGRP core-core, 2 × WAN, 2 × Nexus uplink
        wan = [v for v in L.values() if "OSPF" in v["protocols"] and "BGP" in v["protocols"]]
        nx = [v for v in L.values() if any(e["node"].startswith("DC-N9K") for e in v["ends"])]
        self.assertEqual([(v["label"], v["status"]) for v in nx], [("OSPF 1 · Area 0.0.0.0", "ok")] * 2)
        self.assertEqual(sorted(v["status"] for v in wan), ["ok", "warn"])
        bad = next(v for v in wan if v["status"] == "warn")
        self.assertTrue(any("EXSTART" in w for w in bad["warnings"]))
        self.assertTrue(any("Active" in w for w in bad["warnings"]))
        self.assertEqual([t["text"] for t in bad["tags"]], ["OSPF 1/A0.0.0.0", "eBGP 65100"])
        # unknown peer gets the IP from the neighborship
        rtr = next(e for e in bad["ends"] if e["node"] == "WAN-RTR1")
        self.assertEqual(rtr["ip"], "10.255.2.2")

    def test_cml_l3(self):
        from switchtopo import export_cml
        lab = yaml.safe_load(export_cml.build(self.full)[0])
        cfg = {n["label"]: n["configuration"] for n in lab["nodes"]}
        self.assertIn("no switchport\n ip address 10.255.3.1 255.255.255.252", cfg["CORE-SW1"])
        self.assertIn("router eigrp 100", cfg["CORE-SW1"])
        self.assertIn("neighbor 10.255.1.2 remote-as 65100", cfg["CORE-SW1"])
        self.assertIn("router bgp 65100", cfg["WAN-RTR1"])
        self.assertIn("spanning-tree bpdufilter enable", cfg["ACC-SW2"])
        self.assertIn("network 10.255.2.2 0.0.0.0 area 0", cfg["WAN-RTR1"])

    def test_vlans(self):
        v = self.full["analysis"]["vlans"]
        self.assertEqual(v["CORE-SW1"]["configured"], 37)
        self.assertEqual(v["CORE-SW1"]["stp_active"], 36)
        self.assertEqual(v["CORE-SW1"]["without_stp"], "99")
        self.assertEqual(v["ACC-SW3"]["configured"], 39)
        self.assertEqual(v["ACC-SW3"]["without_stp"], "50,70-71,99")
        r = P.parse_vlan_brief("1    default   active    Gi1/0/1\n1002 fddi-default act/unsup\n20   VOICE     act/lshut\n")
        self.assertEqual([x["id"] for x in r], [1, 1002, 20])

    def test_inference(self):
        f = {(x["switch"], x["port"]): x for x in self.full["inference"]["findings"]}
        k = lambda sw, p: f[(sw, "GigabitEthernet" + p)]["kind"]
        self.assertEqual(k("ACC-SW1", "1/0/40"), "unmanaged")
        self.assertTrue(any("MAC flapping" in e for e in f[("ACC-SW1", "GigabitEthernet1/0/40")]["evidence"]))
        self.assertEqual(k("ACC-SW2", "1/0/30"), "hub")
        self.assertEqual(k("ACC-SW2", "1/0/40"), "server")      # VM host -> not a switch
        self.assertEqual(k("ACC-SW2", "1/0/15"), "ap")          # via WLC
        self.assertEqual(k("ACC-SW3", "1/0/1"), "ap")           # via PoE + random MACs
        self.assertEqual(k("ACC-SW3", "1/0/44"), "stp_switch")  # BPDUs without CDP
        nodes = {n["id"]: n for n in self.full["nodes"]}
        self.assertEqual(nodes["AP-OG1-01"]["ap"]["clients"], 12)  # FlexConnect clients instead of suspected switch
        self.assertNotIn(("ACC-SW1", "GigabitEthernet1/0/5"), f)
        self.assertEqual(nodes["AP-EG-07"]["ip"], "10.0.20.57")
        # STP groups must not fall apart because of inferred devices
        self.assertEqual([g["label"] for g in self.full["analysis"]["stp"]["groups"]], ["1,10-34", "35-42", "50", "69", "100-101"])

    def test_override(self):
        nid = "inf:ACC-SW2:Gi1/0/30"
        self.store.set_override(nid, "ignore")
        self.assertNotIn(nid, [n["id"] for n in self.store.full()["nodes"]])
        self.store.set_override(nid, "unmanaged")
        n = next(n for n in self.store.full()["nodes"] if n["id"] == nid)
        self.assertEqual(n["type"], "unmanaged")
        self.store.set_override(nid, None)

    def test_access_status(self):
        acc = {n["id"]: n["access"]["status"] for n in self.full["nodes"] if n.get("access")}
        self.assertEqual(acc["ACC-SW4"], "auth")
        self.assertEqual(acc["ACC-SW5"], "timeout")
        self.assertEqual(acc["DIST-OLD"], "refused")
        self.assertEqual(acc["SW-WORKSHOP"], "no_ip")
        self.assertEqual(acc["BRANCH-SW1"], "out_of_scope")
        n = next(n for n in self.full["nodes"] if n["id"] == "ACC-SW4")
        self.assertEqual(n["access"]["seen_by"], ["ACC-SW2 GigabitEthernet1/0/47"])

    def test_retry_with_device_credentials(self):
        from switchtopo.discovery import Discovery
        inv = yaml.safe_load(open(os.path.join(ROOT, "demo", "inventory.demo.yaml")))
        inv["credentials"] = [{"name": "device-10.0.0.14", "username": "admin-warehouse", "subnets": ["10.0.0.14/32"]}] + \
            inv["credentials"]
        topo = Discovery(inv, demo_dir=os.path.join(ROOT, "demo"), progress=lambda m: None).run()
        n = next(n for n in topo["nodes"] if n["id"] == "ACC-SW4")
        self.assertTrue(n["managed"])
        self.assertEqual(n["platform"], "C9200L-24P-4G")

    def test_loops(self):
        L = self.full["analysis"]["loops"]
        areas = {a["title"]: a for a in L["areas"]}
        ring = areas["Loop in VLAN 50"]
        self.assertEqual(ring["level"], "loop")
        self.assertEqual(ring["nodes"], ["ACC-SW2", "CORE-SW1", "CORE-SW2"])
        self.assertTrue(any("BPDU filter enabled on ACC-SW2 Te1/1/2" in e for e in ring["evidence"]))
        self.assertTrue(any("CPU utilization 97" in e for e in ring["evidence"]))
        # BPDU guard with port still err-disabled: active
        prot = areas["Triggered on ACC-SW3 Gi1/0/30"]
        self.assertEqual(prot["level"], "protect")
        self.assertTrue(any("bpdu guard" in e.lower() for e in prot["evidence"]))
        # VLAN groups without a loop are not marked
        self.assertNotIn("ACC-SW4", L["nodes"])

    def test_loop_states(self):
        L = self.full["analysis"]["loops"]
        hist = {h["title"]: h for h in L["history"]}
        # storm 25 min ago, MAC flapping 4 h ago, loop guard 18 h ago: recent
        self.assertEqual(hist["Triggered on ACC-SW3 Gi1/0/44"]["state"], "recent")
        self.assertEqual(hist["MAC flapping on ACC-SW1"]["state"], "recent")
        self.assertEqual(hist["MAC flapping on ACC-SW1"]["age_text"], "4 h ago")
        self.assertEqual(hist["Triggered on CORE-SW2 Te1/0/22"]["state"], "recent")
        # BPDU guard 4 days ago: resolved, only once (message + err-disable combined)
        self.assertEqual([h["state"] for h in L["history"] if h["switch"] == "ACC-SW2"], ["resolved"])
        self.assertEqual(L["counts"]["active"], 3)
        self.assertEqual(L["recent"]["CORE-SW2"]["age_text"], "18 h ago")
        self.assertFalse(L["has_prev"])

    def test_self_loop(self):
        L = self.full["analysis"]["loops"]
        a = next(x for x in L["areas"] if x["title"] == "Self-loop on ACC-SW1")
        self.assertTrue(any("CDP/LLDP reports the switch itself" in e for e in a["evidence"]))
        self.assertTrue(any("STP role backup" in e for e in a["evidence"]))
        self.assertEqual(L["self_loops"], [{"node": "ACC-SW1", "ports": ["GigabitEthernet1/0/23", "GigabitEthernet1/0/24"],
                                            "state": "active", "title": "Self-loop on ACC-SW1", "age_text": None}])

    def test_loop_new_and_ack(self):
        import tempfile
        import shutil
        from switchtopo.collector import DemoSession
        from switchtopo.discovery import Discovery
        from switchtopo.store import Store
        inv = yaml.safe_load(open(os.path.join(ROOT, "demo", "inventory.demo.yaml")))
        st = Store(tempfile.mkdtemp(), os.path.join(ROOT, "demo", "inventory.demo.yaml"))
        DemoSession._calls.clear()
        t1 = Discovery(inv, demo_dir=os.path.join(ROOT, "demo"), progress=lambda m: None).run()
        st.save_topology(t1)
        st.full()
        t2 = Discovery(inv, demo_dir=os.path.join(ROOT, "demo"), progress=lambda m: None).run()
        import datetime
        t2["generated"] = (datetime.datetime.fromisoformat(t1["generated"])          # second scan, later
                           + datetime.timedelta(minutes=1)).isoformat(timespec="seconds")
        st.save_topology(t2, relayout=False)
        L = st.full()["analysis"]["loops"]
        self.assertTrue(L["has_prev"])
        a = next(x for x in L["areas"] if "ACC-SW3" in x["nodes"])
        self.assertTrue(a["new"])                       # new storm on Gi1/0/44 at 08:18
        self.assertFalse(next(x for x in L["areas"] if x["title"] == "Self-loop on ACC-SW1")["new"])
        # acknowledge: loop guard on CORE-SW2 disappears from "recent"
        h = next(x for x in L["history"] if x["title"] == "Triggered on CORE-SW2 Te1/0/22")
        st.set_loop_ack(h["key"], h["events"])
        L2 = st.full()["analysis"]["loops"]
        self.assertTrue(next(x for x in L2["history"] if x["key"] == h["key"])["acked"])
        self.assertNotEqual(L2["recent"].get("CORE-SW2", {}).get("key"), h["key"])
        shutil.rmtree(st.data_dir)
        DemoSession._calls.clear()

    def test_ring_detection_normal_stp(self):
        # in normal STP (VLAN 1,10-34) there is no ring without a blocked port
        L = self.full["analysis"]["loops"]
        self.assertFalse(any("1,10-34" in a["title"] for a in L["areas"]))

    def test_stacks(self):
        st = self.full["analysis"]["stacks"]
        self.assertEqual(st["DIST-SVL"]["type"], "svl")
        self.assertEqual(st["DIST-SVL"]["status"], "ok")
        self.assertEqual(sorted(st["DIST-SVL"]["uplinks"]), ["1", "2"])   # uplinks spread across both members
        self.assertEqual(st["ACC-SW3"]["ring_ok"], False)
        self.assertTrue(any("Stack ring open" in w["text"] for w in st["ACC-SW3"]["warnings"]))
        self.assertTrue(any("All uplinks are on member 1" in w["text"] for w in st["ACC-SW2"]["warnings"]))
        self.assertEqual([m["serial"] for m in st["ACC-SW3"]["members"]], ["FOC2402X0A3", "FOC2402X0B7"])
        self.assertNotIn("ACC-SW1", st)

    def test_interface_errors(self):
        E = self.full["analysis"]["errors"]
        rows = {(r["node"], r["interface"]): r for r in E["interfaces"]}
        crc = rows[("CORE-SW1", "TenGigabitEthernet1/0/2")]
        self.assertEqual(crc["level"], "crit")
        self.assertEqual(crc["peer"], "ACC-SW2")
        self.assertEqual(rows[("ACC-SW2", "GigabitEthernet1/0/30")]["level"], "crit")   # Late Collisions
        # 0.18 % output drops in total on an uplink, no previous scan: only a note (warning from 1 % in total)
        self.assertEqual(rows[("ACC-SW1", "TenGigabitEthernet1/1/1")]["level"], "ok")
        self.assertIn(crc["link"], E["links"])

    def test_interface_errors_delta(self):
        import tempfile
        from switchtopo.discovery import Discovery
        from switchtopo.store import Store
        from switchtopo.collector import DemoSession
        DemoSession._calls.clear()
        inv = yaml.safe_load(open(os.path.join(ROOT, "demo", "inventory.demo.yaml")))
        st = Store(tempfile.mkdtemp(), os.path.join(ROOT, "demo", "inventory.demo.yaml"))
        for i in range(2):
            t = Discovery(inv, demo_dir=os.path.join(ROOT, "demo"), progress=lambda m: None).run()
            t["generated"] = f"2026-11-24T10:0{i}:00"
            st.save_topology(t)
        E = st.full()["analysis"]["errors"]
        r = next(x for x in E["interfaces"] if x["interface"] == "TenGigabitEthernet1/0/2" and x["node"] == "CORE-SW1")
        self.assertTrue(r["growing"])
        self.assertEqual(r["delta"]["crc"], 412)

    def test_stack_parsers(self):
        m = P.parse_show_switch("*1       Active   a0b4.3911.0101     15     V02     Ready\n"
                                " 2       Member   a0b4.3911.0102     1      V02     V-Mismatch\n")
        self.assertEqual([(x["num"], x["role"], x["state"]) for x in m], [(1, "Active", "Ready"), (2, "Member", "V-Mismatch")])
        self.assertEqual(P.member_of("TenGigabitEthernet2/1/1"), 2)
        self.assertIsNone(P.member_of("GigabitEthernet0/1"))

    def test_exports(self):
        from switchtopo import export_cml, export_drawio
        x = ET.fromstring(export_drawio.build(self.full))
        self.assertEqual(len(x.findall("diagram")), 8)   # Topology, 5 STP groups, VTP, Errors
        topo = x.find("diagram")
        ids = {c.get("id") for c in topo.iter() if c.get("id")}
        edges = [c for c in topo.iter("mxCell") if c.get("edge") == "1"]
        for e in edges:   # all edges point to existing cells (incl. SVL members)
            self.assertIn(e.get("source"), ids)
            self.assertIn(e.get("target"), ids)
        self.assertTrue(any(e.get("id", "").startswith("topo-esvl-") for e in edges))
        y, notes = export_cml.build(self.full)
        lab = yaml.safe_load(y)
        # 7 polled switches (incl. 2 Nexus), the C9800, FW, router, 3 inferred devices, 5 seen but not polled
        # switches, 2 routing neighbours without CDP/LLDP (Juniper on ACC-SW1, tunnel router)
        self.assertEqual(len(lab["nodes"]), 21)
        # incl. second connection to the unmanaged switch (loop), 2 Nexus uplinks, 2 peer-link members, Juniper on ACC-SW1,
        # 2 uplinks of the C9800
        self.assertEqual(len(lab["links"]), 30)
        nx = next(n for n in lab["nodes"] if n["label"] == "DC-N9K-1")
        self.assertEqual(nx["node_definition"], "nxosv9000")
        for line in ("feature vpc", "vpc domain 10", " vpc peer-link", " hsrp 100", "  ip 10.100.0.1",
                     " ip router ospf 1 area 0.0.0.0", "spanning-tree vlan 100-101 priority 4096"):
            self.assertIn(line, nx["configuration"])
        self.assertEqual(sum(1 for n in lab["nodes"] if n["node_definition"] == "unmanaged_switch"), 8)
        cfg = next(n["configuration"] for n in lab["nodes"] if n["label"] == "CORE-SW1")
        self.assertIn("spanning-tree vlan 1,10-34,50 priority 4096", cfg)
        self.assertIn("channel-group 1 mode active", cfg)
        for l in lab["links"]:
            ids = {n["id"]: n for n in lab["nodes"]}
            for nk, ik in (("n1", "i1"), ("n2", "i2")):
                self.assertIn(l[ik], [i["id"] for i in ids[l[nk]]["interfaces"]])


if __name__ == "__main__":
    unittest.main()
