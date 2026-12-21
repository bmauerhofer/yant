"""Generates simulated CLI outputs of a small campus network for the demo mode.

Network: 2 core (C9500), 3 access (C9300), StackWise Virtual distribution, Nexus vPC pair (NX-OS, see
nxos_demo.py), 1 firewall (does not send CDP), APs.
VLAN groups with different STP topologies:
  1,10-34  root CORE-SW1      35-42  root CORE-SW2      69  root ACC-SW3 (misconfiguration)
Usage:  python demo/generate_demo.py
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
from switchtopo.collector import slug  # noqa: E402
import nxos_demo  # noqa: E402
import routing_demo  # noqa: E402
import extra_demo  # noqa: E402
import hardware_demo  # noqa: E402

SW = {
    "c1": dict(name="CORE-SW1", ip="10.0.0.2", model="C9500-16X", mac="a0b4.3911.0201", serial="FCW2231A0C1"),
    "c2": dict(name="CORE-SW2", ip="10.0.0.3", model="C9500-16X", mac="a0b4.3911.0301", serial="FCW2231A0C2"),
    "a1": dict(name="ACC-SW1", ip="10.0.0.11", model="C9300-48P", mac="a0b4.3911.1101", serial="FOC2402X0A1"),
    "a2": dict(name="ACC-SW2", ip="10.0.0.12", model="C9300-48P", mac="a0b4.3911.1201", serial="FOC2402X0A2"),
    "a3": dict(name="ACC-SW3", ip="10.0.0.13", model="C9300-48P", mac="a0b4.3911.0101", serial="FOC2402X0A3"),
    "a4": dict(name="ACC-SW4", ip="10.0.0.14", model="C9200L-24P-4G", mac="a0b4.3911.1401", serial="JAE2541L0A4"),
    "d1": dict(name="DIST-SVL", ip="10.0.0.5", model="C9500-24Y4C", mac="a0b4.3911.0501", serial="FDO2401A1D1"),
}
# (A, IfA, B, IfB)
LINKS = [
    ("c1", "TenGigabitEthernet1/0/1", "a1", "TenGigabitEthernet1/1/1"),
    ("c2", "TenGigabitEthernet1/0/1", "a1", "TenGigabitEthernet1/1/2"),
    ("c1", "TenGigabitEthernet1/0/2", "a2", "TenGigabitEthernet1/1/1"),
    ("c2", "TenGigabitEthernet1/0/2", "a2", "TenGigabitEthernet1/1/2"),
    ("c1", "TenGigabitEthernet1/0/3", "a3", "TenGigabitEthernet1/1/1"),
    ("c2", "TenGigabitEthernet1/0/3", "a3", "TenGigabitEthernet1/1/2"),
    ("c1", "TenGigabitEthernet1/0/15", "c2", "TenGigabitEthernet1/0/15"),
    ("c1", "TenGigabitEthernet1/0/16", "c2", "TenGigabitEthernet1/0/16"),
    ("c1", "TenGigabitEthernet1/0/22", "c2", "TenGigabitEthernet1/0/22"),   # routed, EIGRP
    ("a2", "GigabitEthernet1/0/47", "a4", "GigabitEthernet1/1/1"),          # ACC-SW4: login only with admin-warehouse
    ("c1", "TenGigabitEthernet1/0/10", "d1", "TenGigabitEthernet1/0/1"),    # DIST-SVL Member 1
    ("c2", "TenGigabitEthernet1/0/10", "d1", "TenGigabitEthernet2/0/1"),    # DIST-SVL Member 2
]
# routed interfaces (Layer 3)
L3_IF = {
    "c1": {"TenGigabitEthernet1/0/22": ("10.255.3.1", 30), "TenGigabitEthernet1/0/23": ("10.255.1.1", 30),
           "TenGigabitEthernet1/0/5": ("10.255.4.1", 30)},      # to DC-N9K-1 (Nexus, OSPF)
    "c2": {"TenGigabitEthernet1/0/22": ("10.255.3.2", 30), "TenGigabitEthernet1/0/23": ("10.255.2.1", 30),
           "TenGigabitEthernet1/0/5": ("10.255.5.1", 30)},      # to DC-N9K-2
}
WAN = {"c1": ("GigabitEthernet0/0/0", "10.255.1.2"), "c2": ("GigabitEthernet0/0/1", "10.255.2.2")}
PO = {"c1": {"Port-channel1": ["TenGigabitEthernet1/0/15", "TenGigabitEthernet1/0/16"]},
      "c2": {"Port-channel1": ["TenGigabitEthernet1/0/15", "TenGigabitEthernet1/0/16"]}}
SVI_L3 = {"c1": {"Vlan900": "10.255.9.1", "Vlan950": "10.95.0.1", "Vlan800": "10.80.0.1", "Vlan801": "10.80.255.1"},
          "c2": {"Vlan900": "10.255.9.2", "Tunnel10": "172.16.10.1"}}   # Layer 3 SVIs/tunnels with OSPF
RTR_MAC = "2c6b.f500.0950"  # OUI 2C:6B:F5 = Juniper
FW_MAC = "0009.0f11.2201"   # OUI 00:09:0F = Fortinet
FW_IP = "10.0.0.1"
VLANS_A = [1] + list(range(10, 35))
VLANS_B = list(range(35, 43))
VLANS_C = [69]
VLANS_D = [50]          # loop: BPDU filter on ACC-SW2 Te1/1/2 -> ring without a blocked port
VLAN_ON = {50: {"c1", "c2", "a2", "a4"}}   # VLANs that are active on some switches only
ALL_VLANS = VLANS_A + VLANS_B + VLANS_D + VLANS_C

UP = {"c1": "TenGigabitEthernet1/0/1", "c2": "TenGigabitEthernet1/0/1"}


def short(i):
    return i.replace("TenGigabitEthernet", "Te").replace("GigabitEthernet", "Gi").replace("Port-channel", "Po")


def uplink(acc, core):
    if acc == "d1":
        return "TenGigabitEthernet1/0/1" if core == "c1" else "TenGigabitEthernet2/0/1"
    return "TenGigabitEthernet1/1/1" if core == "c1" else "TenGigabitEthernet1/1/2"


def coreport(acc):
    return {"a1": "TenGigabitEthernet1/0/1", "a2": "TenGigabitEthernet1/0/2", "a3": "TenGigabitEthernet1/0/3",
            "d1": "TenGigabitEthernet1/0/10"}[acc]


# HSRP on the core switches: VLAN -> {switch: (priority, preempt, state, version)}
# built in on purpose: VLAN 20 two Active + version mismatch, VLAN 35 Active ≠ STP root,
# VLAN 50 flaps (loop), VLAN 69 equal priority without preempt and root on ACC-SW3, VLAN 99 peer down.
HSRP = {
    10: {"c1": (110, True, "Active", 2), "c2": (100, True, "Standby", 2)},
    11: {"c1": (110, True, "Active", 2), "c2": (100, True, "Standby", 2)},
    20: {"c1": (110, True, "Active", 2), "c2": (100, True, "Active", 1)},
    35: {"c1": (110, True, "Active", 2), "c2": (100, True, "Standby", 2)},
    36: {"c1": (100, True, "Standby", 2), "c2": (110, True, "Active", 2)},
    50: {"c1": (110, True, "Active", 2), "c2": (100, True, "Standby", 2)},
    69: {"c1": (100, False, "Active", 2), "c2": (100, False, "Standby", 2)},
    99: {"c1": (110, True, "Active", 2), "c2": (100, True, "Init", 2)},
}


def svi_ip(k, vlan):
    if vlan == 69:   # management VLAN: SVI address = management IP
        return SW[k]["ip"]
    return f"10.1.{vlan}.{2 if k == 'c1' else 3}"


def hsrp_vip(vlan):
    return "10.0.0.254" if vlan == 69 else f"10.1.{vlan}.1"


def hsrp_brief(k):
    out = ["                     P indicates configured to preempt.", "                     |",
           "Interface   Grp  Pri P State   Active          Standby         Virtual IP"]
    for v, m in HSRP.items():
        prio, pre, st, _ = m[k]
        other = "c2" if k == "c1" else "c1"
        ost = m[other][2]
        act = "local" if st == "Active" else (svi_ip(other, v) if ost == "Active" else "unknown")
        stb = "local" if st == "Standby" else (svi_ip(other, v) if ost == "Standby" else "unknown")
        out.append(f"Vl{v:<9} {v:<4} {prio:<3} {'P' if pre else ' '} {st:<7} {act:<15} {stb:<15} {hsrp_vip(v)}")
    return "\n".join(out) + "\n"


def hsrp_detail(k):
    out = []
    for v, m in HSRP.items():
        out += [f"Vlan{v} - Group {v}" + (" (version 2)" if m[k][3] == 2 else ""), "  Hello time 3 sec, hold time 10 sec"]
    return "\n".join(out) + "\n"


def stp_roles(vlan):
    """Returns per switch: priority, root(bool), root_port, root_cost, ports{if:(role,state,cost)}."""
    acc = ["a1", "a2", "a3", "d1"]
    d = {k: {"ports": {}} for k in SW}
    if vlan in VLANS_D:   # VLAN 50: root CORE-SW1, but no port blocking (BPDU filter on ACC-SW2)
        d["c1"].update(priority=4096, root=True, root_port=None, root_cost=0)
        d["c2"].update(priority=8192, root=False, root_port="Port-channel1", root_cost=1)
        d["c1"]["ports"]["Port-channel1"] = ("designated", "forwarding", 1)
        d["c2"]["ports"]["Port-channel1"] = ("root", "forwarding", 1)
        d["c1"]["ports"]["TenGigabitEthernet1/0/2"] = ("designated", "forwarding", 2)
        d["c2"]["ports"]["TenGigabitEthernet1/0/2"] = ("designated", "forwarding", 2)
        d["a2"].update(priority=32768, root=False, root_port="TenGigabitEthernet1/1/1", root_cost=2)
        d["a2"]["ports"]["TenGigabitEthernet1/1/1"] = ("root", "forwarding", 2)
        d["a2"]["ports"]["TenGigabitEthernet1/1/2"] = ("designated", "forwarding", 2, None, "bpdufilter")
    elif vlan in VLANS_A or vlan in VLANS_B:
        r, o = ("c1", "c2") if vlan in VLANS_A else ("c2", "c1")
        d[r].update(priority=4096, root=True, root_port=None, root_cost=0)
        d[o].update(priority=8192, root=False, root_port="Port-channel1", root_cost=1)
        for c in ("c1", "c2"):
            d[c]["ports"]["Port-channel1"] = ("designated" if c == r else "root", "forwarding", 1)
            for a in acc:
                d[c]["ports"][coreport(a)] = ("designated", "forwarding", 2)
        for a in acc:
            d[a].update(priority=32768, root=False, root_port=uplink(a, r), root_cost=2)
            d[a]["ports"][uplink(a, r)] = ("root", "forwarding", 2)
            d[a]["ports"][uplink(a, o)] = ("alternate", "blocking", 2)
    else:  # VLAN 69: no priority set -> ACC-SW3 (lowest MAC) becomes root
        for k in SW:
            d[k]["priority"] = 32768
        d["a3"].update(root=True, root_port=None, root_cost=0)
        d["a3"]["ports"]["TenGigabitEthernet1/1/1"] = ("designated", "forwarding", 2)
        d["a3"]["ports"]["TenGigabitEthernet1/1/2"] = ("designated", "forwarding", 2)
        for c in ("c1", "c2"):
            d[c].update(root=False, root_port="TenGigabitEthernet1/0/3", root_cost=2)
            d[c]["ports"]["TenGigabitEthernet1/0/3"] = ("root", "forwarding", 2)
            d[c]["ports"]["TenGigabitEthernet1/0/1"] = ("designated", "forwarding", 2)
            d[c]["ports"]["TenGigabitEthernet1/0/2"] = ("designated", "forwarding", 2)
            d[c]["ports"]["TenGigabitEthernet1/0/10"] = ("designated", "forwarding", 2)
        d["c1"]["ports"]["Port-channel1"] = ("designated", "forwarding", 1)
        d["c2"]["ports"]["Port-channel1"] = ("alternate", "blocking", 1)
        d["c1"]["ports"]["TenGigabitEthernet1/0/24"] = ("designated", "forwarding", 4)
        for a in ("a1", "a2", "d1"):
            up1, up2 = uplink(a, "c1"), uplink(a, "c2")
            d[a].update(root=False, root_port=up1, root_cost=4)
            d[a]["ports"][up1] = ("root", "forwarding", 2)
            d[a]["ports"][up2] = ("alternate", "blocking", 2)
    # ACC-SW4 is connected to ACC-SW2 Gi1/0/47 (in all VLANs)
    d["a4"].update(priority=32768, root=False, root_port="GigabitEthernet1/1/1",
                   root_cost=(d["a2"].get("root_cost") or 0) + 4)
    d["a4"]["ports"]["GigabitEthernet1/1/1"] = ("root", "forwarding", 4)
    d["a2"]["ports"]["GigabitEthernet1/0/47"] = ("designated", "forwarding", 4)
    # endpoint ports
    if vlan == 10:
        d["a1"]["ports"]["GigabitEthernet1/0/10"] = ("designated", "forwarding", 4, "edge")
        d["a2"]["ports"]["GigabitEthernet1/0/7"] = ("designated", "forwarding", 4)  # no PortFast!
        d["a3"]["ports"]["GigabitEthernet1/0/44"] = ("designated", "forwarding", 4)  # foreign switch running STP
    if vlan == 20:
        d["a1"]["ports"]["GigabitEthernet1/0/5"] = ("designated", "forwarding", 4, "edge")
    return d


def tc_info(k, vlan):
    if vlan in VLANS_D:   # loop: topology changes every second
        frm = {"a2": "TenGigabitEthernet1/1/2", "c1": "TenGigabitEthernet1/0/2", "c2": "TenGigabitEthernet1/0/2",
               "a4": "GigabitEthernet1/1/1"}.get(k, "TenGigabitEthernet1/1/1")
        return 1873, "00:00:02", frm
    if vlan == 10:
        frm = {"a2": "GigabitEthernet1/0/7", "c1": "TenGigabitEthernet1/0/2", "c2": "TenGigabitEthernet1/0/2",
               "a1": "TenGigabitEthernet1/1/1", "a3": "TenGigabitEthernet1/1/1", "a4": "GigabitEthernet1/1/1",
               "d1": "TenGigabitEthernet1/0/1"}[k]
        return 47, "00:02:14", frm
    if vlan in VLANS_A:
        return 3, "3d04h", "GigabitEthernet1/1/1" if k == "a4" else "TenGigabitEthernet1/1/1" if k.startswith("a") else "Port-channel1"
    if vlan in VLANS_B:
        return 2, "01:12:40", "GigabitEthernet1/1/1" if k == "a4" else "TenGigabitEthernet1/1/2" if k.startswith("a") else "TenGigabitEthernet1/0/1"
    return 5, "3d02h", "GigabitEthernet1/1/1" if k == "a4" else "TenGigabitEthernet1/1/1" if k != "a3" else "TenGigabitEthernet1/1/2"


PORTNUM = {}


def portnum(ifname):
    if ifname not in PORTNUM:
        PORTNUM[ifname] = len(PORTNUM) + 1
    return PORTNUM[ifname] if not ifname.startswith("Port-channel") else 2049


def stp_detail(k):
    s = SW[k]
    out = []
    for v in ALL_VLANS:
        if v in VLAN_ON and k not in VLAN_ON[v]:
            continue
        r = stp_roles(v)[k]
        root_sw = next(x for x, y in stp_roles(v).items() if y.get("root"))
        root_prio = stp_roles(v)[root_sw]["priority"] + v
        cnt, age, frm = tc_info(k, v)
        out.append(f" VLAN{v:04d} is executing the rstp compatible Spanning Tree protocol")
        out.append(f"  Bridge Identifier has priority {r['priority']}, sysid {v}, address {s['mac']}")
        out.append("  Configured hello time 2, max age 20, forward delay 15, transmit hold-count 6")
        if r["root"]:
            out.append("  We are the root of the spanning tree")
        else:
            out.append(f"  Current root has priority {root_prio}, address {SW[root_sw]['mac']}")
            out.append(f"  Root port is {portnum(r['root_port'])} ({r['root_port']}), cost of root path {r['root_cost']}")
        out.append("  Topology change flag not set, detected flag not set")
        out.append(f"  Number of topology changes {cnt} last change occurred {age} ago")
        out.append(f"          from {frm}")
        out.append("  Times:  hold 1, topology change 35, notification 2")
        out.append("          hello 2, max age 20, forward delay 15 ")
        out.append("  Timers: hello 0, topology change 0, notification 0, aging 300")
        out.append("")
        for ifn, val in sorted(r["ports"].items()):
            role, state, cost = val[:3]
            out.append(f" Port {portnum(ifn)} ({ifn}) of VLAN{v:04d} is {role} {state} ")
            out.append(f"   Port path cost {cost}, Port priority 128, Port Identifier 128.{portnum(ifn)}.")
            out.append(f"   Designated root has priority {root_prio}, address {SW[root_sw]['mac']}")
            out.append("   Timers: message age 0, forward delay 0, hold 0")
            out.append("   Number of transitions to forwarding state: 1")
            if len(val) > 3 and val[3] == "edge":
                out.append("   The port is in the portfast edge mode")
            if len(val) > 4 and val[4] == "bpdufilter":
                out.append("   Bpdu filter is enabled")
            out.append("   Link type is point-to-point by default")
            rcv = 12 if ifn.startswith(("TenGig", "Port-channel")) else (3 if ifn == "GigabitEthernet1/0/44" else 0)
            out.append(f"   BPDU: sent 104882, received {rcv}")
            out.append("")
        if k == "a1" and v == 10:   # self-loop: the switch receives its own BPDUs
            for ifn, role, state in (("GigabitEthernet1/0/23", "designated", "forwarding"),
                                     ("GigabitEthernet1/0/24", "backup", "blocking")):
                out.append(f" Port {portnum(ifn)} ({ifn}) of VLAN{v:04d} is {role} {state} ")
                out.append(f"   Port path cost 4, Port priority 128, Port Identifier 128.{portnum(ifn)}.")
                out.append(f"   Designated root has priority {root_prio}, address {SW[root_sw]['mac']}")
                out.append(f"   Designated bridge has priority {r['priority'] + v}, address {s['mac']}")
                out.append(f"   Designated port id is 128.{portnum('GigabitEthernet1/0/23')}, designated path cost {r.get('root_cost', 0)}")
                out.append("   Link type is point-to-point by default")
                out.append(f"   BPDU: sent {'2210' if role == 'designated' else '3'}, received {'2209' if role == 'backup' else '0'}")
                out.append("")
    return "\n".join(out) + "\n"


def stp_summary(k):
    roots = [v for v in ALL_VLANS if stp_roles(v)[k].get("root")]
    rb = ", ".join(f"VLAN{v:04d}" for v in roots) or "none"
    return f"""Switch is in rapid-pvst mode
Root bridge for: {rb}
EtherChannel misconfig guard            is enabled
Extended system ID                      is enabled
Portfast Default                        is disabled
Portfast Edge BPDU Guard Default        is disabled
Portfast Edge BPDU Filter Default       is disabled
Loopguard Default                       is disabled
PVST Simulation Default                 is enabled but inactive in rapid-pvst mode
Bridge Assurance                        is enabled
Pathcost method used                    is short
UplinkFast                              is disabled
BackboneFast                            is disabled
"""


# visible via CDP but not pollable: (switch, local port, name, IP, model, remote port)
NOLOGIN = [
    ("a1", "GigabitEthernet1/0/48", "ACC-SW5", "10.0.0.15", "WS-C2960X-24PS-L", "GigabitEthernet1/0/25"),  # Timeout
    ("a3", "GigabitEthernet1/0/48", "SW-WORKSHOP", None, "WS-C2960CX-8PC-L", "GigabitEthernet0/9"),     # no IP
    ("c1", "TenGigabitEthernet1/0/21", "DIST-OLD", "10.0.0.30", "WS-C3850-24XS", "TenGigabitEthernet1/0/1"),  # SSH closed
    ("c2", "TenGigabitEthernet1/0/20", "BRANCH-SW1", "172.16.5.2", "C9200-24P", "GigabitEthernet1/1/1"),   # Scope
]
FAIL = {"a4": "auth admin-warehouse", "DIST-OLD": "refused"}


def cdp(k):
    blocks = []
    for a, ia, b, ib in LINKS:
        if k not in (a, b):
            continue
        local, remote, rif = (ia, b, ib) if k == a else (ib, a, ia)
        r = SW[remote]
        # DIST-SVL announces itself to CORE-SW1 first with the transit network IP (unreachable from the scan PC)
        # and without a management address -> YANT has to fall back to the second IP
        transfer = k == "c1" and remote == "d1"
        entry = "  IP address: 10.0.255.5\n" if transfer else ""
        mgmt = "" if transfer else f"Management address(es):\n  IP address: {r['ip']}\n"
        blocks.append(f"""-------------------------
Device ID: {r['name']}.corp.local
Entry address(es):
{entry}  IP address: {r['ip']}
Platform: cisco {r['model']},  Capabilities: Router Switch IGMP
Interface: {local},  Port ID (outgoing port): {rif}
Holdtime : 142 sec

Version :
Cisco IOS Software [Cupertino], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.9.4a, RELEASE SOFTWARE (fc3)
Technical Support: http://www.cisco.com/techsupport
Copyright (c) 1986-2023 by Cisco Systems, Inc.

advertisement version: 2
VTP Management Domain: 'CORP'
Native VLAN: 1
Duplex: full
{mgmt}""")
    if k in ("c1", "c2"):
        blocks.append(nxos_demo.core_cdp(k))
        blocks.append(wlc_cdp_on_core(k))
    if k in WAN:
        rif, rip = WAN[k]
        blocks.append(f"""-------------------------
Device ID: WAN-RTR1.corp.local
Entry address(es): 
  IP address: {rip}
Platform: cisco ISR4451-X/K9,  Capabilities: Router IGMP 
Interface: TenGigabitEthernet1/0/23,  Port ID (outgoing port): {rif}
Holdtime : 155 sec

Version :
Cisco IOS Software [Dublin], ISR Software (X86_64_LINUX_IOSD-UNIVERSALK9-M), Version 17.12.3, RELEASE SOFTWARE (fc1)

advertisement version: 2
Duplex: full
Management address(es): 
  IP address: {rip}
""")
    for (sw, local, name, ip, model, rport) in NOLOGIN:
        if sw != k:
            continue
        ipblock = f"Entry address(es): \n  IP address: {ip}\n" if ip else "Entry address(es): \n"
        mgmt = f"Management address(es): \n  IP address: {ip}\n" if ip else "Management address(es): \n"
        blocks.append(f"""-------------------------
Device ID: {name}
{ipblock}Platform: cisco {model},  Capabilities: Switch IGMP 
Interface: {local},  Port ID (outgoing port): {rport}
Holdtime : 133 sec

Version :
Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E8, RELEASE SOFTWARE (fc1)

advertisement version: 2
Native VLAN: 1
Duplex: full
{mgmt}""")
    if k == "a1":   # self-loop: patch cable between Gi1/0/23 and Gi1/0/24
        for loc, rem in (("GigabitEthernet1/0/23", "GigabitEthernet1/0/24"), ("GigabitEthernet1/0/24", "GigabitEthernet1/0/23")):
            blocks.append(f"""-------------------------
Device ID: ACC-SW1.corp.local
Entry address(es):
  IP address: 10.0.0.11
Platform: cisco C9300-48P,  Capabilities: Router Switch IGMP
Interface: {loc},  Port ID (outgoing port): {rem}
Holdtime : 151 sec

advertisement version: 2
Native VLAN: 10
Duplex: full
Management address(es):
  IP address: 10.0.0.11
""")
    if k == "a1":
        blocks.append("""-------------------------
Device ID: AP-OG1-01
Entry address(es):
  IP address: 10.0.20.50
Platform: cisco C9120AXI-E,  Capabilities: Router Trans-Bridge
Interface: GigabitEthernet1/0/5,  Port ID (outgoing port): GigabitEthernet0
Holdtime : 170 sec

Version :
Cisco AP Software, ap1g7-k9w8 Version: 17.9.4.27

advertisement version: 2
Duplex: full
Power drawn: 25.500 Watts
Management address(es):
  IP address: 10.0.20.50
""")
    return "\n".join(blocks) + f"\n\nTotal cdp entries displayed : {len(blocks)}\n"


# stacks: switch -> [(no., role, prio, model, serial number, state)]
STACKS = {
    "a2": [(1, "Active", 15, "C9300-48P", "FOC2402X0A2", "Ready"), (2, "Standby", 14, "C9300-48P", "FOC2402X0B2", "Ready")],
    "a3": [(1, "Active", 15, "C9300-48P", "FOC2402X0A3", "Ready"), (2, "Standby", 14, "C9300-48P", "FOC2402X0B7", "Ready")],
    "d1": [(1, "Active", 15, "C9500-24Y4C", "FDO2401A1D1", "Ready"), (2, "Standby", 14, "C9500-24Y4C", "FDO2401A1D2", "Ready")],
}
STACK_RING_DOWN = {"a3": [(1, 2), (2, 1)]}   # ACC-SW3: stack cable between 1/2 and 2/1 is missing


def show_switch(k):
    mem = STACKS.get(k) or [(1, "Active", 1, SW[k]["model"], SW[k]["serial"], "Ready")]
    base = SW[k]["mac"]
    lines = [f"Switch/Stack Mac Address : {base} - Local Mac Address", "Mac persistency wait time: Indefinite",
             "                                             H/W   Current",
             "Switch#   Role    Mac Address     Priority Version  State",
             "-------------------------------------------------------------"]
    for num, role, prio, *_rest in mem:
        mac = base[:-1] + str(num)
        lines.append(f"{'*' if num == 1 else ' '}{num:<8} {role:<8} {mac}     {prio:<6} V02     {_rest[-1]}")
    return "\n".join(lines) + "\n"


def stack_ports(k):
    if k not in STACKS or k == "d1":
        return "                ^\n% Invalid input detected at '^' marker.\n"
    n = len(STACKS[k])
    down = STACK_RING_DOWN.get(k, [])
    lines = ["Sw#/Port#  Port Status  Neighbor  Cable Length   Link OK   Link Active   Sync OK   #Changes to LinkOK  In Loopback",
             "-" * 115]
    for m in range(1, n + 1):
        for p in (1, 2):
            nb = (m % n) + 1 if p == 1 else ((m - 2) % n) + 1
            if (m, p) in down:
                lines.append(f"{m}/{p}        DOWN         None      No cable       No        No            No        3                   No")
            else:
                lines.append(f"{m}/{p}        OK           {nb}         50cm           Yes       Yes           Yes       1                   No")
    return "\n".join(lines) + "\n"


def svl(k):
    if k != "d1":
        return "                ^\n% Invalid input detected at '^' marker.\n"
    return """Stackwise Virtual Configuration:
--------------------------------
Stackwise Virtual : Enabled
Domain Number : 100

Switch  Stackwise Virtual Link  Ports
------  ----------------------  ------
1       1                       HundredGigE1/0/25
                                HundredGigE1/0/26
2       1                       HundredGigE2/0/25
                                HundredGigE2/0/26
"""


def svl_dad(k):
    if k != "d1":
        return "                ^\n% Invalid input detected at '^' marker.\n"
    return """Dual-Active-Detection Configuration:
-------------------------------------
Switch  Dad port                        Status
------  ------------                    ------
1       TenGigabitEthernet1/0/16        up
2       TenGigabitEthernet2/0/16        up
"""


# reload reason, restart time, image (INSTALL = packages.conf, BUNDLE = .bin)
RELOAD = {
    "c1": ("Image Install", "03:12:44 CET Sat Jun 13 2026", "INSTALL"),
    "c2": ("Image Install", "03:18:09 CET Sat Jun 13 2026", "INSTALL"),
    "a1": ("Reload Command", "22:41:10 CET Thu Jun 11 2026", "BUNDLE"),
    "a2": ("PowerOn", "06:02:31 CET Mon Jun 15 2026", "INSTALL"),
    "a3": ("Critical software exception, check bootflash:tracelogs", "14:27:55 CET Wed Jun 10 2026", "INSTALL"),
    "a4": ("Power Failure", "07:55:12 CET Fri Jun 12 2026", "INSTALL"),
    "d1": ("Reload Command", "02:00:03 CET Sun Jun 14 2026", "INSTALL"),
}


def version(k):
    s = SW[k]
    reason, at, mode = RELOAD.get(k, ("Reload Command", "03:00:00 CET Mon Jun 15 2026", "INSTALL"))
    ver = "17.09.03" if k == "a2" else "17.09.04a"     # ACC-SW2: older than the other C9300
    members = ("\nSwitch Ports Model              SW Version        SW Image              Mode\n"
               "------ ----- -----              ----------        ----------            ----\n"
               f"*    1 {'65' if s['model'].startswith('C9300') else '28'}    {s['model']:<18} {ver:<17} CAT9K_IOSXE           {mode}\n")
    if k in STACKS:
        members = ("\nSwitch Ports Model              SW Version        SW Image              Mode\n"
                   "------ ----- -----              ----------        ----------            ----\n" +
                   "".join(f"{'*' if m[0] == 1 else ' '}    {m[0]} 41    {m[3]:<18} {ver:<17} CAT9K_IOSXE           {mode}\n"
                           for m in STACKS[k]))
    sections = ""
    if k in STACKS:
        sections = "".join(f"\nSwitch 0{m[0]}\n---------\nModel Number                       : {m[3]}\n"
                           f"System Serial Number               : {m[4]}\n" for m in STACKS[k][1:])
    return f"""Cisco IOS XE Software, Version {ver}
Cisco IOS Software [Cupertino], Catalyst L3 Switch Software (CAT9K_IOSXE), Version {ver.replace('.0', '.')}, RELEASE SOFTWARE (fc3)
Technical Support: http://www.cisco.com/techsupport

ROM: IOS-XE ROMMON
BOOTLDR: System Bootstrap, Version 17.9.1r, RELEASE SOFTWARE (P)

{s['name']} uptime is 23 weeks, 4 days, 2 hours, 11 minutes
Uptime for this control processor is 23 weeks, 4 days, 2 hours, 13 minutes
System returned to ROM by {reason}
System restarted at {at}
System image file is "{'flash:packages.conf' if mode == 'INSTALL' else 'flash:cat9k_iosxe.17.09.04a.SPA.bin'}"
Last reload reason: {reason}

cisco {s['model']} (X86) processor with 1331521K/6147K bytes of memory.
Processor board ID {s['serial']}

{members}
Model Number                       : {s['model']}
System Serial Number               : {s['serial']}
{sections}"""


def etherchannel(k):
    if k not in PO:
        return "Flags:  D - down        P - bundled in port-channel\nNumber of channel-groups in use: 0\nNumber of aggregators:           0\n"
    lines = ["Flags:  D - down        P - bundled in port-channel",
             "        S - Layer2      U - in use",
             "",
             "Number of channel-groups in use: 1",
             "Number of aggregators:           1",
             "",
             "Group  Port-channel  Protocol    Ports",
             "------+-------------+-----------+-----------------------------------------------"]
    for po, mem in PO[k].items():
        lines.append(f"1      {short(po)}(SU)         LACP        " + "     ".join(short(m) + "(P)" for m in mem))
    return "\n".join(lines) + "\n"


def vtp(k):
    """VTP version 3: CORE-SW1 is the primary server, CORE-SW2 a secondary server."""
    mode, rev = {"c1": ("Primary Server", 17), "c2": ("Server", 17), "a1": ("Client", 17), "a2": ("Client", 17),
                 "a3": ("Client", 21), "a4": ("Client", 17), "d1": ("Client", 17)}[k]
    return f"""VTP Version capable             : 1 to 3
VTP version running             : 3
VTP Domain Name                 : CORP
VTP Pruning Mode                : Disabled
VTP Traps Generation            : Disabled
Device ID                       : {SW[k]['mac']}

Feature VLAN:
--------------
VTP Operating Mode                : {mode}
Number of existing VLANs          : {len(ALL_VLANS) + 4}
Number of existing extended VLANs : 0
Maximum VLANs supported locally   : 4096
Configuration Revision            : {rev}
Primary ID                        : {SW['c1']['mac']}
Primary Description               : {SW['c1']['name']}
MD5 digest                        : 0x5E 0x11 0x2A 0x9C 0x03 0x77 0xB1 0x44
                                    0x9A 0x40 0x12 0x6B 0xE0 0x2F 0x88 0x31


Feature MST:
--------------
VTP Operating Mode                : Transparent


Feature UNKNOWN:
--------------
VTP Operating Mode                : Transparent

"""


LOOP_FLAP = {"c1": ("Te1/0/2", "Po1"), "c2": ("Te1/0/2", "Po1"), "a2": ("Te1/1/1", "Te1/1/2")}


def logs(k):
    out = ""
    if k in LOOP_FLAP:   # Loop in VLAN 50
        a, b = LOOP_FLAP[k]
        out += "".join(f"Nov 24 07:{m:02d}:{sec:02d}.218 CET: %SW_MATM-4-MACFLAP_NOTIF: Host 0050.56aa.00{i:02x} in vlan 50 "
                       f"is flapping between port {a} and port {b}\n" for i, (m, sec) in enumerate([(58, 11), (58, 13), (59, 2)]))
    if k == "a1":
        out += "".join(f"Nov 24 04:{m:02d}:02.112 CET: %SW_MATM-4-MACFLAP_NOTIF: Host 3c52.8201.0003 in vlan 10 is "
                       "flapping between port Gi1/0/40 and port Gi1/0/41\n" for m in (14, 31))
    if k == "a2":
        out += "\n".join(f"Nov 22 08:{m:02d}:12.334 CET: %SPANTREE-5-TOPOTRAP: Topology Change Trap for vlan 10"
                          for m in (12, 25, 41, 55)) + "\n"
    if k == "c2":        # HSRP VLAN 50 flaps during the loop
        out += "".join(f"Nov 24 07:{m}.{ms} CET: %HSRP-5-STATECHANGE: Vlan50 Grp 50 state {a} -> {b}\n"
                       for m, ms, a, b in (("58:12", "101", "Standby", "Active"), ("58:15", "331", "Active", "Speak"),
                                           ("58:25", "004", "Speak", "Standby"), ("59:02", "870", "Standby", "Active"),
                                           ("59:04", "122", "Active", "Speak"), ("59:14", "512", "Speak", "Standby")))
    if k == "c2":        # loop guard ~18 h ago, port is forwarding again
        out += ("Nov 23 14:20:11.004 CET: %SPANTREE-2-LOOPGUARD_BLOCK: Loop guard blocking port TenGigabitEthernet1/0/22 "
                "on VLAN0069.\n"
                "Nov 23 14:20:41.517 CET: %SPANTREE-2-LOOPGUARD_UNBLOCK: Loop guard unblocking port TenGigabitEthernet1/0/22 "
                "on VLAN0069.\n")
    if k == "a2":        # BPDU guard 4 days ago – resolved long ago
        out += ("Nov 20 10:02:44.100 CET: %SPANTREE-2-BLOCK_BPDUGUARD: Received BPDU on port Gi1/0/12 with BPDU Guard "
                "enabled. Disabling port.\n"
                "Nov 20 10:02:44.101 CET: %PM-4-ERR_DISABLE: bpduguard error detected on Gi1/0/12, putting Gi1/0/12 in "
                "err-disable state\n")
    if k in ("c1", "c2"):
        out += ("Nov 19 06:31:02.112 CET: %SPANTREE-5-ROOTCHANGE: Root Changed for vlan 69: New Root Port is "
                "TenGigabitEthernet1/0/3. New Root Mac Address is a0b4.3911.0101\n")
    if k == "a3":        # loop protection kicked in
        out += ("Nov 24 06:12:40.551 CET: %SPANTREE-2-BLOCK_BPDUGUARD: Received BPDU on port Gi1/0/30 with BPDU Guard "
                "enabled. Disabling port.\n"
                "Nov 24 06:12:40.552 CET: %PM-4-ERR_DISABLE: bpduguard error detected on Gi1/0/30, putting Gi1/0/30 in "
                "err-disable state\n"
                "Nov 24 07:40:03.010 CET: %STORM_CONTROL-3-FILTERED: A packet storm was detected on Gi1/0/44. A packet "
                "filter action has been applied on the interface.\n")
    return out


CPU = {"c1": (72, 8, 64, 51), "c2": (91, 14, 86, 70), "a2": (97, 12, 88, 75)}


def cpu(k):
    a, b, c, d = CPU.get(k, (6, 0, 5, 5))
    return f"CPU utilization for five seconds: {a}%/{b}%; one minute: {c}%; five minutes: {d}%\n"


def errdisabled(k):
    head = "Port         Name               Status       Reason               Err-disabled Vlans\n"
    if k == "a3":
        return head + "Gi1/0/30     Meeting Room 2     err-disabled bpduguard\n"
    return head


POE_PLAN = {  # switch: {member: [(count, device, class, watts from, watts to)]}
    "a1": {1: [(12, "C9120AXI-E", "4", 22.0, 25.5), (12, "IP Phone 8865", "2", 5.2, 6.8), (3, "AXIS P3245-LVE", "3", 8.1, 9.9)]},
    "a2": {1: [(3, "C9120AXI-E", "4", 21.0, 24.0), (10, "IP Phone 8865", "2", 5.0, 6.5), (2, "Ieee PD", "3", 7.0, 9.0)]},
    "a3": {1: [(6, "C9130AXI-E", "4", 24.0, 29.5), (8, "IP Phone 8865", "2", 5.0, 6.9), (4, "AXIS P3245-LVE", "3", 8.0, 10.2)],
           2: [(1, "C9120AXI-E", "4", 22.0, 24.0), (6, "IP Phone 7841", "1", 2.8, 3.9), (1, "Ieee PD", "4", 0, 0, "power-deny"),
               (1, "Ieee PD", "2", 0, 0, "faulty")]},
}
POE_BUDGET = 437.0   # C9300-48P with 715 W power supply


def poe(k):
    import random
    if k not in POE_PLAN:
        return "                ^\n% Invalid input detected at '^' marker.\n"
    rnd = random.Random(k)
    mods, ports = [], []
    for member, plan in POE_PLAN[k].items():
        used, port = 0.0, 1
        for entry in plan:
            n, dev, cls, lo, hi = entry[:5]
            state = entry[5] if len(entry) > 5 else "on"
            for _ in range(n):
                w = round(rnd.uniform(lo, hi), 1) if state == "on" else 0.0
                if k == "a1" and member == 1 and port == 5:      # AP from the CDP table
                    dev, w = "C9120AXI-E", 25.5
                ports.append((f"Gi{member}/0/{port}", "auto", state, w, dev, cls, 30.0))
                used += w
                port += 1
        while port <= 48:
            ports.append((f"Gi{member}/0/{port}", "auto", "off", 0.0, "n/a", "n/a", 30.0))
            port += 1
        mods.append((member, POE_BUDGET, round(used, 1), round(POE_BUDGET - used, 1)))
    lines = ["Module   Available     Used     Remaining", "          (Watts)     (Watts)    (Watts)",
             "------   ---------   --------   ---------"]
    lines += [f"{m:<10} {a:>7.1f}   {u:>8.1f}   {r:>9.1f}" for m, a, u, r in mods]
    lines += ["Interface Admin  Oper       Power   Device              Class Max", "                            (Watts)",
              "--------- ------ ---------- ------- ------------------- ----- ----"]
    lines += [f"{i:<9} {a:<6} {o:<10} {w:<7.1f} {d:<19} {c:<5} {mx:.1f}" for i, a, o, w, d, c, mx in ports]
    return "\n".join(lines) + "\n"


def routing(k):
    """Outputs of the routing commands (cores only)."""
    out = {}
    if k not in L3_IF:
        return out
    t = L3_IF[k]
    te22, te23 = t["TenGigabitEthernet1/0/22"], t["TenGigabitEthernet1/0/23"]
    ok = k == "c1"
    # OSPF also over SVIs/tunnels: Vlan900 = transit between the cores (via the Po1 trunk),
    # CORE-SW1 Vlan950 = third-party router without CDP/LLDP on ACC-SW1 Gi1/0/47,
    # CORE-SW2 Tunnel10 = GRE to a branch router (no physical neighbour)
    extra_if = (f"Vl900        1     0               {SVI_L3[k]['Vlan900']}/29      1     {'DR ' if ok else 'BDR'}   1/1\n"
                + (f"Vl950        1     0               {SVI_L3[k]['Vlan950']}/24       1     BDR   1/1\n" if ok else
                   f"Tu10         1     0               {SVI_L3[k]['Tunnel10']}/30     1000  P2P   1/1\n"))
    extra_nb = (f"{'10.0.0.3' if ok else '10.0.0.2':<15}   1   FULL/{'BDR' if ok else 'DR '}        00:00:35    "
                f"{SVI_L3['c2' if ok else 'c1']['Vlan900']:<15} Vlan900\n"
                + ("10.255.0.9        1   FULL/DR         00:00:33    10.95.0.10      Vlan950\n" if ok else
                   "10.255.0.20       0   FULL/  -        00:00:31    172.16.10.2     Tunnel10\n"))
    out["show ip ospf interface brief"] = (
        "Interface    PID   Area            IP Address/Mask    Cost  State Nbrs F/C\n"
        f"Te1/0/23     1     0               {te23[0]}/{te23[1]}      1     P2P   {'1/1' if ok else '0/1'}\n"
        f"Te1/0/5      1     0               {t['TenGigabitEthernet1/0/5'][0]}/30      1     P2P   1/1\n" + extra_if)
    out["show ip ospf neighbor"] = (
        "\nNeighbor ID     Pri   State           Dead Time   Address         Interface\n"
        f"10.255.0.1        0   {'FULL/  -       ' if ok else 'EXSTART/  -    '} 00:00:3{'8' if ok else '2'}    {WAN[k][1]:<15} TenGigabitEthernet1/0/23\n"
        f"{'10.0.255.31' if ok else '10.0.255.32':<15}   0   FULL/  -        00:00:36    {'10.255.4.2' if ok else '10.255.5.2':<15} TenGigabitEthernet1/0/5\n"
        + extra_nb)
    if ok:      # third-party router (Juniper OUI) behind ACC-SW1 Gi1/0/47
        out["show ip arp 10.95.0.10"] = (
            "Protocol  Address          Age (min)  Hardware Addr   Type   Interface\n"
            f"Internet  10.95.0.10              3   {RTR_MAC}  ARPA   Vlan950\n")
        out[f"show mac address-table address {RTR_MAC}"] = (
            "          Mac Address Table\n-------------------------------------------\n\n"
            "Vlan    Mac Address       Type        Ports\n----    -----------       --------    -----\n"
            f" 950    {RTR_MAC}    DYNAMIC     Te1/0/1\nTotal Mac Addresses for this criterion: 1\n")
    peer = "10.255.3.2" if ok else "10.255.3.1"
    out["show ip eigrp interfaces"] = (
        "EIGRP-IPv4 Interfaces for AS(100)\n"
        "                              Xmit Queue   PeerQ        Mean   Pacing Time   Multicast    Pending\n"
        "Interface              Peers  Un/Reliable  Un/Reliable  SRTT   Un/Reliable   Flow Timer   Routes\n"
        "Te1/0/22                 1        0/0       0/0           1       0/0           50           0\n")
    out["show ip eigrp neighbors"] = (
        "EIGRP-IPv4 Neighbors for AS(100)\n"
        "H   Address                 Interface              Hold Uptime   SRTT   RTO  Q  Seq\n"
        "                                                   (sec)         (ms)       Cnt Num\n"
        f"0   {peer:<23} Te1/0/22                 13 2d03h       1   100  0  12\n")
    out["show ip bgp summary"] = (
        f"BGP router identifier {SW[k]['ip']}, local AS number 65000\n"
        "BGP table version is 12, main routing table version 12\n\n"
        "Neighbor        V           AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd\n"
        + (f"{WAN[k][1]:<15} 4        65100    4521    4498       12    0    0 3d01h          24\n" if ok else
           f"{WAN[k][1]:<15} 4        65100       0       0        1    0    0 never    Active\n"))
    for ifn, (ip, pre) in t.items():
        out[f"show ip interface {ifn} | include Internet address"] = f"  Internet address is {ip}/{pre}\n"
    return out


def vlan_brief(k):
    names = {1: "default", 69: "MGMT", 99: "RESERVE-UNUSED", 70: "TEST-A", 71: "TEST-B"}
    ids = [1] + list(range(10, 43)) + [50, 69, 99]
    if k == "a3":          # VTP client with a higher revision has a different VLAN database
        ids += [70, 71]
    lines = ["VLAN Name                             Status    Ports",
             "---- -------------------------------- --------- -------------------------------"]
    for v in ids:
        nm = names.get(v, f"VLAN{v:04d}" if v > 42 else f"DATA-{v}")
        ports = "Gi1/0/10" if v == 10 and k.startswith("a") else ""
        lines.append(f"{v:<4} {nm:<32} active    {ports}")
    for v, nm in ((1002, "fddi-default"), (1003, "token-ring-default"), (1004, "fddinet-default"), (1005, "trnet-default")):
        lines.append(f"{v:<4} {nm:<32} act/unsup ")
    return "\n".join(lines) + "\n"


# ---------------- MAC address table, port status, error counters (detection of APs/hubs/unmanaged switches)
WLC_IP = "10.0.0.20"
WLC_APS = [("AP-OG1-01", "C9120AXI-E", "a0b4.3922.0101", "10.0.20.50"),
           ("AP-EG-07", "C9120AXI-E", "a0b4.3922.0701", "10.0.20.57")]


def _macs(prefix, n, start=1, rnd=False):
    """n MACs; rnd=True -> locally administered (random, as with smartphones)"""
    import random
    r = random.Random(prefix + str(start))
    out = []
    for i in range(n):
        if rnd:
            b0 = (r.randrange(0, 256) & 0xFC) | 0x02
            out.append(f"{b0:02x}{r.randrange(256):02x}.{r.randrange(65536):04x}.{r.randrange(65536):04x}")
        else:
            out.append(f"{prefix[:4]}.{prefix[4:6]}{(start + i) >> 8:02x}.{(start + i) & 0xffff:04x}")
    return out


PORT_MACS = {   # switch: {port: [(MAC, VLAN)]}
    "a1": {"Gi1/0/5": [("a0b4.3922.0101", 69)] + [(m, 20) for m in _macs("a1ap", 12, rnd=True)],   # FlexConnect AP with CDP
           "Gi1/0/40": [(m, 10) for m in ["f8bc.1201.0101", "3c52.8201.0002", "3c52.8201.0003", "98e7.4301.0004",
                                          "001b.2101.0005", "98e7.4301.0006", "4c52.6201.0007"]],   # unmanaged Switch
           "Gi1/0/41": [("3c52.8201.0003", 10)]},                                                 # 2nd cable -> flapping
    "a2": {"Gi1/0/7": [("f8bc.1202.0007", 10)],
           "Gi1/0/15": [("a0b4.3922.0701", 69)] + [(m, 20) for m in _macs("a2ap", 9, rnd=True)],   # AP without CDP, known to the WLC
           "Gi1/0/30": [(m, 10) for m in ["0004.7601.0030", "0060.b001.0031", "0000.e201.0032", "0004.7601.0033"]],  # Hub
           "Gi1/0/40": [(f"0050.5601.00{i:02x}", 10) for i in range(6)]},                         # VM-Host
    "a3": {"Gi1/0/1": [("a0b4.3922.0901", 69)] + [(m, 20) for m in _macs("a3ap", 12, rnd=True)] +
                      [("f8bc.1203.0011", 20)],                                                   # AP without CDP/WLC (PoE)
           "Gi1/0/44": [(m, 10) for m in ["0019.e86a.6f81", "f8bc.1203.0101", "98e7.4303.0102", "001b.2103.0103",
                                          "3c52.8203.0104"]]},                                    # switch with STP, without CDP
}


def arp_table():
    """'show ip arp' of a core: every end device of PORT_MACS with an address in its VLAN (endpoint search)."""
    lines = ["Protocol  Address          Age (min)  Hardware Addr   Type   Interface"]
    n = {}
    for k in sorted(PORT_MACS):
        for port, entries in PORT_MACS[k].items():
            for mac, vlan in entries:
                if vlan == 69:                     # AP management: has its own addresses
                    continue
                n[vlan] = n.get(vlan, 19) + 1
                lines.append(f"Internet  10.{vlan}.0.{n[vlan]:<3}            {n[vlan] % 7:>3}   {mac}  ARPA   Vlan{vlan}")
    return "\n".join(lines) + "\n"


def _long(p):
    return p.replace("Gi", "GigabitEthernet").replace("Te", "TenGigabitEthernet")


def mac_table(k):
    lines = ["          Mac Address Table", "-------------------------------------------", "",
             "Vlan    Mac Address       Type        Ports", "----    -----------       --------    -----",
             " All    0100.0ccc.cccc    STATIC      CPU"]
    for port, entries in PORT_MACS.get(k, {}).items():
        for mac, vlan in entries:
            lines.append(f"  {vlan:<4}  {mac}    DYNAMIC     {port}")
    up = {"a1": "Te1/1/1", "a2": "Te1/1/1", "a3": "Te1/1/1", "a4": "Gi1/1/1", "c1": "Te1/0/1", "c2": "Po1",
          "d1": "Te1/0/1"}[k]
    for i in range(8):   # entries on uplinks (ignored)
        lines.append(f"  10    f8bc.12ff.{i:04x}    DYNAMIC     {up}")
    lines.append(f"Total Mac Addresses for this criterion: {len(lines) - 5}")
    return "\n".join(lines) + "\n"


def int_status(k):
    return extra_demo.int_status(sys.modules[__name__], k)


def int_errors(k):
    ports = list(PORT_MACS.get(k, {}))
    a = ["", "Port        Align-Err     FCS-Err    Xmit-Err     Rcv-Err  UnderSize  OutDiscards"]
    b = ["", "Port      Single-Col  Multi-Col   Late-Col  Excess-Col  Carri-Sen      Runts     Giants"]
    for p in ports:
        hub = k == "a2" and p == "Gi1/0/30"
        a.append(f"{p:<12}{0:>9}{17 if hub else 0:>12}{0:>12}{17 if hub else 0:>12}{0:>11}{0:>13}")
        b.append(f"{p:<10}{812 if hub else 0:>12}{402 if hub else 0:>11}{29 if hub else 0:>11}{0:>12}{0:>11}{0:>11}{0:>11}")
    return "\n".join(a + b) + "\n"


# C9800 HA SSO pair: one uplink to each core (the standby chassis has no active ports of its own)
WLC_UPLINKS = {"c1": ("TenGigabitEthernet1/0/19", "TenGigabitEthernet0/1/0"),
               "c2": ("TenGigabitEthernet1/0/19", "TenGigabitEthernet0/1/1")}


def wlc_cdp_on_core(k):
    core_if, wlc_if = WLC_UPLINKS[k]
    return f"""-------------------------
Device ID: WLC-9800
Entry address(es):
  IP address: {WLC_IP}
Platform: cisco C9800-40-K9,  Capabilities: Router Switch IGMP
Interface: {core_if},  Port ID (outgoing port): {wlc_if}
Holdtime : 151 sec

Version :
Cisco IOS Software [Cupertino], C9800 Software (C9800_IOSXE-K9), Version 17.9.4a, RELEASE SOFTWARE (fc3)

advertisement version: 2
Management address(es):
  IP address: {WLC_IP}
"""


WLC_FILES = {
    "show chassis": """Chassis/Stack Mac Address : 001e.f6f8.4b00 - Local Mac Address
Mac persistency wait time: Indefinite
Local Redundancy Port Type: Twisted Pair
                                             H/W   Current
Chassis#   Role    Mac Address     Priority Version  State                 IP
-------------------------------------------------------------------------------------
*1       Active   001e.f6f8.4b00     2      V02     Ready                169.254.10.11
 2       Standby  001e.f6f8.4c00     1      V02     Ready                169.254.10.12
""",
    "show redundancy": """Redundant System Information :
------------------------------
       Available system uptime = 12 weeks, 1 day, 2 hours, 3 minutes
Switchovers system experienced = 1
              Standby failures = 0
        Last switchover reason = active unit removed

                 Hardware Mode = Duplex
    Configured Redundancy Mode = sso
     Operating Redundancy Mode = sso
              Maintenance Mode = Disabled
                Communications = Up

Current Processor Information :
-------------------------------
               Active Location = slot 1
        Current Software state = ACTIVE
       Uptime in current state = 5 weeks, 2 days

Peer Processor Information :
----------------------------
              Standby Location = slot 2
        Current Software state = STANDBY HOT
       Uptime in current state = 5 weeks, 1 day
""",
    "show inventory": """NAME: "Chassis 1", DESCR: "Cisco C9800-40 Wireless Controller"
PID: C9800-40-K9       , VID: V02  , SN: TTM2401A0W1

NAME: "Chassis 2", DESCR: "Cisco C9800-40 Wireless Controller"
PID: C9800-40-K9       , VID: V02  , SN: TTM2401B3K7
""",
    "show ip interface brief": """Interface              IP-Address      OK? Method Status                Protocol
TenGigabitEthernet0/1/0 unassigned     YES unset  up                    up
TenGigabitEthernet0/1/1 unassigned     YES unset  up                    up
Vlan20                 10.0.0.20       YES NVRAM  up                    up
""",
}


def ipv6_brief(k):
    """IPv6 only on the cores (documentation prefix 2001:db8::/32); one access switch has link-local addresses only."""
    out = "Vlan1                  [administratively down/down]\n    unassigned\n"
    if k in ("c1", "c2"):
        h = 2 if k == "c1" else 3
        for v, st in ((10, "up/up"), (20, "up/up"), (30, "down/down")):
            out += f"Vlan{v:<18} [{st}]\n    FE80::{h}\n    2001:DB8:{v}::{h}\n"
        return out + f"Vlan69                 [up/up]\n    FE80::{h}\n"
    return out + "Vlan69                 [up/up]\n    " + ("FE80::11\n" if SW[k]["name"] == "ACC-SW1" else "unassigned\n")


def wlc_cdp_own():
    out = []
    for k, (core_if, wlc_if) in WLC_UPLINKS.items():
        r = SW[k]
        out.append(f"""-------------------------
Device ID: {r['name']}.corp.local
Entry address(es):
  IP address: {r['ip']}
Platform: cisco {r['model']},  Capabilities: Router Switch IGMP
Interface: {wlc_if},  Port ID (outgoing port): {core_if}
Holdtime : 142 sec

Version :
Cisco IOS Software [Cupertino], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.9.4a, RELEASE SOFTWARE (fc3)

advertisement version: 2
Management address(es):
  IP address: {r['ip']}
""")
    return "".join(out)


def write_wlc():
    d = os.path.join(HERE, "devices", WLC_IP)
    os.makedirs(d, exist_ok=True)
    open(os.path.join(d, "_hostname.txt"), "w").write("WLC-9800")
    with open(os.path.join(d, slug("show version")), "w", encoding="utf-8") as f:
        f.write("Cisco IOS XE Software, Version 17.09.04a\nCisco IOS Software [Cupertino], C9800 Software (C9800_IOSXE-K9), "
                "Version 17.9.4a\nWLC-9800 uptime is 12 weeks, 1 day, 2 hours, 3 minutes\n\n"
                "cisco C9800-40-K9 (KATAR) processor with 6214280K/6147K bytes of memory.\nProcessor board ID TTM2401A0W1\n")
    lines = ["Number of APs: 2", "", "CC = Country Code", "RD = Regulatory Domain", "",
             "AP Name                          Slots AP Model             Ethernet MAC   Radio MAC      CC   RD   "
             "IP Address                                State        Location",
             "-" * 160]
    for name, model, mac, ip in WLC_APS:
        lines.append(f"{name:<32} 2     {model:<20} {mac} {mac[:10]}ff00 AT   -E   {ip:<41} Registered   OG")
    with open(os.path.join(d, slug("show ap summary")), "w") as f:
        f.write("\n".join(lines) + "\n")
    for cmd, txt in dict(WLC_FILES, **{"show cdp neighbors detail": wlc_cdp_own()}).items():
        with open(os.path.join(d, slug(cmd)), "w", encoding="utf-8") as f:
            f.write(txt)


# error counters: switch -> {port: {counter}}; variant 2 = second scan (counters increased)
IF_ERR = {
    "c1": {"TenGigabitEthernet1/0/2": dict(crc=18234, input_errors=18234, packets_in=1_212_345_678)},   # CRC (Optik)
    "c2": {"TenGigabitEthernet1/0/16": dict(crc=77, input_errors=77, packets_in=9_912_345_678)},       # wenige CRC
    "a1": {"TenGigabitEthernet1/1/1": dict(output_drops=912_345, packets_out=512_345_678)},          # Output-Drops
    "a2": {"GigabitEthernet1/0/30": dict(collisions=1214, late_collisions=29, packets_in=1_234_567, packets_out=1_111_111,
                                          duplex="Half", speed="10Mb/s")},                             # Hub
    "a3": {"GigabitEthernet1/0/44": dict(giants=3412, input_errors=3412, packets_in=45_678_901)},      # MTU
}
IF_GROW = {("c1", "TenGigabitEthernet1/0/2"): {"crc": 412, "input_errors": 412, "packets_in": 9_876_543},
           ("a1", "TenGigabitEthernet1/1/1"): {"output_drops": 23_456, "packets_out": 4_567_890}}


def iface_block(name, c):
    sp = c.get("speed") or ("10Gb/s" if name.startswith(("Ten", "Hundred")) else "1000Mb/s")
    dup = c.get("duplex") or "Full"
    pin, pout = c.get("packets_in", 512_345_678), c.get("packets_out", 498_765_432)
    return f"""{name} is up, line protocol is up (connected)
  Hardware is Ethernet, address is a0b4.39ff.0001 (bia a0b4.39ff.0001)
  {dup}-duplex, {sp}, link type is auto, media type is 10/100/1000BaseTX
  Last clearing of "show interface" counters never
  Input queue: 0/2000/{c.get('input_drops', 0)}/0 (size/max/drops/flushes); Total output drops: {c.get('output_drops', 0)}
  5 minute input rate {c.get('in_bps', 2_400_000)} bits/sec, {c.get('in_bps', 2_400_000) // 9000} packets/sec
  5 minute output rate {c.get('out_bps', 3_100_000)} bits/sec, {c.get('out_bps', 3_100_000) // 9000} packets/sec
     {pin} packets input, {pin * 700} bytes, 0 no buffer
     {c.get('runts', 0)} runts, {c.get('giants', 0)} giants, 0 throttles
     {c.get('input_errors', 0)} input errors, {c.get('crc', 0)} CRC, 0 frame, 0 overrun, 0 ignored
     {pout} packets output, {pout * 700} bytes, 0 underruns
     0 output errors, {c.get('collisions', 0)} collisions, {c.get('resets', 1)} interface resets
     0 unknown protocol drops
     0 babbles, {c.get('late_collisions', 0)} late collision, 0 deferred
"""


def show_interfaces(k, variant=1):
    ports = []
    for a, ia, b, ib in LINKS:
        if k == a:
            ports.append(ia)
        elif k == b:
            ports.append(ib)
    for p in PORT_MACS.get(k, {}):
        ports.append(_long(p))
    if k in ("c1", "c2"):
        ports.append("TenGigabitEthernet1/0/5")
    out = []
    for p in dict.fromkeys(ports):
        c = dict(IF_ERR.get(k, {}).get(p, {}))
        r = extra_demo.RATES.get((k, p))
        if r:
            c.update(in_bps=r[0], out_bps=r[1], **({"speed": r[2]} if len(r) > 2 else {}))
        if variant == 2:
            for key, inc in IF_GROW.get((k, p), {}).items():
                c[key] = c.get(key, 0) + inc
        out.append(iface_block(p, c))
    return "".join(out)


def write(k, cmd, text):
    d = os.path.join(HERE, "devices", SW[k]["ip"])
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, slug(cmd)), "w", encoding="utf-8") as f:
        f.write(text)


def main():
    for k, s in SW.items():
        d = os.path.join(HERE, "devices", s["ip"])
        os.makedirs(d, exist_ok=True)
        open(os.path.join(d, "_hostname.txt"), "w").write(s["name"])
        write(k, "show version", version(k))
        write(k, "show interfaces trunk", extra_demo.trunks(sys.modules[__name__], k))
        write(k, "show running-config", extra_demo.running_config(sys.modules[__name__], k))
        write(k, "show switch", show_switch(k))
        write(k, "show switch stack-ports summary", stack_ports(k))
        write(k, "show stackwise-virtual", svl(k))
        write(k, "show stackwise-virtual dual-active-detection", svl_dad(k))
        write(k, "show interfaces", show_interfaces(k))
        write(k, "show interfaces#2", show_interfaces(k, 2))   # second scan (demo): counters increased
        write(k, "show cdp neighbors detail", cdp(k))
        write(k, "show lldp neighbors detail", "% LLDP is not enabled\n")
        write(k, "show etherchannel summary", etherchannel(k))
        write(k, "show spanning-tree summary", stp_summary(k))
        write(k, "show spanning-tree detail", stp_detail(k))
        write(k, "show logging | include SPANTREE|MACFLAP|DUPLEX|STORM|LOOP|ERR_DISABLE|HSRP|VRRP|GLBP", logs(k))
        if k == "a3":   # second scan (demo): new storm on Gi1/0/44
            write(k, "show logging | include SPANTREE|MACFLAP|DUPLEX|STORM|LOOP|ERR_DISABLE|HSRP|VRRP|GLBP#2", logs(k) +
                  "Nov 24 08:18:40.220 CET: %STORM_CONTROL-3-FILTERED: A packet storm was detected on Gi1/0/44. "
                  "A packet filter action has been applied on the interface.\n")
        # NTP: ACC-SW2 lost the synchronisation ('.'), ACC-SW3 was never synchronised ('*'), the rest is synced;
        # ACC-SW1 has 'exec prompt timestamp' configured (header in front of every output)
        pfx, src = {"a2": (".", "NTP"), "a3": ("*", "hardware calendar")}.get(k, ("", "NTP"))
        head = ("Load for five secs: 7%/0%; one minute: 4%; five minutes: 4%\n"
                "Time source is NTP, {t} CET Tue Nov 24 2026\n\n") if k == "a1" else ""
        for var, t in (("", "08:05:12.331"), ("#2", "08:20:05.118")):
            write(k, "show clock detail" + var, head.format(t=t) + f"{pfx}{t} CET Tue Nov 24 2026\nTime source is {src}\n")
        write(k, "show spanning-tree inconsistentports",
              "\nName                 Interface                Inconsistency\n"
              "-------------------- ------------------------ ------------------\n\n"
              "Number of inconsistent ports (segments) in the system : 0\n\n")
        write(k, "show processes cpu | include CPU utilization", cpu(k))
        for cmd, text in hardware_demo.ios(k).items():
            write(k, cmd, text)
        write(k, "show interfaces status err-disabled", errdisabled(k))
        write(k, "show mac address-table", mac_table(k))
        if k == "a1":   # third-party OSPF router of CORE-SW1 Vlan950 (no CDP/LLDP)
            write(k, f"show mac address-table address {RTR_MAC}",
                  "          Mac Address Table\n-------------------------------------------\n\n"
                  "Vlan    Mac Address       Type        Ports\n----    -----------       --------    -----\n"
                  f" 950    {RTR_MAC}    DYNAMIC     Gi1/0/47\nTotal Mac Addresses for this criterion: 1\n")
        write(k, "show interfaces status", int_status(k))
        write(k, "show interfaces counters errors", int_errors(k))
        write(k, "show vtp status", vtp(k))
        write(k, "show vlan brief", vlan_brief(k))
        write(k, "show power inline", poe(k))
        for cmd, text in routing(k).items():
            write(k, cmd, text)
        write(k, "show ip protocols summary",
              "Index Process Name\n0     application\n1     connected\n2     static\n" +
              ("3     ospf 1\n4     eigrp 100\n5     bgp 65000\n" if k in L3_IF else ""))
        write(k, "show ip interface brief",
              "Interface              IP-Address      OK? Method Status                Protocol\n"
              "Vlan1                  unassigned      YES NVRAM  administratively down down    \n"
              f"Vlan69                 {s['ip']:<15} YES NVRAM  up                    up      \n"
              + "".join(f"{ifn:<22} {ip:<15} YES NVRAM  up                    up      \n"
                        for ifn, (ip, _) in L3_IF.get(k, {}).items())
              + ("".join(f"Vlan{v:<18} {svi_ip(k, v):<15} YES NVRAM  {'up' if HSRP[v][k][2] != 'Init' else 'down':<21} "
                         f"{'up' if HSRP[v][k][2] != 'Init' else 'down':<8}\n" for v in HSRP if v != 69) if k in ("c1", "c2") else "")
              + "".join(f"{ifn:<22} {ip:<15} YES NVRAM  up                    up      \n"
                        for ifn, ip in SVI_L3.get(k, {}).items())
              + "TenGigabitEthernet1/0/1 unassigned     YES unset  up                    up      \n")
        write(k, "show ipv6 interface brief", ipv6_brief(k))
        if k in ("c1", "c2"):
            write(k, "show standby brief", hsrp_brief(k))
            write(k, "show standby | include - Group|Hello time|Authentication", hsrp_detail(k))
        write(k, "show ip interface Vlan69 | include Internet address", f"  Internet address is {s['ip']}/24\n")
        write(k, "show ip default-gateway", FW_IP + "\n")
        write(k, "show ip route 0.0.0.0",
              "Routing entry for 0.0.0.0/0, supernet\n  Known via \"static\", distance 1, metric 0, candidate default path\n"
              f"  Routing Descriptor Blocks:\n  * {FW_IP}\n      Route metric is 0, traffic share count is 1\n"
              if k in ("c1", "c2") else "% Network not in table\n")
        if k in ("c1", "c2"):
            write(k, "show ip arp", arp_table())
        write(k, f"show ip arp {FW_IP}",
              "Protocol  Address          Age (min)  Hardware Addr   Type   Interface\n"
              f"Internet  {FW_IP}                3   {FW_MAC}  ARPA   Vlan69\n")
        port = {"c1": "Te1/0/24", "c2": "Po1", "a1": "Te1/1/1", "a2": "Te1/1/1", "a3": "Te1/1/1", "a4": "Gi1/1/1",
                "d1": "Te1/0/1"}[k]
        write(k, f"show mac address-table address {FW_MAC}",
              "          Mac Address Table\n-------------------------------------------\n\n"
              "Vlan    Mac Address       Type        Ports\n----    -----------       --------    -----\n"
              f"  69    {FW_MAC}    DYNAMIC     {port}\nTotal Mac Addresses for this criterion: 1\n")
    write_wlc()

    def nx_write(ip, cmd, text):
        d = os.path.join(HERE, "devices", ip)
        os.makedirs(d, exist_ok=True)
        name = "_hostname.txt" if cmd == "_hostname" else slug(cmd)
        with open(os.path.join(d, name), "w", encoding="utf-8") as f:
            f.write(text)
    nxos_demo.write_all(nx_write)
    routing_demo.write_all(nx_write)      # routing tables (scan option 'Read routing tables')
    # simulated login problems
    open(os.path.join(HERE, "devices", SW["a4"]["ip"], "_fail.txt"), "w").write(FAIL["a4"])
    d = os.path.join(HERE, "devices", "10.0.0.30")
    os.makedirs(d, exist_ok=True)
    open(os.path.join(d, "_fail.txt"), "w").write(FAIL["DIST-OLD"])
    print("Demo data generated in", os.path.join(HERE, "devices"))


if __name__ == "__main__":
    main()
