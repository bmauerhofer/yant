"""Demo: Nexus vPC pair (DC-N9K-1/2) with NX-OS outputs.

Routed uplinks with OSPF to CORE-SW1/CORE-SW2, vPC peer-link Po1, vPCs to ESX hosts, HSRP on VLAN 100/101.
Built in on purpose: vPC 12 is down (consistency check failed), HSRP VLAN 101 without preempt on the switch
with the higher priority.
"""
import hardware_demo

NX = {
    "n1": dict(name="DC-N9K-1", ip="10.0.0.31", model="C93180YC-FX", mac="00de.fb31.0001", serial="FDO23040N91",
               core="c1", core_if="TenGigabitEthernet1/0/5", up_ip="10.255.4.2", core_ip="10.255.4.1",
               prio=4096, role="primary", lo="10.0.255.31"),
    "n2": dict(name="DC-N9K-2", ip="10.0.0.32", model="C93180YC-FX", mac="00de.fb32.0001", serial="FDO23040N92",
               core="c2", core_if="TenGigabitEthernet1/0/5", up_ip="10.255.5.2", core_ip="10.255.5.1",
               prio=8192, role="secondary", lo="10.0.255.32"),
}
CORE = {"c1": ("CORE-SW1", "10.0.0.2", "C9500-16X"), "c2": ("CORE-SW2", "10.0.0.3", "C9500-16X")}
VLANS = [100, 101]
# VLAN -> {nexus: (priority, preempt, state)}
HSRP = {100: {"n1": (110, True, "Active"), "n2": (100, True, "Standby")},
        101: {"n1": (110, False, "Standby"), "n2": (100, True, "Active")}}
VPCS = [(10, "Po10", "Eth1/1", "ESX-01"), (11, "Po11", "Eth1/2", "ESX-02"), (12, "Po12", "Eth1/3", "ESX-03")]
VPC_DOWN = {12: "Compatibility check failed for MTU"}


def peer(k):
    return "n2" if k == "n1" else "n1"


def svi(k, v):
    return f"10.{v}.0.{2 if k == 'n1' else 3}"


def version(k):
    s = NX[k]
    return f"""Cisco Nexus Operating System (NX-OS) Software
TAC support: http://www.cisco.com/tac
Copyright (C) 2002-2021, Cisco and/or its affiliates.
All rights reserved.

Software
  BIOS: version 07.69
  NXOS: version 9.3(8)
  BIOS compile time:  04/08/2021
  NXOS image file is: bootflash:///nxos.9.3.8.bin
  NXOS compile time:  3/22/2021 15:00:00 [03/22/2021 23:58:43]

Hardware
  cisco Nexus9000 {s['model']} Chassis
  Intel(R) Xeon(R) CPU  D-1528 @ 1.90GHz with 24569300 kB of memory.
  Processor Board ID {s['serial']}

  Device name: {s['name']}
  bootflash: 115805708 kB
Kernel uptime is 120 day(s), 3 hour(s), 14 minute(s), 9 second(s)

Last reset at 123456 usecs after Mon Jul 27 10:12:00 2026
  Reason: Reset Requested by CLI command reload
  System version: 9.3(8)
  Service:
"""


def cdp(k):
    s, p = NX[k], NX[peer(k)]
    cn, cip, cmodel = CORE[s["core"]]
    blocks = [f"""----------------------------------------
Device ID:{cn}.corp.local
System Name: {cn}

Interface address(es):
    IPv4 Address: {s['core_ip']}
Platform: cisco {cmodel}, Capabilities: Router Switch IGMP Filtering
Interface: Ethernet1/53, Port ID (outgoing port): {s['core_if']}
Holdtime: 155 sec

Version:
Cisco IOS Software [Cupertino], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.9.4a, RELEASE SOFTWARE (fc3)

Advertisement Version: 2

Native VLAN: 1
Duplex: full

Mgmt address(es):
    IPv4 Address: {cip}
"""]
    for port in ("Ethernet1/49", "Ethernet1/50"):
        blocks.append(f"""----------------------------------------
Device ID:{p['name']}({p['serial']})
System Name: {p['name']}

Interface address(es):
    IPv4 Address: {p['ip']}
Platform: N9K-{p['model']}, Capabilities: Router Switch IGMP Filtering Supports-STP-Dispute
Interface: {port}, Port ID (outgoing port): {port}
Holdtime: 167 sec

Version:
Cisco Nexus Operating System (NX-OS) Software, Version 9.3(8)

Advertisement Version: 2

Native VLAN: 1
Duplex: full

Mgmt address(es):
    IPv4 Address: {p['ip']}
""")
    return "".join(blocks) + f"\nTotal entries displayed: {len(blocks)}\n"


def core_cdp(core):
    """CDP block on CORE-SW1/2 (IOS format) for the Nexus switch on Te1/0/5."""
    k = "n1" if core == "c1" else "n2"
    s = NX[k]
    return f"""-------------------------
Device ID: {s['name']}({s['serial']})
Entry address(es):
  IP address: {s['up_ip']}
Platform: N9K-{s['model']},  Capabilities: Router Switch IGMP Filtering Supports-STP-Dispute
Interface: {s['core_if']},  Port ID (outgoing port): Ethernet1/53
Holdtime : 166 sec

Version :
Cisco Nexus Operating System (NX-OS) Software, Version 9.3(8)

advertisement version: 2
Native VLAN: 1
Duplex: full
Management address(es):
  IP address: {s['ip']}
"""


def lldp(k):
    p = NX[peer(k)]
    out = ["Capability codes:\n  (R) Router, (B) Bridge, (T) Telephone, (C) DOCSIS Cable Device\n"
           "  (W) WLAN Access Point, (P) Repeater, (S) Station, (O) Other\n"
           "Device ID            Local Intf      Hold-time  Capability  Port ID  \n"]
    for port in ("Eth1/49", "Eth1/50"):
        out.append(f"""
Chassis id: {p['mac']}
Port id: {port.replace('Eth', 'Ethernet')}
Local Port id: {port}
Port Description: vPC peer-link
System Name: {p['name']}
System Description: Cisco Nexus Operating System (NX-OS) Software 9.3(8)
TAC support: http://www.cisco.com/tac
Copyright (c) 2002-2021, Cisco Systems, Inc. All rights reserved.
Time remaining: 101 seconds
System Capabilities: B, R
Enabled Capabilities: B, R
Management Address: {p['ip']}
Management Address IPV6: not advertised
Vlan ID: 1
""")
    return "".join(out) + "\n\nTotal entries displayed: 2\n"


def ip_brief(k):
    s = NX[k]
    lines = ['IP Interface Status for VRF "default"(1)', "Interface            IP Address      Interface Status"]
    for v in VLANS:
        lines.append(f"Vlan{v:<16} {svi(k, v):<15} protocol-up/link-up/admin-up       ")
    lines.append(f"Lo0                  {s['lo']:<15} protocol-up/link-up/admin-up       ")
    lines.append(f"Eth1/53              {s['up_ip']:<15} protocol-up/link-up/admin-up       ")
    lines += ["", 'IP Interface Status for VRF "management"(2)', "Interface            IP Address      Interface Status",
              f"mgmt0                {s['ip']:<15} protocol-up/link-up/admin-up       "]
    return "\n".join(lines) + "\n"


def ipv6_brief(k):
    s = NX[k]
    return ('IPv6 Interface Status for VRF "default"(1)\n'
            "Interface        IPv6 Address/Link-local Address       Interface Status\n"
            "                                                       prot/link/admin\n"
            f"Lo0              2001:db8:ffff::{s['lo'].rsplit('.', 1)[1]:<22} up/up/up\n"
            "                 fe80::2de:fbff:fe00:1\n")


def ip_detail(k):
    s = NX[k]
    rows = [(f"Vlan{v}", svi(k, v), f"10.{v}.0.0", 24) for v in VLANS] + \
           [("loopback0", s["lo"], s["lo"], 32), ("Ethernet1/53", s["up_ip"], s["up_ip"].rsplit(".", 1)[0] + ".0", 30),
            ("mgmt0", s["ip"], "10.0.0.0", 24)]
    out = []
    for name, ip, net, pre in rows:
        out.append(f"""{name}, Interface status: protocol-up/link-up/admin-up, iod: 5,
  IP address: {ip}, IP subnet: {net}/{pre} route-preference: 0, tag: 0
  IP broadcast address: 255.255.255.255
  IP multicast groups locally joined: none
  IP MTU: 9216 bytes (using link MTU)
  IP primary address route-preference: 0, tag: 0
""")
    return 'IP Interface Status for VRF "default"\n' + "".join(out)


FEATURES = [("bgp", "disabled"), ("eigrp", "disabled"), ("hsrp_engine", "enabled"), ("interface-vlan", "enabled"),
            ("isis", "disabled"), ("lacp", "enabled"), ("lldp", "enabled"), ("ospf", "enabled"), ("vpc", "enabled"),
            ("vrrp", "disabled"), ("vrrpv3", "disabled"), ("vtp", "disabled")]


def features(k):
    return ("Feature Name          Instance  State   \n--------------------  --------  --------\n" +
            "".join(f"{n:<21} 1         {st}\n" for n, st in FEATURES))


def port_channel(k):
    lines = ["Flags:  D - Down        P - Up in port-channel (members)",
             "        I - Individual  H - Hot-standby (LACP only)",
             "        s - Suspended   r - Module-removed",
             "        S - Switched    R - Routed",
             "        U - Up (port-channel)",
             "--------------------------------------------------------------------------------",
             "Group Port-       Type     Protocol  Member Ports",
             "      Channel",
             "--------------------------------------------------------------------------------",
             "1     Po1(SU)     Eth      LACP      Eth1/49(P)   Eth1/50(P)"]
    for vid, po, eth, _ in VPCS:
        lines.append(f"{vid:<5} {po + ('(SD)' if vid in VPC_DOWN else '(SU)'):<11} Eth      LACP      "
                     f"{eth}({'D' if vid in VPC_DOWN else 'P'})")
    return "\n".join(lines) + "\n"


def stp_summary(k):
    root = k == "n1"
    return ("Switch is in rapid-pvst mode \n" +
            ("Root bridge for: VLAN0100-VLAN0101\n" if root else "Root bridge for: none\n") +
            "Port Type Default                        is disable\n"
            "Edge Port [PortFast] BPDU Guard Default  is disabled\n"
            "Edge Port [PortFast] BPDU Filter Default is disabled\n"
            "Bridge Assurance                         is enabled\n"
            "Loopguard Default                        is disabled\n"
            "Pathcost method used                     is short\n"
            "STP-Lite                                 is enabled\n\n"
            "Name                   Blocking Listening Learning Forwarding STP Active\n"
            "---------------------- -------- --------- -------- ---------- ----------\n" +
            "".join(f"VLAN{v:04d}                     0         0        0          3          3\n" for v in VLANS))


def stp_detail(k):
    s, p = NX[k], NX[peer(k)]
    root = k == "n1"
    out = []
    for v in VLANS:
        out.append(f" VLAN{v:04d} is executing the rstp compatible Spanning Tree protocol")
        out.append(f"  Bridge Identifier has priority {s['prio']}, sysid {v}, address {s['mac']}")
        out.append("  Configured hello time 2, max age 20, forward delay 15")
        if root:
            out.append("  We are the root of the spanning tree")
        else:
            out.append(f"  Current root has priority {NX['n1']['prio'] + v}, address {NX['n1']['mac']}")
            out.append("  Root port is 4096 (port-channel1, vPC Peer-link), cost of root path is 1")
        out.append("  Topology change flag not set, detected flag not set")
        out.append("  Number of topology changes 4 last change occurred 312:10:05 ago")
        out.append("          from port-channel1")
        out.append("  Times:  hold 1, topology change 35, notification 2")
        out.append("          hello 2, max age 20, forward delay 15")
        out.append("  Timers: hello 0, topology change 0, notification 0")
        out.append("")
        ports = [("port-channel1, vPC Peer-link", 4096, "designated" if root else "root", "network")]
        for vid, po, _, _ in VPCS:
            if vid not in VPC_DOWN:
                ports.append((f"port-channel{vid}, vPC", 4095 + vid, "designated", "edge"))
        for name, num, role, ptype in ports:
            out.append(f" Port {num} ({name}) of VLAN{v:04d} is {role} forwarding")
            out.append(f"   Port path cost 1, Port priority 128, Port Identifier 128.{num}")
            out.append(f"   Designated root has priority {NX['n1']['prio'] + v}, address {NX['n1']['mac']}")
            dsw = s if role == "designated" else p
            out.append(f"   Designated bridge has priority {dsw['prio'] + v}, address {dsw['mac']}")
            out.append(f"   Designated port id is 128.{num}, designated path cost {0 if root else 1}")
            out.append("   Timers: message age 0, forward delay 0, hold 0")
            out.append("   Number of transitions to forwarding state: 1")
            out.append(f"   The port type is {ptype}" + (" trunk" if ptype == "edge" else " by default"))
            out.append("   Link type is point-to-point by default")
            out.append(f"   BPDU: sent 345678, received {0 if ptype == 'edge' or role == 'designated' else 345601}")
            out.append("")
    return "\n".join(out) + "\n"


def vlan_brief(k):
    lines = ["", "VLAN Name                             Status    Ports",
             "---- -------------------------------- --------- -------------------------------",
             "1    default                          active    Eth1/4, Eth1/5, Eth1/6"]
    for v in VLANS:
        lines.append(f"{v:<4} {'SRV-' + str(v):<32} active    Po1, Po10, Po11, Eth1/1, Eth1/2, Eth1/49, Eth1/50")
    return "\n".join(lines) + "\n"


def vpc_brief(k):
    s = NX[k]
    lines = ["Legend:", "                (*) - local vPC is down, forwarding via vPC peer-link", "",
             "vPC domain id                     : 10",
             "Peer status                       : peer adjacency formed ok",
             "vPC keep-alive status             : peer is alive",
             "Configuration consistency status  : success",
             "Per-vlan consistency status       : success",
             "Type-2 consistency status         : success",
             f"vPC role                          : {s['role']}",
             f"Number of vPCs configured         : {len(VPCS)}",
             "Peer Gateway                      : Enabled",
             "Dual-active excluded VLANs        : -",
             "Graceful Consistency Check        : Enabled",
             "Auto-recovery status              : Enabled, timer is off.(timeout = 240s)",
             "Delay-restore status              : Timer is off.(timeout = 30s)",
             "Delay-restore SVI status          : Timer is off.(timeout = 10s)",
             "Operational Layer3 Peer-router    : Disabled", "",
             "vPC Peer-link status",
             "---------------------------------------------------------------------",
             "id    Port   Status Active vlans",
             "--    ----   ------ -------------------------------------------------",
             "1     Po1    up     1,100-101", "",
             "vPC status",
             "----------------------------------------------------------------------------",
             "Id    Port          Status Consistency Reason                Active vlans",
             "--    ------------  ------ ----------- ------                ---------------"]
    for vid, po, _, _ in VPCS:
        if vid in VPC_DOWN:
            first, rest = [], VPC_DOWN[vid].split()
            while rest and len(" ".join(first + rest[:1])) <= 21:     # NX-OS wraps the reason column
                first.append(rest.pop(0))
            lines.append(f"{vid:<5} {po:<13} down*  failed      {' '.join(first):<21} -")
            if rest:
                lines.append(" " * 39 + " ".join(rest))
        else:
            lines.append(f"{vid:<5} {po:<13} up     success     success               100-101")
    lines += ["", "Please check \"show vpc consistency-parameters vpc <vpc-num>\" for the", "consistency reason of down vpc and for type-2 consistency reasons for", "any vpc."]
    return "\n".join(lines) + "\n"


def hsrp(k):
    out = []
    for v in VLANS:
        prio, preempt, state = HSRP[v][k]
        pk = peer(k)
        pprio = HSRP[v][pk][0]
        out.append(f"Vlan{v} - Group {v} (HSRP-V2) (IPv4)")
        out.append(f"  Local state is {state}, priority {prio} (Cfged {prio})" + (", may preempt" if preempt else ""))
        out.append(f"    Forwarding threshold(for vPC), lower: 1 upper: {prio} ")
        out.append("  Hellotime 3 sec, holdtime 10 sec")
        out.append("  Next hello sent in 1.536000 sec(s)")
        out.append(f"  Virtual IP address is 10.{v}.0.1 (Cfged)")
        if state == "Active":
            out.append("  Active router is local")
            out.append(f"  Standby router is {svi(pk, v)} , priority {pprio} expires in 8.928000 sec(s)")
        else:
            out.append(f"  Active router is {svi(pk, v)}, priority {pprio} expires in 9.112000 sec(s)")
            out.append("  Standby router is local")
        out.append('  Authentication MD5, key-string "<removed>"')
        out.append(f"  Virtual mac address is 0000.0c9f.f0{v:02x} (Default MAC)")
        out.append("  2 state changes, last state change 17w1d")
        out.append(f"  IP redundancy name is hsrp-Vlan{v}-{v} (default)")
        out.append("")
    return "\n".join(out) + "\n"


def ospf(k):
    s = NX[k]
    cn, cip, _ = CORE[s["core"]]
    return {
        "show ip ospf interface brief vrf all": (
            " OSPF Process ID 1 VRF default\n Total number of interface: 2\n"
            " Interface               ID     Area            Cost   State    Neighbors Status\n"
            " Eth1/53                 1      0.0.0.0         1      P2P      1         up  \n"
            " Lo0                     2      0.0.0.0         1      LOOPBACK 0         up  \n"),
        "show ip ospf neighbors vrf all": (
            " OSPF Process ID 1 VRF default\n Total number of neighbors: 1\n"
            " Neighbor ID     Pri State            Up Time  Address         Interface\n"
            f" {cip:<15}   1 FULL/ -          17w1d    {s['core_ip']:<15} Eth1/53 \n"),
    }


def iface(name, mode, desc, mac, *, up=True, pkts=(123483701, 234607024), routed=False, extra=None):
    c = dict(crc=0, runts=0, giants=0, in_err=0, out_err=0, coll=0, late=0, in_disc=0, out_disc=0, resets=2)
    c.update(extra or {})
    pin, pout = pkts
    state = "up" if up else "down (Link not connected)"
    return f"""{name} is {state}
admin state is up, Dedicated Interface
  Hardware: 100/1000/10000/25000 Ethernet, address: {mac} (bia {mac})
  Description: {desc}
  MTU 9216 bytes, BW 10000000 Kbit , DLY 10 usec
  reliability 255/255, txload 1/255, rxload 1/255
  Encapsulation ARPA, medium is broadcast
  Port mode is {"routed" if routed else mode}
  full-duplex, 10 Gb/s, media type is 10G
  Beacon is turned off
  Auto-Negotiation is turned on  FEC mode is Auto
  Input flow-control is off, output flow-control is off
  Last link flapped 17week(s) 1day(s)
  Last clearing of "show interface" counters never
  {c['resets']} interface resets
  Load-Interval #1: 30 seconds
    30 seconds input rate 1834560 bits/sec, 312 packets/sec
    30 seconds output rate 2234560 bits/sec, 402 packets/sec
  RX
    {pin - 3000} unicast packets  2500 multicast packets  500 broadcast packets
    {pin} input packets  {pin * 640} bytes
    0 jumbo packets  0 storm suppression packets
    {c['runts']} runts  {c['giants']} giants  {c['crc']} CRC  0 no buffer
    {c['in_err']} input error  0 short frame  0 overrun   0 underrun  0 ignored
    0 watchdog  0 bad etype drop  0 bad proto drop  0 if down drop
    0 input with dribble  {c['in_disc']} input discard
    0 Rx pause
  TX
    {pout - 3000} unicast packets  2500 multicast packets  500 broadcast packets
    {pout} output packets  {pout * 700} bytes
    0 jumbo packets
    {c['out_err']} output error  {c['coll']} collision  0 deferred  {c['late']} late collision
    0 lost carrier  0 no carrier  0 babble  {c['out_disc']} output discard
    0 Tx pause

"""


def show_interface(k):
    s = NX[k]
    mac = s["mac"]
    out = [iface("Ethernet1/49", "trunk", "vPC peer-link", mac), iface("Ethernet1/50", "trunk", "vPC peer-link", mac),
           iface("Ethernet1/53", "routed", f"{CORE[s['core']][0]} Te1/0/5", mac, routed=True)]
    for vid, po, eth, host in VPCS:
        down = vid in VPC_DOWN
        out.append(iface(eth.replace("Eth", "Ethernet"), "trunk", host, mac, up=not down,
                         pkts=(0, 0) if down else (98_765_432, 87_654_321),
                         extra={"out_disc": 48} if vid == 10 else None))
    out.append(f"""Vlan100 is up, line protocol is up, autostate enabled
  Hardware is EtherSVI, address is  {mac}
  Internet Address is {svi(k, 100)}/24
  MTU 1500 bytes, BW 1000000 Kbit, DLY 10 usec

mgmt0 is up
admin state is up,
  Hardware: GigabitEthernet, address: {mac} (bia {mac})
  Internet Address is {s['ip']}/24
  full-duplex, 1000 Mb/s

""")
    return "".join(out)


def int_status(k):
    lines = ["", "--------------------------------------------------------------------------------",
             "Port          Name               Status    Vlan      Duplex  Speed   Type",
             "--------------------------------------------------------------------------------",
             f"mgmt0         --                 connected routed    full    1000    --"]
    for vid, po, eth, host in VPCS:
        st = "notconnec" if vid in VPC_DOWN else "connected"
        lines.append(f"{eth:<13} {host:<18} {st:<9} trunk     full    10G     10Gbase-SR")
    lines += ["Eth1/49       vPC peer-link      connected trunk     full    100G    QSFP-100G-SR4",
              "Eth1/50       vPC peer-link      connected trunk     full    100G    QSFP-100G-SR4",
              f"Eth1/53       {CORE[NX[k]['core']][0] + ' Te1/0/5':<18} connected routed    full    10G     10Gbase-SR",
              "Po1           vPC peer-link      connected trunk     full    100G    --"]
    for vid, po, eth, host in VPCS:
        lines.append(f"{po:<13} {host:<18} {'noOperMem' if vid in VPC_DOWN else 'connected':<9} trunk     full    10G     --")
    return "\n".join(lines) + "\n"


def int_errors(k):
    ports = ["Eth1/1", "Eth1/2", "Eth1/3", "Eth1/49", "Eth1/50", "Eth1/53"]
    a = ["", "--------------------------------------------------------------------------------",
         "Port          Align-Err    FCS-Err   Xmit-Err    Rcv-Err  UnderSize OutDiscards",
         "--------------------------------------------------------------------------------",
         "mgmt0         --           --        --          --       --        --"]
    a += [f"{p:<13} 0            0         0           0        0         {48 if p == 'Eth1/1' else 0}" for p in ports]
    b = ["", "--------------------------------------------------------------------------------",
         "Port         Single-Col  Multi-Col   Late-Col  Exces-Col  Carri-Sen      Runts",
         "--------------------------------------------------------------------------------"]
    b += [f"{p:<13} 0           0           0         0          0          0" for p in ports]
    c = ["", "--------------------------------------------------------------------------------",
         "Port          Giants SQETest-Err Deferred-Tx IntMacTx-Er IntMacRx-Er Symbol-Err",
         "--------------------------------------------------------------------------------"]
    c += [f"{p:<13} 0           --        0           0           0          0" for p in ports]
    return "\n".join(a + b + c) + "\n"


def mac_table(k):
    lines = ["Legend: ", "        * - primary entry, G - Gateway MAC, (R) - Routed MAC, O - Overlay MAC",
             "        age - seconds since last seen,+ - primary entry using vPC Peer-Link,",
             "        (T) - True, (F) - False, C - ControlPlane MAC, ~ - vsan",
             "   VLAN     MAC Address      Type      age     Secure NTFY Ports",
             "---------+-----------------+--------+---------+------+----+------------------"]
    for vid, po, _, _ in VPCS:
        if vid in VPC_DOWN:
            continue
        lines.append(f"*  100     ecf4.bbc{vid % 10}.0001   dynamic  0         F      F    {po}")   # ESX host (Dell)
        for i in range(1, 7):
            lines.append(f"*  {100 + i % 2}     0050.56{vid:02x}.{i:04x}   dynamic  0         F      F    {po}")   # VMs
    lines.append(f"+  100     0050.56aa.0001   dynamic  0         F      F    vPC Peer-Link")
    return "\n".join(lines) + "\n"


def logs(k):
    s = NX[k]
    return (f"2026 Nov 20 10:02:44 {s['name']} %ETHPORT-5-IF_UP: Interface Ethernet1/53 is up in mode routed\n"
            f"2026 Nov 22 03:15:09 {s['name']} %ETHPORT-5-IF_DOWN_LINK_FAILURE: Interface Ethernet1/3 is down (Link failure)\n"
            f"2026 Nov 22 03:15:10 {s['name']} %VPC-2-VPC_SUSP_ALL_VPC: vPC 12 is down (Compatibility check failed)\n")


def write_all(write):
    """write(ip, command, text)"""
    for k, s in NX.items():
        ip = s["ip"]
        write(ip, "_hostname", s["name"])
        files = {
            "show version": version(k), "show cdp neighbors detail": cdp(k), "show lldp neighbors detail": lldp(k),
            "show ip interface brief vrf all": ip_brief(k), "show ip interface vrf all": ip_detail(k),
            "show ipv6 interface brief vrf all": ipv6_brief(k),
            "show feature": features(k), "show port-channel summary": port_channel(k),
            "show spanning-tree summary": stp_summary(k), "show spanning-tree detail": stp_detail(k),
            "show logging last 1000": logs(k),
            "show system resources": ("Load average:   1 minute: 0.51   5 minutes: 0.42   15 minutes: 0.40\n"
                                      "Processes   :   812 total, 1 running\n"
                                      f"CPU states  :   {'4.20' if k == 'n1' else '6.80'}% user,   2.10% kernel,   "
                                      f"{'93.70' if k == 'n1' else '91.10'}% idle\n"
                                      + hardware_demo.nx_memory(k)),
            "show environment": hardware_demo.nx_env(k), "show cores": hardware_demo.NX_CORES,
            "show vtp status": "% VTP feature is not enabled\n",
            "show vlan brief": vlan_brief(k),
            "show ip route 0.0.0.0/0": (f"IP Route Table for VRF \"default\"\n'*' denotes best ucast next-hop\n\n"
                                        f"0.0.0.0/0, ubest/mbest: 1/0\n    *via {s['core_ip']}, Eth1/53, [110/1], 17w1d, ospf-1, type-2\n"),
            "show mac address-table dynamic": mac_table(k),
            "show interface": show_interface(k), "show interface status": int_status(k),
            "show interface counters errors": int_errors(k),
            "show clock": "08:05:12.331 CET Tue Nov 24 2026\nTime source is NTP\n",
            "show clock#2": "08:20:05.118 CET Tue Nov 24 2026\nTime source is NTP\n",
            "show ntp peer-status": (
                "Total peers : 2\n* - selected for sync, + -  peer mode(active),\n"
                "- - peer mode(passive), = - polled in client mode\n"
                "    remote                                 local                                   st   poll   reach delay   vrf\n"
                "-" * 115 + "\n"
                f"*10.0.0.2                                  {ip:<40}2   64     377   0.00115 default\n"
                f"=10.0.0.3                                  {ip:<40}2   64     377   0.00141 default\n"),
            "show spanning-tree inconsistentports": ("\nName                 Interface              Inconsistency\n"
                                                     "-------------------- ---------------------- ------------------\n\n"
                                                     "Number of inconsistent ports (segments) in the system : 0\n"),
            "show vpc brief": vpc_brief(k), "show hsrp": hsrp(k),
            "show ip arp 10.0.0.1": "\nIP ARP Table\nTotal number of entries: 0\nAddress         Age       MAC Address     Interface       Flags\n",
        }
        import extra_demo
        files["show interface trunk"] = extra_demo.nx_trunks(k, VPCS)
        files["show running-config"] = extra_demo.nx_running_config(k, s)
        files.update(ospf(k))
        for cmd, text in files.items():
            write(ip, cmd, text)
