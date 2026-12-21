"""Demo: routing tables for the scan option 'Read routing tables'.

Story of the demo network (OSPF area 0 between the cores, the Nexus pair and WAN-RTR1):
- 10.30.0.0/16 (legacy site): static route on CORE-SW2 to 10.1.50.250 -> redistributed into EIGRP 100 ->
  CORE-SW1 learns D EX -> redistributes EIGRP into OSPF -> O E2 everywhere else (ASBR CORE-SW1)
- 172.20.0.0/16, 172.21.0.0/16: eBGP from WAN-RTR1 (AS 65100) on CORE-SW1 -> OSPF E2
- core SVIs: redistribute connected (route-map RM-CONN) – except VLAN 99 (not announced anywhere)
- Nexus VLAN 100/101: redistribute direct (route-map RM-DIRECT) on both Nexus switches
- 10.99.0.0/16 branch via GRE (Tunnel10 on CORE-SW2), 10.96.0.0/22 lab behind the Juniper (Vlan950)
"""

C1, C2, N1, N2 = "10.0.0.2", "10.0.0.3", "10.0.0.31", "10.0.0.32"
SVIS = [10, 11, 20, 35, 36, 50]


# static routes: (prefix, AD, next hop, interface, installed)
#  CORE-SW1: floating default to a second uplink, discard summary, a dead route (next hop nowhere),
#            10.88.0.0/16 to CORE-SW2 – which points back (static routing loop)
#  CORE-SW2: legacy site 10.30.0.0/16, a leftover 10.95.0.0/24 that overrides the OSPF route,
#            10.200.0.0/16 to an interface without next hop (proxy ARP)
#  Nexus:    storage network behind VLAN 100, a floating one that is not installed
STATICS = {
    C1: [("0.0.0.0/0", 1, "10.0.0.1", None, True), ("0.0.0.0/0", 250, "10.0.0.254", None, False),
         ("10.0.0.0/8", 1, None, "Null0", True), ("10.77.0.0/16", 1, "10.1.77.1", None, False),
         ("10.88.0.0/16", 1, "10.255.9.2", None, True)],
    C2: [("0.0.0.0/0", 1, "10.0.0.1", None, True), ("10.0.0.0/8", 1, None, "Null0", True),
         ("10.30.0.0/16", 1, "10.1.50.250", None, True), ("10.95.0.0/24", 1, "10.255.9.1", None, True),
         ("10.88.0.0/16", 1, "10.255.9.1", None, True), ("10.200.0.0/16", 1, None, "Vlan50", True)],
    N1: [("10.110.0.0/24", 1, "10.100.0.50", "Vlan100", True), ("10.111.0.0/24", 200, "10.100.0.51", None, False)],
    N2: [("10.110.0.0/24", 1, "10.100.0.50", "Vlan100", True), ("10.111.0.0/24", 200, "10.100.0.51", None, False)],
}

_ST_HDR = """Codes: M - Manual static, A - AAA download, N - IP NAT, D - DHCP,
       G - GPRS, V - Crypto VPN, C - CASA, P - Channel interface processor,
       B - BootP, S - Service selection gateway
       DN - Default Network, T - Tracking object
       L - TL1, E - OER, I - iEdge
       D1 - Dot1x Vlan Network, K - MWAM Route
       PP - PPP default route, MR - MRIPv6, SS - SSLVPN
       H - IPe Host, ID - IPe Domain Broadcast
       U - User GPRS, TE - MPLS Traffic-eng, LI - LIIN
       IR - ICMP Redirect, Vx - VXLAN static route
       LT - Cellular LTE, Ev - L2EVPN static route
Codes in []: A - active, N - non-active, B - BFD-tracked, D - Not Tracked, P - permanent, -T Default Track
Codes in (): UP - up, DN - Down, AD-DN - Admin-Down, DL - Deleted
"""


def ios_static(ip, vrf="default"):
    out = [_ST_HDR, f"Static local RIB for {vrf}", ""]
    if vrf == "default":
        for pfx, ad, nh, ifn, act in STATICS[ip]:
            via = " ".join(x for x in (ifn, nh) if x)
            out.append(f"M  {pfx} [{ad}/0] via {via} [{'A' if act else 'N'}]")
    elif vrf == "GUEST":
        out.append("M  0.0.0.0/0 [1/0] via 10.80.255.6 [A]")
    return "\n".join(out) + "\n"


def nx_static_rib(ip):
    lines = ['IP Route Table for VRF "default"', "'*' denotes best ucast next-hop", ""]
    for pfx, ad, nh, ifn, act in STATICS[ip]:
        if act:
            lines += [f"{pfx}, ubest/mbest: 1/0", f"    *via {nh}, {ifn or 'Vlan100'}, [{ad}/0], 9w2d, static"]
    lines += ["", 'IP Route Table for VRF "management"', "'*' denotes best ucast next-hop", "",
              "0.0.0.0/0, ubest/mbest: 1/0", "    *via 10.0.0.1, [1/0], 17w1d, static"]
    return "\n".join(lines) + "\n"


def nx_static_cfg(ip):
    lines = ['Static-route for VRF "default"(1)', "IPv4 Unicast Static Routes:", f"  Total Next-hops: {len(STATICS[ip])}"]
    for pfx, ad, nh, ifn, act in STATICS[ip]:
        lines.append(f"  {pfx}, configured nh: {nh}/32%default{' ' + ifn if ifn else ''}" + (f"  pref:{ad}" if ad != 1 else ""))
        lines.append("    rnh(installed in urib)" if act else "    rnh(not installed in urib)")
    lines += ["", 'Static-route for VRF "management"(2)', "IPv4 Unicast Static Routes:", "  Total Next-hops: 1",
              "  0.0.0.0/0, configured nh: 10.0.0.1/32", "    rnh(installed in urib)"]
    return "\n".join(lines) + "\n"


def _ios_rib():
    """router ip -> [(code, prefix, ad, metric, [(nh, iface)], connected iface)]"""
    c1 = [("S*", "0.0.0.0/0", 1, 0, [("10.0.0.1", None)], None)]
    c2 = [("S*", "0.0.0.0/0", 1, 0, [("10.0.0.1", None)], None)]
    for r, own in ((c1, "c1"), (c2, "c2")):
        r.append(("C", "10.0.0.0/24", None, None, [], "Vlan69"))
        for v in SVIS + ([99] if own == "c1" else []):
            r.append(("C", f"10.1.{v}.0/24", None, None, [], f"Vlan{v}"))
        r.append(("C", "10.255.3.0/30", None, None, [], "TenGigabitEthernet1/0/22"))
        r.append(("C", "10.255.9.0/29", None, None, [], "Vlan900"))
    c1 += [("C", "10.255.1.0/30", None, None, [], "TenGigabitEthernet1/0/23"),
           ("C", "10.255.4.0/30", None, None, [], "TenGigabitEthernet1/0/5"),
           ("C", "10.95.0.0/24", None, None, [], "Vlan950"),
           ("O", "10.255.2.0/30", 110, 2, [("10.255.1.2", "TenGigabitEthernet1/0/23"), ("10.255.9.2", "Vlan900")], None),
           ("O", "10.255.5.0/30", 110, 2, [("10.255.9.2", "Vlan900")], None),
           ("O", "172.16.10.0/30", 110, 1001, [("10.255.9.2", "Vlan900")], None),
           ("O", "10.99.0.0/16", 110, 1002, [("10.255.9.2", "Vlan900")], None),
           ("O", "10.96.0.0/22", 110, 2, [("10.95.0.10", "Vlan950")], None),
           ("O", "10.255.0.1/32", 110, 2, [("10.255.1.2", "TenGigabitEthernet1/0/23")], None),
           ("O", "192.168.200.0/24", 110, 2, [("10.255.1.2", "TenGigabitEthernet1/0/23")], None),
           ("O", "10.0.255.31/32", 110, 2, [("10.255.4.2", "TenGigabitEthernet1/0/5")], None),
           ("O", "10.0.255.32/32", 110, 3, [("10.255.9.2", "Vlan900")], None),
           ("O E2", "10.100.0.0/24", 110, 20, [("10.255.4.2", "TenGigabitEthernet1/0/5")], None),
           ("O E2", "10.101.0.0/24", 110, 20, [("10.255.4.2", "TenGigabitEthernet1/0/5")], None),
           ("D EX", "10.30.0.0/16", 170, 3072, [("10.255.3.2", "TenGigabitEthernet1/0/22")], None),
           ("B", "172.20.0.0/16", 20, 0, [("10.255.1.2", None)], None),
           ("B", "172.21.0.0/16", 20, 0, [("10.255.1.2", None)], None)]
    for ip, r in ((C1, c1), (C2, c2)):      # installed static routes (see STATICS)
        for pfx, ad, nh, ifn, act in STATICS[ip]:
            if act and pfx != "0.0.0.0/0":
                r.append(("S", pfx, ad, 0, [(nh, None)], None) if nh else ("S", pfx, None, None, [], ifn))
    c2 += [("C", "10.255.2.0/30", None, None, [], "TenGigabitEthernet1/0/23"),
           ("C", "10.255.5.0/30", None, None, [], "TenGigabitEthernet1/0/5"),
           ("C", "172.16.10.0/30", None, None, [], "Tunnel10"),
           ("S", "10.30.0.0/16", 1, 0, [("10.1.50.250", None)], None),
           ("O", "10.255.1.0/30", 110, 2, [("10.255.9.1", "Vlan900")], None),
           ("O", "10.255.4.0/30", 110, 2, [("10.255.9.1", "Vlan900")], None),
           ("O", "10.96.0.0/22", 110, 3, [("10.255.9.1", "Vlan900")], None),
           ("O", "10.255.0.1/32", 110, 3, [("10.255.9.1", "Vlan900")], None),
           ("O", "192.168.200.0/24", 110, 3, [("10.255.9.1", "Vlan900")], None),
           ("O", "10.99.0.0/16", 110, 1001, [("172.16.10.2", "Tunnel10")], None),
           ("O", "10.0.255.32/32", 110, 2, [("10.255.5.2", "TenGigabitEthernet1/0/5")], None),
           ("O", "10.0.255.31/32", 110, 3, [("10.255.9.1", "Vlan900")], None),
           ("O E2", "10.100.0.0/24", 110, 20, [("10.255.5.2", "TenGigabitEthernet1/0/5")], None),
           ("O E2", "10.101.0.0/24", 110, 20, [("10.255.5.2", "TenGigabitEthernet1/0/5")], None),
           ("O E2", "172.20.0.0/16", 110, 1, [("10.255.9.1", "Vlan900")], None),
           ("O E2", "172.21.0.0/16", 110, 1, [("10.255.9.1", "Vlan900")], None)]
    return {C1: c1, C2: c2}


def _nx_rib():
    out = {}
    for ip, me, core, lo, other_lo, ifn in ((N1, "10.255.4.2", "10.255.4.1", "10.0.255.31", "10.0.255.32", "Eth1/53"),
                                            (N2, "10.255.5.2", "10.255.5.1", "10.0.255.32", "10.0.255.31", "Eth1/53")):
        own_net = "10.255.4.0/30" if ip == N1 else "10.255.5.0/30"
        other_net = "10.255.5.0/30" if ip == N1 else "10.255.4.0/30"
        e = [("0.0.0.0/0", core, ifn, 110, 1, "ospf-1, type-2")]
        for p in ["10.0.0.0/24"] + [f"10.1.{v}.0/24" for v in SVIS] + ["10.255.3.0/30", "10.30.0.0/16"]:
            e.append((p, core, ifn, 110, 20, "ospf-1, type-2"))
        e += [("172.20.0.0/16", core, ifn, 110, 1, "ospf-1, type-2"), ("172.21.0.0/16", core, ifn, 110, 1, "ospf-1, type-2")]
        for p, m in (("10.255.1.0/30", 2 if ip == N1 else 3), ("10.255.9.0/29", 2), ("10.95.0.0/24", 2 if ip == N1 else 3),
                     ("10.96.0.0/22", 3 if ip == N1 else 4), ("10.255.0.1/32", 3 if ip == N1 else 4),
                     ("192.168.200.0/24", 3 if ip == N1 else 4), ("10.255.2.0/30", 3 if ip == N1 else 2),
                     (other_net, 3), ("172.16.10.0/30", 1002 if ip == N1 else 1001),
                     ("10.99.0.0/16", 1003 if ip == N1 else 1002), (f"{other_lo}/32", 4)):
            e.append((p, core, ifn, 110, m, "ospf-1, intra"))
        e += [("10.100.0.0/24", None, "Vlan100", 0, 0, "direct"), ("10.101.0.0/24", None, "Vlan101", 0, 0, "direct"),
              (f"{lo}/32", None, "Lo0", 0, 0, "direct"), (own_net, None, ifn, 0, 0, "direct"),
              (f"{me}/32", None, ifn, 0, 0, "local")]
        out[ip] = e
    return out


def _sort_key(p):
    net, ln = p.split("/")
    return tuple(int(x) for x in net.split(".")) + (int(ln),)


def ios_route_table(entries):
    lines = ["Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP",
             "       D - EIGRP, EX - EIGRP external, O - OSPF, IA - OSPF inter area ",
             "       N1 - OSPF NSSA external type 1, N2 - OSPF NSSA external type 2",
             "       E1 - OSPF external type 1, E2 - OSPF external type 2",
             "       i - IS-IS, su - IS-IS summary, L1 - IS-IS level-1, L2 - IS-IS level-2",
             "       ia - IS-IS inter area, * - candidate default, U - per-user static route",
             "       o - ODR, P - periodic downloaded static route, H - NHRP, l - LISP",
             "       a - application route",
             "       + - replicated route, % - next hop override, p - overrides from PfR",
             "", "Gateway of last resort is 10.0.0.1 to network 0.0.0.0", ""]
    by_major = {}
    for e in sorted(entries, key=lambda e: _sort_key(e[1])):
        major = e[1].split(".")[0]
        by_major.setdefault(major, []).append(e)
    for major, lst in by_major.items():
        if major == "10" and len(lst) > 1:
            lines.append(f"      10.0.0.0/8 is variably subnetted, {len(lst)} subnets, 5 masks")
        for code, pfx, ad, metric, nhs, cif in lst:
            pad = f"{code:<9}"
            if cif:
                lines.append(f"{pad}{pfx} is directly connected, {cif}")
                continue
            first = True
            for nh, ifn in nhs:
                tail = f", 3d01h, {ifn}" if ifn else (", 3d01h" if code.startswith("B") else "")
                if first:
                    if len(pfx) + len(pad) > 26 and code.startswith("D"):
                        lines.append(f"{pad}{pfx} ")
                        lines.append(f"           [{ad}/{metric}] via {nh}{tail}")
                    else:
                        lines.append(f"{pad}{pfx} [{ad}/{metric}] via {nh}{tail}")
                    first = False
                else:
                    lines.append(f"{'':>{len(pad) + len(pfx) + 1}}[{ad}/{metric}] via {nh}{tail}")
    return "\n".join(lines) + "\n"


def ios_summary(entries):
    by = {}
    for code, *_ in entries:
        src = {"C": "connected", "S": "static", "S*": "static", "B": "bgp 65000", "D EX": "eigrp 100"}.get(code, "ospf 1")
        by[src] = by.get(src, 0) + 1
    lines = ["IP routing table name is default (0x0)", "IP routing table maximum-paths is 32",
             "Route Source    Networks    Subnets     Replicates  Overhead    Memory (bytes)",
             "application     0           0           0           0           0"]
    tot = 0
    for src, n in by.items():
        lines.append(f"{src:<16}{0:<12}{n:<12}0           {n * 96:<12}{n * 304}")
        tot += n
    lines.append(f"{'internal':<16}{2:<12}{'':<12}{'':<12}{'':<12}{1600}")
    lines.append(f"{'Total':<16}{2:<12}{tot:<12}0           {tot * 96:<12}{tot * 304 + 1600}")
    return "\n".join(lines) + "\n"


def nx_route_table(entries):
    lines = ['IP Route Table for VRF "default"', "'*' denotes best ucast next-hop", "'**' denotes best mcast next-hop",
             "'[x/y]' denotes [preference/metric]", "'%<string>' in via output denotes VRF <string>", ""]
    for pfx, nh, ifn, ad, metric, src in sorted(entries, key=lambda e: _sort_key(e[0])):
        att = ", attached" if src in ("direct", "local") else ""
        lines.append(f"{pfx}, ubest/mbest: 1/0{att}")
        via = nh or pfx.split("/")[0]
        lines.append(f"    *via {via}, {ifn}, [{ad}/{metric}], 17w1d, {src}")
    lines += ["", 'IP Route Table for VRF "management"', "'*' denotes best ucast next-hop", "",
              "0.0.0.0/0, ubest/mbest: 1/0", "    *via 10.0.0.1, [1/0], 17w1d, static",
              "10.0.0.0/24, ubest/mbest: 1/0, attached", "    *via 10.0.0.31, mgmt0, [0/0], 17w1d, direct"]
    return "\n".join(lines) + "\n"


def nx_summary(entries):
    return ('IP Route Table for VRF "default"\n'
            f"Total number of routes: {len(entries)}\nTotal number of paths:  {len(entries)}\n\n"
            'IP Route Table for VRF "management"\nTotal number of routes: 2\nTotal number of paths:  2\n')


# type-5 LSAs: (prefix, advertising router, metric type, metric)
LSAS = [("0.0.0.0/0", "10.0.0.2", 2, 1), ("0.0.0.0/0", "10.0.0.3", 2, 1)]
for _p in ["10.0.0.0/24"] + [f"10.1.{v}.0/24" for v in SVIS] + ["10.255.3.0/30"]:
    LSAS += [(_p, "10.0.0.2", 2, 20), (_p, "10.0.0.3", 2, 20)]
LSAS += [("10.30.0.0/16", "10.0.0.2", 2, 20), ("172.20.0.0/16", "10.0.0.2", 2, 1), ("172.21.0.0/16", "10.0.0.2", 2, 1)]
for _p in ("10.100.0.0/24", "10.101.0.0/24"):
    LSAS += [(_p, "10.0.255.31", 2, 20), (_p, "10.0.255.32", 2, 20)]


def ospf_external(rid, nx=False):
    lines = [f"            OSPF Router with ID ({rid}) (Process ID 1)" if not nx else
             f"        OSPF Router with id {rid} Process 1 VRF default", "",
             "                Type-5 AS External Link States", ""]
    for pfx, adv, mt, m in LSAS:
        net, ln = pfx.split("/")
        lines += ["  LS age: 1123", "  Options: (No TOS-capability, DC, Upward)", "  LS Type: AS External Link",
                  f"  Link State ID: {net} (External Network Number )", f"  Advertising Router: {adv}",
                  "  LS Seq Number: 80000012", "  Checksum: 0x4F1A", "  Length: 36", f"  Network Mask: /{ln}",
                  f"        Metric Type: {mt} (Larger than any link state path)", "        MTID: 0",
                  f"        Metric: {m}", "        Forward Address: 0.0.0.0", "        External Route Tag: 0", ""]
    return "\n".join(lines) + "\n"


def ip_protocols(k):
    rid = C1 if k == "c1" else C2
    redist = ["    connected, includes subnets in redistribution, route-map RM-CONN"]
    if k == "c1":
        redist += ["    eigrp 100, includes subnets in redistribution",
                   "    bgp 65000, includes subnets in redistribution, route-map RM-WAN"]
    eigrp_redist = ["  Redistributing: static"] if k == "c2" else []
    return "\n".join([
        "*** IP Routing is NSF aware ***", "",
        'Routing Protocol is "application"', "  Sending updates every 0 seconds", "  Invalid after 0 seconds, hold down 0, flushed after 0",
        "  Outgoing update filter list for all interfaces is not set", "  Incoming update filter list for all interfaces is not set",
        "  Maximum path: 32", "  Routing for Networks:", "  Routing Information Sources:", "    Gateway         Distance      Last Update",
        "  Distance: (default is 4)", "",
        'Routing Protocol is "ospf 1"',
        "  Outgoing update filter list for all interfaces is not set",
        "  Incoming update filter list for all interfaces is not set",
        f"  Router ID {rid}", "  It is an autonomous system boundary router",
        " Redistributing External Routes from,", *redist,
        "  Number of areas in this router is 1. 1 normal 0 stub 0 nssa", "  Maximum path: 4", "  Routing for Networks:",
        "    10.95.0.0 0.0.0.255 area 0" if k == "c1" else "    172.16.10.0 0.0.0.3 area 0",
        "    10.255.0.0 0.0.255.255 area 0", "  Routing Information Sources:",
        "    Gateway         Distance      Last Update", "    10.0.255.31          110      3d01h",
        "  Distance: (default is 110)", "",
        'Routing Protocol is "eigrp 100"',
        "  Outgoing update filter list for all interfaces is not set",
        "  Incoming update filter list for all interfaces is not set",
        "  Default networks flagged in outgoing updates", "  Default networks accepted from incoming updates",
        *eigrp_redist,
        "  EIGRP-IPv4 Protocol for AS(100)", "    Metric weight K1=1, K2=0, K3=1, K4=0, K5=0",
        f"    Router-ID: {rid}", "    Topology : 0 (base)", "      Active Timer: 3 min",
        "      Distance: internal 90 external 170", "      Maximum path: 4", "", "  Automatic Summarization: disabled",
        "  Routing for Networks:", "    10.255.3.0/30", "  Routing Information Sources:",
        "    Gateway         Distance      Last Update", f"    10.255.3.{2 if k == 'c1' else 1}           170      3d01h",
        "  Distance: internal 90 external 170", "",
        'Routing Protocol is "bgp 65000"',
        "  Outgoing update filter list for all interfaces is not set",
        "  Incoming update filter list for all interfaces is not set",
        "  IGP synchronization is disabled", "  Automatic route summarization is disabled",
        "  Neighbor(s):", "    Address          FiltIn FiltOut DistIn DistOut Weight RouteMap",
        f"    10.255.{1 if k == 'c1' else 2}.2", "  Maximum path: 1", "  Routing Information Sources:",
        "    Gateway         Distance      Last Update", "  Distance: external 20 internal 200 local 200", ""])


def nx_ospf(rid):
    return "\n".join([f" Routing Process 1 with ID {rid} VRF default", " Routing Process Instance Number 1",
                      " Stateful High Availability enabled", " Supports only single TOS(TOS0) routes",
                      " Supports opaque LSA", " This router is an autonomous system boundary.",
                      " Redistributing External Routes from", "   direct route-map RM-DIRECT",
                      " Administrative distance 110", " Reference Bandwidth is 40000 Mbps",
                      " Number of areas is 1, 1 normal, 0 stub, 0 nssa",
                      " Number of active areas is 1, 1 normal, 0 stub, 0 nssa", "   Area BACKBONE(0.0.0.0)",
                      "        Area has existed for 17w1d", "        Interfaces in this area: 2 Active interfaces: 2", ""])


VRF = ("  Name                             Default RD            Protocols   Interfaces\n"
       "  Mgmt-vrf                         <not set>             ipv4,ipv6   Gi0/0\n")
# CORE-SW1: guests in VRF GUEST with their own internet line (guest firewall 10.80.255.6, not polled)
VRF_C1 = ("  Name                             Default RD            Protocols   Interfaces\n"
          "  GUEST                            65000:80              ipv4        Vl800\n"
          "                                                                     Vl801\n"
          "  Mgmt-vrf                         <not set>             ipv4,ipv6   Gi0/0\n")
GUEST_RIB = [("S*", "0.0.0.0/0", 1, 0, [("10.80.255.6", None)], None),
             ("C", "10.80.0.0/24", None, None, [], "Vlan800"), ("C", "10.80.255.0/29", None, None, [], "Vlan801")]


def show_ip_interface(k):
    """'show ip interface' (only the lines the filter keeps matter) for the cores."""
    n = 2 if k == "c1" else 3
    ifs = [("Vlan1", None, False), ("Vlan69", f"10.0.0.{n}/24", True)]
    ifs += [(f"Vlan{v}", f"10.1.{v}.{n}/24", True) for v in SVIS]
    ifs += [("Vlan99", f"10.1.99.{n}/24", k == "c1"),
            ("TenGigabitEthernet1/0/22", f"10.255.3.{1 if k == 'c1' else 2}/30", True),
            ("TenGigabitEthernet1/0/23", f"10.255.{1 if k == 'c1' else 2}.1/30", True),
            ("TenGigabitEthernet1/0/5", f"10.255.{4 if k == 'c1' else 5}.1/30", True),
            ("Vlan900", f"10.255.9.{1 if k == 'c1' else 2}/29", True)]
    ifs += [("Vlan950", "10.95.0.1/24", True), ("Vlan800", "10.80.0.1/24", True), ("Vlan801", "10.80.255.1/29", True)] \
        if k == "c1" else [("Tunnel10", "172.16.10.1/30", True)]
    ifs += [("TenGigabitEthernet1/0/1", None, True)]
    out = []
    for name, addr, up in ifs:
        if name == "Vlan1":
            out += [f"{name} is administratively down, line protocol is down", "  Internet protocol processing disabled"]
        elif addr is None:
            out += [f"{name} is up, line protocol is up", "  Inbound  access list is not set"]
        else:
            st = "up, line protocol is up" if up else "down, line protocol is down"
            out += [f"{name} is {st}", f"  Internet address is {addr}", "  Broadcast address is 255.255.255.255",
                    "  MTU is 1500 bytes", "  Helper address is not set"]
    return "\n".join(out) + "\n"


def write_all(write):
    """write(ip, command, text)"""
    ios = _ios_rib()
    for k, ip in (("c1", C1), ("c2", C2)):
        write(ip, "show ip interface", show_ip_interface(k))
        write(ip, "show ip route summary", ios_summary(ios[ip]))
        write(ip, "show vrf", VRF_C1 if k == "c1" else VRF)
        if k == "c1":
            write(ip, "show ip route vrf GUEST summary", ios_summary(GUEST_RIB))
            write(ip, "show ip route vrf GUEST", ios_route_table(GUEST_RIB).replace(
                "Gateway of last resort is 10.0.0.1", "Routing Table: GUEST\nGateway of last resort is 10.80.255.6"))
            write(ip, "show ip protocols vrf GUEST", "*** IP Routing is NSF aware ***\n\n")
            write(ip, "show ip static route vrf GUEST", ios_static(ip, "GUEST"))
        write(ip, "show ip route vrf Mgmt-vrf summary",
              "IP routing table name is Mgmt-vrf (0x1)\nRoute Source    Networks    Subnets     Replicates  Overhead    "
              "Memory (bytes)\nTotal           0           0           0           0           0\n")
        write(ip, "show ip route vrf Mgmt-vrf", "\nRouting Table: Mgmt-vrf\n\nGateway of last resort is not set\n\n")
        write(ip, "show ip route", ios_route_table(ios[ip]))
        write(ip, "show ip protocols", ip_protocols(k))
        write(ip, "show ip ospf database external", ospf_external(ip))
        write(ip, "show ip static route", ios_static(ip))
        write(ip, "show ip static route vrf Mgmt-vrf", ios_static(ip, "Mgmt-vrf"))
    nx = _nx_rib()
    for ip, rid in ((N1, "10.0.255.31"), (N2, "10.0.255.32")):
        write(ip, "show ip route summary vrf all", nx_summary(nx[ip]))
        write(ip, "show ip route vrf all", nx_route_table(nx[ip]))
        write(ip, "show ip route static vrf all", nx_static_rib(ip))
        write(ip, "show ip static-route vrf all", nx_static_cfg(ip))
        write(ip, "show ip ospf vrf all", nx_ospf(rid))
        write(ip, "show ip ospf database external detail vrf all", ospf_external(rid, nx=True))
