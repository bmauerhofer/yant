"""Demo data for the port list (show interfaces status), trunks (show interfaces trunk), interface rates and
running configurations. Used by generate_demo.py / nxos_demo.py (G = the generate_demo module).

Built in on purpose:
  - ACC-SW2 Te1/1/2 does not allow VLAN 50, CORE-SW2 Te1/0/2 does (asymmetric allowed list -> redundancy missing)
  - ACC-SW3 Te1/1/1 has native VLAN 69, CORE-SW1 Te1/0/3 native VLAN 1 (native VLAN mismatch)
  - VLAN 99 (RESERVE-UNUSED) is carried on every trunk, but no port uses it
  - ACC-SW3 Te1/1/1 at 88 %, ACC-SW2 Gi1/0/47 -> ACC-SW4 at 94 % (1G), the WAN link at 71 %
  - DIST-SVL: 'show running-config' is not authorized (privilege 1)
"""
import random

ACCESS_VLANS = {"a1": [10, 11, 12, 20, 30], "a2": [10, 11, 20, 50, 30], "a3": [10, 12, 20, 21, 30], "a4": [10, 50]}
NO_CONFIG = {"d1"}

# (switch, port) -> (input bps, output bps[, speed]) – output = towards the neighbour
RATES = {
    ("a1", "TenGigabitEthernet1/1/1"): (1_810_000_000, 6_240_000_000),
    ("a1", "TenGigabitEthernet1/1/2"): (12_000_000, 31_000_000),
    ("a2", "TenGigabitEthernet1/1/1"): (2_230_000_000, 4_120_000_000),
    ("a2", "TenGigabitEthernet1/1/2"): (480_000_000, 1_190_000_000),
    ("a2", "GigabitEthernet1/0/47"): (118_000_000, 941_000_000, "1000Mb/s"),
    ("a3", "TenGigabitEthernet1/1/1"): (3_410_000_000, 8_830_000_000),
    ("a3", "TenGigabitEthernet1/1/2"): (920_000_000, 2_110_000_000),
    ("c1", "TenGigabitEthernet1/0/15"): (3_520_000_000, 3_110_000_000),
    ("c1", "TenGigabitEthernet1/0/16"): (3_480_000_000, 3_050_000_000),
    ("c1", "TenGigabitEthernet1/0/10"): (2_710_000_000, 3_020_000_000),
    ("c2", "TenGigabitEthernet1/0/10"): (2_410_000_000, 1_930_000_000),
    ("c1", "TenGigabitEthernet1/0/22"): (310_000_000, 280_000_000),
    ("c1", "TenGigabitEthernet1/0/23"): (540_000_000, 712_000_000, "1000Mb/s"),
    ("c2", "TenGigabitEthernet1/0/23"): (61_000_000, 92_000_000, "1000Mb/s"),
    ("c1", "TenGigabitEthernet1/0/5"): (4_620_000_000, 5_210_000_000),
    ("c2", "TenGigabitEthernet1/0/5"): (1_830_000_000, 2_040_000_000),
}


def _ports(G, k):
    """Physical access ports of a switch: Gi<member>/0/1-48 (C9200L-24P: 24)."""
    model = G.SW[k]["model"]
    if not model.startswith(("C9300", "C9200")):
        return []
    n = 24 if "-24" in model else 48
    members = [m[0] for m in G.STACKS.get(k, [(1,)])]
    return [f"Gi{m}/0/{i}" for m in members for i in range(1, n + 1)]


def port_plan(G, k):
    """{short port: (status, vlan, description, duplex, speed, type)} for 'show interfaces status'."""
    rnd = random.Random(f"ports-{k}")
    plan = {}
    special = G.PORT_MACS.get(k, {})
    link_ports = {ia for a, ia, b, ib in G.LINKS if a == k} | {ib for a, ia, b, ib in G.LINKS if b == k}
    for p in _ports(G, k):
        if p in special:
            half = k == "a2" and p == "Gi1/0/30"
            trunk = p in ("Gi1/0/5", "Gi1/0/15", "Gi1/0/1")
            plan[p] = ("connected", "trunk" if trunk else "10", "", "a-half" if half else "a-full",
                       "a-10" if half else "a-1000", "10/100/1000BaseTX")
            continue
        if G._long(p) in link_ports:
            plan[p] = ("connected", "trunk", "Uplink", "a-full", "a-1000", "10/100/1000BaseTX")
            continue
        r = rnd.random()
        vlan = str(rnd.choice(ACCESS_VLANS.get(k, [10])))
        busy = {"a1": 0.78, "a2": 0.66, "a3": 0.55, "a4": 0.92}.get(k, 0.6)
        if r < busy:
            st = ("connected", vlan, rnd.choice(["", "", "PC", "Printer", "Phone+PC", "Desk"]), "a-full", "a-1000")
        elif r < 0.97:
            st = ("notconnect", vlan, "", "auto", "auto")
        else:
            st = ("disabled", vlan, "unused", "auto", "auto")
        plan[p] = st + ("10/100/1000BaseTX",)
    # uplink module / core ports
    if k.startswith("a"):
        up = ["Gi1/1/1", "Gi1/1/2", "Gi1/1/3", "Gi1/1/4"] if "-24" in G.SW[k]["model"] else ["Te1/1/1", "Te1/1/2", "Te1/1/3", "Te1/1/4"]
        for t in up:
            used = G._long(t) in link_ports
            plan[t] = ("connected" if used else "notconnect", "trunk" if used else "1", "Uplink" if used else "",
                       "full" if used else "auto", ("10G" if t.startswith("Te") else "1000") if used else "auto",
                       "SFP-10GBase-SR" if t.startswith("Te") else "1000BaseSX SFP")
    else:
        n = 24 if "24Y" in G.SW[k]["model"] else 16
        members = [m[0] for m in G.STACKS.get(k, [(1,)])]
        l3 = G.L3_IF.get(k, {})
        for m in members:
            for i in range(1, n + 1):
                t = f"Te{m}/0/{i}"
                lp = G._long(t)
                used = lp in link_ports or lp in l3
                plan[t] = ("connected" if used else "notconnect", ("routed" if lp in l3 else "trunk") if used else "1",
                           "", "full" if used else "auto", "10G" if used else "auto", "SFP-10GBase-SR")
    return plan


def int_status(G, k):
    lines = ["Port         Name               Status       Vlan       Duplex  Speed Type"]
    for p, (st, vlan, name, dup, sp, typ) in port_plan(G, k).items():
        lines.append(f"{p:<12} {name[:18]:<18} {st:<12} {vlan:<10} {dup:>6} {sp:>6} {typ}")
    for po in G.PO.get(k, {}):
        lines.append(f"{'Po' + po[len('Port-channel'):]:<12} {'':<18} {'connected':<12} {'trunk':<10} {'a-full':>6} {'a-10G':>6} N/A")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- show interfaces trunk
def _short(p):
    return p.replace("TenGigabitEthernet", "Te").replace("GigabitEthernet", "Gi").replace("Port-channel", "Po")


def _trunk_ports(G, k):
    po_members = {m for mem in G.PO.get(k, {}).values() for m in mem}
    l3 = G.L3_IF.get(k, {})
    ports = []
    for a, ia, b, ib in G.LINKS:
        for me, p in ((a, ia), (b, ib)):
            if me == k and p not in l3 and p not in po_members:
                ports.append(_short(p))
    ports += [_short(po) for po in G.PO.get(k, {})]
    ports += [p for p, v in G.PORT_MACS.get(k, {}).items() if p in ("Gi1/0/5", "Gi1/0/15", "Gi1/0/1")]
    return list(dict.fromkeys(ports))


def _vlist(vs):
    vs = sorted(set(vs))
    out, i = [], 0
    while i < len(vs):
        j = i
        while j + 1 < len(vs) and vs[j + 1] == vs[j] + 1:
            j += 1
        out.append(str(vs[i]) if i == j else f"{vs[i]}-{vs[j]}")
        i = j + 1
    return ",".join(out)


def trunks(G, k):
    defined = [1] + list(range(10, 43)) + [50, 69, 99] + ([70, 71] if k == "a3" else [])
    rows = []
    for p in _trunk_ports(G, k):
        native = 69 if (k, p) == ("a3", "Te1/1/1") else 1
        allowed = "1,10-42,69,99" if (k, p) == ("a2", "Te1/1/2") else "1-4094"
        if p in ("Gi1/0/5", "Gi1/0/15", "Gi1/0/1"):          # AP ports
            allowed, native = "20,69", 69
        al = _expand(allowed)
        act = [v for v in defined if v in al and (v != 50 or k in G.VLAN_ON[50])]
        fwd = list(act)
        if (k, p) in (("a1", "Te1/1/2"), ("a2", "Te1/1/2"), ("a3", "Te1/1/2")):
            fwd = []                                          # blocked by STP (redundant uplink)
        rows.append((p, native, allowed, act, fwd))
    if not rows:
        return "\n"
    out = ["", "Port        Mode             Encapsulation  Status        Native vlan"]
    out += [f"{p:<11} on               802.1q         trunking      {n}" for p, n, *_ in rows]
    out += ["", "Port        Vlans allowed on trunk"] + [f"{p:<11} {a}" for p, _, a, *_ in rows]
    out += ["", "Port        Vlans allowed and active in management domain"] + [f"{p:<11} {_vlist(act)}" for p, _, _, act, _ in rows]
    out += ["", "Port        Vlans in spanning tree forwarding state and not pruned"] + \
        [f"{p:<11} {_vlist(f) if f else 'none'}" for p, _, _, _, f in rows]
    return "\n".join(out) + "\n"


def _expand(s):
    out = set()
    for part in s.split(","):
        if "-" in part:
            a, b = part.split("-")
            out |= set(range(int(a), int(b) + 1))
        elif part.strip():
            out.add(int(part))
    return out


def nx_trunks(k, vpcs):
    rows = [("Po1", "Eth1/49-50", "1-4094", "1,100-101")] + [(po, "", "100-101", "100-101") for _, po, _, _ in vpcs]
    out = ["", "-" * 80, "Port          Native  Status        Port", "              Vlan                  Channel", "-" * 80]
    out += ["Eth1/49       1       trnk-bndl     Po1", "Eth1/50       1       trnk-bndl     Po1"]
    out += [f"{p:<13} 1       trunking      --" for p, *_ in rows]
    out += ["", "-" * 80, "Port          Vlans Allowed on Trunk", "-" * 80] + [f"{p:<13} {a}" for p, _, a, _ in rows]
    out += ["", "-" * 80, "Port          Vlans Err-disabled on Trunk", "-" * 80] + [f"{p:<13} none" for p, *_ in rows]
    out += ["", "-" * 80, "Port          STP Forwarding", "-" * 80] + [f"{p:<13} {f}" for p, _, _, f in rows]
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------- running configuration
def running_config(G, k):
    if k in NO_CONFIG:
        return "                   ^\n% Invalid input detected at '^' marker.\n\n"
    s = G.SW[k]
    plan = port_plan(G, k)
    lines = ["Building configuration...", "", f"Current configuration : 18734 bytes", "!",
             "! Last configuration change at 09:14:22 CET Thu Nov 26 2026 by admin", "!",
             "version 17.9", "service timestamps debug datetime msec", "service timestamps log datetime msec",
             "service password-encryption", "service call-home", "no platform punt-keepalive disable-kernel-core",
             "!", f"hostname {s['name']}", "!", "vrf definition Mgmt-vrf", " !", " address-family ipv4", " exit-address-family",
             "!", "logging buffered 64000 informational",
             "enable secret 9 $9$hP8l0aG2kVQ5aE$vJb3TQqgQ0E9cN7zE2u0yYxH8n9yFJ7nYVgD3uCq3qQ", "!",
             "aaa new-model", "!", "aaa group server tacacs+ ISE", " server name ISE-1", " server name ISE-2", "!",
             "aaa authentication login default group ISE local", "aaa authorization exec default group ISE local",
             "aaa accounting commands 15 default start-stop group ISE", "!", "aaa session-id common",
             "clock timezone CET 1 0", "clock summer-time CEST recurring last Sun Mar 2:00 last Sun Oct 3:00", "!",
             "ip domain name corp.local", "ip name-server 10.0.10.53 10.0.10.54", "!",
             "login on-success log", "!", "vtp domain CORP", "vtp mode " + ("server" if k == "c1" else "client"), "vtp version 3",
             "!", "spanning-tree mode rapid-pvst", "spanning-tree extend system-id",
             "spanning-tree portfast bpduguard default", "!", "key chain HSRP-KEY", " key 1",
             "  key-string 7 0835495D1D1C1F1A0B", "!",
             "username admin privilege 15 secret 9 $9$Yd0uV2pZ5mXwqE$H3l2gQ8ZpV7yN1cF6rT4uW9iO0kJ5hB8aS2dE7fG1hK",
             "username backup privilege 15 password 7 104D000A061843595F", "!", "redundancy", " mode sso", "!",
             "transceiver type all", " monitoring", "!"]
    for v, nm in [(10, "DATA-10"), (20, "WLAN-CLIENTS"), (50, "DATA-50"), (69, "MGMT"), (99, "RESERVE-UNUSED")]:
        lines += [f"vlan {v}", f" name {nm}", "!"]
    trunk = set(_trunk_ports(G, k))
    for p, (st, vlan, name, *_x) in plan.items():
        lines.append(f"interface {G._long(p)}")
        if name:
            lines.append(f" description {name}")
        if p in trunk or vlan == "trunk":
            if (k, p) == ("a3", "Te1/1/1"):
                lines.append(" switchport trunk native vlan 69")
            if (k, p) == ("a2", "Te1/1/2"):
                lines.append(" switchport trunk allowed vlan 1,10-42,69,99")
            lines += [" switchport mode trunk", " ip dhcp snooping trust"]
        elif vlan == "routed":
            lines += [" no switchport", " ip address 10.255.0.1 255.255.255.252", " ip ospf message-digest-key 1 md5 7 13061E010803"]
        else:
            lines += [f" switchport access vlan {vlan}", " switchport mode access", " spanning-tree portfast",
                      " authentication port-control auto", " dot1x pae authenticator"]
        if st == "disabled":
            lines.append(" shutdown")
        lines.append("!")
    lines += ["interface Vlan69", f" ip address {s['ip']} 255.255.255.0", "!"]
    if k in ("c1", "c2"):
        lines += ["interface Vlan10", f" ip address 10.0.10.{2 if k == 'c1' else 3} 255.255.255.0",
                  " standby 10 ip 10.0.10.1", " standby 10 priority 110" if k == "c1" else " standby 10 priority 100",
                  " standby 10 preempt", " standby 10 authentication md5 key-chain HSRP-KEY", "!",
                  "router ospf 1", " router-id " + s["ip"], " passive-interface default",
                  " no passive-interface TenGigabitEthernet1/0/5", " network 10.0.0.0 0.255.255.255 area 0", "!",
                  "router bgp 65001", " bgp log-neighbor-changes", " neighbor 10.255.1.2 remote-as 65000",
                  " neighbor 10.255.1.2 password 7 05080F1C22431F5B4A", "!"]
    lines += ["ip default-gateway 10.0.0.1" if k.startswith("a") else "ip route 0.0.0.0 0.0.0.0 10.0.0.1", "!",
              "ip ssh version 2", "ip ssh time-out 60", "ip scp server enable", "!",
              "logging host 10.0.10.60", "!",
              "snmp-server group NMS v3 priv read V3READ",
              "snmp-server community Corp-RO-2024 RO SNMP-ACL",
              "snmp-server community Corp-RW-2024 RW SNMP-ACL",
              "snmp-server location Building A",
              "snmp-server host 10.0.10.60 version 2c Corp-RO-2024",
              "!", "tacacs server ISE-1", " address ipv4 10.0.10.41", " key 7 0822455D0A16544541", "tacacs server ISE-2",
              " address ipv4 10.0.10.42", " key 7 0822455D0A16544541", "!", "radius-server dead-criteria time 5 tries 3",
              "!", "banner motd ^C", "Authorized access only.", "^C", "!", "line con 0", " exec-timeout 15 0",
              " stopbits 1", "line vty 0 4", " exec-timeout 15 0", " password 7 02050D480809", " transport input ssh",
              "line vty 5 15", " transport input ssh", "!", "ntp server 10.0.10.123", "!", "end", ""]
    return "\n".join(lines)


def nx_running_config(k, s):
    return "\n".join([
        "!Command: show running-config", "!Running configuration last done at: Thu Nov 26 09:14:22 2026",
        "!Time: Sat Nov 28 07:12:01 2026", "", "version 9.3(8) Bios:version 07.69", f"hostname {s['name']}",
        "vdc " + s["name"] + " id 1", "  limit-resource vlan minimum 16 maximum 4094", "",
        "feature tacacs+", "feature ospf", "feature interface-vlan", "feature hsrp", "feature lacp", "feature vpc", "",
        "username admin password 5 $5$KLMNOP$UD/0K8m2mYHjK4xGJ4i6m3bH0oGz7kq0tTqv0xGq3s7  role network-admin",
        "ip domain-lookup", "tacacs-server key 7 \"Vwqn5Ybc\"",
        "tacacs-server host 10.0.10.41 key 7 \"Vwqn5Ybc\"", "aaa group server tacacs+ ISE", "    server 10.0.10.41",
        "snmp-server user admin network-admin auth md5 0x1a2b3c4d5e6f708192a3b4c5d6e7f809 priv 0x1a2b3c4d5e6f708192a3b4c5d6e7f809 localizedkey",
        "snmp-server community Corp-RO-2024 group network-operator", "",
        "vlan 1,100-101", "vlan 100", "  name SERVER-100", "vlan 101", "  name SERVER-101", "",
        "vpc domain 10", f"  role priority {s['prio']}", f"  peer-keepalive destination {'10.0.0.32' if s['ip'].endswith('31') else '10.0.0.31'} source {s['ip']} vrf management", "",
        "interface Vlan100", "  no shutdown", "  ip address 10.100.0.2/24", "  hsrp 100", "    authentication md5 key-string Hsrp-100",
        "    ip 10.100.0.1", "", "interface port-channel1", "  switchport mode trunk", "  vpc peer-link", "",
        "interface Ethernet1/53", "  no switchport", f"  ip address {s['up_ip']}/30", "  ip router ospf 1 area 0.0.0.0",
        "  ip ospf authentication-key 3 9125d59c18a9b015", "", "interface mgmt0", "  vrf member management",
        f"  ip address {s['ip']}/24", "line console", "line vty", "router ospf 1", f"  router-id {s['lo']}", ""])
