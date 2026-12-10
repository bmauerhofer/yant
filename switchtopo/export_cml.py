"""Export as a Cisco CML lab (YAML) including a generated startup configuration.

- Every switch is mapped to a CML node definition (default: iosvl2)
- Ports are remapped to the interfaces available on the node definition;
  the original port is kept in the interface description
- Startup configuration: hostname, VTP, VLANs, STP mode/priorities/costs,
  trunks, port-channels, management SVI, default gateway, HSRP/VRRP/GLBP
The lab version (lab.version) is configurable in case your CML version
expects a different schema (inventory.yaml -> cml.lab_version).
"""
import ipaddress
import yaml

from . import parsers as P
from .ifnames import short

PROFILES = {
    # node_definition: (interface name function, number of data ports, reserved slots at the start)
    "iosvl2": {"names": lambda i: f"GigabitEthernet{i // 4}/{i % 4}", "ports": 16, "mgmt": [],
               "trunk_encap": True, "kind": "ios"},
    "ioll2-xe": {"names": lambda i: f"Ethernet{i // 4}/{i % 4}", "ports": 16, "mgmt": [],
                 "trunk_encap": True, "kind": "ios"},
    "cat9000v": {"names": lambda i: "GigabitEthernet0/0" if i == 0 else f"GigabitEthernet1/0/{i}", "ports": 9,
                 "mgmt": [0], "trunk_encap": False, "kind": "ios"},
    "iosv": {"names": lambda i: f"GigabitEthernet0/{i}", "ports": 8, "mgmt": [], "trunk_encap": False, "kind": "ios"},
    "asav": {"names": lambda i: "Management0/0" if i == 0 else f"GigabitEthernet0/{i - 1}", "ports": 9,
             "mgmt": [0], "kind": "asa"},
    "unmanaged_switch": {"names": lambda i: f"port{i}", "ports": 32, "mgmt": [], "kind": "none"},
    # Nexus 9000v: slot 0 = mgmt0, then Ethernet1/1 …
    "nxosv9000": {"names": lambda i: "mgmt0" if i == 0 else f"Ethernet1/{i}", "ports": 17, "mgmt": [0], "kind": "nxos"},
}


class _Literal(str):
    pass


def _lit_repr(dumper, data):
    return dumper.represent_scalar("tag:yaml.org,2002:str", data, style="|")


yaml.add_representer(_Literal, _lit_repr, Dumper=yaml.SafeDumper)


def _profile(defn):
    for k, v in PROFILES.items():
        if defn == k or defn.startswith(k):
            return v
    return PROFILES["iosvl2"]


def _mask(prefix):
    return str(ipaddress.ip_network(f"0.0.0.0/{prefix}").netmask)


def build(full, opts=None) -> (str, list):
    opts = opts or {}
    sw_def = opts.get("switch_node_definition", "iosvl2")
    fw_def = opts.get("firewall_node_definition", "asav")
    other_def = opts.get("other_node_definition", "unmanaged_switch")
    router_def = opts.get("router_node_definition", "iosv")
    nxos_def = opts.get("nxos_node_definition", "nxosv9000")
    l3 = (full["analysis"].get("l3") or {}).get("links", {})
    include_endpoints = opts.get("include_endpoints", False)
    default_prefix = opts.get("mgmt_prefix", 24)
    scale = opts.get("scale", 1.0)
    notes = []

    inc_aps = opts.get("include_aps", include_endpoints)
    inc_inf = opts.get("include_inferred", True)

    def keep(n):
        t = n.get("type")
        if t == "ap":
            return inc_aps
        if t in ("unmanaged", "hub", "stp_switch"):
            return inc_inf
        if t in ("phone", "unknown", "server"):
            return include_endpoints
        return True
    nodes = [n for n in full["nodes"] if keep(n)]
    ids = {n["id"] for n in nodes}
    links = [l for l in full["links"] if l["a"] in ids and l["b"] in ids and l["a"] != l["b"]]
    stp = full["analysis"]["stp"]
    pos = full["positions"]

    def ndef(n):
        if n.get("type") in ("firewall", "gateway"):
            return fw_def
        if n.get("type") == "router" and not n.get("managed"):
            return router_def
        if n.get("managed") and n.get("os") == "nxos":
            return nxos_def
        if n.get("managed") or n.get("type") == "switch":
            return sw_def if n.get("managed") else other_def
        return other_def

    # allocate slots
    slot_use = {n["id"]: {} for n in nodes}   # node -> {orig_if: slot}

    def alloc(nid, orig):
        prof = _profile(ndef(by_id[nid]))
        used = slot_use[nid]
        if orig in used:
            return used[orig]
        free = [s for s in range(prof["ports"]) if s not in prof["mgmt"] and s not in used.values()]
        if not free:
            notes.append(f"{nid}: not enough ports on node definition {ndef(by_id[nid])} for {orig}")
            return None
        used[orig] = free[0]
        return free[0]

    by_id = {n["id"]: n for n in nodes}
    cml_links = []
    phys = []   # (a, a_orig, b, b_orig, logical link)
    for l in links:
        for ma, mb in l["members"]:
            phys.append((l["a"], ma, l["b"], mb, l))
    for a, ia, b, ib, l in phys:
        sa, sb = alloc(a, ia), alloc(b, ib)
        if sa is None or sb is None:
            continue
        cml_links.append((a, sa, b, sb, l, ia, ib))

    nkey = {n["id"]: f"n{i}" for i, n in enumerate(nodes)}
    out_nodes = []
    for n in nodes:
        d = ndef(n)
        prof = _profile(d)
        ifaces = []
        for s in range(prof["ports"]):
            ifaces.append({"id": f"i{s}", "label": prof["names"](s), "slot": s, "type": "physical"})
        cfg = _config(n, d, prof, slot_use[n["id"]], links, stp, by_id, default_prefix, l3)
        out_nodes.append({
            "id": nkey[n["id"]], "label": (n.get("label") or n["id"])[:60], "node_definition": d,
            "x": int(pos[n["id"]]["x"] * scale), "y": int(pos[n["id"]]["y"] * scale),
            "configuration": _Literal(cfg) if cfg else "",
            "tags": [n.get("type", "")], "hide_links": False, "interfaces": ifaces,
        })

    out_links = []
    for i, (a, sa, b, sb, l, ia, ib) in enumerate(cml_links):
        out_links.append({"id": f"l{i}", "n1": nkey[a], "i1": f"i{sa}", "n2": nkey[b], "i2": f"i{sb}",
                          "label": f"{a} {short(ia)} - {b} {short(ib)}"})

    for nid in nkey:
        if ((by_id.get(nid) or {}).get("vtp") or {}).get("mode") == "primary server":
            notes.append(f"{nid}: VTPv3 primary server in the original – run 'vtp primary' (exec mode) in the lab")
    mapping = []
    for nid, m in slot_use.items():
        prof = _profile(ndef(by_id[nid]))
        for orig, s in sorted(m.items(), key=lambda x: x[1]):
            mapping.append(f"{nid}: {orig} -> {prof['names'](s)}")

    lab = {
        "lab": {"title": opts.get("title", "YANT Import"),
                "description": f"Generated from YANT discovery of {full.get('generated', '')}",
                "notes": _Literal("Interface mapping (original -> lab):\n" + "\n".join(mapping) +
                                  ("\n\nNotes:\n" + "\n".join(notes) if notes else "")),
                "version": opts.get("lab_version", "0.2.2")},
        "nodes": out_nodes,
        "links": out_links,
        "annotations": [],
    }
    return yaml.safe_dump(lab, sort_keys=False, allow_unicode=True, width=200), notes


def _l3_end(l3, link, nid):
    """Layer 3 end of this node on a link (or None)."""
    x = l3.get(link["id"])
    if not x:
        return None, None
    me = next((e for e in x["ends"] if e["node"] == nid), None)
    other = next((e for e in x["ends"] if e["node"] != nid), None)
    return (me if me and me.get("routed") and me.get("ip") else None), other


def _routing_lines(ospf, eigrp, bgp):
    out = []
    for pid, nets in sorted(ospf.items()):
        out.append(f"router ospf {pid}")
        out += [f" network {ip} 0.0.0.0 area {area}" for ip, area in nets]
        out.append("!")
    for asn, ips in sorted(eigrp.items()):
        out.append(f"router eigrp {asn}")
        out += [f" network {ip} 0.0.0.0" for ip in ips]
        out.append("!")
    if bgp.get("neighbors"):
        out.append(f"router bgp {bgp['local_as']}")
        out += [f" neighbor {a} remote-as {r}" for a, r in bgp["neighbors"]]
        out.append("!")
    return out


def _router_config(n, prof, slots, links, l3, default_prefix):
    """Router that was not polled (e.g. WAN router): rebuild IPs and routing from the neighbours' point of view."""
    name = (n.get("label") or n["id"]).replace(" ", "-")
    lines = [f"hostname {name}", "!", "no ip domain lookup", "!"]
    ospf, eigrp, bgp = {}, {}, {"local_as": None, "neighbors": []}
    for l in links:
        if n["id"] not in (l["a"], l["b"]):
            continue
        x = l3.get(l["id"])
        idx = 0 if l["a"] == n["id"] else 1
        orig = l["members"][0][idx]
        if orig not in slots:
            continue
        lines += [f"interface {prof['names'](slots[orig])}", f" description orig {short(orig)}"]
        me = next((e for e in (x or {}).get("ends", []) if e["node"] == n["id"]), None) if x else None
        other = next((e for e in (x or {}).get("ends", []) if e["node"] != n["id"]), None) if x else None
        if me and me.get("ip"):
            lines.append(f" ip address {me['ip']} {_mask(me.get('prefix') or 30)}")
        lines += [" no shutdown", "!"]
        if not (me and me.get("ip") and other):
            continue
        for p in other.get("protocols", []):
            if p["proto"] == "OSPF":
                ospf.setdefault(p["pid"], []).append((me["ip"], p["area"]))
            elif p["proto"] == "EIGRP":
                eigrp.setdefault(p["as"], []).append(me["ip"])
            elif p["proto"] == "BGP" and other.get("ip"):
                bgp["local_as"] = p["remote_as"]
                bgp["neighbors"].append((other["ip"], p["local_as"]))
    lines += _routing_lines(ospf, eigrp, bgp)
    lines.append("end")
    return "\n".join(lines)


def _config(n, d, prof, slots, links, stp, by_id, default_prefix, l3=None):
    l3 = l3 or {}
    name = (n.get("label") or n["id"]).replace(" ", "-")
    if prof["kind"] == "ios" and not n.get("managed") and n.get("type") == "router":
        return _router_config(n, prof, slots, links, l3, default_prefix)
    if prof["kind"] == "asa":
        ip = n.get("ip")
        lines = [f"hostname {name}"]
        # interface towards the switch
        for orig, s in slots.items():
            lines += [f"interface {prof['names'](s)}", " nameif inside", " security-level 100"]
            if ip:
                lines.append(f" ip address {ip} {_mask(default_prefix)}")
            lines += [" no shutdown", "!"]
            break
        return "\n".join(lines)
    if prof["kind"] == "nxos" and n.get("managed"):
        return _config_nxos(n, prof, slots, links, stp, by_id, default_prefix, l3)
    if prof["kind"] != "ios" or not n.get("managed"):
        return ""

    nid = n["id"]
    s = n.get("stp") or {}
    vtp = n.get("vtp") or {}
    mode = s.get("mode", "rapid-pvst")
    insts = s.get("instances", {})
    lines = [f"hostname {name}", "!", "no ip domain lookup", "!"]

    vlans = sorted({int(k) for k in insts if k.isdigit()} |
                   {v for i in insts.values() for v in i.get("vlans", [])})
    vmode = vtp.get("mode")
    if vtp.get("domain"):
        lines.append(f"vtp domain {vtp['domain']}")
    if vtp.get("version") in ("1", "2", "3"):
        lines.append(f"vtp version {vtp['version']}")
    if vmode in ("server", "client", "transparent", "off"):
        lines.append(f"vtp mode {vmode}")
    elif vmode == "primary server":   # 'vtp primary' is an exec command – run it manually in the lab
        lines.append("vtp mode server")
    if vmode != "client" and vlans:
        lines += ["!", f"vlan {P.compress_ranges([v for v in vlans if v != 1])}" if [v for v in vlans if v != 1] else ""]
    lines += ["!", f"spanning-tree mode {'mst' if mode == 'mst' else mode if mode in ('pvst', 'rapid-pvst') else 'rapid-pvst'}"]

    # priorities from the groups
    prio_groups = {}
    for g in stp["groups"]:
        p = g["priorities"].get(nid)
        if p is None or p == 32768:
            continue
        if g["mst"]:
            for k in g["keys"]:
                prio_groups.setdefault(p, []).append(k)
        else:
            prio_groups.setdefault(p, []).extend(g["vlans"])
    if mode == "mst":
        lines.append("spanning-tree mst configuration")
        for k, i in sorted(insts.items()):
            if k != "MST0" and i.get("vlans"):
                lines.append(f" instance {k[3:]} vlan {P.compress_ranges(i['vlans'])}")
        lines.append("!")
        for p, ks in sorted(prio_groups.items()):
            lines.append(f"spanning-tree mst {','.join(k[3:] for k in ks)} priority {p}")
    else:
        for p, vl in sorted(prio_groups.items()):
            lines.append(f"spanning-tree vlan {P.compress_ranges(vl)} priority {p}")
    lines.append("!")

    # Interfaces
    po_num = {}
    ospf, eigrp, bgp = {}, {}, {"local_as": None, "neighbors": []}
    r = n.get("routing") or {}
    for l in links:
        for side, other in (("a", "b"), ("b", "a")):
            if l[side] != nid:
                continue
            logical = l[f"{side}_if"]
            peer = by_id.get(l[other], {})
            idx = 0 if side == "a" else 1
            cost = _cost(insts, logical)
            is_po = logical.startswith("Port-channel")
            me, oth = _l3_end(l3, l, nid)
            if me:   # routed port: IP instead of trunk, remember routing protocols
                port_cfg = [" no switchport"]
                ip_cfg = [f" ip address {me['ip']} {_mask(me.get('prefix') or 30)}"]
                for p in me.get("protocols", []):
                    if p["proto"] == "OSPF":
                        ospf.setdefault(p["pid"], []).append((me["ip"], p["area"]))
                    elif p["proto"] == "EIGRP":
                        eigrp.setdefault(p["as"], []).append(me["ip"])
                    elif p["proto"] == "BGP":
                        bgp["local_as"] = p["local_as"]
                        bgp["neighbors"] += [(x["address"], x["remote_as"]) for x in p["neighbors"]]
            else:
                port_cfg = _switchport(prof, l, peer)
                ip_cfg = []
            if is_po:
                num = int("".join(c for c in logical if c.isdigit()) or 1)
                po_num[logical] = num
                lines += [f"interface Port-channel{num}",
                          f" description {logical} -> {l[other]} {short(l[f'{other}_if'])}"]
                lines += port_cfg + ip_cfg
                if cost and not me:
                    lines.append(f" spanning-tree cost {cost}")
                lines.append("!")
            for m in l["members"]:
                orig = m[idx]
                slot = slots.get(orig)
                if slot is None:
                    continue
                lines += [f"interface {prof['names'](slot)}",
                          f" description orig {short(orig)} -> {l[other]} {short(m[1 - idx])}"]
                lines += port_cfg
                if is_po:
                    lines.append(f" channel-group {po_num[logical]} mode active")
                else:
                    lines += ip_cfg
                    if cost and not me:
                        lines.append(f" spanning-tree cost {cost}")
                    if not me and _bpdufilter(insts, logical):
                        lines += [" ! BPDU filter as in the real network (cause of the loop)", " spanning-tree bpdufilter enable"]
                lines += [" no shutdown", "!"]
    # add the management SVI to OSPF/EIGRP if it is part of it in the real network
    mg = n.get("mgmt") or {}
    o = (r.get("ospf_int") or {}).get(mg.get("interface") or "")
    if o and n.get("ip"):
        ospf.setdefault(o["pid"], []).append((n["ip"], o["area"]))
    e = (r.get("eigrp_int") or {}).get(mg.get("interface") or "")
    if e and n.get("ip"):
        eigrp.setdefault(e["as"], []).append(n["ip"])
    if ospf or eigrp or bgp["neighbors"]:
        lines.insert(4, "ip routing")
        lines.insert(5, "!")
    fh = {}
    for e in n.get("fhrp") or []:   # carry over HSRP/VRRP/GLBP on the SVIs
        fh.setdefault(e["interface"], []).extend(_fhrp_lines(e))
    if mg.get("interface") and n.get("ip"):
        lines += [f"interface {mg['interface']}",
                  f" ip address {n['ip']} {_mask(mg.get('prefix') or default_prefix)}"] + \
            fh.pop(mg["interface"], []) + [" no shutdown", "!"]
    for e in n.get("fhrp") or []:
        if e["interface"] in fh and e.get("own_ip"):
            lines += [f"interface {e['interface']}", f" ip address {e['own_ip']} {_mask(default_prefix)}"] + \
                fh.pop(e["interface"]) + [" no shutdown", "!"]
    lines += _routing_lines(ospf, eigrp, bgp)
    if n.get("gateways"):
        lines.append(f"ip default-gateway {n['gateways'][0]}")
    lines.append("end")
    return "\n".join(x for x in lines if x is not None and x != "")


def _dotted_area(a):
    a = str(a)
    if a.isdigit():
        v = int(a)
        return ".".join(str((v >> s) & 255) for s in (24, 16, 8, 0))
    return a


def _config_nxos(n, prof, slots, links, stp, by_id, default_prefix, l3):
    """Startup configuration in NX-OS syntax (Nexus 9000v): features, VLANs, STP, vPC, port-channels,
    routed ports with OSPF/EIGRP, SVIs with HSRP/VRRP, BGP neighbours."""
    nid = n["id"]
    name = (n.get("label") or nid).replace(" ", "-")
    s = n.get("stp") or {}
    insts = s.get("instances", {})
    mode = s.get("mode", "rapid-pvst")
    vpc = n.get("vpc") or {}
    r = n.get("routing") or {}
    ips = n.get("interfaces_ip") or {}
    pre = n.get("interfaces_prefix") or {}
    fhrp = n.get("fhrp") or []
    protos = set(n.get("routing_protos") or [])
    feats = ["lacp"]
    if any(i.startswith("Vlan") for i in ips) or fhrp:
        feats.append("interface-vlan")
    if any(e["proto"] == "HSRP" for e in fhrp):
        feats.append("hsrp")
    if any(e["proto"] == "VRRP" for e in fhrp):
        feats.append("vrrp")
    for p in ("ospf", "eigrp", "bgp"):
        if p in protos or r.get(f"{p}_int") or (p == "bgp" and (r.get("bgp") or {}).get("neighbors")):
            feats.append(p)
    if vpc.get("enabled"):
        feats.append("vpc")
    lines = [f"hostname {name}", "!"] + [f"feature {f}" for f in dict.fromkeys(feats)] + ["!"]
    vlans = sorted({int(k) for k in insts if k.isdigit()} | {v["id"] for v in n.get("vlans") or [] if 1 < v["id"] < 1002})
    if [v for v in vlans if v != 1]:
        lines += [f"vlan {P.compress_ranges([v for v in vlans if v != 1])}", "!"]
    lines.append(f"spanning-tree mode {'mst' if mode == 'mst' else 'rapid-pvst'}")
    prio = {}
    for g in stp["groups"]:
        p = g["priorities"].get(nid)
        if p is not None and p != 32768 and not g["mst"]:
            prio.setdefault(p, []).extend(g["vlans"])
    for p, vl in sorted(prio.items()):
        lines.append(f"spanning-tree vlan {P.compress_ranges(vl)} priority {p}")
    lines.append("!")
    lo = ips.get("Loopback0")
    peer_link = (vpc.get("peer_link") or {}).get("port")
    if vpc.get("enabled"):
        peer_id = next((x for x in by_id if x != nid and (by_id[x].get("vpc") or {}).get("domain") == vpc.get("domain")), None)
        peer_lo = ((by_id.get(peer_id) or {}).get("interfaces_ip") or {}).get("Loopback0")
        lines += [f"vpc domain {vpc.get('domain')}"]
        if (vpc.get("role") or "").startswith("primary"):
            lines.append("  role priority 100")
        if lo and peer_lo:
            # in the lab mgmt0 is not connected: keepalive via the loopbacks (reachable through the routed uplinks)
            lines.append(f"  peer-keepalive destination {peer_lo} source {lo} vrf default")
        lines += ["  peer-gateway", "!"]
    ospf, eigrp, bgp = {}, {}, {"local_as": None, "neighbors": []}
    done_po = set()
    for l in links:
        for side, other in (("a", "b"), ("b", "a")):
            if l[side] != nid:
                continue
            logical = l[f"{side}_if"]
            idx = 0 if side == "a" else 1
            me, _ = _l3_end(l3, l, nid)
            is_po = logical.startswith("Port-channel")
            if me:
                port_cfg = [" no switchport", f" ip address {me['ip']}/{me.get('prefix') or 30}"]
                for p in me.get("protocols", []):
                    if p["proto"] == "OSPF":
                        port_cfg.append(f" ip router ospf {p['pid']} area {_dotted_area(p['area'])}")
                        ospf.setdefault(p["pid"], [])
                    elif p["proto"] == "EIGRP":
                        port_cfg.append(f" ip router eigrp {p['as']}")
                        eigrp.setdefault(p["as"], [])
                    elif p["proto"] == "BGP":
                        bgp["local_as"] = p["local_as"]
                        bgp["neighbors"] += [(x["address"], x["remote_as"]) for x in p["neighbors"]]
            else:
                port_cfg = [" switchport", " switchport mode trunk"]
            if is_po and logical not in done_po:
                done_po.add(logical)
                num = int("".join(c for c in logical if c.isdigit()) or 1)
                lines += [f"interface port-channel{num}", f" description -> {l[other]} {short(l[f'{other}_if'])}"] + port_cfg
                if logical == peer_link:
                    lines += [" spanning-tree port type network", " vpc peer-link"]
                lines.append("!")
            for m in l["members"]:
                slot = slots.get(m[idx])
                if slot is None:
                    continue
                lines += [f"interface {prof['names'](slot)}", f" description orig {short(m[idx])} -> {l[other]} {short(m[1 - idx])}"]
                lines += [" switchport", " switchport mode trunk",
                          f" channel-group {int(''.join(c for c in logical if c.isdigit()) or 1)} mode active"] if is_po else port_cfg
                lines += [" no shutdown", "!"]
    # vPCs towards devices outside the lab (servers): port-channel with 'vpc <id>', without members
    for x in vpc.get("vpcs") or []:
        if x["port"] in done_po:
            continue
        num = int("".join(c for c in x["port"] if c.isdigit()) or 0)
        lines += [f"interface port-channel{num}", " description vPC towards a device outside the lab",
                  " switchport", " switchport mode trunk", f" vpc {x['id']}", "!"]
    if lo:
        lines += ["interface loopback0", f" ip address {lo}/32"]
        o = (r.get("ospf_int") or {}).get("Loopback0")
        if o:
            lines.append(f" ip router ospf {o['pid']} area {_dotted_area(o['area'])}")
            ospf.setdefault(o["pid"], [])
        lines.append("!")
    by_if = {}
    for e in fhrp:
        by_if.setdefault(e["interface"], []).append(e)
    for ifn, a in ips.items():
        if not ifn.startswith("Vlan"):
            continue
        lines += [f"interface {ifn}", " no shutdown", f" ip address {a}/{pre.get(ifn) or default_prefix}"]
        o = (r.get("ospf_int") or {}).get(ifn)
        if o:
            lines.append(f" ip router ospf {o['pid']} area {_dotted_area(o['area'])}")
        for e in by_if.get(ifn, []):
            g = e["group"]
            if e["proto"] == "HSRP":
                if e.get("version") == 2:
                    lines.append(" hsrp version 2")
                lines.append(f" hsrp {g}")
                if e.get("priority") is not None and e["priority"] != 100:
                    lines.append(f"  priority {e['priority']}")
                if e.get("preempt"):
                    lines.append("  preempt")
                lines.append(f"  ip {e['vip']}")
            elif e["proto"] == "VRRP":
                lines += [f" vrrp {g}", f"  address {e['vip']}"]
                if e.get("priority") is not None and e["priority"] != 100:
                    lines.append(f"  priority {e['priority']}")
        lines.append("!")
    mg = n.get("mgmt") or {}
    if mg.get("interface") == "mgmt0" and n.get("ip"):
        lines += ["interface mgmt0", " vrf member management", f" ip address {n['ip']}/{mg.get('prefix') or default_prefix}", "!"]
    for pid in sorted(ospf):
        lines += [f"router ospf {pid}"] + ([f"  router-id {lo}"] if lo else []) + ["!"]
    for asn in sorted(eigrp):
        lines += [f"router eigrp {asn}", "!"]
    if bgp["neighbors"]:
        lines.append(f"router bgp {bgp['local_as']}")
        for a, ra in bgp["neighbors"]:
            lines += [f"  neighbor {a}", f"    remote-as {ra}", "    address-family ipv4 unicast"]
        lines.append("!")
    return "\n".join(x for x in lines if x)


def _fhrp_lines(e):
    g, out = e["group"], []
    if e["proto"] == "HSRP":
        if e.get("version") == 2:
            out.append(" standby version 2")
        out.append(f" standby {g} ip {e['vip']}")
        if e.get("priority") is not None and e["priority"] != 100:
            out.append(f" standby {g} priority {e['priority']}")
        if e.get("preempt"):
            out.append(f" standby {g} preempt")
        if e.get("hello") and e.get("hold") and (e["hello"], e["hold"]) != (3, 10):
            out.append(f" standby {g} timers {e['hello']} {e['hold']}" if isinstance(e["hello"], int)
                       else f" standby {g} timers msec {int(e['hello'] * 1000)} msec {int(e['hold'] * 1000)}")
    elif e["proto"] == "VRRP":
        out.append(f" vrrp {g} ip {e['vip']}")
        if e.get("priority") is not None and e["priority"] != 100:
            out.append(f" vrrp {g} priority {e['priority']}")
    elif e["proto"] == "GLBP":
        out.append(f" glbp {g} ip {e['vip']}")
        if e.get("priority") is not None and e["priority"] != 100:
            out.append(f" glbp {g} priority {e['priority']}")
    return out


def _switchport(prof, l, peer):
    out = []
    if peer.get("type") in ("firewall", "gateway") and l.get("vlan"):
        return [" switchport mode access", f" switchport access vlan {l['vlan']}"]
    if prof.get("trunk_encap"):
        out.append(" switchport trunk encapsulation dot1q")
    out.append(" switchport mode trunk")
    return out


def _bpdufilter(insts, ifname):
    return any((i["ports"].get(ifname) or {}).get("bpdufilter") for i in insts.values())


def _cost(insts, ifname):
    costs = {}
    for i in insts.values():
        p = i["ports"].get(ifname)
        if p and p.get("cost"):
            costs[p["cost"]] = costs.get(p["cost"], 0) + 1
    return max(costs, key=costs.get) if costs else None
