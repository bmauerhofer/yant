"""Detection of devices without CDP/LLDP: APs, hubs, unmanaged switches, switches running STP.

Only data the scan delivers anyway is used:
  MAC address table per port, show interfaces status (duplex/speed), counters errors (collisions),
  STP detail (BPDUs received, designated bridge), PoE (device name/class), syslog (MAC flapping)
  and optionally the AP list of the WLC.

Everything here is an educated guess: every detection carries its evidence ('evidence'),
and every detection can be corrected manually in the UI (data/overrides.json).
"""
import re

from .ifnames import short, normalize
from .parsers import expand_ranges
from . import oui

VIRT_OUIS = {"005056": "VMware", "000c29": "VMware", "000569": "VMware", "001c14": "VMware",
             "00155d": "Hyper-V", "525400": "KVM/QEMU", "080027": "VirtualBox", "00163e": "Xen"}
AP_MODEL = re.compile(r"AIR-|C91\d\d|CW91\d\d|AP\d{3,}|C9105|C9115|C9117|C9124|C9136|C9162|C9164|C9166|Meraki MR|"
                      r"Aruba|UAP|U6-|EAP\d", re.I)
KIND = {
    "ap": {"type": "ap", "label": "AP (inferred)"},
    "unmanaged": {"type": "unmanaged", "label": "? Unmanaged Switch"},
    "hub": {"type": "hub", "label": "? Hub (suspected)"},
    "stp_switch": {"type": "stp_switch", "label": "? Switch without CDP"},
}
OVERRIDE_TYPES = {"ap": "Access Point", "unmanaged": "Unmanaged Switch", "hub": "Hub",
                  "stp_switch": "Switch (without CDP)", "server": "Server/VM host", "ignore": "ignore"}


def _oui(mac):
    return re.sub(r"[^0-9a-f]", "", mac.lower())[:6]


def _random(mac):
    """Locally administered (randomised) MAC: second bit of the first byte is set."""
    try:
        return bool(int(re.sub(r"[^0-9a-f]", "", mac.lower())[:2], 16) & 0x02)
    except ValueError:
        return False


def _flap_pairs(node):
    """{port: {partner port, ...}} from MACFLAP messages"""
    out = {}
    for lg in node.get("stp_log") or []:
        if lg.get("mnemonic") == "MACFLAP_NOTIF":
            m = re.search(r"between port (\S+) and port (\S+)", lg["message"])
            if m:
                a, b = normalize(m.group(1)), normalize(m.group(2))
                out.setdefault(a, set()).add(b)
                out.setdefault(b, set()).add(a)
    return out


def _flaps(node):
    out = {}
    for lg in node.get("stp_log") or []:
        if lg.get("mnemonic") == "MACFLAP_NOTIF":
            m = re.search(r"Host (\S+) in vlan (\d+) is flapping between port (\S+) and port (\S+)", lg["message"])
            if m:
                for p in (m.group(3), m.group(4)):
                    out.setdefault(normalize(p), []).append(
                        f"MAC flapping ({m.group(1)}, VLAN {m.group(2)}) between {short(normalize(m.group(3)))} "
                        f"and {short(normalize(m.group(4)))} – possible loop ({lg['timestamp']})")
    return out


VIRT_GW = re.compile(r"^(00005e0001|00000c07ac|00000c9ff|0007b40[0-3])")      # VRRP, HSRP v1/v2, GLBP


def _hex(mac):
    return re.sub(r"[^0-9a-f]", "", str(mac or "").lower())


def _virtual_gw(mac):
    """Virtual MAC of a router group, IPv6 VRRP included: no device of its own."""
    return bool(VIRT_GW.match(_hex(mac))) or _hex(mac).startswith("00005e0002")


def virtual_group(mac):
    """Protocol and group number in a virtual MAC: ('VRRP', 4) – or None."""
    h = _hex(mac)
    if not VIRT_GW.match(h) or len(h) != 12:
        return None
    if h.startswith("00005e0001"):
        return "VRRP", int(h[10:], 16)
    if h.startswith("00000c07ac"):
        return "HSRP", int(h[10:], 16)
    if h.startswith("00000c9ff"):
        return "HSRP", int(h[9:], 16)           # version 2: 12 bits
    return "GLBP", int(h[6:10], 16) & 0x3ff     # 10 bits group, then the number of the forwarder


def _gw_vlan(gw, managed):
    """VLAN of a gateway and the other devices in it, from the ARP table of a device with an SVI there:
    (vlan, {MAC: IP}) without own and virtual MACs – or (None, {})."""
    own = {_hex(m) for n in managed for m in n.get("own_macs") or []}
    for n in managed:
        arp = n.get("arp") or []
        ifn = next((i for ip, m, i in arp if ip == gw.get("ip") and _hex(m) == _hex(gw["mac"])), None)
        m = re.match(r"^Vlan(\d+)$", ifn or "")
        if m:
            return m.group(1), {_hex(x): ip for ip, x, i in arp
                                if i == ifn and _hex(x) not in own and not _virtual_gw(x)}
    return None, {}


def _on_port(node, port, vlan):
    """MACs learned on a port in a VLAN"""
    return {_hex(m): m for p, lst in (node.get("macs") or {}).items() if normalize(p) == port
            for m, v in lst if str(v) == vlan}


def _gateway_group(gw, nodes, at, data_dir):
    """Router group (VRRP/HSRP/GLBP) of a gateway with a virtual MAC. at = (switch, port) or None.

    The group number is in the MAC. The members are presumed: 2 to 4 devices of the same VLAN on the port of the
    gateway. None of them is polled, so nobody can tell which one is the master."""
    vg = virtual_group(gw.get("mac"))
    if not vg:
        return None
    vlan, peers = _gw_vlan(gw, [n for n in nodes.values() if n.get("managed")])
    res = {"proto": vg[0], "group": vg[1], "vlan": int(vlan) if vlan else None, "members": []}
    if at and vlan:
        here = _on_port(nodes[at[0]], at[1], vlan)
        mem = [{"ip": ip, "mac": here[m], "vendor": oui.vendor(here[m], data_dir)} for m, ip in peers.items()
               if m in here and not _random(m)]
        if 2 <= len(mem) <= 4:
            res.update(switch=at[0], port=at[1],
                       members=sorted(mem, key=lambda x: [int(o) for o in x["ip"].split(".")]))
    return res


def _carries(node, port, vlan):
    """Can this port carry the VLAN? Unknown: yes."""
    t = (node.get("trunks") or {}).get(port)
    if t and t.get("allowed"):
        return int(vlan) in expand_ranges(t["allowed"])
    st = str(((node.get("int_status") or {}).get(port) or {}).get("vlan") or "")
    return st == vlan if st.isdigit() else st != "routed"


def _gateway_port(gw, nodes, links):
    """Port of a gateway with a virtual MAC (VRRP/HSRP/GLBP) that was in no MAC address table, or None.

    The routers of the group answer with their own MACs, so the virtual one ages out. But they are in the VLAN of
    the gateway: if every other device of this VLAN in the ARP table was learned on one and the same port, the
    gateway is there too. In doubt (a second port, a device that was not located, a port-channel or a switch
    that was not polled in this VLAN) nothing is assumed. -> (switch, port, vlan, [IPs seen there])"""
    if not VIRT_GW.match(_hex(gw.get("mac"))):
        return None
    managed = [n for n in nodes.values() if n.get("managed")]
    own = {_hex(m) for n in managed for m in n.get("own_macs") or []}
    vlan, peers = _gw_vlan(gw, managed)
    if not vlan or not peers:
        return None
    aps, isl = set(), set()
    for l in links:
        a, b = nodes.get(l["a"]) or {}, nodes.get(l["b"]) or {}
        for me, nb, i in ((a, b, 0), (b, a, 1)):
            if not me.get("managed"):
                continue
            ports = {l["a_if"] if i == 0 else l["b_if"]} | {m[i] for m in l.get("members") or []}
            if nb.get("managed"):
                isl |= {(me["id"], p) for p in ports}
            elif nb.get("type") in ("ap", "phone"):
                aps |= {(me["id"], p) for p in ports}
            elif any(_carries(me, p, vlan) for p in ports):
                return None
    for n in managed:
        for po, mem in (n.get("portchannels") or {}).items():
            if not any((n["id"], p) in isl | aps for p in [po, *mem]) and _carries(n, po, vlan):
                return None
    located, where = set(), set()
    for n in managed:
        for p, lst in (n.get("macs") or {}).items():
            key = (n["id"], normalize(p))
            hit = {_hex(m) for m, v in lst if str(v) == vlan and _hex(m) not in own}
            if key in isl or not hit:
                continue
            located |= hit
            if key not in aps:
                where.add(key)
    if len(where) != 1 or set(peers) - located:
        return None
    sw, port = where.pop()
    here = _on_port(nodes[sw], port, vlan)
    ips = [ip for m, ip in peers.items() if m in here]
    return (sw, port, vlan, ips) if ips else None


def merge(topo, inf):
    """Topology with the inferred devices: new nodes and links, moved gateway links, added evidence, router groups."""
    ids = {n["id"] for n in topo["nodes"]}
    ev = inf.get("evidence") or {}
    nodes = [dict(n, evidence=list(n.get("evidence") or []) + ev[n["id"]]) if n["id"] in ev else n
             for n in topo["nodes"]]
    grp = inf.get("groups") or {}
    nodes = [dict(n, gw_group=grp[n["id"]]) if n["id"] in grp else n for n in nodes]
    moved = inf.get("moved") or {}
    return dict(topo, nodes=nodes + [n for n in inf["nodes"] if n["id"] not in ids],
                links=[moved.get(l["id"], l) for l in topo["links"]] + inf["links"])


def infer(topo, cfg=None, overrides=None, data_dir="data"):
    cfg = cfg or {}
    overrides = overrides or {}
    mac_threshold = cfg.get("mac_threshold", 3)
    random_share = cfg.get("random_share", 0.5)
    nodes = {n["id"]: n for n in topo["nodes"]}
    managed = [n for n in topo["nodes"] if n.get("managed")]

    # ports with a known neighbour (incl. port-channel members) -> neighbour
    known = {}
    gw_links = {}        # (switch, port) -> links to gateways / routers found via the MAC address table: a switch
    for l in topo["links"]:                                         # without CDP/LLDP may be in between
        far = nodes.get(l["b"]) or {}
        if l.get("protocols") == ["mac"] and far.get("source") in ("gateway", "routing") and l["a_if"] != "?":
            gw_links.setdefault((l["a"], l["a_if"]), []).append(l)
            continue
        known[(l["a"], l["a_if"])] = l["b"]
        known[(l["b"], l["b_if"])] = l["a"]
        for m in l["members"]:
            known[(l["a"], m[0])] = l["b"]
            known[(l["b"], m[1])] = l["a"]
    bridge_owner = {}
    for n in managed:
        for i in ((n.get("stp") or {}).get("instances") or {}).values():
            if i.get("bridge_mac"):
                bridge_owner[i["bridge_mac"]] = n["id"]
    # end devices left out of the plan (endpoints.py): one on a port -> the port counts as known;
    # several on one port -> a switch or hub must be in between
    ep_known = topo.get("endpoint_known") or {}
    ep_ports = topo.get("endpoint_ports") or {}
    wlc_aps = {a["mac"]: a for a in ((topo.get("wlc") or {}).get("aps") or [])}
    wlc_by_name = {a["name"]: a for a in wlc_aps.values()}

    new_nodes, new_links, findings, ap_info = [], [], [], {}
    moved, more_ev = {}, {}
    seen_links = {tuple(sorted([(l["a"], l["a_if"]), (l["b"], l["b_if"])])) for l in topo["links"]}

    def add_node(nid, kind, sw, port, sub, evidence, extra=None):
        ov = overrides.get(nid)
        if ov == "ignore":
            findings.append({"node": nid, "switch": sw, "port": port, "kind": "ignore",
                             "title": "ignoriert (manuell)", "evidence": evidence})
            return
        if ov == "server":
            findings.append({"node": nid, "switch": sw, "port": port, "kind": "server",
                             "title": "Server/VM-Host (manuell)", "evidence": evidence})
            return
        if ov in KIND:
            kind = ov
        k = KIND[kind]
        evidence = list(dict.fromkeys(evidence))   # remove duplicate evidence (e.g. repeated flapping)
        node = {"id": nid, "hostname": nid, "label": k["label"], "type": k["type"], "managed": False,
                "inferred": True, "source": "inference", "detected_via": evidence[0] if evidence else "",
                "evidence": evidence, "sub": sub, "attached": {"switch": sw, "port": port},
                "override": ov}
        node.update(extra or {})
        new_nodes.append(node)
        new_links.append({"id": f"il-{nid}", "a": sw, "a_if": port, "b": nid, "b_if": "?",
                          "members": [[port, "?"]], "protocols": ["inferred"], "inferred": True,
                          "label": sub[0] if sub else "", "warnings": []})
        findings.append({"node": nid, "switch": sw, "port": port, "kind": kind, "title": node["label"],
                         "evidence": evidence, "manual": bool(ov)})

    for n in managed:
        sw = n["id"]
        macs = {normalize(p): v for p, v in (n.get("macs") or {}).items()}
        status = n.get("int_status") or {}
        errs = n.get("int_errors") or {}
        poe = {p["interface"]: p for p in ((n.get("poe") or {}).get("ports") or [])}
        flaps = _flaps(n)
        flap_pairs = _flap_pairs(n)
        po_members = {m for mem in (n.get("portchannels") or {}).values() for m in mem}
        routed = set((n.get("interfaces_ip") or {}).keys())
        own_macs = {i.get("bridge_mac") for i in ((n.get("stp") or {}).get("instances") or {}).values()}
        stp = {}
        for i in ((n.get("stp") or {}).get("instances") or {}).values():
            for p, d in (i.get("ports") or {}).items():
                e = stp.setdefault(p, {"bpdu": 0, "dbridge": None, "dprio": None, "dport": None})
                e["bpdu"] = max(e["bpdu"], d.get("bpdu_received") or 0)
                dm = d.get("designated_bridge_mac")
                if dm and dm not in own_macs:
                    e["dbridge"], e["dprio"], e["dport"] = dm, d.get("designated_bridge_prio"), d.get("designated_port_id")
        ports = set(macs) | {p for p, e in stp.items() if e["bpdu"] or e["dbridge"]} | \
            {p for p, s in status.items() if s["status"] == "connected" and "half" in s["duplex"]} |             {k.split("	", 1)[1] for k in ep_ports if k.split("	", 1)[0] == sw}

        for p in sorted(ports):
            if p.startswith(("Port-channel", "Vlan", "Loopback")) or p in po_members or p in routed:
                continue
            ml = sorted({m for m, _ in macs.get(p, [])})
            vlans = sorted({v for _, v in macs.get(p, [])})
            nb = known.get((sw, p))
            nbn = nodes.get(nb) if nb else None

            # ---- known AP on the port (CDP/LLDP): wireless clients instead of a suspected switch
            if nbn and nbn.get("type") == "ap":
                w = wlc_by_name.get(nb)
                apmac = w["mac"] if w else None
                clients = len([m for m in ml if m != apmac]) if apmac else max(0, len(ml) - 1)
                info = {"switch": sw, "port": p, "clients": clients, "flex": clients > 0,
                        "sources": ["CDP/LLDP"] + (["WLC"] if w else [])}
                if w:
                    info.update(model=w["model"], wlc_state=w["state"], mac=w["mac"])
                ap_info[nb] = info
                continue
            if nb:
                continue   # switch, phone, firewall … is already known
            s = stp.get(p, {})
            gws = gw_links.get((sw, p)) or []
            if gws:        # a gateway on this port: only many other devices speak for a switch in between
                gm = {_hex(nodes[l["b"]].get("mac")) for l in gws}
                rest = [m for m in ml if _hex(m) not in gm]
                if (len(rest) < mac_threshold or len([m for m in rest if not _virtual_gw(m)]) < 2
                        or s.get("dbridge") or s.get("bpdu")):
                    continue
            ek = f"{sw}	{p}"
            if ek in ep_known:
                continue   # one end device (PC, printer, camera …) via LLDP/CDP – left out of the plan
            if ek in ep_ports:
                ids = ep_ports[ek]
                ev = [f"{len(ids)} end devices report themselves via LLDP/CDP on {short(p)}: "
                      f"{', '.join(ids[:6])}{' …' if len(ids) > 6 else ''} – a switch or hub must be in between"]
                if ml:
                    ev.append(f"{_n(len(ml), 'MAC', 'MACs')} on the port")
                add_node(f"inf:{sw}:{short(p)}", "unmanaged", sw, p,
                         [f"{len(ids)} LLDP devices", f"{len(ml)} MACs" if ml else "behind one port"], ev,
                         {"mac_count": len(ml)})
                continue

            # ---- AP on this port according to the WLC
            w = None if gws else next((wlc_aps[m] for m in ml if m in wlc_aps), None)
            if w:
                clients = len([m for m in ml if m != w["mac"]])
                if w["name"] in nodes:
                    ap_info.setdefault(w["name"], {}).update(switch=sw, port=p, clients=clients, flex=clients > 0)
                    continue
                ev = [f"WLC reports {w['name']} (MAC {w['mac']}) – MAC learned on {sw} {short(p)}"]
                if clients:
                    ev.append(f"{clients} more MACs on the port → FlexConnect with local switching")
                if p in poe and poe[p]["oper"] == "on":
                    ev.append(f"PoE: {poe[p]['power']} W, Class {poe[p]['poe_class']}")
                new_id = w["name"]
                node = {"id": new_id, "hostname": new_id, "type": "ap", "managed": False, "inferred": True,
                        "source": "wlc", "ip": w["ip"], "platform": w["model"], "mac": w["mac"],
                        "detected_via": "WLC + MAC address table", "evidence": ev,
                        "ap": {"clients": clients, "flex": clients > 0, "sources": ["WLC", "MAC address table"],
                               "model": w["model"], "wlc_state": w["state"], "switch": sw, "port": p}}
                new_nodes.append(node)
                new_links.append({"id": f"il-{new_id}", "a": sw, "a_if": p, "b": new_id, "b_if": "?",
                                  "members": [[p, "?"]], "protocols": ["wlc"], "inferred": True, "warnings": []})
                findings.append({"node": new_id, "switch": sw, "port": p, "kind": "ap", "title": f"AP {new_id}",
                                 "evidence": ev})
                continue

            n_mac = len(ml)
            rnd = sum(1 for m in ml if _random(m))
            rnd_sh = rnd / n_mac if n_mac else 0
            virt = [VIRT_OUIS[_oui(m)] for m in ml if _oui(m) in VIRT_OUIS]
            vendors = {oui.vendor(m, data_dir) or _oui(m) for m in ml if not _random(m)}
            st = status.get(p, {})
            half = "half" in st.get("duplex", "")
            coll = (errs.get(p) or {}).get("collisions", 0)
            pp = poe.get(p)
            flap_ev = flaps.get(p, [])
            nid = f"inf:{sw}:{short(p)}"
            vl = f" in VLAN {', '.join(vlans[:4])}{' …' if len(vlans) > 4 else ''}" if vlans else ""

            # ---- speaks spanning tree, but no CDP/LLDP
            if s.get("dbridge") or s.get("bpdu"):
                owner = bridge_owner.get(s.get("dbridge"))
                if owner and owner != sw:
                    rport = _port_by_id(nodes[owner], s.get("dport"))
                    key = tuple(sorted([(sw, p), (owner, rport or "?")]))
                    if key not in seen_links:
                        seen_links.add(key)
                        new_links.append({"id": f"il-stp-{sw}-{short(p)}", "a": sw, "a_if": p, "b": owner,
                                          "b_if": rport or "?", "members": [[p, rport or "?"]],
                                          "protocols": ["stp"], "inferred": True, "warnings": [],
                                          "label": "detected via STP"})
                        findings.append({"node": owner, "switch": sw, "port": p, "kind": "stp_link",
                                         "title": f"Link to {owner} (no CDP/LLDP)",
                                         "evidence": [f"Designated bridge on {short(p)} is {owner} "
                                                      f"({s['dbridge']}), Port-ID {s.get('dport')}"]})
                    continue
                ev = []
                if s.get("bpdu"):
                    ev.append(f"{s['bpdu']} BPDUs received on {short(p)} – the device runs spanning tree but sends no CDP/LLDP")
                if s.get("dbridge"):
                    ev.append(f"Designated bridge {s['dbridge']} (priority {s.get('dprio')}) does not belong to any known switch")
                if n_mac:
                    ev.append(f"{_n(n_mac, 'MAC', 'MACs')} on the port{vl}")
                ev += flap_ev
                sub = [f"Bridge {s['dbridge']}" if s.get("dbridge") else f"{s.get('bpdu', 0)} BPDUs received",
                       f"{n_mac} MACs" if n_mac else "no CDP/LLDP"]
                add_node(nid, "stp_switch", sw, p, sub, ev, {"bridge_mac": s.get("dbridge"), "mac_count": n_mac})
                continue

            # ---- hub: half duplex (+ collisions / several MACs)
            if half and (n_mac >= 2 or coll > 0):
                ev = [f"{short(p)} runs {st.get('duplex')} / {st.get('speed')} – hubs always operate at half duplex"]
                if coll:
                    c = errs.get(p) or {}
                    ev.append(f"{coll} collisions (late: {c.get('late_col', 0)})")
                if n_mac:
                    ev.append(f"{_n(n_mac, 'MAC', 'MACs')} on the port{vl}")
                ev += flap_ev
                add_node(nid, "hub", sw, p, [f"Half duplex · {st.get('speed', '?').replace('a-', '')}",
                                             f"{coll} collisions" if coll else f"{n_mac} MACs"], ev,
                         {"mac_count": n_mac, "collisions": coll})
                continue
            if half:
                findings.append({"node": None, "switch": sw, "port": p, "kind": "half_duplex",
                                 "title": f"Half duplex on {short(p)}",
                                 "evidence": [f"{st.get('duplex')} / {st.get('speed')} with {n_mac} MAC – old device or failed autonegotiation"]})
                continue

            # ---- VM host: many MACs, but virtualisation OUIs
            if n_mac >= 2 and len(virt) / n_mac >= 0.5:
                findings.append({"node": None, "switch": sw, "port": p, "kind": "server",
                                 "title": f"Server/VM host on {short(p)} (not a switch)",
                                 "evidence": [f"{len(virt)} of {n_mac} MACs from virtualisation ({', '.join(sorted(set(virt)))})"]})
                continue

            # ---- AP without CDP: PoE device with AP model, or PoE + mostly randomised MACs
            if not gws and pp and pp["oper"] == "on" and (AP_MODEL.search(pp.get("device") or "") or
                                             (_cls(pp) >= 3 and n_mac >= 2 and rnd_sh >= random_share)):
                clients = max(0, n_mac - 1)
                ev = [f"PoE device \"{pp.get('device') or 'Ieee PD'}\", class {pp['poe_class']}, {pp['power']} W"]
                if n_mac:
                    ev.append(f"{_n(n_mac, 'MAC', 'MACs')}, {round(100 * rnd_sh)} % of them randomised" +
                              (" (typical for wireless clients)" if rnd_sh >= random_share else ""))
                if clients:
                    ev.append("Client MACs on the switch port → FlexConnect with local switching")
                add_node(nid, "ap", sw, p, [pp.get("device") or "AP", f"FlexConnect · {clients} Clients" if clients else "1 MAC"],
                         ev, {"ap": {"clients": clients, "flex": clients > 0, "sources": ["PoE", "MAC address table"],
                                     "model": pp.get("device"), "switch": sw, "port": p}, "platform": pp.get("device")})
                continue

            # ---- unmanaged switch: many MACs without another explanation
            if n_mac >= mac_threshold or (flap_ev and n_mac >= 2):
                ev = [f"{n_mac} MACs on {short(p)}{vl} without a CDP/LLDP neighbour",
                      f"{len(vendors)} different vendors (OUI)" + (f", {rnd} randomised MACs" if rnd else "")]
                if rnd_sh >= random_share:
                    ev.append("Mostly randomised MACs – possibly also an AP without CDP/PoE or a third-party AP")
                if pp and pp["oper"] == "on":
                    ev.append(f"PoE active: {pp['power']} W ({pp.get('device') or 'Ieee PD'})")
                ev += flap_ev
                add_node(nid, "unmanaged", sw, p, [f"{n_mac} MACs · {len(vendors)} vendors",
                                                   "MAC flapping!" if flap_ev else "via MAC address table"], ev,
                         {"mac_count": n_mac})
                # second connection to the same device (flap partner port without its own neighbour) -> loop
                for q in sorted(flap_pairs.get(p, ())):
                    if (sw, q) in known or q in po_members:
                        continue
                    new_links.append({"id": f"il-{nid}-{short(q)}", "a": sw, "a_if": q, "b": nid, "b_if": "?",
                                      "members": [[q, "?"]], "protocols": ["inferred"], "inferred": True,
                                      "loop": True, "label": "second connection (MAC flapping)", "warnings": []})

    # ---- gateways: behind the switch found on their port; without a port: via the other devices of their VLAN
    behind = {(n["attached"]["switch"], n["attached"]["port"]): n for n in new_nodes
              if n.get("attached") and n["type"] in ("unmanaged", "hub", "stp_switch")}
    for (sw, p), ls in gw_links.items():
        box = behind.get((sw, p))
        for l in ls if box else ():
            moved[l["id"]] = dict(l, a=box["id"], a_if="?", members=[["?", "?"]], inferred=True,
                                  behind={"node": box["id"], "switch": sw, "port": p})
            more_ev[l["b"]] = [f"Learned on {sw} {short(p)} together with other devices – drawn behind the switch there"]
    linked = {x for l in topo["links"] for x in (l["a"], l["b"])}
    at = {l["b"]: key for key, ls in gw_links.items() for l in ls}         # gateway -> (switch, port)
    for g in topo["nodes"]:
        if g.get("source") != "gateway" or g["id"] in linked:
            continue
        hit = _gateway_port(g, nodes, topo["links"])
        if not hit:
            continue
        sw, p, vlan, ips = hit
        at[g["id"]] = (sw, p)
        box = behind.get((sw, p))
        link = {"id": f"il-gw-{g['id']}", "a": sw, "a_if": p, "b": g["id"], "b_if": "?", "members": [[p, "?"]],
                "protocols": ["inferred"], "inferred": True, "vlan": int(vlan), "warnings": []}
        if box:
            link.update(a=box["id"], a_if="?", members=[["?", "?"]],
                        behind={"node": box["id"], "switch": sw, "port": p})
        new_links.append(link)
        more_ev[g["id"]] = [
            f"Virtual MAC {g['mac']} (VRRP/HSRP/GLBP) – it was in no MAC address table",
            f"The other devices in VLAN {vlan} ({', '.join(ips[:4])}{' …' if len(ips) > 4 else ''}) are on "
            f"{sw} {short(p)} only – the gateway is presumably there too"]

    # ---- the router group behind a virtual gateway address
    groups = {}
    for g in topo["nodes"]:
        gr = _gateway_group(g, nodes, at.get(g["id"]), data_dir) if g.get("source") == "gateway" else None
        if not gr:
            continue
        if gr["members"]:
            if overrides.get(f"grp:{g['id']}") == "ignore":      # corrected in the device card
                gr.update(members=[], rejected=True)
            else:
                more_ev.setdefault(g["id"], []).append(
                    f"{gr['proto']} group {gr['group']} (from the virtual MAC) – presumed members: the devices in VLAN "
                    f"{gr['vlan']} on {gr['switch']} {short(gr['port'])}")
        groups[g["id"]] = gr
    return {"nodes": new_nodes, "links": new_links, "findings": findings, "ap_info": ap_info, "groups": groups,
            "moved": moved, "evidence": more_ev,
            "override_types": OVERRIDE_TYPES}


def _n(n, one, many):
    return f"{n} {one if n == 1 else many}"


def _cls(pp):
    try:
        return int(pp.get("poe_class"))
    except (TypeError, ValueError):
        return 0


def _port_by_id(node, port_id):
    """'128.57' -> interface with STP port number 57 on the other switch."""
    if not port_id:
        return None
    try:
        num = int(str(port_id).split(".")[-1])
    except ValueError:
        return None
    for i in ((node.get("stp") or {}).get("instances") or {}).values():
        for p, d in (i.get("ports") or {}).items():
            if d.get("number") == num:
                return p
    return None
