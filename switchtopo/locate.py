"""Endpoint search: where is a device connected? MAC address, IP address, vendor or name -> switch, port, VLAN.

Sources (all from the scan, nothing is asked live):
- MAC tables of the polled switches: every place a MAC address was seen
- ARP tables of the routing devices (`show ip arp`): IP <-> MAC
- LLDP/CDP of the end devices (also those left out by the endpoint filter): name and platform
- OUI list: vendor

A MAC address appears on every switch on the way (uplinks). The access port is the one that is not a link
to another polled switch; if there are several, the port with the fewest MAC addresses wins (the most specific).
If a device, phone, AP or switch that was not polled is connected there, the result says so ('behind …').
"""
import re

from . import oui
from .ifnames import normalize, short

HEX = re.compile(r"[^0-9a-f]")
IP_Q = re.compile(r"^\d{1,3}(\.\d{1,3}){0,3}\.?$")
MAC_Q = re.compile(r"^[0-9a-f]{2}([:.\-]?[0-9a-f]{1,4})*$", re.I)


def _hex(mac):
    return HEX.sub("", (mac or "").lower())


def _fmt(mac):
    h = _hex(mac)
    return f"{h[0:4]}.{h[4:8]}.{h[8:12]}" if len(h) == 12 else mac


def build(topo, data_dir="data"):
    """Index of all end devices of a scan -> {"items": [...], "arp": bool, "generated": ts}."""
    nodes = {n["id"]: n for n in topo["nodes"]}
    managed = {i for i, n in nodes.items() if n.get("managed")}
    own = set()
    for i in managed:
        own |= {_hex(m) for m in nodes[i].get("own_macs") or []}
        for v in (nodes[i].get("ifstats") or {}).values():
            if v.get("mac"):
                own.add(_hex(v["mac"]))

    isl, peer = set(), {}
    for l in topo["links"]:
        a, b = l["a"], l["b"]
        pairs = [(l["a_if"], l["b_if"])] + [tuple(m) for m in l.get("members") or []]
        for ai, bi in pairs:
            if a in managed and b in managed:
                isl.add((a, normalize(ai or "")))
                isl.add((b, normalize(bi or "")))
            elif a in managed and b not in managed:
                peer.setdefault((a, normalize(ai or "")), b)
            elif b in managed and a not in managed:
                peer.setdefault((b, normalize(bi or "")), a)
    # port-channels between polled switches: their logical interface is an uplink as well
    for sw in managed:
        for po, members in ((nodes[sw].get("portchannels") or {}).items() if isinstance(
                nodes[sw].get("portchannels"), dict) else []):
            mem = members.get("members") if isinstance(members, dict) else members
            if any((sw, normalize(m if isinstance(m, str) else (m or {}).get("port", ""))) in isl for m in mem or []):
                isl.add((sw, normalize(po)))

    known = {}      # MAC -> device of the map that is not polled (AP, phone, camera with LLDP …)
    for i, n in nodes.items():
        if i not in managed and n.get("mac"):
            known[_hex(n["mac"])] = n
    arp = {}
    for i in managed:
        for e in nodes[i].get("arp") or []:
            ip, mac = e[0], _hex(e[1])
            arp.setdefault(mac, [])
            if ip not in arp[mac]:
                arp[mac].append(ip)

    seen, count = {}, {}
    for sw in managed:
        for port, entries in (nodes[sw].get("macs") or {}).items():
            p = normalize(port)
            if not p or p.upper() in ("CPU", "DROP") or p.startswith(("Vlan", "Router", "Switch", "Sup-eth")):
                continue
            macs = {_hex(m) for m, _ in entries}
            count[(sw, p)] = len(macs)
            for m, vlan in entries:
                h = _hex(m)
                if len(h) != 12 or h in own or int(h[1], 16) & 1:      # multicast / broadcast
                    continue
                seen.setdefault(h, []).append((sw, p, str(vlan)))

    items = []
    for h, where in seen.items():
        acc = [w for w in where if (w[0], w[1]) not in isl]
        pick = sorted(acc or where, key=lambda w: (count.get((w[0], w[1]), 0), w[0], w[1]))[0]
        sw, port, vlan = pick
        n = nodes[sw]
        st = (n.get("int_status") or {}).get(port) or {}
        if not st:
            st = next((v for k, v in (n.get("int_status") or {}).items() if normalize(k) == port), {})
        poe = next((x for x in ((n.get("poe") or {}).get("ports") or []) if normalize(x.get("interface", "")) == port),
                   None)
        errs = (n.get("int_errors") or {}).get(port) or {}
        nb = peer.get((sw, port))
        nbn = nodes.get(nb) if nb else None
        behind = None
        name = platform = None
        if h in known:
            kn = known[h]
            name, platform = kn.get("label") or kn["id"], kn.get("platform")
        elif nbn is not None:
            if nbn.get("type") in ("unknown", "server") and count.get((sw, port), 0) <= 3:
                name, platform = nbn.get("label") or nb, nbn.get("platform")    # the device itself (LLDP/CDP)
            else:
                behind = {"id": nb, "type": nbn.get("type"), "label": nbn.get("label") or nb,
                          "platform": nbn.get("platform")}
        items.append({
            "mac": _fmt(h), "hex": h, "vendor": oui.vendor(h, data_dir), "ips": arp.get(h, []),
            "name": name, "platform": platform, "switch": sw, "port": port, "port_short": short(port), "vlan": vlan,
            "desc": st.get("name") or None, "status": st.get("status"), "speed": st.get("speed"),
            "duplex": st.get("duplex"), "macs_on_port": count.get((sw, port), 0), "behind": behind,
            "uplink_only": not acc,
            "poe": {k: poe.get(k) for k in ("oper", "power", "device")} if poe else None,
            "errors": sum(v for v in errs.values() if isinstance(v, (int, float))) if errs else 0,
            "seen_on": len(where),
            # other access ports with the same MAC (moved, second cable, MAC flapping)
            "also": [f"{w[0]} {short(w[1])}" for w in acc if w != pick][:4]})
    items.sort(key=lambda x: (x["switch"], x["port"], x["hex"]))
    return {"items": items, "arp": any(nodes[i].get("arp") is not None for i in managed),
            "generated": topo.get("generated")}


def search(index, q, limit=50):
    """Matches for q: MAC (any notation, also a part of it), IP (also the beginning), vendor, name, switch,
    port or port description. -> {"results": [...], "total": n}"""
    q = (q or "").strip()
    if not q:
        return {"results": [], "total": 0}
    ql = q.lower()
    hx = _hex(ql) if MAC_Q.match(ql) and len(_hex(ql)) >= 4 else None
    ipq = IP_Q.match(ql) is not None

    def hit(it):
        if hx and hx in it["hex"]:
            return 0
        if ipq and any(ip == ql or ip.startswith(ql if ql.endswith(".") else ql + ".") or ip.startswith(ql)
                       for ip in it["ips"]):
            return 0 if ql in it["ips"] else 1
        for k, r in (("name", 1), ("vendor", 2), ("desc", 2), ("switch", 3), ("port_short", 3), ("platform", 3)):
            if it.get(k) and ql in str(it[k]).lower():
                return r
        return None

    found = [(r, it) for it in index["items"] for r in [hit(it)] if r is not None]
    found.sort(key=lambda x: (x[0], x[1]["switch"], x[1]["port"]))
    return {"results": [it for _, it in found[:limit]], "total": len(found)}


def csv_rows(index):
    head = ["MAC", "Vendor", "IP", "Name", "Switch", "Port", "VLAN", "Description", "Status", "Behind", "Uplink only"]
    rows = [[it["mac"], it["vendor"] or "", " ".join(it["ips"]), it["name"] or "", it["switch"], it["port_short"],
             it["vlan"], it["desc"] or "", it["status"] or "",
             (it["behind"] or {}).get("label") or "", "yes" if it["uplink_only"] else ""] for it in index["items"]]
    return head, rows
