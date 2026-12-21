"""Analyses for the views VLANs (trunks), Uplinks (utilization) and Inventory.

All data comes from commands the scan already runs (plus 'show interfaces trunk'); nothing is configured.
"""
import re
from collections import Counter

from . import parsers as P
from .ifnames import short

_RESERVED = set(range(1002, 1006))
_LVL = {"info": 1, "warn": 2, "crit": 3}


def _physical(port):
    return not port.startswith(("Port-channel", "Vlan", "Loopback", "Tunnel", "Null", "mgmt", "AppGigabit", "Ap",
                                "GigabitEthernet0/0", "Bluetooth", "nve", "Stack", "Virtual"))


def _access_vlan(st):
    v = (st or {}).get("vlan")
    return int(v) if v and str(v).isdigit() else None


# ---------------------------------------------------------------- VLANs / trunks
def analyze_trunks(topo, kinds, stp=None):
    nodes = {n["id"]: n for n in topo["nodes"]}
    polled = [n for n in topo["nodes"] if n.get("managed")]
    have = any(n.get("trunks") is not None for n in polled)
    issues = []

    def issue(level, text, nids=(), vlans=(), link=None):
        issues.append({"level": level, "text": text, "nodes": list(nids), "vlans": sorted(vlans), "link": link})

    # usage per switch: access ports (all / connected), SVIs, FHRP
    names, defined, access, svis, fhrp = {}, {}, {}, {}, {}
    for n in polled:
        for v in n.get("vlans") or []:
            if v["id"] in _RESERVED:
                continue
            names.setdefault(v["id"], v["name"])
            defined.setdefault(v["id"], set()).add(n["id"])
        trunk_ports = set(n.get("trunks") or {})
        for p, st in (n.get("int_status") or {}).items():
            v = _access_vlan(st)
            if v is None or p in trunk_ports or not _physical(p):
                continue
            a = access.setdefault(v, {}).setdefault(n["id"], [0, 0])
            a[0] += 1
            a[1] += st.get("status") == "connected"
        for i, ip in (n.get("interfaces_ip") or {}).items():
            m = re.match(r"^Vlan(\d+)$", i)
            if m and ip:
                svis.setdefault(int(m.group(1)), []).append({"node": n["id"], "ip": ip})
        for e in n.get("fhrp") or []:
            m = re.match(r"^Vlan(\d+)$", e.get("interface") or "")
            if m:
                fhrp.setdefault(int(m.group(1)), []).append({"node": n["id"], "proto": e.get("proto"), "state": e.get("state"),
                                                             "vip": e.get("vip"), "group": e.get("group")})

    def vdef(nid):
        return {v["id"] for v in (nodes.get(nid, {}).get("vlans") or [])}

    def uses(nid, v):
        return bool((access.get(v) or {}).get(nid, [0])[0]) or any(s["node"] == nid for s in svis.get(v, []))

    # trunk end per link side
    def end(nid, port):
        n = nodes.get(nid)
        if not n or not n.get("managed") or n.get("trunks") is None:
            return None
        t = (n.get("trunks") or {}).get(port)
        if t is None:
            st = (n.get("int_status") or {}).get(port) or {}
            if st.get("vlan") == "routed" or port in (n.get("interfaces_ip") or {}):
                return {"mode": "routed"}
            av = _access_vlan(st)
            return {"mode": "access", "vlan": av} if av is not None else None
        allowed = P.vlan_set(t.get("allowed"))
        defs = {v["id"] for v in (n.get("vlans") or [])}
        active = P.vlan_set(t.get("active")) if t.get("active") is not None else None
        fwd = P.vlan_set(t.get("forwarding")) if t.get("forwarding") is not None else None
        if active is None and defs:          # NX-OS lists no 'allowed and active': allowed ∩ existing VLANs
            active = (allowed or set()) & (defs | {1})
        return {"mode": "trunk", "native": t.get("native"), "allowed": allowed, "active": active, "fwd": fwd,
                "allowed_txt": t.get("allowed"), "fwd_txt": t.get("forwarding")}

    links = {}
    carry = {}     # vlan -> {link id: state}
    for l in topo["links"]:
        if l.get("inferred") or l["a"] == l["b"]:
            continue
        A, B = end(l["a"], l["a_if"]), end(l["b"], l["b_if"])
        if A is None and B is None:
            continue
        if (A or {}).get("mode") == "routed" or (B or {}).get("mode") == "routed":
            continue
        la, lb = nodes[l["a"]].get("hostname") or l["a"], nodes[l["b"]].get("hostname") or l["b"]
        where = f"{la} {short(l['a_if'])} ↔ {lb} {short(l['b_if'])}"
        info = {"a": _pub(A), "b": _pub(B), "issues": []}
        links[l["id"]] = info
        # trunk on one side, access port on the other
        if A and B and {A["mode"], B["mode"]} == {"trunk", "access"}:
            t = A if A["mode"] == "access" else B
            issue("warn", f"{where}: trunk on one side, access port (VLAN {t['vlan']}) on the other – only that VLAN "
                          "passes, untagged; DTP/CDP report a mismatch", (l["a"], l["b"]), [t["vlan"]] if t["vlan"] else [], l["id"])
            info["issues"].append(len(issues) - 1)
        if A and B and A["mode"] == B["mode"] == "trunk" and A["native"] is not None and B["native"] is not None \
                and A["native"] != B["native"]:
            issue("warn", f"{where}: native VLAN {A['native']} ≠ {B['native']} – untagged frames end up in the wrong "
                          "VLAN (CDP %NATIVE_VLAN_MISMATCH)", (l["a"], l["b"]), [A["native"], B["native"]], l["id"])
            info["issues"].append(len(issues) - 1)
        # per VLAN: carried, blocked, one-sided
        vl = set(defined)
        for v in vl:
            sa, sb = _passes(A, v), _passes(B, v)
            if sa is None and sb is None:
                continue
            if (sa is False and sb is True and v in vdef(l["a"])) or (sb is False and sa is True and v in vdef(l["b"])):
                carry.setdefault(v, {})[l["id"]] = "one"        # exists on both, allowed on one side only
                continue
            if sa in (False, "inactive") or sb in (False, "inactive"):
                continue
            f = [x for x in (_fwd(A, v), _fwd(B, v)) if x is not None]
            carry.setdefault(v, {})[l["id"]] = "blk" if f and not all(f) else "fwd"
    # one-sided allowed lists, grouped per link
    for lid, info in links.items():
        one = sorted(v for v, m in carry.items() if m.get(lid) == "one")
        if not one:
            continue
        l = next(x for x in topo["links"] if x["id"] == lid)
        A, B = end(l["a"], l["a_if"]), end(l["b"], l["b_if"])
        miss_a = [v for v in one if _passes(A, v) is False]
        miss_b = [v for v in one if _passes(B, v) is False]
        used = [v for v in one if uses(l["a"], v) or uses(l["b"], v) or (access.get(v) or svis.get(v))]
        la, lb = nodes[l["a"]].get("hostname") or l["a"], nodes[l["b"]].get("hostname") or l["b"]
        parts = []
        if miss_a:
            parts.append(f"not allowed on {la} {short(l['a_if'])}: VLAN {P.vlan_ranges(miss_a)}")
        if miss_b:
            parts.append(f"not allowed on {lb} {short(l['b_if'])}: VLAN {P.vlan_ranges(miss_b)}")
        issue("crit" if used else "warn",
              f"{la} ↔ {lb}: allowed VLAN lists differ – " + "; ".join(parts) +
              ". These VLANs do not pass the link (on a redundant uplink: no redundancy for them)",
              (l["a"], l["b"]), one, lid)
        info["issues"].append(len(issues) - 1)

    # VLANs in use on a switch, but on none of its trunks
    sw_links = {}
    for l in topo["links"]:
        if l["id"] in links:
            sw_links.setdefault(l["a"], []).append(l["id"])
            sw_links.setdefault(l["b"], []).append(l["id"])
    for v, per in access.items():
        if v in (1,) or v in _RESERVED:
            continue
        for nid, (tot, _con) in per.items():
            if not tot or not sw_links.get(nid):
                continue
            if any(carry.get(v, {}).get(lid) in ("fwd", "blk") for lid in sw_links[nid]):
                continue
            if any(s["node"] == nid for s in svis.get(v, [])):
                continue        # routed locally
            issue("warn", f"{nodes[nid].get('hostname') or nid}: VLAN {v} has {tot} access port(s), but none of the "
                          "trunks carries it – the VLAN ends on this switch (no gateway reachable unless intended)",
                  (nid,), (v,))

    # VLANs carried to a switch that does not use them (pruning candidates)
    unused = {}
    for v, per_link in carry.items():
        if v == 1:
            continue
        unused[v] = _unused_on(v, per_link, topo, kinds, uses, nodes)
    by_sw = {}
    for v, ns in unused.items():
        for nid in ns:
            by_sw.setdefault(nid, []).append(v)
    for nid, vs in sorted(by_sw.items()):
        issue("info", f"{nodes[nid].get('hostname') or nid}: {len(vs)} VLAN(s) reach the switch over its trunks "
                      f"but no port uses them ({P.vlan_ranges(vs)}) – candidates for the allowed list or VTP pruning",
              (nid,), vs)

    root = {}
    for g in (stp or {}).get("groups") or []:
        for v in g.get("vlans") or []:
            root[v] = g.get("root")
    vlist = []
    for v in sorted(set(defined) | set(access) | set(svis)):
        if v in _RESERVED:
            continue
        vi = [i for i, x in enumerate(issues) if v in x["vlans"] and x["level"] != "info"]
        vlist.append({"id": v, "name": names.get(v, ""), "defined": sorted(defined.get(v, ())),
                      "access": access.get(v, {}), "svis": svis.get(v, []), "fhrp": fhrp.get(v, []),
                      "root": root.get(v), "links": carry.get(v, {}), "unused_on": sorted(unused.get(v, ())),
                      "issues": vi, "level": max((issues[i]["level"] for i in vi), key=lambda x: _LVL[x], default=None)})
    issues_sorted = sorted(range(len(issues)), key=lambda i: -_LVL[issues[i]["level"]])
    remap = {old: new for new, old in enumerate(issues_sorted)}
    issues = [issues[i] for i in issues_sorted]
    for v in vlist:
        v["issues"] = sorted(remap[i] for i in v["issues"])
    for info in links.values():
        info["issues"] = sorted(remap[i] for i in info["issues"])
    return {"have": have, "vlans": vlist, "links": links, "issues": issues,
            "counts": {k: sum(1 for i in issues if i["level"] == k) for k in _LVL}}


def _pub(e):
    if e is None:
        return None
    if e["mode"] != "trunk":
        return {k: v for k, v in e.items()}
    return {"mode": "trunk", "native": e["native"], "allowed": e["allowed_txt"], "forwarding": e["fwd_txt"]}


def _passes(e, v):
    """VLAN v at this end of a link: True (allowed and active), 'inactive' (allowed, but the VLAN does not exist on
    the switch), False (not allowed), None (unknown)."""
    if e is None:
        return None
    if e["mode"] == "access":
        return e.get("vlan") == v
    if e["mode"] != "trunk" or e["allowed"] is None:
        return None
    if v not in e["allowed"]:
        return False
    if e.get("active") is not None and v not in e["active"]:
        return "inactive"
    return True


def _fwd(e, v):
    if e is None or e["mode"] != "trunk" or e.get("fwd") is None:
        return None
    return v in e["fwd"]


def _unused_on(v, per_link, topo, kinds, uses, nodes):
    """L2 switches the VLAN is carried to without using it, that are not transit for another switch using it.
    Leaf pruning: all L3 switches/routers count as one side ('core'); an L2 switch without own use is unused if
    its remaining neighbours (for this VLAN) form at most one side."""
    nb = {}
    for l in topo["links"]:
        if per_link.get(l["id"]) not in ("fwd", "blk"):
            continue
        nb.setdefault(l["a"], set()).add(l["b"])
        nb.setdefault(l["b"], set()).add(l["a"])
    l2 = {nid for nid in nb if nodes.get(nid, {}).get("managed") and kinds.get(nid) == "sw" and not uses(nid, v)}
    gone = set()
    changed = True
    while changed:
        changed = False
        for nid in sorted(l2 - gone):
            sides = set()
            for x in nb[nid] - gone:
                k = kinds.get(x)
                if k in ("l3", "router"):
                    sides.add("core")
                elif not nodes.get(x, {}).get("managed") or k != "sw":
                    sides.add(x if not nodes.get(x, {}).get("managed") else x)
                else:
                    sides.add(x)
            unknown_downstream = any(not nodes.get(x, {}).get("managed") and kinds.get(x) not in ("l3", "router")
                                     for x in nb[nid] - gone)
            if len(sides) <= 1 and not unknown_downstream:
                gone.add(nid)
                changed = True
    return sorted(gone)


# ---------------------------------------------------------------- uplink utilization
_SPEED = re.compile(r"(\d+(?:\.\d+)?)\s*([MG])b/s", re.I)


def speed_bps(text):
    """'10Gb/s', '1000Mb/s', '10 Gb/s', 'a-1000', '10G', 'a-10G' -> bits/s (None if unknown)."""
    if not text:
        return None
    t = str(text).strip()
    m = _SPEED.search(t)
    if m:
        return float(m.group(1)) * (1e9 if m.group(2).upper() == "G" else 1e6)
    t = t.lower().replace("a-", "")
    m = re.match(r"^(\d+(?:\.\d+)?)(g)?$", t)
    if m:
        return float(m.group(1)) * (1e9 if m.group(2) else 1e6)
    return None


def _port_speed(n, port):
    st = (n.get("ifstats") or {}).get(port) or {}
    sp = speed_bps(st.get("speed"))
    if port.startswith("Port-channel"):
        mem = (n.get("portchannels") or {}).get(port) or []
        if isinstance(mem, dict):
            mem = mem.get("members") or []
        ms = [_port_speed(n, m) for m in mem]
        ms = [x for x in ms if x]
        if ms:
            return sum(ms)
    if sp is None:
        sp = speed_bps(((n.get("int_status") or {}).get(port) or {}).get("speed"))
    return sp


def _rates(n, port):
    """(in_bps, out_bps, output_drops) of a port; a port-channel without own counters: sum of its members."""
    st = (n.get("ifstats") or {}).get(port) or {}
    if st.get("in_bps") is not None or st.get("out_bps") is not None:
        return st.get("in_bps") or 0, st.get("out_bps") or 0, st.get("output_drops")
    if port.startswith("Port-channel"):
        mem = (n.get("portchannels") or {}).get(port) or []
        if isinstance(mem, dict):
            mem = mem.get("members") or []
        r = [_rates(n, m) for m in mem]
        r = [x for x in r if x[0] is not None]
        if r:
            return sum(x[0] for x in r), sum(x[1] for x in r), sum(x[2] or 0 for x in r)
    return None, None, None


def analyze_uplinks(topo, kinds, trunks=None, warn=50, crit=80):
    nodes = {n["id"]: n for n in topo["nodes"]}
    links, issues = [], []
    for l in topo["links"]:
        if l.get("inferred") or l["a"] == l["b"]:
            continue
        best = None
        for side, other in ((("a", "a_if"), ("b", "b_if")), (("b", "b_if"), ("a", "a_if"))):
            n = nodes.get(l[side[0]])
            if not n or not n.get("managed"):
                continue
            i, o, drops = _rates(n, l[side[1]])
            sp = _port_speed(n, l[side[1]])
            if i is None or not sp:
                continue
            # measured at side x: out = x -> other, in = other -> x
            ab, ba = (o, i) if side[0] == "a" else (i, o)
            best = {"link": l["id"], "a": l["a"], "b": l["b"], "speed": sp, "ab_bps": ab, "ba_bps": ba,
                    "ab": round(100 * ab / sp, 1), "ba": round(100 * ba / sp, 1), "measured": n["id"],
                    "port": l[side[1]], "drops": drops}
            break
        if best:
            best["max"] = max(best["ab"], best["ba"])
            best["level"] = "crit" if best["max"] >= crit else "warn" if best["max"] >= warn else None
            links.append(best)
    by = {x["link"]: x for x in links}
    for x in sorted(links, key=lambda x: -x["max"]):
        if x["level"] != "crit":
            continue
        la, lb = nodes[x["a"]].get("hostname") or x["a"], nodes[x["b"]].get("hostname") or x["b"]
        d = f"{la} → {lb}" if x["ab"] >= x["ba"] else f"{lb} → {la}"
        issues.append({"level": "warn", "link": x["link"], "nodes": [x["a"], x["b"]],
                       "text": f"{d}: {x['max']:.0f} % of {_fmt_bps(x['speed'])}" +
                               (f" – {x['drops']:,} output drops on {short(x['port'])}" if x.get("drops") else "")})
    # unequal redundant uplinks of an L2 switch (second one blocked by STP)
    tl = (trunks or {}).get("links") or {}
    over = []
    for n in topo["nodes"]:
        if not n.get("managed") or kinds.get(n["id"]) != "sw":
            continue
        ups = []
        for l in topo["links"]:
            if l.get("inferred") or l["a"] == l["b"] or n["id"] not in (l["a"], l["b"]):
                continue
            other = l["b"] if l["a"] == n["id"] else l["a"]
            port = l["a_if"] if l["a"] == n["id"] else l["b_if"]
            if kinds.get(other) not in ("l3", "router"):
                continue
            me_end = (tl.get(l["id"]) or {}).get("a" if l["a"] == n["id"] else "b") or {}
            if tl and me_end.get("mode") not in ("trunk", None):
                continue
            blocked = me_end.get("mode") == "trunk" and me_end.get("forwarding") == ""
            ups.append({"link": l["id"], "port": port, "to": other, "speed": _port_speed(n, port) or 0, "blocked": blocked})
        if not ups:
            continue
        acc_bw, acc_n = 0.0, 0
        trunk_ports = set(n.get("trunks") or {})
        for p, st in (n.get("int_status") or {}).items():
            if not _physical(p) or p in trunk_ports or _access_vlan(st) is None:
                continue
            if any(u["port"] == p for u in ups) or st.get("status") != "connected":
                continue
            acc_n += 1
            acc_bw += speed_bps(st.get("speed")) or _type_speed(st.get("type")) or 1e9
        active = [u for u in ups if not u["blocked"]]
        up_bw = sum(u["speed"] for u in active)
        if acc_n:
            over.append({"node": n["id"], "access_ports": acc_n, "access_bw": acc_bw, "uplinks": len(ups), "active": len(active),
                         "uplink_bw": up_bw, "ratio": round(acc_bw / up_bw, 1) if up_bw else None,
                         "uplink_speeds": [u["speed"] for u in ups]})
        if len(ups) >= 2:
            ms = sorted(((((by.get(u["link"]) or {}).get("max") or 0), u) for u in ups), key=lambda x: x[0])
            hi, lo = ms[-1], ms[0]
            if hi[0] >= warn and hi[0] >= 3 * max(lo[0], 1):
                why = "blocked by STP" if lo[1]["blocked"] else "hardly used"
                issues.append({"level": "info", "link": hi[1]["link"], "nodes": [n["id"]],
                               "text": f"{n.get('hostname') or n['id']}: {short(hi[1]['port'])} at {hi[0]:.0f} %, "
                                       f"{short(lo[1]['port'])} at {lo[0]:.0f} % ({why}) – load balancing per VLAN "
                                       "group (STP priorities) or a port-channel would use both uplinks"})
    return {"links": links, "issues": issues, "oversub": sorted(over, key=lambda o: -(o["ratio"] or 0)),
            "thresholds": {"warn": warn, "crit": crit},
            "counts": {k: sum(1 for i in issues if i["level"] == k) for k in _LVL}}


def _type_speed(t):
    if not t:
        return None
    m = re.findall(r"(\d+(?:\.\d+)?)G", t)
    if m:
        return max(float(x) for x in m) * 1e9
    return 1e9 if "1000" in t else None


def _fmt_bps(b):
    return f"{b / 1e9:g}G" if b >= 1e9 else f"{b / 1e6:g}M"


# ---------------------------------------------------------------- redundancy (view "Redundancy")
_UP_KINDS = {"sw", "l3", "router", "fw", "wlc"}
_RD_KINDS = {"sw", "l3", "wlc"}           # devices whose uplinks are checked (polled)
_MEMBER_RX = re.compile(r"^[A-Za-z-]+(\d+)/\d+/\d+")


def _member_no(ifn):
    """Stack / chassis member of an interface name: 'TenGigabitEthernet2/1/1' -> 2; two-part names -> None."""
    m = _MEMBER_RX.match(str(ifn or ""))
    return int(m.group(1)) if m else None


def analyze_redundancy(topo, kinds, tiers=None, stacks=None):
    """How each polled switch (and WLC) is connected towards the core: the links to neighbours that are closer to the
    core (shortest path over switch-to-switch links; core = tier 1 or above, datacenter core, firewall/WAN).
    status: ok (two or more uplinks to two devices, or to two members of a stack / SVL), ring (one uplink or one
    upstream device, but another way to the core when it fails, e.g. the other way round a ring), one_device (all
    uplinks end on one device), single (one physical uplink), none (no path to the core found among the polled links).
    Cabling only: whether STP and the allowed VLANs let the other way take over is not checked."""
    nodes = {n["id"]: n for n in topo["nodes"]}
    tiers = tiers or {}
    stacks = stacks or {}
    sw = {i for i, k in kinds.items() if k in _UP_KINDS and i in nodes}
    adj = {i: [] for i in sw}
    for l in topo["links"]:
        a, b = l["a"], l["b"]
        if l.get("inferred") or a == b or a not in sw or b not in sw:
            continue
        adj[a].append((l, b, "a"))
        adj[b].append((l, a, "b"))
    roots = {i for i in sw if tiers.get(i) is not None and tiers[i] <= 1}
    empty = {"rows": [], "issues": [], "counts": {}, "summary": {}, "fail": {}, "have": bool(roots)}
    if not roots:
        return empty
    # core devices that are not linked to each other (e.g. an internet router and a core switch at both ends of a chain)
    # are separate cores: a second way counts only if it reaches the same core – otherwise a chain looks like a ring
    island = {}
    for r in sorted(roots):
        if r in island:
            continue
        island[r], todo = r, [r]
        while todo:
            x = todo.pop()
            for _, o, _ in adj[x]:
                if o in roots and o not in island:
                    island[o] = r
                    todo.append(o)
    dist, todo = {i: 0 for i in roots}, list(roots)
    home = {i: {island[i]} for i in roots}       # the core(s) a device reaches on its shortest way
    while todo:
        nxt = []
        for i in todo:
            for _, o, _ in adj[i]:
                if o not in dist:
                    dist[o] = dist[i] + 1
                    home[o] = set()
                    nxt.append(o)
                if dist[o] == dist[i] + 1:
                    home[o] |= home[i]
        todo = nxt
    home_roots = lambda i: {r for r in roots if island[r] in home.get(i, ())}
    host = lambda i: (nodes.get(i) or {}).get("hostname") or i

    def ways(no_link=None, no_node=None, core=None):
        """{device: next device towards the core} without one link or one device; core: only these core devices.
        Only switches pass traffic on – a WLC, firewall or router with two links is not a second way for the switches
        next to it."""
        via = {r: None for r in (roots if core is None else core) if r != no_node}
        cur = list(via)
        while cur:
            nxt = []
            for x in cur:
                if x not in roots and kinds.get(x) not in ("sw", "l3"):
                    continue
                for l, o, _ in adj[x]:
                    if o not in via and o != no_node and (no_link is None or l["id"] != no_link):
                        via[o] = x
                        nxt.append(o)
            cur = nxt
        return via

    def backup(i, via):
        """The other way: [i, next device, …, core]"""
        path, seen = [i], {i}
        while via.get(path[-1]) is not None and via[path[-1]] not in seen:
            path.append(via[path[-1]])
            seen.add(path[-1])
        return path

    def names(ids, most=3):
        ids = sorted(ids, key=lambda x: host(x).lower())
        return ", ".join(host(x) for x in ids[:most]) + (f" and {len(ids) - most} more" if len(ids) > most else "")

    base = ways()

    def cut_off(i, no_link=None, no_node=None):
        """Devices that lose their own core without that link / device (one search per core, not per device)."""
        alive = {}
        for o in base:
            k = frozenset(home.get(o, ()))
            if o != i and k not in alive:
                alive[k] = ways(no_link=no_link, no_node=no_node, core=home_roots(o))
        return sorted(o for o in base if o != i and o not in alive[frozenset(home.get(o, ()))])
    # devices per distance that could carry an uplink: is redundancy possible at all at that level?
    per_level = Counter(dist[i] for i in sw if kinds.get(i) in ("sw", "l3", "router", "fw") and i in dist)
    rows, issues = [], []
    for i in sorted(sw, key=lambda x: host(x).lower()):
        n = nodes[i]
        if kinds.get(i) not in _RD_KINDS or i in roots:
            continue
        d = dist.get(i)
        if not n.get("managed"):
            # not polled: only the links seen from polled neighbours are known – shown, never a finding
            if not n.get("access") or d is None:
                continue
            seen = [(l, o, side) for (l, o, side) in adj[i] if dist.get(o, 1 << 30) < d]
            rows.append({"node": i, "dist": d, "status": "unknown", "level": None, "devices": sorted({o for _, o, _ in seen}),
                         "phys": sum(len(l.get("members") or [1]) for l, _, _ in seen), "remote_members": [], "local_members": [],
                         "ups": [{"link": l["id"], "to": o, "port": l["a_if"] if side == "a" else l["b_if"],
                                  "to_port": l["b_if"] if side == "a" else l["a_if"], "phys": len(l.get("members") or [1])}
                                 for l, o, side in seen],
                         "text": "Not polled – only the links seen from its neighbours are known"})
            continue
        row = {"node": i, "dist": d, "ups": [], "devices": [], "phys": 0, "remote_members": [], "local_members": [],
               "status": "none", "level": None, "text": ""}
        rows.append(row)
        if d is None:
            row["text"] = "No path to the core over polled switches"
            continue
        ups = [(l, o, side) for (l, o, side) in adj[i] if dist.get(o, 1 << 30) < d]
        rem, loc = set(), set()
        for l, o, side in ups:
            mem = l.get("members") or [[l["a_if"], l["b_if"]]]
            mine, far = (0, 1) if side == "a" else (1, 0)
            row["ups"].append({"link": l["id"], "to": o, "port": l["a_if"] if side == "a" else l["b_if"],
                               "to_port": l["b_if"] if side == "a" else l["a_if"], "phys": len(mem)})
            row["phys"] += len(mem)
            for m in mem:
                if len(m) > far and _member_no(m[far]) is not None and (stacks.get(o) or {}).get("members"):
                    rem.add((o, _member_no(m[far])))
                if len(m) > mine and _member_no(m[mine]) is not None:
                    loc.add(_member_no(m[mine]))
        row["devices"] = sorted({o for _, o, _ in ups}, key=lambda x: host(x).lower())
        row["remote_members"] = sorted(rem)
        own = stacks.get(i) or {}
        row["local_members"] = sorted(loc) if own.get("members") and own.get("type") in ("stack", "svl") else []
        h = host(i)
        if not ups:
            row["text"] = "No uplink towards the core found"
        elif row["phys"] <= 1:
            u = row["ups"][0]
            via = ways(no_link=u["link"], core=home_roots(i))
            if i in base and i in via:
                row["backup"] = backup(i, via)
                row.update(status="ring", text=f"Redundant via ring: if the uplink to {host(u['to'])} fails, the way over "
                                               f"{' → '.join(host(x) for x in row['backup'][1:])} remains")
            else:
                row["cuts"] = cut_off(i, no_link=u["link"]) if i in base else []
                row.update(status="single", level="warn",
                           text=f"{h}: only one uplink ({short(u['port'])} → {host(u['to'])} {short(u['to_port'])}) – "
                                f"a broken cable, SFP or port cuts {h} off" +
                                (f", together with {names(row['cuts'])}" if row["cuts"] else ""))
        elif len(row["devices"]) >= 2:
            row["status"] = "ok"
        elif len({m for o, m in rem}) >= 2:
            row.update(status="ok", text=f"Uplinks on {len({m for o, m in rem})} members of {host(row['devices'][0])}")
        else:
            up = row["devices"][0]
            alt = per_level.get(d - 1, 0) >= 2
            via = ways(no_node=up, core=home_roots(i))
            if i in base and i in via:
                row["backup"] = backup(i, via)
                row.update(status="ring", text=f"Redundant via ring: if {host(up)} fails, the way over "
                                               f"{' → '.join(host(x) for x in row['backup'][1:])} remains")
                continue
            row.update(status="one_device", level="warn" if alt else "info",
                       text=f"{h}: all {row['phys']} uplinks end on {host(up)} – if it fails, {h} is cut off" +
                            ("" if alt else " (no second device at that level)"))
        if row["level"]:
            issues.append({"level": row["level"], "text": row["text"], "nodes": [i] + row["devices"][:1],
                           "link": row["ups"][0]["link"] if row["ups"] else None})
    # a ring survives a broken cable, but not the failure of the device it hangs on
    ring = {r["node"] for r in rows if r["status"] == "ring"}
    for x in sorted(base, key=lambda y: host(y).lower()) if ring else []:
        if kinds.get(x) not in ("sw", "l3") or len(adj[x]) < 2 or len((stacks.get(x) or {}).get("members") or []) > 1:
            continue
        cut = cut_off(x, no_node=x)
        if ring & set(cut):
            alt = per_level.get(dist[x], 0) >= 2
            issues.append({"level": "warn" if alt else "info", "nodes": [x], "link": None,
                           "text": f"{host(x)}: single point of failure – if the device fails, {len(cut)} "
                                   f"device{'s are' if len(cut) != 1 else ' is'} cut off ({names(cut)}), also those in a ring" +
                                   ("" if alt else " (no second device at that level)")})
    summary = Counter(r["status"] for r in rows)
    # outage simulation (command bar "fail <device>"): what each device takes with it when it fails
    fail = {}
    for x in base:
        cut = cut_off(x, no_node=x)
        if cut:
            fail[x] = cut
    return {"rows": rows, "issues": issues, "have": True, "summary": dict(summary), "fail": fail,
            "counts": {k: sum(1 for x in issues if x["level"] == k) for k in _LVL}}


# ---------------------------------------------------------------- inventory
_CRASH = re.compile(r"crash|exception|fault|watchdog|power[ -]?fail|power loss|abnormal|panic|parity|kernel", re.I)


def inventory(topo, kinds, stacks=None):
    rows = []
    for n in topo["nodes"]:
        if not n.get("managed"):
            continue
        st = (stacks or {}).get(n["id"]) or {}
        members = st.get("members") or []
        serials = [m.get("serial") for m in members if m.get("serial")] or ([n["serial"]] if n.get("serial") else [])
        used = total = 0
        trunk = set(n.get("trunks") or {})
        for p, s in (n.get("int_status") or {}).items():
            if not _physical(p):
                continue
            total += 1
            used += s.get("status") == "connected"
        rows.append({
            "id": n["id"], "host": n.get("hostname") or n["id"], "ip": n.get("ip"), "kind": kinds.get(n["id"], "other"),
            "model": n.get("platform"), "members": len(members) if st.get("type") != "svl" else len(members),
            "stack_type": st.get("type"), "serials": serials,
            "ha": dict(st.get("ha") or {}, status=st.get("status")) if st.get("type") == "ha" else None,
            "chassis": [{k: m.get(k) for k in ("num", "role", "model", "serial", "state")} for m in members]
            if st.get("type") == "ha" else None,
            "aps": (n.get("wlc") or {}).get("aps"), "os": n.get("os"), "version": n.get("version"),
            "uptime": n.get("uptime"), "uptime_s": P.uptime_seconds(n.get("uptime")),
            "reload_reason": n.get("reload_reason"), "restarted_at": n.get("restarted_at"),
            "sw_mode": n.get("sw_mode"), "ports_used": used, "ports_total": total,
            "trunk_ports": len(trunk), "crash": bool(n.get("reload_reason") and _CRASH.search(n["reload_reason"])),
        })
    # versions that differ from the most common version of the same model ("odd one out")
    by_model = {}
    for r in rows:
        if r["model"] and r["version"]:
            by_model.setdefault(r["model"], Counter())[r["version"]] += 1
    for r in rows:
        c = by_model.get(r["model"])
        r["odd_version"] = bool(c and len(c) > 1 and c[r["version"]] < max(c.values()))
    rows.sort(key=lambda r: r["host"].lower())
    return {"rows": rows}
