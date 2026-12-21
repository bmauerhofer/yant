"""Internet exit: which device of the plan is the last one towards the internet?

Three sources, the strongest one wins:
  manual         set by the user in the plan
  traceroute     run on demand on a switch ('Find internet exit'): a public address answered behind the device
  default route  followed from router to router (routing tables, or default gateway / default route of the devices)

The default route alone only shows where the traffic leaves the scanned network – whether the internet is behind it
(and not, for example, the headquarters) is not visible. So this exit is 'presumed'; only a traceroute that gets an
answer from a public address (or the user) makes it 'confirmed'.

The exit often is the router of the provider; the internet firewall is the firewall on the way to it (firewalls()).

Saved in data/internet.json (result of the last traceroute, devices set / removed by hand, position of the clouds);
it belongs to the network map and is archived with it. A traceroute changes nothing on the device, but unlike all
other commands of YANT it is no show command: it sends test packets towards the target.
"""
import datetime
import ipaddress
import logging
import re
import threading
import time
import uuid
from collections import Counter

from . import routing
from .collector import SessionError

log = logging.getLogger("switchtopo")

DEFAULT_TARGET = "8.8.8.8"
MAX_HOPS = 15
DEADLINE = 60            # seconds for the traceroute (IOS with 1 probe and 1 s timeout: about 15 s)
DEADLINE_SLOW = 150      # NX-OS and the plain command: 3 probes per hop, timeout 3-5 s
JOB_TTL = 15 * 60
EDGE_TYPES = ("firewall", "gateway", "router")
_IP = r"\d{1,3}(?:\.\d{1,3}){3}"
_CGNAT = ipaddress.ip_network("100.64.0.0/10")


# ---------------------------------------------------------------- addresses
def _v4(ip):
    try:
        return ipaddress.IPv4Address(str(ip))
    except ValueError:
        return None


def is_public(ip):
    a = _v4(ip)
    return a is not None and a.is_global and not (a.is_multicast or a.is_reserved)


def check_target(v):
    """Target typed by the user -> canonical public IPv4 address; ValueError with the reason otherwise."""
    a = _v4(str(v or "").strip() or DEFAULT_TARGET)
    if a is None:
        raise ValueError("Enter an IPv4 address such as 8.8.8.8 – host names are not possible.")
    if is_public(a):
        return str(a)
    kind = ("a multicast address" if a.is_multicast else "a loopback address" if a.is_loopback
            else "a link-local address" if a.is_link_local
            else "a provider-internal address (100.64.0.0/10)" if a in _CGNAT
            else "a reserved address" if a.is_reserved or a.is_unspecified
            else "a private address" if a.is_private else "not a public address")
    raise ValueError(f"{a} is {kind}. Enter a public IPv4 address such as 8.8.8.8.")


_VRF_NAME = re.compile(r"^[A-Za-z0-9_.:\-]{1,32}$")


def node_vrfs(n):
    """VRFs of a polled device in which a traceroute makes sense: with an interface and not the management VRF."""
    return sorted({v for v in (n.get("if_vrf") or {}).values() if isinstance(v, str) and _VRF_NAME.match(v)
                   and not routing.is_mgmt_vrf(v)})


def check_vrf(v, node):
    """VRF chosen by the user -> None for the global table; ValueError if the device has no such VRF."""
    v = str(v or "").strip()
    if v in ("", "default"):
        return None
    if not _VRF_NAME.match(v) or v not in node_vrfs(node):
        raise ValueError(f"{node.get('id')} has no VRF {v[:40]} with an interface.")
    return v


def commands(target, nxos=False, vrf=None):
    """[(command, seconds)] – the next one is tried if the device rejects the options."""
    t = check_target(target)
    if vrf is not None and not _VRF_NAME.match(str(vrf)):
        raise ValueError("Invalid VRF name.")
    if nxos:
        return [(f"traceroute {t}" + (f" vrf {vrf}" if vrf else ""), DEADLINE_SLOW)]
    base = f"traceroute vrf {vrf} {t}" if vrf else f"traceroute {t}"
    return [(f"{base} numeric timeout 1 probe 1 ttl 1 {MAX_HOPS}", DEADLINE), (base, DEADLINE_SLOW)]


# ---------------------------------------------------------------- traceroute output
_HOP = re.compile(r"^\s{0,4}(\d{1,2})\s+(\S.*)$")
_CONT = re.compile(rf"^\s{{3,}}({_IP})\b")


def parse_hops(text, running=False):
    """IOS / NX-OS traceroute output -> [{n, ips, ms, flag}]; ips empty: no answer. While the command is running the
    last line may be incomplete: it only counts once it is finished."""
    out = []
    lines = (text or "").replace("\r", "").split("\n")
    if running:
        lines = lines[:-1]
    for line in lines:
        line = re.sub(r"\[[^\]]*\]", " ", line)              # [AS 15169], [MPLS: Label 24 Exp 0]
        m = _HOP.match(line)
        if m:
            n, rest = int(m.group(1)), m.group(2)
            if not (re.search(_IP, rest) or "*" in rest) or n != (out[-1]["n"] + 1 if out else 1):
                continue
            ms = re.search(r"([\d.]+)\s*(?:msec|ms)\b", rest)
            flag = re.search(r"(?:^|\s)(![A-Z]?|!\d+)(?:\s|$)", rest)
            out.append({"n": n, "ips": list(dict.fromkeys(re.findall(rf"\b{_IP}\b", rest))),
                        "ms": float(ms.group(1)) if ms else None, "flag": flag.group(1) if flag else None})
        elif out and _CONT.match(line):                      # further address of the same hop (load balancing)
            ip = _CONT.match(line).group(1)
            if ip not in out[-1]["ips"]:
                out[-1]["ips"].append(ip)
    return out


def addr_map(topo):
    """IP address -> device of the plan: interface addresses, then HSRP/VRRP/GLBP and gateway addresses."""
    m = routing._addr_map(topo)
    vips = [(str(e.get("state") or "").lower() not in ("active", "master"), e["vip"], n["id"])
            for n in topo["nodes"] if n.get("managed") for e in n.get("fhrp") or [] if e.get("vip")]
    for _, vip, nid in sorted(vips, key=lambda x: x[0]):      # the active router first
        m.setdefault(vip, nid)
    for n in topo["nodes"]:
        if n.get("managed"):
            for a in [n.get("ip")] + list(n.get("ips") or []) + list(n.get("gateway_ips") or []):
                if a:
                    m.setdefault(a, n["id"])
    return m


_IGP = ("connected", "local", "ospf", "eigrp", "isis", "rip")


def own_public(topo):
    """Public networks used inside the own network: on an interface of a polled device or learned by an interior
    routing protocol, and the scope of the scan. An answer from there does not prove that the internet was reached."""
    raw = set()
    for n in topo["nodes"]:
        if n.get("managed"):
            raw.update(str(p) for p in (n.get("interfaces_prefix") or {}).values() if p)
            raw.add(str((n.get("mgmt") or {}).get("prefix") or ""))
            raw.update(r["prefix"] for r in (n.get("rib") or {}).get("default") or [] if r.get("proto") in _IGP)
    raw.update(x for x in topo.get("scope") or [] if isinstance(x, str) and "/" in x)
    nets = []
    for x in raw:
        try:
            p = ipaddress.IPv4Network(x, strict=False)
        except ValueError:
            continue
        if 8 <= p.prefixlen <= 31 and is_public(p.network_address):
            nets.append(p)
    return list(ipaddress.collapse_addresses(nets))


def classify(hops, amap, own=()):
    """Adds to every hop: node (device of the plan) and kind (plan / public / own / provider / private / none)."""
    def inside(ip):
        a = _v4(ip)
        return a is not None and any(a in p for p in own)
    for h in hops:
        h["node"] = next((amap[i] for i in h["ips"] if i in amap), None)
        h["kind"] = ("none" if not h["ips"] else "plan" if h["node"]
                     else "public" if any(is_public(i) and not inside(i) for i in h["ips"])
                     else "own" if any(is_public(i) for i in h["ips"])
                     else "provider" if any(_v4(i) and _v4(i) in _CGNAT for i in h["ips"]) else "private")
    return hops


# ---------------------------------------------------------------- default route
def default_hops(topo, vrf="default"):
    """{device: {"ips": [next hops], "iface": bool}} of the polled devices; from the routing table if it was read.
    Another VRF than the global table: only from the routing tables (default gateway / route are global)."""
    out = {}
    for n in topo["nodes"]:
        if not n.get("managed"):
            continue
        rib = (n.get("rib") or {}).get(vrf)
        if rib is not None:
            e = next((r for r in rib if r["prefix"] == "0.0.0.0/0"), None)
            if e:
                ips = [h["ip"] for h in e.get("nh") or [] if h.get("ip")]
                out[n["id"]] = {"ips": ips, "iface": not ips}
                continue
        if vrf == "default" and n.get("gateways"):
            out[n["id"]] = {"ips": list(n["gateways"]), "iface": False}
    return out


def follow(nid, hops, amap, nodes):
    """Follow the default route from a device. -> [{"node", "path", "next"}]: the last device of the plan (next: the
    address of the next hop, if it is no device of the plan). Several next hops: several results."""
    res, seen = [], set()

    def go(x, path):
        if x in seen:
            return
        seen.add(x)
        if not (nodes.get(x) or {}).get("managed"):
            res.append({"node": x, "path": path, "next": None})
            return
        h = hops.get(x)
        if h is None:
            return
        if h["iface"]:
            res.append({"node": x, "path": path, "next": None})
        for ip in h["ips"]:
            to = amap.get(ip)
            if to is None:
                res.append({"node": x, "path": path, "next": ip})
            elif to != x:
                go(to, path + [to])
    go(nid, [nid])
    return res


def _edge(n):
    """Can this device be the exit? A switch that was not polled: no – the way goes on behind it."""
    return bool(n and (n.get("managed") or n.get("type") in EDGE_TYPES))


def internet_vrfs(topo):
    """VRFs besides the global table with a default route of their own (e.g. guests with their own internet line);
    not the management VRF."""
    out = set()
    for n in topo["nodes"]:
        if n.get("managed"):
            for v, lst in (n.get("rib") or {}).items():
                if v != "default" and not routing.is_mgmt_vrf(v) and _VRF_NAME.match(str(v)) and \
                        any(r.get("prefix") == "0.0.0.0/0" for r in lst or []):
                    out.add(v)
    return sorted(out)


def by_default_route(topo, amap=None, vrf="default"):
    """Exits according to the default routes: {"exits": {node: {"from": [...], "next": ip}}, "open": [...], "start": id}
    open: the trail ends at a switch that was not polled – the exit is somewhere behind it."""
    amap = amap or addr_map(topo)
    nodes = {n["id"]: n for n in topo["nodes"]}
    hops = default_hops(topo, vrf)
    table = [i for i in hops if (nodes[i].get("rib") or {}).get(vrf) is not None]
    routers = [i for i in hops if sum(1 for a in (nodes[i].get("interfaces_ip") or {}).values() if a) > 1]
    # a Layer 2 switch only knows the gateway of its management network – that may be another device than the exit
    # for the users; so it only counts if no router says anything
    for group in (table, routers, list(hops)):
        found, last, ends = {}, Counter(), []
        for i in group:
            for r in follow(i, hops, amap, nodes):
                if not _edge(nodes.get(r["node"])):
                    if r["node"] not in ends:
                        ends.append(r["node"])
                    continue
                e = found.setdefault(r["node"], {"from": [], "next": r["next"]})
                if i not in e["from"]:
                    e["from"].append(i)
                lm = next((x for x in reversed(r["path"]) if (nodes.get(x) or {}).get("managed")), None)
                if lm:
                    last[lm] += 1
        if found or ends:
            return {"exits": found, "open": ends, "start": last.most_common(1)[0][0] if last else None}
    return {"exits": {}, "open": [], "start": None}


# ---------------------------------------------------------------- evaluation
def _name(nodes, nid):
    n = nodes.get(nid) or {}
    return str(n.get("label") or n.get("hostname") or nid)


def _names(nodes, ids, top=3):
    return ", ".join(_name(nodes, i) for i in ids[:top]) + (f" and {len(ids) - top} more" if len(ids) > top else "")


def route_of(nid, hops, amap, nodes):
    """Where the default route of a device ends, in a form that can be saved and compared."""
    return sorted([r["node"], r["next"] or ""] for r in follow(nid, hops, amap, nodes))


def from_trace(topo, tr, amap=None):
    """Evaluate a saved traceroute against the current plan. -> {"reached": a public address answered, "public",
    "node": last device of the plan (None: one of "either"), "via_default": it is known from the default route only,
    "changed": the default route is no longer the one of the measurement, "seen": devices on the way,
    "silent" / "hidden": hops behind it without an answer / not in the plan, "hops"}"""
    nodes = {n["id"]: n for n in topo["nodes"]}
    if not tr or tr.get("from") not in nodes:
        return None
    amap = amap or addr_map(topo)
    hops = classify([dict(h, ips=list(h.get("ips") or [])) for h in tr.get("hops") or []], amap, own_public(topo))
    seen, last, pub = [tr["from"]], -1, None
    for i, h in enumerate(hops):
        if h["kind"] == "plan":
            seen.append(h["node"])
            last = i
        elif h["kind"] == "public":
            pub = i
            break
    gap = hops[last + 1:pub] if pub is not None else hops[last + 1:]
    res = {"reached": pub is not None, "public": hops[pub]["ips"][0] if pub is not None else None, "node": seen[-1],
           "via_default": False, "either": [], "seen": list(dict.fromkeys(seen)), "hops": hops,
           "silent": sum(1 for h in gap if h["kind"] == "none"),
           "hidden": sum(1 for h in gap if h["kind"] in ("private", "provider", "own"))}
    dh = default_hops(topo, tr.get("vrf") or "default")
    res["changed"] = any(route_of(i, dh, amap, nodes) != r for i, r in (tr.get("route") or {}).items())
    # Firewalls often do not answer, or do not even show up as a hop: the default route of the last device that
    # answered tells which device comes next. Several next hops: the traceroute does not tell which one it was
    p = res["node"]
    if res["reached"] and nodes[p].get("managed"):
        ends = {r["node"] for r in follow(p, dh, amap, nodes)} - (set(res["seen"]) - {p})
        if len(ends) > 1:
            res.update(node=None, either=sorted(ends))
        elif ends and ends != {p}:
            res.update(node=ends.pop(), via_default=True)
    return res


def when(iso):
    try:
        return f"{datetime.datetime.fromisoformat(iso):%Y-%m-%d %H:%M}"
    except (TypeError, ValueError):
        return "?"


def title(e):
    if e["status"] == "manual":
        return "Set by you"
    if e["status"] == "confirmed":
        return "Confirmed by traceroute" + (" + default route" if "default_route" in e["via"] else "")
    return "Presumed from the default route" if "default_route" in e["via"] else "Presumed from an older traceroute"


def _trace_text(nodes, tr, ev, dr, generated):
    x = ev["node"]
    t = [f"Traceroute from {_name(nodes, tr['from'])} to {tr.get('target')} ({when(tr.get('at'))}): the public address "
         f"{ev['public']} answered behind this device."]
    if ev["via_default"]:
        t.append(f"The device itself did not show up in the traceroute – the default route of "
                 f"{_name(nodes, ev['seen'][-1])} leads to it.")
    else:
        if x in dr["exits"]:
            t.append(f"The default route of {_names(nodes, dr['exits'][x]['from'])} leads here too.")
        if ev["hidden"]:
            t.append(f"{ev['hidden']} hop(s) with a private, own or provider address follow that are not in the plan.")
        if ev["silent"]:
            t.append(f"{ev['silent']} hop(s) behind it did not answer.")
    if tr.get("at") and generated and str(tr["at"]) < str(generated):
        t.append("Measured before the last scan.")
    return t


def firewalls(topo, nodes, state, exits, good, ev, dr, amap, vrf="default"):
    """The internet firewall(s): a firewall that is an exit itself, else the last firewall the traceroute passed, else
    the one the default route leads to. Set by hand: only those. Without an exit in the plan: none.
    -> [{"node", "status", "text", "title"}]"""
    if not exits:
        return []
    def is_fw(i):
        return (nodes.get(i) or {}).get("type") == "firewall"
    res = {i: {"node": i, "status": e["status"], "title": e["title"], "text": list(e["text"])}
           for i, e in exits.items() if is_fw(i)}

    def presumed(nid, frm, more=""):
        res.setdefault(nid, {"node": nid, "status": "presumed", "title": "Presumed from the default route",
                             "text": [f"The default route of {frm} leads here.{more}"]})
    ok = ev and ev["reached"] and not ev["changed"] and ev["node"]
    if ok and is_fw(ev["node"]):           # also if the cloud was moved to the router behind it
        res.setdefault(ev["node"], {"node": ev["node"], "status": "confirmed", "title": "Confirmed by traceroute",
                                    "text": _trace_text(nodes, good, ev, dr, topo.get("generated"))})
    elif ok:
        way = [i for i in ev["seen"] if is_fw(i)]             # the last one is the closest to the internet
        if way:
            res[way[-1]] = {"node": way[-1], "status": "confirmed", "title": "Confirmed by traceroute",
                            "text": [f"Traceroute from {_name(nodes, good['from'])} to {good.get('target')} "
                                     f"({when(good.get('at'))}): this firewall answered on the way to "
                                     f"{_name(nodes, ev['node'])}."]}
        else:
            hops = default_hops(topo, vrf)
            for i in reversed(ev["seen"]):
                fw = [x for r in follow(i, hops, amap, nodes) for x in r["path"] if is_fw(x)]
                for x in fw:
                    presumed(x, _name(nodes, i), " It did not answer the traceroute.")
                if fw:
                    break
    if not res:
        for i, e in dr["exits"].items():
            if is_fw(i):
                presumed(i, _names(nodes, e["from"]))
    return _fw_by_hand(res, state, nodes)


def _fw_by_hand(res, state, nodes):
    """{node: firewall} found -> list, with the firewalls removed / set by hand."""
    for i in state.get("fw_removed") or []:
        res.pop(i, None)
    manual = [i for i in state.get("fw_manual") or [] if i in nodes]
    if manual:
        res = {i: dict(res.get(i) or {}, node=i, status="manual", title="Set by you",
                       text=["You chose this device as the internet firewall."] + (res[i]["text"] if i in res else []))
               for i in manual}
    return sorted(res.values(), key=lambda e: (e["status"] == "presumed", e["node"]))


def clean(state):
    """Saved state -> only usable parts (a damaged or hand-edited internet.json must not keep the plan from loading)."""
    s = state if isinstance(state, dict) else {}
    out = {}
    for k in ("manual", "removed", "fw_manual", "fw_removed"):
        v = [x for x in s[k] if isinstance(x, str)] if isinstance(s.get(k), list) else []
        if v:
            out[k] = v
    def trace_ok(t):
        if not (isinstance(t, dict) and isinstance(t.get("from"), str) and isinstance(t.get("hops"), list) and
                all(isinstance(h, dict) and isinstance(h.get("n"), int) and isinstance(h.get("ips"), list) for h in t["hops"])):
            return None
        t = dict(t, hops=[{"n": h["n"], "ips": [str(i) for i in h["ips"]], "ms": h.get("ms"), "flag": h.get("flag")}
                          for h in t["hops"]])
        if not isinstance(t.get("route"), dict):
            t.pop("route", None)
        if t.get("vrf") in (None, "default") or not (isinstance(t["vrf"], str) and _VRF_NAME.match(t["vrf"])):
            t.pop("vrf", None)
        return t
    for k in ("trace", "good"):
        t = trace_ok(s.get(k))
        if t:
            out[k] = t
    gv = s.get("good_vrf") if isinstance(s.get("good_vrf"), dict) else {}
    gv = {v: t for v, t in ((v, trace_ok(t)) for v, t in gv.items()) if t and t.get("vrf") == v}
    if gv:
        out["good_vrf"] = gv
    pos = s.get("pos") if isinstance(s.get("pos"), dict) else {}
    pos = {k: v for k, v in pos.items() if isinstance(v, dict) and
           all(isinstance(v.get(c), (int, float)) for c in ("x", "y"))}
    if pos:
        out["pos"] = pos
    return out


def _vrf_exits(topo, nodes, amap, state, vrf):
    """Exits of one routing table (global or a VRF): default routes and the traceroutes in this VRF.
    -> (exits, ev, good, dr, last, tr)"""
    dr = by_default_route(topo, amap, vrf)
    tr = state.get("trace") if (state.get("trace") or {}).get("vrf", "default") == vrf else None
    saved = state.get("good") if vrf == "default" else (state.get("good_vrf") or {}).get(vrf)
    ev = last = from_trace(topo, tr, amap)
    good = tr
    if not (ev and ev["reached"] and ev["node"]):
        g = from_trace(topo, saved, amap)
        if g and g["reached"] and g["node"]:
            ev, good = g, saved
    exits = {}
    for nid, e in dr["exits"].items():
        text = [f"The default route of {_names(nodes, e['from'])} leads here."]
        if e["next"]:
            text.append(f"Its next hop {e['next']} is not in the plan.")
        elif not nodes[nid].get("managed"):
            text.append("The device itself was not polled.")
        exits[nid] = {"node": nid, "status": "presumed", "via": ["default_route"], "text": text}
    if ev and ev["reached"] and ev["changed"]:
        # e.g. a new firewall: what was measured then no longer proves anything
        was = (good.get("exit") or ev["node"]) if (good.get("exit") or ev["node"]) in nodes else None
        t = (f"The default route has changed since the last traceroute ({when(good.get('at'))}"
             + (f", then: {_name(nodes, was)}" if was else "") + ") – check again.")
        if not exits and was:
            exits[was] = {"node": was, "status": "presumed", "via": ["traceroute"], "text": []}
        for e in exits.values():
            e["text"].append(t)
    elif ev and ev["reached"] and not ev["node"]:
        for nid in ev["either"]:
            e = exits.setdefault(nid, {"node": nid, "status": "presumed", "via": ["default_route"], "text": []})
            e["text"].append(f"Traceroute from {_name(nodes, good['from'])} ({when(good.get('at'))}): the internet was "
                             f"reached through one of these devices: {_names(nodes, ev['either'], 6)} – none of them "
                             "answered, so it is open which one.")
    elif ev and ev["reached"]:
        x = ev["node"]
        # the traceroute shows the real way of its start device: a device it passes, or the one the default route of
        # the start device claims, is not the last one
        own = {r["node"] for r in follow(good["from"], default_hops(topo, vrf), amap, nodes)} if not ev["via_default"] else set()
        for nid in [i for i in exits if i != x and (i in ev["seen"] or i in own)]:
            exits.pop(nid)
        text = _trace_text(nodes, good, ev, dr, topo.get("generated"))
        if good is not tr and last:
            text.append(f"A later traceroute from {_name(nodes, tr['from'])} ({when(tr.get('at'))}) did not show the exit.")
        exits[x] = {"node": x, "status": "confirmed", "text": text,
                    "via": ["traceroute"] + (["default_route"] if ev["via_default"] or x in dr["exits"] else [])}
    elif ev:
        for e in exits.values():
            e["text"].append(f"Traceroute from {_name(nodes, tr['from'])} ({when(tr.get('at'))}): no public address answered.")
    for nid in set(state.get("removed") or []) - set(state.get("manual") or []):
        exits.pop(nid, None)
    return exits, ev, good, dr, last, tr


_RANK = {"manual": 0, "confirmed": 1, "presumed": 2}


def build(topo, state=None):
    """Everything the UI needs: exits (clouds), start device for the traceroute, the last traceroute.
    The global routing table and every VRF with a default route of its own (e.g. guests) are looked at separately;
    an exit found in a VRF carries its name."""
    state = clean(state)
    nodes = {n["id"]: n for n in topo["nodes"]}
    amap = addr_map(topo)
    manual = [i for i in state.get("manual") or [] if i in nodes]
    exits, fws, per = {}, {}, {}
    for vrf in ["default"] + internet_vrfs(topo):
        ex, ev, good, dr, last, tr = _vrf_exits(topo, nodes, amap, state, vrf)
        per[vrf] = (dr, last, tr)
        pre = "" if vrf == "default" else f"VRF {vrf}: "
        for nid, e in ex.items():
            e = dict(e, text=[pre + t for t in e["text"]])
            old = exits.get(nid)
            if old is None:
                exits[nid] = dict(e, vrfs=[vrf])
            else:
                old["vrfs"].append(vrf)
                old["via"] = list(dict.fromkeys(old["via"] + e["via"]))
                old["text"] += e["text"]
                if _RANK[e["status"]] < _RANK[old["status"]]:
                    old["status"] = e["status"]
        # the firewall in front of this exit; the exits set by hand count for the global table
        both = dict(ex, **{i: {"node": i, "status": "manual", "via": ["manual"], "title": "Set by you",
                               "text": ["You chose this device as the internet exit."]}
                           for i in manual if vrf == "default"})
        for e in both.values():
            e.setdefault("title", title(e))
        for f in firewalls(topo, nodes, {}, both, good, ev, dr, amap, vrf):
            f = dict(f, text=[pre + t for t in f["text"]])
            if f["node"] in fws:
                fws[f["node"]]["vrfs"].append(vrf)
                fws[f["node"]]["text"] += f["text"]
            else:
                fws[f["node"]] = dict(f, vrfs=[vrf])
    for nid in manual:
        old = exits.get(nid)
        exits[nid] = {"node": nid, "status": "manual", "via": ["manual"] + (old["via"] if old else []),
                      "vrfs": old["vrfs"] if old else ["default"],
                      "text": ["You chose this device as the internet exit."] + (old["text"] if old else [])}
    for e in exits.values():
        e["pos"] = (state.get("pos") or {}).get(e["node"])
        e["title"] = title(e)
    dr = per["default"][0]
    starts = [n["id"] for n in topo["nodes"] if n.get("managed") and n.get("ip") and n.get("type") != "wlc"]
    start = dr["start"] if dr["start"] in starts else next(
        (i for i in starts if nodes[i].get("type") == "router"), starts[0] if starts else None)
    vrfs = []
    for v in sorted({v for i in starts for v in node_vrfs(nodes[i])}):
        sv = [i for i in starts if v in node_vrfs(nodes[i])]
        d = per[v][0] if v in per else {"start": None}
        vrfs.append({"vrf": v, "starts": sv, "start": d["start"] if d["start"] in sv else sv[0],
                     "default_route": v in per})
    out = {"exits": sorted(exits.values(), key=lambda e: (_RANK[e["status"]] == 2, e["node"])),
           "start": start, "start_default": start is not None and dr["start"] == start, "starts": starts, "vrfs": vrfs,
           "open": dr["open"], "changed": any(state.get(k) for k in ("manual", "removed", "fw_manual", "fw_removed")),
           "trace": None, "firewalls": _fw_by_hand(fws, state, nodes)}
    tr = state.get("trace")
    if tr:
        last = from_trace(topo, tr, amap)
        ok = bool(last and last["reached"])
        out["trace"] = dict(tr, hops=last["hops"] if last else classify([dict(h) for h in tr["hops"]], amap, own_public(topo)),
                            reached=ok, node=last["node"] if ok else None, either=last["either"] if ok else [],
                            changed=bool(ok and last["changed"]), vrf=tr.get("vrf") or "default")
    return out


# ---------------------------------------------------------------- changes by hand
def change(state, action, node=None, to=None, pos=None):
    """New state: set (exit on this device), remove, move (node -> to), auto (forget all manual changes), place.
    Internet firewall: fw_set (this one too), fw_only (this one instead of the others), fw_remove."""
    st = clean(state)
    fw = action in ("fw_set", "fw_only", "fw_remove")
    km, kr = ("fw_manual", "fw_removed") if fw else ("manual", "removed")
    manual, removed = list(st.get(km) or []), list(st.get(kr) or [])

    def add(x):
        if x not in manual:
            manual.append(x)
        if x in removed:
            removed.remove(x)

    def drop(x):
        if x in manual:
            manual.remove(x)
        if x not in removed:
            removed.append(x)
    if action == "auto":
        manual, removed = [], []
        st.pop("fw_manual", None)
        st.pop("fw_removed", None)
    elif action == "place":         # position of the cloud relative to its device
        try:
            p = {"x": round(float(pos["x"])), "y": round(float(pos["y"]))}
        except (TypeError, KeyError, ValueError, OverflowError):
            raise ValueError("Invalid position.") from None
        st["pos"] = dict(st.get("pos") or {}, **{node: p})
    elif action == "fw_only":
        manual = []
        add(node)
    elif action in ("set", "fw_set"):
        add(node)
    elif action in ("remove", "fw_remove"):
        drop(node)
    elif action == "move":
        if not to:
            raise ValueError("No device selected.")
        drop(node)
        add(to)
    else:
        raise ValueError("Unknown action.")
    for k, v in ((km, manual), (kr, removed)):
        if v:
            st[k] = v
        else:
            st.pop(k, None)
    return st


def with_trace(state, tr, topo):
    """State with a new traceroute ('trace'); 'good' is the last one that showed the exit – a later one without an
    answer (other switch, blocked) does not undo what was found. An exit it confirms is shown again even if it was
    removed by hand before – unless the user chose another device: that choice wins."""
    nodes, amap = {n["id"]: n for n in topo["nodes"]}, addr_map(topo)
    vrf = tr.get("vrf") or "default"
    ev = from_trace(topo, tr, amap)
    if ev:         # the default routes this result relies on: if they change later, it proves nothing any more
        dh, at = default_hops(topo, vrf), {tr["from"], ev["seen"][-1]}
        tr = dict(tr, route={i: route_of(i, dh, amap, nodes) for i in sorted(at)}, exit=ev["node"] if ev["reached"] else None)
    st = dict(clean(state), trace=tr)
    if ev and ev["reached"] and ev["node"]:
        if vrf == "default":
            st["good"] = tr
        else:       # a traceroute of the guests does not replace the one of the global table
            st["good_vrf"] = dict(st.get("good_vrf") or {}, **{vrf: tr})
        if not st.get("manual"):
            st["removed"] = [i for i in st.get("removed") or [] if i != ev["node"]]
    return st


# ---------------------------------------------------------------- running the traceroute
class Jobs:
    """Traceroutes in the background; the UI polls status()."""

    def __init__(self):
        self.jobs = {}
        self.lock = threading.Lock()

    def start(self, discovery, node, target, topo, save, done, vrf=None):
        """save(trace) is called with the result (not after Stop), done() always at the end."""
        target, amap, own, vrf = check_target(target), addr_map(topo), own_public(topo), check_vrf(vrf, node)
        with self.lock:
            now = time.time()
            for k in [k for k, j in self.jobs.items() if now - j["t0"] > JOB_TTL]:
                self.jobs.pop(k)
            job = {"id": uuid.uuid4().hex[:12], "t0": now, "t1": None, "state": "login", "from": node["id"],
                   "target": target, "vrf": vrf, "command": None, "hops": [], "error": None, "reason": None,
                   "stop": threading.Event()}
            self.jobs[job["id"]] = job

        def work():
            end = "done"
            try:
                self._run(discovery, node, job, amap, own)
                if not job["stop"].is_set():
                    save({"from": node["id"], "target": target, "command": job["command"], **({"vrf": vrf} if vrf else {}),
                          "at": datetime.datetime.now().isoformat(timespec="seconds"),
                          "hops": [{k: h[k] for k in ("n", "ips", "ms", "flag")} for h in job["hops"]]})
            except SessionError as e:
                job.update(error=str(e), reason=e.reason)
                end = "error"
            except Exception as e:
                log.warning("traceroute on %s failed: %s", node["id"], e)
                job["error"] = str(e) if isinstance(e, (ValueError, RuntimeError)) else f"{e.__class__.__name__}: {e}"
                end = "error"
            finally:
                try:
                    discovery.close()
                except Exception:
                    pass
                done()
            job["t1"] = time.time()
            job["state"] = "stopped" if job["stop"].is_set() else end      # last: the UI loads the plan now
        threading.Thread(target=work, daemon=True).start()
        return job

    @staticmethod
    def _run(discovery, node, job, amap, own=()):
        stop, text = job["stop"], ""

        def enough():      # a public address answered: the rest of the way is of no interest
            return stop.is_set() or any(h["kind"] == "public" or job["target"] in h["ips"] for h in job["hops"])
        with discovery.session(node["ip"], node["id"]) as s:
            for cmd, seconds in commands(job["target"], node.get("os") == "nxos", job.get("vrf")):
                if stop.is_set():
                    return
                job.update(state="running", command=cmd)
                text = ""
                for part in s.stream(cmd, seconds, enough):
                    text += part
                    job["hops"] = classify(parse_hops(text, running=True), amap, own)
                if job["hops"] or stop.is_set():
                    return
                if not re.search(r"% ?(Invalid|Incomplete|Ambiguous|Unrecognized)|Syntax error", text, re.I):
                    break
        if re.search(r"authoriz|permission denied", text, re.I):
            raise RuntimeError(f"{node['id']}: this user is not allowed to run traceroute (command authorization).")
        first = next((x.strip() for x in text.splitlines() if x.strip().startswith("%")), "")
        raise RuntimeError(f"{node['id']}: the traceroute gave no result" + (f" ({first[:120]})" if first else "."))

    def get(self, jid):
        with self.lock:
            return self.jobs.get(str(jid or ""))

    @staticmethod
    def status(job):
        return {"job": job["id"], "state": job["state"], "from": job["from"], "target": job["target"], "vrf": job.get("vrf"),
                "command": job["command"], "hops": job["hops"], "error": job["error"], "reason": job["reason"],
                "max_hops": MAX_HOPS, "seconds": round((job["t1"] or time.time()) - job["t0"])}
