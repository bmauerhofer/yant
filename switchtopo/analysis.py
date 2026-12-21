"""Analysis: STP (VLAN groups, root/backup, port roles, events, warnings), VTP, PoE, L3, loops, stacks, errors, FHRP."""
import re as _re_mod

from . import parsers as P
from .ifnames import short

DEFAULT_PRIO = 32768
INFRA_TYPES = {"switch", "router"}  # ports towards these neighbours determine the STP topology


def _switch_ports(topo):
    """{node: {ifname: neighbour}} for all links between switches."""
    nodes = {n["id"]: n for n in topo["nodes"]}
    out = {}
    for l in topo["links"]:
        a, b = nodes.get(l["a"]), nodes.get(l["b"])
        if not a or not b or l["a"] == l["b"]:   # a self-loop is not an inter-switch link
            continue
        if a.get("managed") and b.get("type") in INFRA_TYPES:
            out.setdefault(a["id"], {})[l["a_if"]] = b["id"]
        if b.get("managed") and a.get("type") in INFRA_TYPES:
            out.setdefault(b["id"], {})[l["b_if"]] = a["id"]
    return out


def _all_ports(topo):
    out = {}
    for l in topo["links"]:
        if l.get("inferred") and "stp" not in (l.get("protocols") or []):
            continue
        out.setdefault(l["a"], {})[l["a_if"]] = l["b"]
        out.setdefault(l["b"], {})[l["b_if"]] = l["a"]
    return out


def _sort_key(k):
    return (1, int(k[3:])) if k.startswith("MST") else (0, int(k))


STP_GUIDE = "https://www.cisco.com/c/en/us/support/docs/lan-switching/spanning-tree-protocol/10556-16.html"
STP_GUIDE_TXT = "Cisco: Troubleshoot STP Problems and Related Design Considerations"
ERR_GUIDE = "https://www.cisco.com/c/en/us/support/docs/switches/catalyst-6500-series-switches/12027-53.html"
ERR_GUIDE_TXT = "Cisco: Troubleshoot Switch Port and Interface Problems"


def _detail(facts, why, fix=None, source=None, url=None):
    """Expandable explanation of a finding: what was found, why it matters, what to do, where it is written."""
    return {"facts": facts, "why": why, "fix": fix, "source": source, "url": url}


def analyze_stp(topo, tiers=None, tc_warn=20, tc_window=86400):
    tiers = tiers or {}
    # devices without spanning tree (e.g. a C9800 wireless controller) take no part in the STP analysis
    sw = [n for n in topo["nodes"] if n.get("managed") and n.get("stp")
          and (n["stp"].get("mode", "unknown") != "unknown" or n["stp"].get("instances"))]
    isl = _switch_ports(topo)
    allp = _all_ports(topo)
    by_mac = {}
    for n in sw:
        for inst in n["stp"]["instances"].values():
            if inst.get("bridge_mac"):
                by_mac[inst["bridge_mac"]] = n["id"]

    modes = {n["id"]: n["stp"].get("mode", "unknown") for n in sw}
    keys = sorted({k for n in sw for k in n["stp"]["instances"]}, key=_sort_key)

    per_key = {}
    for k in keys:
        present = [n for n in sw if k in n["stp"]["instances"]]
        root = None
        root_mac = None
        for n in present:
            i = n["stp"]["instances"][k]
            if i.get("is_root"):
                root = n["id"]
            root_mac = root_mac or i.get("root_mac")
        if not root and root_mac:
            root = by_mac.get(root_mac)
        prios = {n["id"]: n["stp"]["instances"][k].get("priority", DEFAULT_PRIO) for n in present}
        roles = {}
        for n in present:
            ports = n["stp"]["instances"][k]["ports"]
            for ifn in isl.get(n["id"], {}):
                if ifn in ports:
                    p = ports[ifn]
                    roles.setdefault(n["id"], {})[ifn] = {"role": p["role"], "state": p["state"], "cost": p.get("cost")}
        sig = (root or f"extern:{root_mac}",
               tuple(sorted(prios.items())),
               tuple(sorted((nid, ifn, r["role"], r["state"]) for nid, rr in roles.items() for ifn, r in rr.items())))
        per_key[k] = {"sig": sig, "root": root, "root_mac": root_mac, "prios": prios, "roles": roles,
                      "present": [n["id"] for n in present]}

    groups_map = {}
    for k in keys:
        groups_map.setdefault(per_key[k]["sig"], []).append(k)

    groups, root_findings = [], []
    for sig, ks in sorted(groups_map.items(), key=lambda x: _sort_key(x[1][0])):
        first = per_key[ks[0]]
        mst = ks[0].startswith("MST")
        if mst:
            vl = []
            for n in sw:
                for k in ks:
                    vl += n["stp"]["instances"].get(k, {}).get("vlans", [])
            label = ", ".join(ks) + (f" · VLAN {P.compress_ranges(vl)}" if vl else "")
            vlans = sorted(set(vl))
        else:
            vlans = sorted(int(k) for k in ks)
            label = P.compress_ranges(vlans)
        root = first["root"]
        prios = first["prios"]
        cand = sorted(((p, _mac(sw, nid, ks[0]), nid) for nid, p in prios.items() if nid != root))
        backup = cand[0][2] if cand else None
        backup_cfg = bool(cand) and cand[0][0] < DEFAULT_PRIO

        warn = []
        if not root:
            warn.append(f"The root bridge is outside the discovered network (MAC {first['root_mac']}). "
                        "Possibly a foreign device.")
        elif prios.get(root, DEFAULT_PRIO) >= DEFAULT_PRIO:
            warn.append(f"No root priority is configured for VLAN {label}. {root} is root because it has the "
                        "lowest MAC address.")
        if root and tiers.get(root, 1) >= 3:
            warn.append(f"Root bridge {root} is an access switch.")
            p = prios.get(root, DEFAULT_PRIO)
            cmd = (f"spanning-tree mst {', '.join(ks)} priority 4096 (8192 on the second)" if mst else
                   f"spanning-tree vlan {label} root primary (root secondary on the second)")
            root_findings.append({"level": "warn", "text": f"STP {'MST ' + ', '.join(ks) if mst else 'VLAN ' + label}: "
                                  f"root bridge {root} is an access switch", "nodes": [root], "detail": _detail(
                f"Root {root} (priority {p}{', not configured' if p >= DEFAULT_PRIO else ''}) · backup root "
                f"{backup or 'none'}{' (configured)' if backup_cfg else ''}",
                "All traffic between the distribution switches and the other access switches is drawn across this "
                "access switch: its uplinks become transit links, and a reload or a new switch with a lower MAC "
                "changes the whole STP topology.",
                f"Make the core/distribution pair root and backup root: {cmd}.", STP_GUIDE_TXT, STP_GUIDE)})
        if root and not backup_cfg and len(prios) > 1:
            warn.append("No backup root configured (all other switches have the default priority).")

        # topology changes
        events = []
        hot = {}
        for n in sw:
            best = None
            for k in ks:
                i = n["stp"]["instances"].get(k)
                if not i or not i.get("tc_count"):
                    continue
                e = {"node": n["id"], "vlan": k, "count": i["tc_count"], "age": i.get("tc_age"),
                     "from": i.get("tc_from")}
                events.append(e)
                if i["tc_count"] >= tc_warn and (i.get("tc_age") or 0) <= tc_window:
                    if best is None or e["count"] > best["count"]:
                        best = e
            if best:
                edge = best["from"] and best["from"] not in allp.get(n["id"], {})
                pf = None
                inst = n["stp"]["instances"][best["vlan"]]
                if best["from"] in inst["ports"]:
                    pf = inst["ports"][best["from"]].get("portfast")
                if edge:
                    hot[n["id"]] = best
                    msg = (f"{n['id']} {short(best['from'])}: {best['count']} topology changes in VLAN "
                           f"{best['vlan']}, last one {P.fmt_age(best['age'])}.")
                    if pf is False:
                        msg += " The port is an edge port without PortFast. Check PortFast/BPDU guard."
                    warn.append(msg)
        events.sort(key=lambda e: (e["age"] is None, e["age"] or 0))
        logs = []
        for n in sw:
            for lg in n.get("stp_log") or []:
                if lg.get("facility", "SPANTREE").startswith("SPANTREE") and _log_matches(lg["message"], vlans, ks):
                    logs.append(dict(lg, node=n["id"]))

        groups.append({
            "id": "g" + str(len(groups)), "label": label, "keys": ks, "vlans": vlans, "mst": mst,
            "root": root, "root_mac": first["root_mac"], "backup": backup, "backup_configured": backup_cfg,
            "priorities": prios, "roles": first["roles"], "present": first["present"],
            "hot": hot, "events": events[:30], "logs": logs[-30:], "warnings": warn,
        })

    glob = _mst_region_warnings(topo, sw)
    if len(set(modes.values())) > 1:
        glob.append("Different STP modes in the network: " +
                    ", ".join(f"{k}={v}" for k, v in sorted(modes.items())))
    return {"modes": modes, "mode_consistent": len(set(modes.values())) <= 1,
            "mode": next(iter(modes.values()), None) if len(set(modes.values())) == 1 else "mixed",
            "groups": groups, "warnings": glob, "root_findings": root_findings}


def _mst_region_warnings(topo, sw):
    """Neighbouring MST switches must be in the same MST region (same name, revision and VLAN-to-instance
    mapping) - otherwise the link becomes a region boundary and the port gets the role 'master'/boundary."""
    out = []
    by = {n["id"]: n for n in sw}
    seen = set()
    for l in topo["links"]:
        a, b = by.get(l["a"]), by.get(l["b"])
        if not a or not b or a is b or (a["stp"].get("mode") != "mst" or b["stp"].get("mode") != "mst"):
            continue
        ca, cb = a["stp"].get("mst_config"), b["stp"].get("mst_config")
        if not ca or not cb:
            continue
        pair = tuple(sorted([a["id"], b["id"]]))
        if pair in seen:
            continue
        seen.add(pair)
        diff = []
        if ca.get("name") != cb.get("name"):
            diff.append(f"region name '{ca.get('name') or ''}' vs. '{cb.get('name') or ''}'")
        if ca.get("revision") != cb.get("revision"):
            diff.append(f"revision {ca.get('revision')} vs. {cb.get('revision')}")
        inst = sorted(i for i in set(ca["mapping"]) | set(cb["mapping"]) if ca["mapping"].get(i) != cb["mapping"].get(i))
        if inst:
            diff.append("VLAN-to-instance mapping differs for " + ", ".join(f"MST{i}" for i in inst))
        if diff:
            out.append(f"MST region mismatch between {a['id']} and {b['id']} ({short(l['a_if'])} – {short(l['b_if'])}): "
                       + "; ".join(diff) + ". The link is an MST region boundary (port role Master/Boundary) – "
                       "check 'show spanning-tree mst configuration' on both switches.")
    return out


def _mac(sw, nid, k):
    for n in sw:
        if n["id"] == nid:
            return n["stp"]["instances"].get(k, {}).get("bridge_mac", "ffff.ffff.ffff")
    return "ffff.ffff.ffff"


def _log_matches(msg, vlans, keys):
    import re
    m = re.search(r"vlan\s*(\d+)", msg, re.I)
    if m:
        return int(m.group(1)) in vlans
    m = re.search(r"MST\d+", msg)
    if m:
        return m.group(0) in keys
    return True


def analyze_vtp(topo):
    sw = [n for n in topo["nodes"] if n.get("managed") and n.get("vtp")]
    info = {n["id"]: n["vtp"] for n in sw}
    warn = []
    risky = []
    domains = {v.get("domain") for v in info.values() if v.get("mode") != "off"}
    if len(domains) > 1:
        warn.append("Several VTP domains: " + ", ".join(sorted(str(d) for d in domains)))
    versions = {v.get("version") for v in info.values()}
    if len(versions) > 1:
        warn.append("Different VTP versions: " + ", ".join(sorted(str(x) for x in versions)))
    by_dom = {}
    for nid, v in info.items():
        v["primary"] = _vtp_primary(v)
        by_dom.setdefault(v.get("domain"), []).append((nid, v))
    for dom, lst in by_dom.items():
        # VTPv3: VLAN changes only on the primary server – without one the VLAN database is frozen
        v3 = [v for _, v in lst if str(v.get("version")) == "3" and v.get("mode") not in ("off", "transparent")]
        if v3 and not any(v["primary"] for _, v in lst) and not any(_vtp_known_primary(v) for v in v3):
            warn.append(f"Domain {dom}: VTP version 3 without a primary server – VLANs can only be changed after "
                        "'vtp primary' on a server.")
        prim = [(nid, v) for nid, v in lst if v["primary"]]
        if len(prim) > 1:
            warn.append(f"Domain {dom}: several VTPv3 primary servers ({', '.join(n for n, _ in prim)}).")
        foreign = set()     # VTPv3: other primary ID – updates are rejected in both directions
        if prim:
            norm = lambda x: _re.sub(r"[^0-9a-f]", "", (x or "").lower())
            pid = norm(prim[0][1].get("primary_id") or prim[0][1].get("device_id"))
            for nid, v in lst:
                if _vtp_known_primary(v) and pid and norm(v["primary_id"]) != pid:
                    foreign.add(nid)
                    warn.append(f"{nid} knows a different VTPv3 primary server ({v['primary_id']}"
                                + (f", {v['primary_description']}" if v.get("primary_description") else "")
                                + f") than {prim[0][0]} – it neither accepts nor sends VLAN updates within the domain "
                                "(primary ID conflict).")
        servers = [v.get("revision", 0) for _, v in lst if v.get("mode") in ("server", "primary server")]
        if not servers:
            if any(v.get("mode") == "client" for _, v in lst):
                warn.append(f"Domain {dom}: no VTP server found.")
            continue
        smax = max(servers)
        for nid, v in lst:
            if v.get("mode") in ("client", "server") and v.get("revision", 0) > smax and nid not in foreign:
                risky.append(nid)
                warn.append(f"{nid} ({v.get('mode')}) has configuration revision {v.get('revision')}, higher than the server "
                            f"({smax}). If this switch is reconnected, it can overwrite the VLAN database of the "
                            "domain.")
            if v.get("mode") == "client" and v.get("revision", 0) < smax and nid not in foreign:
                warn.append(f"{nid}: configuration revision {v.get('revision')} < server {smax} (not synchronised?).")
    return {"nodes": info, "warnings": warn, "risky": risky}


def analyze_ntp(topo):
    """NTP sync status per polled device (from the prefix of 'show clock detail' / NX-OS 'show ntp peer-status').
    status: ok | lost | never | unknown (no data, e.g. polled with an older version)."""
    nodes, warn = {}, []
    counts = {"ok": 0, "lost": 0, "never": 0, "unknown": 0}
    for n in sorted((n for n in topo["nodes"] if n.get("managed")), key=lambda n: str(n["id"])):
        t = n.get("ntp") or {}
        st = t.get("status") if t.get("status") in ("ok", "lost", "never") else "unknown"
        counts[st] += 1
        src = t.get("source")
        nodes[n["id"]] = {"status": st, "source": src, "clock": n.get("clock"), "sync_peer": t.get("sync_peer"),
                          "peers": t.get("peers")}
        if st == "never":
            warn.append({"node": n["id"], "level": "crit",
                         "text": f"{n['id']}: clock was never synchronised"
                                 + (f" – time source {src}" if src else " – no time source")
                                 + ", log and event times are unreliable"})
        elif st == "lost":
            warn.append({"node": n["id"], "level": "warn",
                         "text": f"{n['id']}: NTP synchronisation lost – the clock is running free"})
    return {"nodes": nodes, "warnings": warn, "counts": counts}


def _vtp_known_primary(v):
    pid = (v.get("primary_id") or "").strip().lower()
    return bool(pid) and set(pid.replace(".", "").replace(":", "")) != {"0"}


def _vtp_primary(v):
    """VTPv3 primary server: mode 'primary server' or primary ID = own device ID."""
    if v.get("mode") == "primary server":
        return True
    if v.get("mode") != "server" or not _vtp_known_primary(v):
        return False
    norm = lambda x: _re.sub(r"[^0-9a-f]", "", (x or "").lower())
    return bool(v.get("device_id")) and norm(v["primary_id"]) == norm(v["device_id"])


def _vtp_vlan_diff(vtp, vlans):
    """Compare the VLAN database of clients with that of the server of the same domain."""
    from .parsers import expand_ranges, compress_ranges
    for dom in {v.get("domain") for v in vtp["nodes"].values()}:
        members = {nid: v for nid, v in vtp["nodes"].items() if v.get("domain") == dom}
        servers = [nid for nid, v in members.items() if v.get("mode") in ("server", "primary server")
                   and (vlans.get(nid) or {}).get("ids")]
        if not servers:
            continue
        ref = set(expand_ranges(vlans[servers[0]]["ids"]))
        for nid, v in members.items():
            if v.get("mode") != "client" or not (vlans.get(nid) or {}).get("ids"):
                continue
            mine = set(expand_ranges(vlans[nid]["ids"]))
            plus, minus = sorted(mine - ref), sorted(ref - mine)
            if plus or minus:
                t = f"{nid}: VLAN database differs from server {servers[0]}"
                if plus:
                    t += f" – additional {compress_ranges(plus)}"
                if minus:
                    t += f" – missing {compress_ranges(minus)}"
                vtp["warnings"].append(t)
    return vtp


# ---------------------------------------------------------------- device kind (shape + icon in the plan)
_ROUTER_PLAT = _re_mod.compile(r"^(?:cisco\s*)?(?:ISR|ASR|CSR|C8\d{3}|C8\d{2}[A-Z]|C11\d\d|C1\d{3}-|IR\d{3,4}|"
                               r"CISCO(?:19|28|29|38|39)\d\d|ISRv|vEdge|ENCS)", _re_mod.I)


def device_kind(n):
    """What the plan draws: sw (L2 switch), l3 (switch that routes), router, fw, ap, phone, unm (unmanaged
    switch, inferred), hub, other. Colors stay for the status; the kind changes shape and icon only."""
    t = n.get("type")
    if t == "ap":
        return "ap"
    if t in ("firewall", "gateway"):
        return "fw"
    if t == "phone":
        return "phone"
    if t == "wlc":
        return "wlc"
    if t == "hub":
        return "hub"
    if t in ("unmanaged", "stp_switch"):
        return "unm"
    if t == "router" or (t in ("switch", "unknown") and _ROUTER_PLAT.search(n.get("platform") or "")):
        return "router"
    if t == "switch":
        if n.get("managed"):
            svis = [i for i, a in (n.get("interfaces_ip") or {}).items() if a and i.startswith("Vlan")]
            routed = [i for i, a in (n.get("interfaces_ip") or {}).items()
                      if a and not i.startswith(("Vlan", "Loopback", "mgmt", "GigabitEthernet0/0", "Null", "Tunnel"))]
            if n.get("routing_protos") or len(svis) >= 2 or routed:
                return "l3"
            return "sw"
        # not polled: CDP capability "Router" says nothing – IOS-XE has 'ip routing' on by default
        return "sw"
    return "other"


def analyze(topo, tiers=None, tc_warn=20, poe_warn=80, poe_crit=90, err_prev=None, err_cfg=None,
            loop_cfg=None, loop_prev=None, loop_acks=None):
    from . import hardware, routing, views
    vlans = analyze_vlans(topo)
    stp = analyze_stp(topo, tiers, tc_warn)
    kinds = {n["id"]: device_kind(n) for n in topo["nodes"]}
    stacks = analyze_stacks(topo)
    trunks = views.analyze_trunks(topo, kinds, stp)
    l3 = analyze_l3(topo)
    loops = analyze_loops(topo, stp, cfg=loop_cfg, prev_events=loop_prev, acks=loop_acks)
    errors = analyze_errors(topo, err_prev, err_cfg)
    _loop_details(loops)
    lldp = analyze_lldp(topo)
    _error_details(errors)
    return {"routing": routing.analyze(topo, l3), "loops": loops, "stacks": stacks,
            "errors": errors,"stp": stp, "vtp": _vtp_vlan_diff(analyze_vtp(topo), vlans),
            "poe": analyze_poe(topo, poe_warn, poe_crit),
            "ntp": analyze_ntp(topo),
            "hardware": hardware.analyze(topo),
            "l3": l3,
            "fhrp": analyze_fhrp(topo, stp, (loop_cfg or {}).get("window_hours", 24)),
            "vpc": analyze_vpc(topo),
            "lldp": lldp,
            "vlans": vlans,
            "kinds": kinds,
            "trunks": trunks,
            "uplinks": views.analyze_uplinks(topo, kinds, trunks),
            "redundancy": views.analyze_redundancy(topo, kinds, tiers, stacks),
            "inventory": views.inventory(topo, kinds, stacks),
            "link_warnings": [dict(link=l["id"], a=l["a"], b=l["b"], text=w)
                              for l in topo["links"] for w in l.get("warnings", [])]}


def analyze_lldp(topo):
    """Polled switches on which LLDP is not running: devices of other vendors (they often speak LLDP only) are
    not visible there. One note for all of them."""
    off = sorted(n["id"] for n in topo["nodes"] if n.get("managed") and n.get("lldp_off")
                 and n.get("type") not in ("wlc", "ap"))
    if not off:
        return {"off": [], "warnings": []}
    nx = [n for n in topo["nodes"] if n["id"] in off and n.get("os") == "nxos"]
    names = ", ".join(off[:6]) + (f" and {len(off) - 6} more" if len(off) > 6 else "")
    fix = ("'lldp run' (IOS / IOS-XE)" + (", 'feature lldp' (NX-OS)" if nx else "")
           + ". LLDP only sends and receives – it changes nothing else on the switch.")
    return {"off": off, "warnings": [{"level": "info", "nodes": off,
        "text": f"LLDP not running on {len(off)} switch(es) – devices of other vendors are not visible there",
        "detail": _detail(f"show lldp neighbors: LLDP is not enabled on {names} · CDP works",
                          "Switches, access points, phones or servers of other vendors usually speak LLDP only, not "
                          "CDP. Behind these switches YANT cannot draw them, nor the switches behind them.", fix)}]}


def _loop_details(loops):
    """Details for the loop areas of the findings list: the evidence, why it matters, what to do."""
    for a in (loops or {}).get("areas") or []:
        ev = [str(e) for e in a.get("evidence") or []]
        txt = " ".join(ev).lower()
        if a.get("level") == "loop":
            if "bpdu filter enabled" in txt:
                fix = ("Remove 'spanning-tree bpdufilter enable' on the named port(s) – STP must be able to see the loop "
                       "and block a port. On access ports use 'spanning-tree bpduguard enable' instead.")
            elif "self-loop" in str(a.get("title")).lower() or "looped port" in txt:
                fix = ("Remove the cable between the two ports, or the hub / unmanaged switch connected to both. "
                       "'spanning-tree bpduguard enable' on access ports switches such a port off at once.")
            else:
                fix = ("Find the redundant path STP does not block (BPDU filter, 'no spanning-tree vlan', hub or media "
                       "converter without STP) and remove it. 'spanning-tree bpduguard enable' and 'storm-control' on "
                       "access ports limit the damage.")
            why = ("Frames circle without end: broadcasts and unknown unicast multiply, MAC addresses flap between "
                   "ports, the CPU load rises – the VLAN can fail completely.")
        else:
            fix = ("Find the device on the port and remove it or connect it correctly, then 'shutdown' / "
                   "'no shutdown' on the port (or 'errdisable recovery cause …').")
            why = ("A protection feature (BPDU guard, loop guard, root guard, …) switched the port off: it stopped a "
                   "loop or a foreign switch on an edge port. The device behind the port has no connection.")
        a["detail"] = _detail(ev[:5], why, fix, STP_GUIDE_TXT, STP_GUIDE)


def _error_details(errors):
    """Details per device with interface errors: the ports and counters, cause and next steps."""
    rows = (errors or {}).get("interfaces") or []
    for nid, e in ((errors or {}).get("nodes") or {}).items():
        mine = [r for r in rows if r.get("node") == nid and r.get("level") in ("crit", "warn")]
        if not mine:
            continue
        facts = [f"{short(r['interface'])}: "
                 + "; ".join(r.get("issues") or []) for r in mine[:5]]
        if len(mine) > 5:
            facts.append(f"… and {len(mine) - 5} more port(s)")
        c = lambda k: any((r.get("counters") or {}).get(k) for r in mine)   # noqa: E731
        why, fix = [], []
        if c("late_collisions") or c("collisions"):
            why.append("Late collisions almost always mean a duplex mismatch (one side half, the other full duplex) "
                       "or a cable that is too long.")
            fix.append("set speed/duplex the same on both ends (both auto, or both fixed)")
        if c("crc") or c("frame") or c("runts"):
            why.append("CRC / frame errors are frames damaged on the wire: patch cable, patch panel, SFP/optics or a "
                       "dirty fibre. Damaged frames are dropped – retransmits and slow applications.")
            fix.append("replace the patch cable and check the SFP/optics on both ends (show interfaces transceiver)")
        if c("input_drops") or c("output_drops") or c("overrun") or c("ignored"):
            why.append("Drops / overruns mean the port or the buffers are overloaded – not a cable problem.")
            fix.append("check the load of the port and the QoS / buffer settings")
        if not why:
            why.append("The port counts errors – the counters show which ones.")
        fix.append("then 'clear counters' on the port and watch whether the counter keeps growing")
        e["detail"] = _detail(facts, " ".join(why), (lambda t: t[:1].upper() + t[1:])("; ".join(fix)) + ".", ERR_GUIDE_TXT, ERR_GUIDE)


# ---------------------------------------------------------------- PoE
import re as _re

POE_PROBLEM_STATES = {"faulty", "power-deny", "err-disable", "errdisable", "denied"}
_POE_PROBLEM_HINT = {"power-deny": "power budget insufficient or class too high", "faulty": "check cable/device",
                     "err-disable": "port is err-disabled", "errdisable": "port is err-disabled"}


def poe_device_type(dev, neighbor_type=None):
    d = dev or ""
    if neighbor_type == "ap" or _re.search(r"AIR-|C91\d\d|CW91|AP\d{3,}|\bAP\b|Access ?Point", d, _re.I):
        return "Access Point"
    if neighbor_type == "phone" or _re.search(r"phone|SEP[0-9A-F]{6}|Telefon", d, _re.I):
        return "IP phone"
    if _re.search(r"AXIS|camera|kamera|hikvision|mobotix|bosch|dahua|meraki mv", d, _re.I):
        return "Camera"
    if not d or _re.fullmatch(r"ieee ?pd", d, _re.I):
        return "Unknown (IEEE PD)"
    return "Other"


def _member(ifname):
    m = _re.search(r"(\d+)/\d+/\d+$", ifname or "")
    return m.group(1) if m else "1"


def analyze_poe(topo, warn_pct=80, crit_pct=90):
    nodes = {n["id"]: n for n in topo["nodes"]}
    neigh = {}
    for l in topo["links"]:
        neigh[(l["a"], l["a_if"])] = l["b"]
        neigh[(l["b"], l["b_if"])] = l["a"]
    switches, no_poe, warnings = [], [], []
    top, by_type = [], {}
    for n in topo["nodes"]:
        if not n.get("managed"):
            continue
        poe = n.get("poe") or {}
        if not poe.get("supported"):
            no_poe.append(n["id"])
            continue
        ports = []
        for p in poe["ports"]:
            nb = neigh.get((n["id"], p["interface"]))
            nbt = nodes.get(nb, {}).get("type") if nb else None
            q = dict(p, neighbor=nb, type=poe_device_type(p["device"] or (nb or ""), nbt),
                     member=_member(p["interface"]))
            q["near_max"] = p["oper"] == "on" and p["max"] > 0 and p["power"] >= 0.9 * p["max"]
            q["problem"] = p["oper"] in POE_PROBLEM_STATES
            ports.append(q)
        mods = []
        for m in poe["modules"]:
            pct = round(100 * m["used"] / m["available"], 1) if m["available"] else 0
            on = [p for p in ports if p["member"] == m["module"] and p["oper"] == "on"]
            mods.append(dict(m, pct=pct, ports_on=len(on),
                             status="crit" if pct >= crit_pct else "warn" if pct >= warn_pct else "ok"))
        avail = sum(m["available"] for m in mods)
        used = sum(m["used"] for m in mods) if mods else sum(p["power"] for p in ports)
        pct = round(100 * used / avail, 1) if avail else 0
        worst = max((m["pct"] for m in mods), default=pct)
        on = [p for p in ports if p["oper"] == "on"]
        probs = [p for p in ports if p["problem"]]
        sw = {"id": n["id"], "label": n.get("label") or n["id"], "ip": n.get("ip"), "platform": n.get("platform"),
              "available": round(avail, 1), "used": round(used, 1), "remaining": round(avail - used, 1), "pct": pct,
              "worst_pct": worst, "status": "crit" if worst >= crit_pct else "warn" if worst >= warn_pct else "ok",
              "modules": mods, "ports_on": len(on), "ports_total": len(ports), "problems": len(probs),
              "near_max": sum(1 for p in on if p["near_max"]),
              "free_class4": int(max(0, min((m["remaining"] for m in mods), default=avail - used)) // 30),
              "ports": sorted(ports, key=lambda p: (not p["problem"], -p["power"], p["interface"]))}
        switches.append(sw)
        for m in mods:
            if m["status"] != "ok":
                who = sw["label"] + (f" (Member {m['module']})" if len(mods) > 1 else "")
                warnings.append({"level": m["status"], "node": n["id"],
                                 "text": f"{who}: PoE budget {m['pct']:.0f} % used ({m['used']:.0f} of "
                                         f"{m['available']:.0f} W), {m['remaining']:.0f} W remaining."})
        for p in probs:
            warnings.append({"level": "crit", "node": n["id"],
                             "text": f"{sw['label']} {short(p['interface'])}: {p['oper']}"
                                     f"{' – ' + _POE_PROBLEM_HINT[p['oper']] if p['oper'] in _POE_PROBLEM_HINT else ''}"})
        for p in on:
            top.append(dict(p, node=n["id"], node_label=sw["label"]))
            t = by_type.setdefault(p["type"], {"count": 0, "watts": 0.0})
            t["count"] += 1
            t["watts"] += p["power"]
    top.sort(key=lambda p: -p["power"])
    tot_av = sum(s["available"] for s in switches)
    tot_used = sum(s["used"] for s in switches)
    return {
        "switches": sorted(switches, key=lambda s: -s["worst_pct"]),
        "no_poe": no_poe,
        "totals": {"available": round(tot_av, 1), "used": round(tot_used, 1), "remaining": round(tot_av - tot_used, 1),
                   "pct": round(100 * tot_used / tot_av, 1) if tot_av else 0,
                   "ports_on": sum(s["ports_on"] for s in switches),
                   "problems": sum(s["problems"] for s in switches), "switches": len(switches)},
        "top": top[:10],
        "by_type": sorted(({"type": k, "count": v["count"], "watts": round(v["watts"], 1)} for k, v in by_type.items()),
                          key=lambda x: -x["watts"]),
        "warnings": sorted(warnings, key=lambda w: w["level"] != "crit"),
        "thresholds": {"warn": warn_pct, "crit": crit_pct},
    }


# ---------------------------------------------------------------- Layer 3 / Routing
import ipaddress as _ip

_OSPF_HINT = {"EXSTART": "often an MTU mismatch", "EXCHANGE": "often an MTU mismatch",
              "INIT": "hellos in one direction only (ACL, timers?)", "2WAY": "no DR/BDR partner",
              "DOWN": "no hellos", "LOADING": "LSA exchange stuck"}


def _end(node, ifn):
    """Layer 3 information on one link end of a polled switch."""
    ips = node.get("interfaces_ip") or {}
    ip = ips.get(ifn)
    r = node.get("routing") or {}
    prefix = (node.get("interfaces_prefix") or {}).get(ifn) or (r.get("ospf_int", {}).get(ifn) or {}).get("prefix")
    net = None
    if ip and prefix is not None:
        try:
            net = _ip.ip_interface(f"{ip}/{prefix}").network
        except ValueError:
            pass
    protos = []
    o = (r.get("ospf_int") or {}).get(ifn)
    if o:
        nb = [x for x in r.get("ospf_nbr") or [] if x["interface"] == ifn]
        protos.append({"proto": "OSPF", "pid": o["pid"], "area": o["area"], "cost": o["cost"], "neighbors": nb,
                       "nbr_count": o["count"]})
    e = (r.get("eigrp_int") or {}).get(ifn)
    if e:
        nb = [x for x in r.get("eigrp_nbr") or [] if x["interface"] == ifn]
        protos.append({"proto": "EIGRP", "as": e["as"], "peers": e["peers"], "neighbors": nb})
    vrf = (node.get("if_vrf") or {}).get(ifn, "default")
    bgp = (r.get("bgp") or {}) if vrf == "default" else ((r.get("bgp_vrf") or {}).get(vrf) or {})
    if net and bgp.get("neighbors"):
        nb = [x for x in bgp["neighbors"] if _ip.ip_address(x["address"]) in net]
        if nb:
            protos.append({"proto": "BGP", "local_as": bgp.get("local_as"), "remote_as": nb[0]["remote_as"],
                           "neighbors": nb})
    nb = [x for x in r.get("isis_nbr") or [] if x["interface"] == ifn]
    if nb:
        protos.append({"proto": "IS-IS", "level": nb[0]["level"], "neighbors": nb})
    routed = bool(ip) and not ifn.startswith(("Vlan", "Loopback", "mgmt"))
    return {"node": node["id"], "interface": ifn, "ip": ip, "prefix": prefix, "network": str(net) if net else None,
            "routed": routed, "protocols": protos, "vrf": vrf}


def _neighbor_addr(end):
    for p in end["protocols"]:
        for n in p.get("neighbors") or []:
            if n.get("address"):
                return n["address"]
    return None


def routing_neighbors(d):
    """All routing neighbours of a device: [(proto, neighbour id, address, interface, state)].
    BGP only for neighbours in a directly connected subnet (no loopback peerings)."""
    r = d.get("routing") or {}
    out = [("OSPF", x.get("router_id"), x.get("address"), x.get("interface"), x.get("state"))
           for x in r.get("ospf_nbr") or []]
    out += [("EIGRP", x.get("address"), x.get("address"), x.get("interface"), "UP") for x in r.get("eigrp_nbr") or []]
    out += [("IS-IS", x.get("system_id"), x.get("address"), x.get("interface"), x.get("state"))
            for x in r.get("isis_nbr") or []]
    nets, ifv = [], d.get("if_vrf") or {}
    for ifn, ip in (d.get("interfaces_ip") or {}).items():
        pre = (d.get("interfaces_prefix") or {}).get(ifn) or ((r.get("ospf_int") or {}).get(ifn) or {}).get("prefix")
        if ip and pre is not None:
            try:
                nets.append((ifn, _ip.ip_interface(f"{ip}/{pre}").network))
            except ValueError:
                pass
    tables = [("default", r.get("bgp") or {})] + sorted((r.get("bgp_vrf") or {}).items())
    for vrf, bgp in tables:
        for x in bgp.get("neighbors") or []:
            try:
                a = _ip.ip_address(x["address"])
            except ValueError:
                continue
            ifn = next((i for i, net in nets if a in net and ifv.get(i, "default") == vrf), None)
            if ifn:
                out.append(("BGP", x["address"], x["address"], ifn, x.get("state")))
    return out


def _adj_ok(proto, state, role=""):
    st = (state or "").upper()
    if proto == "OSPF":
        return st == "FULL" or (st == "2WAY" and (role or "").upper() == "DROTHER")
    if proto == "BGP":
        return state == "Established"
    return st in ("UP", "")


def _l3_eval(ends, suffix=""):
    """Label, tags and warnings for one Layer 3 connection (two ends, one may be unmanaged)."""
    warn, labels, tags = [], [], []
    managed = [e for e in ends if not e.get("unmanaged")]
    by = {}
    for e in managed:
        for p in e["protocols"]:
            by.setdefault(p["proto"], []).append((e, p))
    if "OSPF" in by:
        ps = by["OSPF"]
        areas = [P.area_dotted(a) for a in sorted({p["area"] for _, p in ps}, key=lambda a: (not str(a).isdigit(), int(a) if str(a).isdigit() else 0, str(a)))]
        pid = ps[0][1]["pid"]
        labels.append(f"OSPF {pid} · Area {'≠'.join(areas)}")
        n0 = len(warn)
        if len(areas) > 1:
            warn.append(f"OSPF area mismatch ({' ≠ '.join(areas)})")
        for e, p in ps:
            where = f"{e['node']} {short(e['interface'])}"
            if not p["neighbors"]:
                warn.append(f"{where}: no OSPF adjacency")
            for n in p["neighbors"]:
                if not _adj_ok("OSPF", n["state"], n.get("role", "")):
                    h = _OSPF_HINT.get(n["state"])
                    warn.append(f"{where}: OSPF neighbor {n['router_id']} stuck in {n['state']}" + (f" ({h})" if h else ""))
        if len(managed) == 2 and len(ps) == 1:
            warn.append("OSPF enabled on one side only")
        tags.append({"text": f"OSPF {pid}/A{'≠'.join(areas)}{suffix}", "warn": len(warn) > n0})
    if "EIGRP" in by:
        ps = by["EIGRP"]
        ases = sorted({p["as"] for _, p in ps})
        labels.append(f"EIGRP {'≠'.join(ases)}")
        n0 = len(warn)
        if len(ases) > 1:
            warn.append(f"EIGRP AS mismatch ({' ≠ '.join(ases)})")
        for e, p in ps:
            if not p["neighbors"] and not p["peers"]:
                warn.append(f"{e['node']} {short(e['interface'])}: no EIGRP neighbor")
        if len(managed) == 2 and len(ps) == 1:
            warn.append("EIGRP enabled on one side only")
        tags.append({"text": f"EIGRP {'≠'.join(ases)}{suffix}", "warn": len(warn) > n0})
    if "BGP" in by:
        e, p = by["BGP"][0]
        ebgp = p["local_as"] != p["remote_as"]
        labels.append(f"eBGP {p['local_as']}↔{p['remote_as']}" if ebgp else f"iBGP {p['local_as']}")
        n0 = len(warn)
        tag = f"eBGP {p['remote_as']}" if ebgp else f"iBGP {p['local_as']}"
        for e, p in by["BGP"]:
            for n in p["neighbors"]:
                if n["state"] != "Established":
                    warn.append(f"{e['node']}: BGP session to {n['address']} (AS {n['remote_as']}) is {n['state']}")
        tags.append({"text": tag + suffix, "warn": len(warn) > n0})
    if "IS-IS" in by:
        labels.append(f"IS-IS {by['IS-IS'][0][1]['level']}")
        n0 = len(warn)
        for e, p in by["IS-IS"]:
            for n in p["neighbors"]:
                if n["state"] != "UP":
                    warn.append(f"{e['node']}: IS-IS adjacency {n['system_id']} is {n['state']}")
        tags.append({"text": f"IS-IS {by['IS-IS'][0][1]['level']}{suffix}", "warn": len(warn) > n0})
    if len(managed) == 2 and all(e["network"] for e in managed) and managed[0]["network"] != managed[1]["network"]:
        warn.append(f"Subnet mismatch ({managed[0]['network']} / {managed[1]['network']})")
        tags.append({"text": "Subnet ≠", "warn": True})
    if not tags:
        tags.append({"text": "L3" + suffix, "warn": False})
    label = " + ".join(labels) if labels else "L3 · no routing protocol"
    vrfs = sorted({e.get("vrf") for e in managed if e.get("vrf") not in (None, "default")})
    if vrfs:
        label += f" · VRF {'/'.join(vrfs)}"
    return label + (f" ({suffix.strip(' ·')})" if suffix and labels else ""), tags, warn, by


def _only(end, proto, addr):
    """Copy of an end with only the adjacency to one neighbour address (an SVI can carry several)."""
    e = dict(end)
    ps = []
    for p in end["protocols"]:
        q = dict(p)
        if q.get("neighbors") is not None and addr:
            q["neighbors"] = [n for n in q["neighbors"] if n.get("address") == addr]
            if not q["neighbors"] and q["proto"] != proto:
                continue
        ps.append(q)
    e["protocols"] = ps
    return e


def analyze_l3(topo):
    nodes = {n["id"]: n for n in topo["nodes"]}
    out, warnings, counts = {}, [], {}

    def count(by):
        for name in by:
            counts[name] = counts.get(name, 0) + 1
        if not by:
            counts["no IGP"] = counts.get("no IGP", 0) + 1

    handled = {}     # (node, interface) -> link id of an evaluated routed link
    for l in topo["links"]:
        a, b = nodes.get(l["a"]), nodes.get(l["b"])
        ends = []
        for node, ifn in ((a, l["a_if"]), (b, l["b_if"])):
            if node and node.get("managed"):
                ends.append(_end(node, ifn))
            else:
                ends.append(None)
        if not any(e and e["routed"] for e in ends):
            continue
        # unknown far end: add the IP from the adjacency or CDP
        for i, e in enumerate(ends):
            if e is None:
                other = ends[1 - i]
                node = b if i == 1 else a
                ip = _neighbor_addr(other) if other else None
                ends[i] = {"node": node["id"] if node else "?", "interface": l["b_if"] if i == 1 else l["a_if"],
                           "ip": ip or (node or {}).get("ip"), "prefix": other.get("prefix") if other else None,
                           "network": other.get("network") if other else None, "routed": True,
                           "protocols": [], "unmanaged": True}
        label, tags, warn, by = _l3_eval(ends)
        count(by)
        out[l["id"]] = {"label": label, "tags": tags, "protocols": list(by), "ends": ends, "warnings": warn,
                        "status": "warn" if warn else "ok"}
        for e in ends:
            if not e.get("unmanaged"):
                handled[(e["node"], e["interface"])] = l["id"]
        for w in warn:
            warnings.append({"link": l["id"], "text": w})

    # ---- routing adjacencies that are not on an evaluated link (SVI, no CDP/LLDP on the far end, tunnel)
    addr_map = {}
    for n in topo["nodes"]:
        if n.get("managed"):
            for ifn, a in (n.get("interfaces_ip") or {}).items():
                if a:
                    addr_map.setdefault(a, (n["id"], ifn))
    for n in topo["nodes"]:
        if not n.get("managed"):
            for a in list(n.get("routing_ips") or []) + [n.get("ip")] + list(n.get("ips") or []):
                if a:
                    addr_map.setdefault(a, (n["id"], None))
    adj, virtual, done, remote, svi = {}, [], {}, [], {}
    for n in topo["nodes"]:
        if not n.get("managed"):
            continue
        for proto, rid, addr, ifn, state in routing_neighbors(n):
            peer = addr_map.get(addr)
            lid = handled.get((n["id"], ifn))
            e = {"proto": proto, "interface": ifn, "neighbor": rid, "address": addr, "state": state,
                 "ok": _adj_ok(proto, state), "peer": peer[0] if peer else None, "link": lid}
            adj.setdefault(n["id"], []).append(e)
            if peer and peer[0] != n["id"] and not (nodes.get(peer[0]) or {}).get("managed"):
                remote.append((e, peer[0]))
            if lid or not peer or peer[0] == n["id"]:
                continue
            key = tuple(sorted([(n["id"], ifn), (peer[0], peer[1] or f"?{n['id']}")]))
            if key in done:
                e["link"] = done[key]
                continue
            end_a = _only(_end(n, ifn), proto, addr)
            end_a["routed"] = True
            pn = nodes.get(peer[0]) or {}
            if pn.get("managed") and peer[1]:
                end_b = _only(_end(pn, peer[1]), proto, end_a.get("ip"))
                end_b["routed"] = True
            else:
                end_b = {"node": peer[0], "interface": "?", "ip": addr, "prefix": end_a.get("prefix"),
                         "network": end_a.get("network"), "routed": True, "protocols": [], "unmanaged": True}
            ifs = [x["interface"] for x in (end_a, end_b) if x["interface"] != "?" and
                   not x.get("unmanaged") and x["interface"].startswith(("Vlan", "Tunnel", "BDI"))]
            suffix = " · " + "/".join(dict.fromkeys(short(i) for i in ifs)) if ifs else ""
            label, tags, warn, by = _l3_eval([end_a, end_b], suffix)
            count(by)
            entry = {"label": label, "tags": tags, "protocols": list(by), "ends": [end_a, end_b], "warnings": warn,
                     "status": "warn" if warn else "ok", "via": [x["interface"] for x in (end_a, end_b)]}
            # a physical link between both (trunk, access port to the router) carries the label – otherwise
            # a separate dashed line
            phys = next((l for l in topo["links"] if {l["a"], l["b"]} == {n["id"], peer[0]} and l["id"] not in out
                         and l["id"] not in svi), None)
            if phys is not None:
                lid2 = phys["id"]
                svi[lid2] = entry      # separate from 'links': the physical link stays Layer 2 (STP, CML export)
            else:
                lid2 = f"v{len(virtual)}"
                virtual.append(dict(entry, id=lid2, a=n["id"], b=peer[0]))
            done[key] = lid2
            e["link"] = lid2
            for w in warn:
                warnings.append({"link": lid2, "text": w})
    for e, pid in remote:     # unpolled neighbour: the same adjacencies seen from its side
        adj.setdefault(pid, []).append(dict(e, remote=True, peer=next(n for n, v in adj.items() if e in v),
                                            interface=None, peer_interface=e["interface"]))
    return {"links": out, "warnings": warnings, "counts": counts, "virtual": virtual, "svi_links": svi,
            "adjacencies": adj}


# ---------------------------------------------------------------- VLANs per switch
DEFAULT_RESERVED = range(1002, 1006)


def analyze_vlans(topo):
    """Configured VLANs (show vlan brief, without 1002-1005) and VLANs with an STP instance per switch."""
    from .parsers import compress_ranges
    out = {}
    for n in topo["nodes"]:
        if not n.get("managed"):
            continue
        stp_ids = set()
        for k, i in ((n.get("stp") or {}).get("instances") or {}).items():
            if k.isdigit():
                stp_ids.add(int(k))
            else:
                stp_ids.update(i.get("vlans") or [])
        vl = n.get("vlans") or []
        if vl:
            ids = sorted(v["id"] for v in vl if v["id"] not in DEFAULT_RESERVED)
            source = "show vlan brief"
        else:   # fallback: counter from show vtp status (includes the 5 default VLANs)
            cnt = (n.get("vtp") or {}).get("vlan_count")
            out[n["id"]] = {"configured": max(0, cnt - 4) if isinstance(cnt, int) else None, "ids": None,
                            "stp_active": len(stp_ids), "without_stp": None, "source": "show vtp status"}
            continue
        mst = (n.get("stp") or {}).get("mode") == "mst"
        no_stp = [] if mst else [v for v in ids if v not in stp_ids]
        out[n["id"]] = {"configured": len(ids), "ids": compress_ranges(ids),
                        "stp_active": len([v for v in ids if v in stp_ids]) if not mst else len(ids),
                        "without_stp": compress_ranges(no_stp), "without_stp_count": len(no_stp),
                        "source": source}
    return out


# ---------------------------------------------------------------- Loops
LOOP, PROTECT, SUSPECT = "loop", "protect", "suspect"
_LVL = {LOOP: 3, PROTECT: 2, SUSPECT: 1}
_PROTECT_MN = {"BLOCK_BPDUGUARD": "BPDU guard err-disabled the port (foreign switch/loop on an edge port)",
               "LOOPGUARD_BLOCK": "Loop guard blocked the port (BPDUs stopped – unidirectional link?)",
               "ROOTGUARD_BLOCK": "Root guard blocked the port (superior BPDUs from downstream)",
               "LOOP_BACK_DETECTED": "Keepalive loopback detected (the port is looped back to itself)",
               "FILTERED": "Storm control filtered a broadcast/multicast storm",
               "SHUTDOWN": "Storm control shut down the port because of a storm"}
_ERRDIS_LOOP = {"bpduguard": "BPDU guard", "loopback": "loopback detected", "storm-control": "storm control",
                "loopdetect": "loop detection", "udld": "UDLD (unidirectional link)"}


def _adjacency(topo):
    adj = {}
    for x in topo["links"]:
        adj.setdefault(x["a"], set()).add(x["b"])
        adj.setdefault(x["b"], set()).add(x["a"])
    return adj


def _side(topo, port_link, links, sw, port, adj=None):
    """All devices reachable from `sw` via `port` without passing through `sw` again."""
    lid = port_link.get((sw, port))
    if not lid:
        return set()
    l = links[lid]
    start = l["b"] if l["a"] == sw else l["a"]
    adj = adj if adj is not None else _adjacency(topo)     # the caller builds it once for all port pairs
    seen, todo = {start}, [start]
    while todo:
        u = todo.pop()
        for v in adj.get(u, ()):
            if v != sw and v not in seen:
                seen.add(v)
                todo.append(v)
    return seen


def _has_ap(ids, nodes):
    return any((nodes.get(i) or {}).get("type") == "ap" for i in ids)


def _fmt_age(sec):
    if sec is None:
        return "time unknown"
    if sec < 90:
        return "1 min ago"
    if sec < 3600:
        return f"{round(sec / 60)} min ago"
    if sec < 2 * 86400:
        return f"{round(sec / 3600)} h ago"
    return f"{round(sec / 86400)} days ago"


def analyze_loops(topo, stp, cpu_warn=80, cfg=None, prev_events=None, acks=None):
    """Loops and loop protection with a time reference.

    Every finding has a state:
      active   – now (port err-disabled/inconsistent, ring, self-loop via CDP/STP, log younger than active_minutes)
      recent   – log event within the time window (window_hours), port is fine again by now
      resolved – older than the time window
    Only active findings appear as an area in the diagram; recent ones as a subtle badge; all of them in the sidebar.
    """
    import datetime
    import re
    from .parsers import normalize, log_time
    cfg = cfg or {}
    window = float(cfg.get("window_hours", 24)) * 3600
    active_s = float(cfg.get("active_minutes", 15)) * 60
    acks = acks or {}
    nodes = {n["id"]: n for n in topo["nodes"]}
    port_link = {}
    for l in topo["links"]:
        port_link[(l["a"], l["a_if"])] = l["id"]
        port_link[(l["b"], l["b_if"])] = l["id"]
        for m in l["members"]:
            port_link.setdefault((l["a"], m[0]), l["id"])
            port_link.setdefault((l["b"], m[1]), l["id"])
    links = {l["id"]: l for l in topo["links"]}
    adj = None      # neighbours per device, built on first use (_side)
    items = []      # Befunde: key, level, title, nodes, links, evidence, vlans, events, current, time, sw, port
    roaming = []
    self_loops = {}  # (sw, ports) -> {node, ports, …}

    def link_nodes(lids):
        out = set()
        for lid in lids:
            out |= {links[lid]["a"], links[lid]["b"]}
        return out

    def clock_of(n):
        c = n.get("clock")
        try:
            return datetime.datetime.fromisoformat(c) if c else None
        except ValueError:
            return None

    def add(**it):
        it.setdefault("vlans", [])
        it.setdefault("links", set())
        it.setdefault("events", [])
        it.setdefault("current", False)
        it.setdefault("time", None)
        it.setdefault("port", None)
        items.append(it)
        return it

    for n in topo["nodes"]:
        if not n.get("managed"):
            continue
        sw = n["id"]
        clk = clock_of(n)
        logs = n.get("stp_log") or []
        errd = {p: r.lower() for p, r in (n.get("errdisabled") or {}).items()}
        incons = {}
        for x in n.get("inconsistent") or []:
            incons.setdefault(x["interface"], []).append(x)

        # ---- A) MAC-Flapping
        flaps = {}
        for lg in logs:
            if lg.get("mnemonic") != "MACFLAP_NOTIF":
                continue
            m = re.search(r"Host (\S+) in vlan (\d+) is flapping between port (\S+) and port (\S+)", lg["message"])
            if not m:
                continue
            a, b = sorted([normalize(m.group(3)), normalize(m.group(4))])
            f = flaps.setdefault((a, b), {"hosts": set(), "vlans": set(), "count": 0, "last": lg["timestamp"],
                                          "time": None, "events": []})
            f["hosts"].add(m.group(1))
            f["vlans"].add(int(m.group(2)))
            f["count"] += 1
            f["last"] = lg["timestamp"]
            t = log_time(lg["timestamp"], clk)
            if t and (f["time"] is None or t > f["time"]):
                f["time"] = t
            f["events"].append(f"{sw}|MACFLAP|{lg['timestamp']}|{m.group(1)}")
        for (a, b), f in flaps.items():
            vl = ", ".join(str(v) for v in sorted(f["vlans"]))
            if adj is None:
                adj = _adjacency(topo)
            ra = _side(topo, port_link, links, sw, a, adj)
            rb = _side(topo, port_link, links, sw, b, adj)
            if ra and rb and not (ra & rb) and _has_ap(ra, nodes) and _has_ap(rb, nodes):
                roaming.append({"switch": sw, "ports": [a, b], "vlans": sorted(f["vlans"]),
                                "hosts": len(f["hosts"]), "count": f["count"], "last": f["last"],
                                "links": [port_link[(sw, p)] for p in (a, b) if (sw, p) in port_link],
                                "text": f"{sw}: {len(f['hosts'])} MAC(s) move between {short(a)} and {short(b)} "
                                        f"(VLAN {vl}, {f['count']}× in the log). There are APs behind both ports and no "
                                        f"second path between them – wireless roaming (FlexConnect), not a loop."})
                continue
            lids = [port_link[(sw, p)] for p in (a, b) if (sw, p) in port_link]
            lids += [l["id"] for l in topo["links"] if l.get("loop") and l["a"] == sw and l["a_if"] in (a, b)]
            lids = list(dict.fromkeys(lids))
            add(key=f"flap|{sw}|{a}|{b}", level=LOOP, title=f"MAC flapping on {sw}", sw=sw, port=f"{short(a)} ↔ {short(b)}",
                vlans=sorted(f["vlans"]), nodes={sw} | link_nodes(lids), links=set(lids), time=f["time"],
                events=f["events"],
                evidence=[f"{sw}: {len(f['hosts'])} MAC(s) flapping between {short(a)} and {short(b)} "
                          f"(VLAN {vl}, {f['count']}× in the log, last {f['last']})"])

        # ---- C) protection mechanisms from the log, combined per port and kind
        grp = {}
        for lg in logs:
            mn = lg.get("mnemonic")
            txt = None
            if mn in _PROTECT_MN:
                txt = _PROTECT_MN[mn]
            elif mn == "ERR_DISABLE" and re.search(r"bpduguard|loopback|storm|loopdetect|udld", lg["message"], re.I):
                txt = "port err-disabled by loop protection"
            if not txt:
                continue
            m = re.search(r"(?:port|on|interface)\s+([A-Za-z][\w\-]*\d[\d/\.]*)", lg["message"], re.I)
            p = normalize(m.group(1).rstrip(".,")) if m else None
            loopback = mn == "LOOP_BACK_DETECTED" or (mn == "ERR_DISABLE" and "loopback" in lg["message"].lower())
            # one finding per port: the BPDU guard message and the related err-disable are the same event
            kind = "loopback" if loopback else ("storm" if mn in ("FILTERED", "SHUTDOWN") else "protect")
            g = grp.setdefault((p, kind), {"txt": txt, "count": 0, "time": None, "last": None, "events": [],
                                           "loopback": loopback, "bpduguard": "bpduguard" in lg["message"].lower(),
                                           "times": []})
            if mn != "ERR_DISABLE":
                g["count"] += 1
                if txt not in g["txt"]:
                    g["txt"] = txt if g["txt"] == "port err-disabled by loop protection" else g["txt"]
            else:
                g["count"] = max(g["count"], 1)
                g["errdis"] = True
            g["last"] = lg["timestamp"]
            t = log_time(lg["timestamp"], clk)
            if t:
                g["times"].append(t)
                if g["time"] is None or t > g["time"]:
                    g["time"] = t
            g["events"].append(f"{sw}|{mn}|{lg['timestamp']}|{p}")
        for (p, kind), g in grp.items():
            lid = port_link.get((sw, p)) if p else None
            cur_reason = errd.get(p) if p else None
            current = bool(p and ((cur_reason and cur_reason in _ERRDIS_LOOP) or p in incons))
            when = f"{g['count']}× in the log, last {g['last']}" if g["count"] > 1 else g["last"]
            if g["loopback"]:   # keepalive loopback: the port is looped back to itself
                add(key=f"self|{sw}|{p}", level=LOOP, title=f"Looped port {short(p)} on {sw}" if p else f"Loopback on {sw}",
                    sw=sw, port=short(p) if p else None, nodes={sw} | (link_nodes([lid]) if lid else set()),
                    links={lid} if lid else set(), time=g["time"], events=g["events"], current=current, self_ports=[p],
                    evidence=[f"{sw} {short(p) if p else ''}: keepalive loopback detected – the port receives its own "
                              f"frames (cable back to the switch or a loop through a device behind it) ({when})"])
                continue
            add(key=f"protect|{sw}|{p}|{kind}", level=PROTECT, title=f"Triggered on {sw}" + (f" {short(p)}" if p else ""),
                sw=sw, port=short(p) if p else None, nodes={sw} | (link_nodes([lid]) if lid else set()),
                links={lid} if lid else set(), time=g["time"], events=g["events"], current=current,
                evidence=[f"{sw} {short(p) if p else ''}: {g['txt']}" + (" → err-disable" if g.get("errdis") else "") +
                          f" ({when})" +
                          (" – port is still err-disabled" if cur_reason else
                           " – port is fine again" if p and not current else "")])
        # ports err-disabled by BPDU guard at the same time: typical of a cable between two ports of the same switch
        bg = [(p, t) for (p, kind), g in grp.items() if g["bpduguard"] and p for t in g["times"]]
        for i, (p1, t1) in enumerate(bg):
            for p2, t2 in bg[i + 1:]:
                if p1 != p2 and abs((t1 - t2).total_seconds()) <= 2:
                    pair = tuple(sorted([p1, p2]))
                    add(key=f"self|{sw}|{pair[0]}|{pair[1]}|bpdu", level=LOOP, title=f"Self-loop on {sw}",
                        sw=sw, port=f"{short(pair[0])} ↔ {short(pair[1])}", nodes={sw}, time=max(t1, t2),
                        current=all(errd.get(x) == "bpduguard" for x in pair), self_ports=list(pair),
                        events=[f"{sw}|BPDU_PAIR|{pair[0]}|{pair[1]}|{max(t1, t2).isoformat()}"],
                        evidence=[f"{sw}: {short(pair[0])} and {short(pair[1])} were err-disabled by BPDU guard within the "
                                  "same second – probably a cable between these two ports"])
        # err-disabled (current state) without a matching log line
        logged = {it["port"] for it in items if it["sw"] == sw}
        for p, reason in errd.items():
            if reason not in _ERRDIS_LOOP or short(p) in logged:
                continue
            lid = port_link.get((sw, p))
            if reason == "loopback":
                add(key=f"self|{sw}|{p}", level=LOOP, title=f"Looped port {short(p)} on {sw}", sw=sw, port=short(p),
                    nodes={sw} | (link_nodes([lid]) if lid else set()), links={lid} if lid else set(), current=True,
                    self_ports=[p], events=[f"{sw}|errdis|{p}|{reason}"],
                    evidence=[f"{sw} {short(p)} is err-disabled (loopback detected)"])
                continue
            add(key=f"protect|{sw}|{p}|errdis", level=PROTECT, title=f"Triggered on {sw} {short(p)}", sw=sw,
                port=short(p), nodes={sw} | (link_nodes([lid]) if lid else set()), links={lid} if lid else set(),
                current=True, events=[f"{sw}|errdis|{p}|{reason}"],
                evidence=[f"{sw} {short(p)} is err-disabled ({_ERRDIS_LOOP[reason]})"])
        # STP inconsistent (loop guard / root guard / type inconsistency) – current state
        for p, xs in incons.items():
            if short(p) in {it["port"] for it in items if it["sw"] == sw}:
                continue
            lid = port_link.get((sw, p))
            typ = ", ".join(sorted({x["type"] for x in xs}))
            add(key=f"protect|{sw}|{p}|incons", level=PROTECT, title=f"Triggered on {sw} {short(p)}", sw=sw,
                port=short(p), nodes={sw} | (link_nodes([lid]) if lid else set()), links={lid} if lid else set(),
                current=True, events=[f"{sw}|incons|{p}|{typ}"],
                evidence=[f"{sw} {short(p)}: {typ} in {', '.join(x['vlan'] for x in xs)} (show spanning-tree inconsistentports)"])

        # ---- F) self-loop: STP backup port (own bridge is designated on a blocked port)
        pairs = {}
        for k, inst in ((n.get("stp") or {}).get("instances") or {}).items():
            own = inst.get("bridge_mac")
            num = {v.get("number"): pn for pn, v in (inst.get("ports") or {}).items()}
            for pn, v in (inst.get("ports") or {}).items():
                blocked = v.get("state") in ("blocking", "discarding", "blk", "bkn")
                if not (own and blocked and v.get("designated_bridge_mac") == own and v.get("role") != "designated"):
                    continue
                pid = v.get("designated_port_id") or ""
                other = num.get(int(pid.split(".")[-1])) if pid.split(".")[-1].isdigit() else None
                pair = tuple(sorted([pn, other])) if other and other != pn else (pn,)
                pairs.setdefault(pair, set()).add(k)
        for pair, vk in pairs.items():
            lids = [port_link[(sw, p)] for p in pair if (sw, p) in port_link]
            peers = {(links[l]["b"] if links[l]["a"] == sw else links[l]["a"]) for l in lids}
            via = next((nodes[x] for x in peers if x != sw and (nodes.get(x) or {}).get("type") in ("hub", "unmanaged")), None)
            ports_txt = " ↔ ".join(short(p) for p in pair)
            if via:
                ev = (f"{sw}: STP role backup on {ports_txt} – both ports are connected to the same segment "
                      f"({via.get('label') or via['id']}). STP is blocking, the loop is contained.")
            else:
                ev = (f"{sw}: STP role backup on {ports_txt} – the switch receives its own BPDUs. "
                      "Cable between two of its own ports, or a hub/unmanaged switch on both ports; STP is blocking.")
            add(key=f"self|{sw}|{'|'.join(pair)}|stp", level=LOOP, title=f"Self-loop on {sw}" if not via else
                f"Loop via {via.get('label') or via['id']}", sw=sw, port=ports_txt, nodes={sw} | link_nodes(lids),
                links=set(lids), current=True, self_ports=list(pair) if not via else None,
                vlans=sorted(int(x[4:]) for x in vk if x.startswith("VLAN") and x[4:].isdigit()),
                events=[f"{sw}|STPBACKUP|{'|'.join(pair)}"], evidence=[ev])
        # ---- F) self-loop: own MAC learned on a port
        own_macs = set(n.get("own_macs") or [])
        for p, lst in (n.get("macs") or {}).items():
            if p.startswith(("Port-channel", "Vlan", "CPU")) or p in ("CPU", "Router", "Switch"):
                continue
            hit = sorted({m for m, _ in lst if m in own_macs})
            if hit:
                lid = port_link.get((sw, p))
                add(key=f"self|{sw}|{p}|mac", level=LOOP, title=f"Looped port {short(p)} on {sw}", sw=sw, port=short(p),
                    nodes={sw} | (link_nodes([lid]) if lid else set()), links={lid} if lid else set(), current=True,
                    self_ports=[p], events=[f"{sw}|OWNMAC|{p}|{hit[0]}"],
                    evidence=[f"{sw} {short(p)}: own MAC {hit[0]} was learned on this port – the switch's own frames "
                              "come back through this port"])

    # ---- F) self-loop: CDP/LLDP sees its own switch
    for l in topo["links"]:
        if l["a"] != l["b"]:
            continue
        sw = l["a"]
        pair = tuple(sorted([l["a_if"], l["b_if"]]))
        add(key=f"self|{sw}|{'|'.join(pair)}|cdp", level=LOOP, title=f"Self-loop on {sw}", sw=sw,
            port=" ↔ ".join(short(p) for p in pair), nodes={sw}, links={l["id"]}, current=True, self_ports=list(pair),
            events=[f"{sw}|CDPSELF|{'|'.join(pair)}"],
            evidence=[f"{sw}: CDP/LLDP reports the switch itself as a neighbor – {short(pair[0])} is connected to {short(pair[1])}"])

    # ---- B) ring without a blocked port per VLAN group (current state)
    for g in stp.get("groups") or []:
        k = g["keys"][0]
        edges = {}
        for l in topo["links"]:
            a, b = nodes.get(l["a"]), nodes.get(l["b"])
            if l["a"] == l["b"] or not (a and b and a.get("managed") and b.get("managed")):
                continue
            pa = ((a.get("stp") or {}).get("instances", {}).get(k) or {}).get("ports", {}).get(l["a_if"])
            pb = ((b.get("stp") or {}).get("instances", {}).get(k) or {}).get("ports", {}).get(l["b_if"])
            if pa and pb and pa["state"] == "forwarding" and pb["state"] == "forwarding":
                edges[l["id"]] = (l["a"], l["b"], pa, pb, l)
        alive = dict(edges)
        while True:
            deg = {}
            for a, b, *_ in alive.values():
                deg[a] = deg.get(a, 0) + 1
                deg[b] = deg.get(b, 0) + 1
            drop = [lid for lid, (a, b, *_) in alive.items() if deg[a] < 2 or deg[b] < 2]
            if not drop:
                break
            for lid in drop:
                alive.pop(lid)
        if not alive:
            continue
        ring_nodes = {x for a, b, *_ in alive.values() for x in (a, b)}
        filt = [f"{e[0]} {short(e[4]['a_if'])}" for e in alive.values() if e[2].get("bpdufilter")] + \
               [f"{e[1]} {short(e[4]['b_if'])}" for e in alive.values() if e[3].get("bpdufilter")]
        ev = [f"VLAN {g['label']}: ring via {', '.join(sorted(ring_nodes))} – all {len(alive)} links forwarding, "
              "no port blocking"]
        ev.append("BPDU filter enabled on " + ", ".join(filt) if filt else
                  "Check the cause: BPDU filter, 'no spanning-tree vlan', ports without STP (e.g. hub/media converter)")
        add(key=f"ring|{g['label']}", level=LOOP, title=f"Ring without a blocked port in VLAN {g['label']}", sw=None,
            vlans=g["vlans"], nodes=ring_nodes, links=set(alive), evidence=ev, group=g["id"], current=True,
            events=[f"RING|{g['label']}|{'|'.join(sorted(alive))}"])

    # ---- state per finding
    for it in items:
        clk = clock_of(nodes.get(it["sw"]) or {}) if it["sw"] else None
        age = (clk - it["time"]).total_seconds() if clk and it["time"] else None
        if age is not None and age < 0:
            age = 0
        it["age"] = age
        if it["current"] or (age is not None and age <= active_s) or (age is None and it["level"] == LOOP):
            # age unknown (no clock): loops are treated as active to be safe, loop protection as "recent"
            it["state"] = "active"
        elif age is None or age <= window:
            it["state"] = "recent"
        else:
            it["state"] = "resolved"
        it["new"] = prev_events is not None and any(e not in prev_events for e in it["events"])
        ack = acks.get(it["key"])
        it["acked"] = bool(ack) and it["state"] != "active" and set(it["events"]) <= set(ack)

    # ---- D/E) indications: topology change bursts, CPU
    suspects = {}
    for g in stp.get("groups") or []:
        for nid, e in (g.get("hot") or {}).items():
            suspects.setdefault(nid, []).append(f"{nid}: {e['count']} topology changes in VLAN {e['vlan']} "
                                                f"(last one from {short(e['from'])})")
    for n in topo["nodes"]:
        c = n.get("cpu") or {}
        if c and max(c.get("5s", 0), c.get("1m", 0)) >= cpu_warn:
            suspects.setdefault(n["id"], []).append(f"{n['id']}: CPU utilization {c.get('5s')} % (5 s), {c.get('1m')} % (1 min) "
                                                    "– loops often cause high CPU utilization")

    # ---- combine areas from the active findings
    areas = []
    for it in sorted([x for x in items if x["state"] == "active"], key=lambda x: -_LVL[x["level"]]):
        hit = next((a for a in areas if a["nodes"] & it["nodes"] and (a["level"] == it["level"] or
                                                                       it["level"] != LOOP)), None)
        if hit:
            hit["nodes"] |= it["nodes"]
            hit["links"] |= it["links"]
            hit["evidence"] += it["evidence"]
            hit["vlans"] = sorted(set(hit["vlans"]) | set(it["vlans"]))
            hit["new"] = hit["new"] or it["new"]
            hit["keys"].append(it["key"])
            if it["title"] not in hit["titles"]:
                hit["titles"].append(it["title"])
        else:
            areas.append(dict(it, nodes=set(it["nodes"]), links=set(it["links"]), titles=[it["title"]],
                              evidence=list(it["evidence"]), keys=[it["key"]]))
    for a in areas:
        for nid in sorted(a["nodes"]):
            a["evidence"] += [s for s in suspects.get(nid, []) if s not in a["evidence"]]
    node_lvl, link_lvl = {}, {}
    for a in areas:
        for nid in a["nodes"]:
            if _LVL[a["level"]] > _LVL.get(node_lvl.get(nid, {}).get("level"), 0):
                node_lvl[nid] = {"level": a["level"]}
        for lid in a["links"]:
            if _LVL[a["level"]] > _LVL.get(link_lvl.get(lid), 0):
                link_lvl[lid] = a["level"]
    for nid, ev in suspects.items():
        if nid not in node_lvl:
            node_lvl[nid] = {"level": SUSPECT}
    for nid in node_lvl:
        node_lvl[nid]["reasons"] = [e for a in areas if nid in a["nodes"] for e in a["evidence"] if e.startswith(nid)] \
            or suspects.get(nid, [])
    out_areas = []
    for i, a in enumerate(sorted(areas, key=lambda x: (-_LVL[x["level"]], sorted(x["nodes"])))):
        managed = [x for x in sorted(a["nodes"]) if (nodes.get(x) or {}).get("managed")]
        if len(a["titles"]) == 1:
            title = a["titles"][0]
        elif a["level"] == LOOP:
            title = "Loop" + (f" in VLAN {', '.join(str(v) for v in a['vlans'][:6])}" if a["vlans"] else
                              f" on {', '.join(managed)}")
        else:
            title = f"Triggered on {', '.join(managed)}"
        out_areas.append({"id": f"loop{i}", "level": a["level"], "title": title, "nodes": sorted(a["nodes"]),
                          "links": sorted(a["links"]), "vlans": a["vlans"], "evidence": a["evidence"],
                          "new": a["new"], "keys": a["keys"], "state": "active"})

    # ---- history: findings that are not (or no longer) active
    history = []
    recent_nodes = {}
    for it in sorted([x for x in items if x["state"] != "active"], key=lambda x: (x["age"] is None, x["age"] or 0)):
        history.append({"key": it["key"], "level": it["level"], "title": it["title"], "switch": it["sw"],
                        "port": it["port"], "state": it["state"], "age": it["age"], "age_text": _fmt_age(it["age"]),
                        "nodes": sorted(it["nodes"]), "links": sorted(it["links"]), "evidence": it["evidence"],
                        "new": it["new"], "acked": it["acked"], "events": it["events"]})
        if it["state"] == "recent" and not it["acked"] and it["sw"]:
            r = recent_nodes.get(it["sw"])
            if r is None or (it["age"] or 0) < (r["age"] or 0):
                recent_nodes[it["sw"]] = {"age": it["age"], "age_text": _fmt_age(it["age"]), "title": it["title"],
                                          "level": it["level"], "key": it["key"]}
    # self-loops for drawing (arc at the switch)
    for it in items:
        sp = [p for p in (it.get("self_ports") or []) if p]
        if not sp or it["state"] == "resolved" or it["acked"]:
            continue
        k = (it["sw"], tuple(sorted(sp)))
        cur = self_loops.get(k)
        if cur is None or (cur["state"] != "active" and it["state"] == "active"):
            self_loops[k] = {"node": it["sw"], "ports": sorted(sp), "state": it["state"], "title": it["title"],
                             "age_text": _fmt_age(it["age"]) if it["state"] != "active" else None}
    # do not draw single ports twice that are already part of a pair
    pairs_ports = {(k[0], p) for k in self_loops if len(k[1]) == 2 for p in k[1]}
    self_list = [v for k, v in self_loops.items() if len(k[1]) == 2 or (k[0], k[1][0]) not in pairs_ports]

    events = sorted({e for it in items for e in it["events"]})
    return {"areas": out_areas, "nodes": node_lvl, "links": link_lvl, "history": history, "recent": recent_nodes,
            "self_loops": self_list, "events": events, "has_prev": prev_events is not None,
            "window_hours": window / 3600,
            "suspects": {k: v for k, v in suspects.items()}, "roaming": roaming,
            "counts": {"active": len(out_areas),
                       "recent": sum(1 for h in history if h["state"] == "recent" and not h["acked"]),
                       "resolved": sum(1 for h in history if h["state"] == "resolved" or h["acked"]),
                       LOOP: sum(1 for a in out_areas if a["level"] == LOOP),
                       PROTECT: sum(1 for a in out_areas if a["level"] == PROTECT)}}


# ---------------------------------------------------------------- first hop redundancy (HSRP / VRRP / GLBP)
_FHRP_LVL = {"crit": 3, "warn": 2, "info": 1}


def _nv(m, attr):
    return "%s %s" % (m["node"], m.get(attr) or "none")


def analyze_fhrp(topo, stp, window_hours=24):
    """Merge groups across all devices and check them.

    Key: protocol + SVI (VlanX) + group number; for routed interfaces protocol + virtual IP + group.
    """
    import datetime
    import re
    from .parsers import log_time
    nodes = {n["id"]: n for n in topo["nodes"]}
    groups = {}
    for n in topo["nodes"]:
        for e in n.get("fhrp") or []:
            ifn = e["interface"]
            key = f"{e['proto']}|{ifn if ifn.startswith('Vlan') else e['vip']}|{e['group']}"
            g = groups.setdefault(key, {"key": key, "proto": e["proto"], "group": e["group"], "interface": ifn,
                                        "vlan": int(ifn[4:]) if ifn.startswith("Vlan") and ifn[4:].isdigit() else None,
                                        "members": []})
            g["members"].append(dict(e, node=n["id"]))
    root_of = {}
    for sg in stp.get("groups") or []:
        for v in sg.get("vlans") or []:
            root_of[v] = sg.get("root")

    def logs_for(nid, ifn, grp, proto):
        n = nodes.get(nid) or {}
        try:
            clk = datetime.datetime.fromisoformat(n["clock"]) if n.get("clock") else None
        except ValueError:
            clk = None
        short_if = ifn.replace("Vlan", "Vl")
        out = []
        for lg in n.get("stp_log") or []:
            if not lg.get("facility", "").startswith(proto):
                continue
            msg = lg["message"]
            if not re.search(rf"\b(?:{re.escape(ifn)}|{re.escape(short_if)})\b", msg) or \
                    not re.search(rf"\b(?:Grp|group)\s*{grp}\b", msg, re.I):
                continue
            t = log_time(lg["timestamp"], clk)
            age = (clk - t).total_seconds() if clk and t else None
            out.append(dict(lg, age=age))
        return out

    out_groups, warns = [], []
    node_sum = {}
    for key, g in sorted(groups.items(), key=lambda kv: (kv[1]["vlan"] is None, kv[1]["vlan"] or 0, kv[0])):
        mem = sorted(g["members"], key=lambda m: (-(m.get("priority") or 0), m["node"]))
        act = [m for m in mem if m["state"] == "active"]
        stb = [m for m in mem if m["state"] == "standby"]
        name = f"{g['proto']} {('VLAN ' + str(g['vlan'])) if g['vlan'] else g['interface']} group {g['group']}"
        w = []

        def add(level, text, nids=None, detail=None):
            w.append({"level": level, "text": text, "nodes": nids or [m["node"] for m in mem],
                      **({"detail": detail} if detail else {})})

        vips = sorted({m["vip"] for m in mem})
        if len(vips) > 1:
            add("crit", f"{name}: virtual IP mismatch ({', '.join(_nv(m, 'vip') for m in mem)})")
        if len(act) > 1:
            add("crit", f"{name}: {' and '.join(m['node'] for m in act)} are both Active – hellos are not received "
                        "(VLAN not allowed on the trunk, ACL, version/authentication mismatch)",
                [m["node"] for m in act])
        elif not act:
            ext = next((m["active"] for m in mem if m.get("active") not in (None, "local")), None)
            if ext:
                add("info", f"{name}: Active is {ext} (not polled)")
            else:
                add("crit", f"{name}: no Active router – state {', '.join(_nv(m, 'state') for m in mem)}. "
                            "The gateway for this subnet is unreachable")
        if len(mem) == 1:
            peer = next((x for x in (mem[0].get("standby"), mem[0].get("active")) if x not in (None, "local")), None)
            if peer:
                add("info", f"{name}: peer {peer} was not polled")
            else:
                add("warn", f"{name}: configured only on {mem[0]['node']} or no peer visible – no redundancy")
        elif not stb and len(act) == 1 and g["proto"] != "VRRP":
            others = [m for m in mem if m["state"] != "active"]
            add("warn", f"{name}: no Standby – {', '.join(_nv(m, 'state') for m in others)}",
                [m["node"] for m in others])
        if g["proto"] == "HSRP" and len(mem) > 1:
            for attr, label, lvl in (("version", "HSRP version", "crit"), ("hello", "hello timer", "warn"),
                                     ("hold", "hold timer", "warn"), ("auth", "authentication", "warn")):
                vals = {m.get(attr) for m in mem if attr in m or attr == "auth"}
                if len(vals) > 1:
                    add(lvl, f"{name}: {label} mismatch ({', '.join(_nv(m, attr) for m in mem)})")
        prios = [m.get("priority") for m in mem if m.get("priority") is not None]
        if len(mem) > 1 and prios and len(set(prios)) == 1:
            add("info", f"{name}: all with priority {prios[0]} – Active is elected by highest IP address, not deterministic")
        elif len(mem) > 1 and prios:
            top = mem[0]
            if top["state"] != "active" and len(act) == 1:
                why = "preempt not configured" if top.get("preempt") is False else "despite preempt (tracking/interface down?)"
                add("warn", f"{name}: {top['node']} has the highest priority ({top['priority']}), but Active is "
                            f"{act[0]['node']} – {why}", [top["node"], act[0]["node"]])
            elif top["state"] == "active" and top.get("preempt") is False:
                add("info", f"{name}: preempt not configured on {top['node']} – after a failure the role stays with the peer")
        root = root_of.get(g["vlan"]) if g["vlan"] else None
        vpc_a = (nodes.get(act[0]["node"], {}).get("vpc") or {}) if len(act) == 1 else {}
        vpc_r = (nodes.get(root, {}).get("vpc") or {}) if root else {}
        same_vpc = bool(vpc_a.get("enabled") and vpc_r.get("enabled") and vpc_a.get("domain") == vpc_r.get("domain"))
        # vPC peers: both forward for the virtual MAC (active/active data plane) – no detour
        if root and len(act) == 1 and root != act[0]["node"] and not same_vpc:
            add("warn", f"{name}: Active is {act[0]['node']}, STP root is {root} – traffic from VLAN {g['vlan']} "
                        f"takes a detour via {root} to the gateway. Place STP root and FHRP Active on the same device",
                [act[0]["node"], root], _detail(
                    f"VLAN {g['vlan']}: {g['proto']} Active {act[0]['node']} (priority {act[0].get('priority')}) · "
                    f"STP root {root}" + (f" · Standby {stb[0]['node']}" if stb else ""),
                    f"The access switches send their traffic towards the STP root {root}; from there it crosses the "
                    f"link to {act[0]['node']}, which answers for the gateway. One extra hop for every frame, and the "
                    "link between the two switches carries the load of the VLAN.",
                    f"Either make {act[0]['node']} STP root for VLAN {g['vlan']} (lower STP priority, for MST in the "
                    f"instance of VLAN {g['vlan']}), or give {root} the higher {g['proto']} priority with preempt."))
        flaps, badauth = 0, []
        for m in mem:
            lg = logs_for(m["node"], m["interface"], g["group"], g["proto"])
            recent = [x for x in lg if x["age"] is None or x["age"] <= window_hours * 3600]
            n_sc = sum(1 for x in recent if x.get("mnemonic") == "STATECHANGE")
            if n_sc >= 3:
                add("warn", f"{name}: {n_sc} state changes on {m['node']} in the last {window_hours:g} h – "
                            "group is flapping (link, CPU, timers)", [m["node"]])
            flaps += n_sc
            if any("BADAUTH" in (x.get("mnemonic") or "") for x in recent):
                badauth.append(m["node"])
        if badauth:
            add("warn", f"{name}: authentication mismatch (BADAUTH in the log on {', '.join(badauth)})", badauth)
        level = max((x["level"] for x in w), key=lambda l: _FHRP_LVL[l], default=None)
        out_groups.append({"key": key, "name": name, "proto": g["proto"], "group": g["group"], "vlan": g["vlan"],
                           "interface": g["interface"], "vip": vips[0] if vips else None, "vips": vips,
                           "active": [m["node"] for m in act], "standby": [m["node"] for m in stb],
                           "root": root, "flaps": flaps, "level": level, "warnings": w,
                           "members": [{k: m.get(k) for k in ("node", "state", "priority", "preempt", "own_ip",
                                                              "version", "hello", "hold", "auth")} for m in mem]})
        warns += [dict(x, group=key) for x in w]
        for m in mem:
            s = node_sum.setdefault(m["node"], {"active": 0, "standby": 0, "other": 0, "protos": [], "level": None})
            s["active" if m["state"] == "active" else "standby" if m["state"] == "standby" else "other"] += 1
            if g["proto"] not in s["protos"]:
                s["protos"].append(g["proto"])
            for x in w:
                if m["node"] in x["nodes"] and _FHRP_LVL[x["level"]] > _FHRP_LVL.get(s["level"], 0):
                    s["level"] = x["level"]
    warns.sort(key=lambda x: -_FHRP_LVL[x["level"]])
    return {"groups": out_groups, "warnings": warns, "nodes": node_sum,
            "counts": {l: sum(1 for x in warns if x["level"] == l) for l in _FHRP_LVL}}


# ---------------------------------------------------------------- Stacks / StackWise Virtual
def _stack_port_ok(p):
    if p["status"] == "OK":
        return True
    # unknown status word, but link stable and active: treat as connected
    return p.get("link_ok") is True and p.get("link_active") is True and p["status"] not in ("DOWN", "ABSENT")


_FLEXSTACK = _re_mod.compile(r"\b(WS-)?C2960|\bC1000[A-Z]?-", _re_mod.I)


def analyze_stacks(topo):
    from .parsers import member_of
    nodes = {n["id"]: n for n in topo["nodes"]}
    out = {}
    for n in topo["nodes"]:
        st = n.get("stack")
        if not n.get("managed") or not st:
            continue
        mem = st["members"]
        warn = []
        for m in mem:
            if m.get("state") not in (None, "?", "Ready"):
                warn.append(("crit", f"Member {m['num']} is '{m['state']}'" +
                             (" – software version mismatch (V-Mismatch)" if "mismatch" in m["state"].lower() else "")))
        vers = {m.get("version") for m in mem if m.get("version")}
        if len(vers) > 1:
            warn.append(("warn", "Software version mismatch: " + ", ".join(sorted(vers))))
        # FlexStack(-Plus) (Catalyst 2960-S/-X/-XR/-Plus, C1000): one Active (Master), the rest Member – no Standby by design
        flex = _FLEXSTACK.search(" ".join(str(x) for x in [n.get("platform"), n.get("model")] +
                                          [m.get("model") for m in mem] if x))
        if len(mem) > 1 and not flex and not any(m.get("role") == "Standby" for m in mem):
            warn.append(("warn", "No Standby in the stack – if the Active fails, there is no hot standby to take over"))
        ring_ok = None
        if st["type"] == "stack" and st.get("ports") and len(mem) > 1:
            # ring closed = every present member has both stack ports with status OK
            # (per Cisco: cable detected and neighbor active). The neighbor column is additional info only.
            present = {m["num"] for m in mem if m.get("state") not in ("Provisioned", "Removed")}
            ports = [p for p in st["ports"] if not present or p["member"] in present]
            bad = [p for p in ports if not _stack_port_ok(p)]
            ring_ok = not bad
            if bad:
                warn.append(("warn", "Stack ring open (" + ", ".join(
                    f"Member {p['member']} Port {p['port']}: {p['status']}"
                    + (f", neighbor {p.get('neighbor_raw')}" if p.get("neighbor_raw") not in (None, "None") else "")
                    for p in bad) + ") – half stack bandwidth only, one more failure splits the stack"))
        # uplinks: links to switches/routers/firewalls (incl. port-channel members)
        upm = {}
        for l in topo["links"]:
            for side, other in (("a", "b"), ("b", "a")):
                if l[side] != n["id"]:
                    continue
                peer = nodes.get(l[other], {})
                if peer.get("type") not in ("switch", "router", "firewall", "gateway"):
                    continue
                idx = 0 if side == "a" else 1
                for mbr in l["members"]:
                    mm = member_of(mbr[idx])
                    if mm:
                        upm.setdefault(mm, []).append(mbr[idx])
        ha = st.get("ha") if st["type"] == "ha" else None
        if ha is not None:
            # C9800 HA SSO: both chassis use the same interface names – no 'uplinks on one member' check
            upm = {}
            if ha.get("mode") and ha["mode"] != "sso":
                warn.append(("warn", f"Redundancy mode is '{ha['mode']}', not SSO – clients and APs are not taken over statefully"))
            if ha.get("peer_state") and ha["peer_state"] != "STANDBY HOT":
                warn.append(("crit", f"HA peer is '{ha['peer_state']}', not STANDBY HOT – no switchover possible right now"))
        if len(mem) > 1 and len(upm) == 1:
            only = next(iter(upm))
            warn.append(("warn", f"All uplinks are on member {only} – if it fails, the stack is isolated"))
        svl = st.get("svl")
        if st["type"] == "svl":
            if not st.get("dad"):
                warn.append(("warn", "No dual-active detection configured – if the SVL links fail, a dual-active condition can occur"))
            for d in st.get("dad") or []:
                if d["status"] not in ("up", "connected"):
                    warn.append(("warn", f"DAD link member {d['member']} {d['port']} is {d['status']}"))
            ifs = n.get("ifstats") or {}
            for num, ports in (svl or {}).get("links", {}).items():
                for p in ports:
                    s = ifs.get(p, {})
                    if s and (s.get("status") != "up" or s.get("protocol") != "up"):
                        warn.append(("crit", f"SVL link member {num} {p} is {s.get('status')}/{s.get('protocol')}"))
        lvl = "crit" if any(w[0] == "crit" for w in warn) else "warn" if warn else "ok"
        out[n["id"]] = {"type": st["type"], "members": mem, "ring_ok": ring_ok,
                        "uplinks": {str(k): v for k, v in upm.items()},
                        "svl_links": {str(k): v for k, v in ((svl or {}).get("links") or {}).items()},
                        "dad": st.get("dad") or [], "domain": (svl or {}).get("domain"), "ha": ha,
                        "warnings": [{"level": a, "text": b} for a, b in warn], "status": lvl}
    return out


# ---------------------------------------------------------------- vPC (Nexus)
def _vpc_role(r):
    """'primary, operational secondary' -> 'secondary' (the operational role counts)."""
    r = (r or "").lower()
    m = _re.search(r"operational (primary|secondary)", r)
    return m.group(1) if m else ("primary" if r.startswith("primary") else "secondary" if r.startswith("secondary") else r or None)


VPC_GUIDE = ("https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/interfaces/"
             "cisco-nexus-9000-series-nx-os-interfaces-configuration-guide-release-106x/m_configuring_vpcs_9x.html#id_75907")
VPC_GUIDE_TXT = "Cisco Nexus 9000 NX-OS interfaces configuration guide 10.6(x), Configuring vPCs, Guidelines and Limitations"


def _stp_keys_label(keys):
    """['MST0', 'MST1'] -> 'MST0, MST1'; ['1', '10', '11'] -> 'VLAN 1,10-11'"""
    mst = sorted(int(k[3:]) for k in keys if str(k).startswith("MST") and str(k)[3:].isdigit())
    vl = [int(k) for k in keys if str(k).isdigit()]
    out = []
    if mst:
        out.append(", ".join(f"MST{i}" for i in mst) if len(mst) <= 4 else "MST " + P.compress_ranges(mst))
    if vl:
        out.append("VLAN " + P.compress_ranges(vl))
    return " · ".join(out)


def vpc_stp_check(dom, a, b):
    """peer-switch on a vPC pair (Cisco vPC guidelines): both peers need the same STP priority and must be root
    for all VLANs / MST instances. Critical: peer-switch + MST + different priority; warning: peer-switch with
    different priority (Rapid-PVST), or the pair is not root everywhere. None if peer-switch is off or unknown."""
    sa, sb = a.get("stp") or {}, b.get("stp") or {}
    ps = {n["id"]: ((n.get("stp") or {}).get("summary") or {}).get("peer_switch") for n in (a, b)}
    if not any(v and v.startswith("enabled") for v in ps.values()):
        return None
    ia, ib = sa.get("instances") or {}, sb.get("instances") or {}
    keys = sorted(set(ia) & set(ib), key=_sort_key)
    prio = {a["id"]: {k: ia[k].get("priority") for k in keys}, b["id"]: {k: ib[k].get("priority") for k in keys}}
    diff = [k for k in keys if None not in (prio[a["id"]][k], prio[b["id"]][k]) and prio[a["id"]][k] != prio[b["id"]][k]]
    modes = {a["id"]: sa.get("mode") or "unknown", b["id"]: sb.get("mode") or "unknown"}
    mst = all(m == "mst" for m in modes.values())

    def rooted(k):
        macs = {ia[k].get("bridge_mac"), ib[k].get("bridge_mac")} - {None}
        return all(i[k].get("is_root") or (i[k].get("root_mac") in macs) for i in (ia, ib))
    not_root = [k for k in keys if not rooted(k)]

    def prios(nid, ks):
        return " / ".join(str(p) for p in sorted({prio[nid][k] for k in ks if prio[nid][k] is not None})) or "?"
    ks = diff or keys
    pa, pb = prios(a["id"], ks), prios(b["id"], ks)
    where = _stp_keys_label(diff)
    def both(vals):
        vals = list(vals)
        return f"{vals[0]} on both" if vals[0] == vals[1] else " / ".join(vals)
    facts = (f"peer-switch {both((ps[n['id']] or 'unknown').replace('enabled (operational)', 'operational') for n in (a, b))} · "
             f"{both('MST' if m == 'mst' else m for m in modes.values())} · priority {pa} vs {pb}" + (f" ({where})" if diff else ""))
    level, text, why, fix = "ok", "", "", ""
    if diff and mst:
        level = "crit"
        text = (f"vPC domain {dom}: peer-switch with MST and different STP priority ({a['id']} {pa}, {b['id']} {pb}) – "
                "not supported, a reload of one peer can cause STP reconvergence and a loop in all MST instances except MST0")
        why = ("Not supported: peer-switch needs the same STP priority on both vPC peers, and both must be root for all "
               "MST instances. A reload of one peer can cause STP reconvergence and a loop in all MST instances except MST0.")
        fix = (f"Set the same priority on both peers for all instances (e.g. spanning-tree mst "
               f"{P.compress_ranges(int(k[3:]) for k in keys if k[3:].isdigit()) or '0'} priority "
               f"{min(p for p in list(prio[a['id']].values()) + list(prio[b['id']].values()) if p is not None)}), "
               "or remove peer-switch and use primary / secondary root.")
    elif diff:
        level = "warn"
        text = (f"vPC domain {dom}: peer-switch with different STP priority ({a['id']} {pa}, {b['id']} {pb}) – "
                "not supported, a reload of one peer can cause STP reconvergence and a loop")
        why = ("Not supported: peer-switch needs the same STP priority on both vPC peers, and both must be root for all "
               "VLANs. A reload of one peer can cause STP reconvergence and a loop.")
        fix = "Set the same priority on both peers for all VLANs, or remove peer-switch and use primary / secondary root."
    elif not_root:
        level = "warn"
        text = (f"vPC domain {dom}: peer-switch, but the pair is not root for {_stp_keys_label(not_root)} – "
                "peer-switch needs root for all VLANs / MST instances")
        why = "peer-switch needs both vPC peers to be root for all VLANs / MST instances."
        fix = "Give both peers the lowest priority in the network for all VLANs / MST instances, or remove peer-switch."
    rows = {n["id"]: {"peer_switch": ps[n["id"]] or "unknown", "mode": modes[n["id"]], "priority": p}
            for n, p in ((a, pa), (b, pb))}
    return {"level": level, "label": {"crit": "vPC-Error", "warn": "vPC-Warning"}.get(level), "text": text,
            "rows": rows, "diff": where, "root_all": not not_root if keys else None,
            "not_root": _stp_keys_label(not_root),
            "detail": {"facts": facts, "why": why, "fix": fix, "source": VPC_GUIDE_TXT, "url": VPC_GUIDE} if level != "ok" else None}


def analyze_vpc(topo):
    """vPC domains of the Nexus switches: peer-link, peer-keepalive, consistency, roles and the individual vPCs."""
    vp = [n for n in topo["nodes"] if n.get("managed") and (n.get("vpc") or {}).get("enabled")]
    by_dom = {}
    for n in vp:
        by_dom.setdefault(str(n["vpc"].get("domain")), []).append(n)
    domains, per_node, peer_links = [], {}, []
    for dom, ns in sorted(by_dom.items()):
        ns = sorted(ns, key=lambda n: n["id"])
        warn = []

        def add(level, text):
            if (level, text) not in warn:
                warn.append((level, text))
        for n in ns:
            v = n["vpc"]
            ps = (v.get("peer_status") or "").lower()
            if ps and "ok" not in ps:
                add("crit", f"{n['id']}: vPC peer status '{v['peer_status']}'")
            ka = (v.get("keepalive") or "").lower()
            if ka and not ka.startswith("peer is alive"):
                add("crit", f"{n['id']}: peer-keepalive '{v['keepalive']}' – if the peer-link fails, both peers can "
                            "become active (dual-active)")
            cons = (v.get("consistency") or "").lower()
            if cons and cons != "success":
                add("crit", f"{n['id']}: global configuration consistency '{v['consistency']}' – vPCs are suspended")
            t2 = (v.get("type2") or "").lower()
            if t2 and t2 not in ("success", "-"):
                add("warn", f"{n['id']}: type-2 consistency '{v['type2']}'")
            pl = v.get("peer_link")
            if not pl:
                add("crit", f"{n['id']}: no vPC peer-link found")
            elif pl.get("status") != "up":
                add("crit", f"{n['id']}: vPC peer-link {short(pl['port'])} is {pl['status']}")
        # individual vPCs: the same problem is reported by both peers -> combine
        vp_all = {}
        for n in ns:
            for x in n["vpc"].get("vpcs") or []:
                vp_all.setdefault(x["id"], []).append((n["id"], x))
        vpcs = []
        for vid, lst in sorted(vp_all.items()):
            bad = [(nid, x) for nid, x in lst if x["status"] != "up" or x["consistency"] != "success"]
            x0 = lst[0][1]
            vpcs.append({"id": vid, "port": x0["port"], "peers": {nid: {k: x[k] for k in ("status", "consistency", "reason")}
                                                                   for nid, x in lst},
                         "ok": not bad})
            if bad:
                nid, x = bad[0]
                failed = any(b[1]["consistency"] not in ("success", "-", "") for b in bad)
                add("crit" if failed else "warn",
                    f"vPC {vid} ({short(x['port'])}) {x['status']} on {', '.join(b[0] for b in bad)}"
                    + (f" – consistency {x['consistency']}" if x["consistency"] not in ("success", "-", "") else "")
                    + (f": {x['reason']}" if x["reason"] and x["reason"].lower() not in ("success", "-") else ""))
        roles = {n["id"]: _vpc_role(n["vpc"].get("role")) for n in ns}
        if len(ns) == 2 and len(set(roles.values())) == 1 and None not in roles.values():
            add("crit", f"both peers report the role {next(iter(roles.values()))} – dual-active or split brain")
        if len(ns) == 1:
            add("warn", f"{ns[0]['id']}: vPC peer was not polled – the domain can only be checked from one side")
        stp_chk = vpc_stp_check(dom, ns[0], ns[1]) if len(ns) == 2 else None
        if stp_chk and stp_chk["level"] != "ok":
            add(stp_chk["level"], stp_chk["text"])
        ids = {n["id"] for n in ns}
        for l in topo["links"]:
            if l["a"] in ids and l["b"] in ids and l["a"] != l["b"]:
                pa = (next(n for n in ns if n["id"] == l["a"])["vpc"].get("peer_link") or {}).get("port")
                if pa and (l["a_if"] == pa or any(m[0] == pa for m in l.get("members") or [])):
                    peer_links.append(l["id"])
        lvl = "crit" if any(w[0] == "crit" for w in warn) else "warn" if warn else "ok"
        d = {"domain": dom, "peers": [n["id"] for n in ns], "roles": roles, "vpcs": vpcs, "status": lvl,
             "warnings": [{"level": a, "text": b, **({"detail": stp_chk["detail"]} if stp_chk and b == stp_chk["text"] else {})}
                          for a, b in warn],
             "stp_check": stp_chk,
             "keepalive": {n["id"]: n["vpc"].get("keepalive") for n in ns},
             "peer_link": {n["id"]: n["vpc"].get("peer_link") for n in ns}}
        domains.append(d)
        for n in ns:
            per_node[n["id"]] = {"domain": dom, "role": roles[n["id"]], "status": lvl,
                                 "peer": next((x for x in d["peers"] if x != n["id"]), None)}
    counts = {"crit": sum(1 for d in domains for w in d["warnings"] if w["level"] == "crit"),
              "warn": sum(1 for d in domains for w in d["warnings"] if w["level"] == "warn")}
    return {"domains": domains, "nodes": per_node, "peer_links": peer_links, "counts": counts}


# ---------------------------------------------------------------- interface errors
ERR_KEYS = ("crc", "input_errors", "frame", "overrun", "ignored", "runts", "giants", "input_drops",
            "output_drops", "output_errors", "collisions", "late_collisions", "resets")
_ERR_LVL = {"crit": 3, "warn": 2, "ok": 1}


def _fmt(n):
    return f"{n:,}"


def _ppm(x, total):
    return 1e6 * x / total if total else 0.0


ERR_DEFAULTS = {
    "crc_ppm_crit": 10,             # CRC per 1 million received packets: critical (any CRC on an up port: warning)
    "crc_grow_crit": 10,            # CRC since the last scan: critical
    "drop_pct_warn_uplink": 0.1,    # output drops since the last scan in % of the packets sent, link between devices
    "drop_pct_crit_uplink": 1,
    "drop_pct_warn_edge": 2,        # … on a port to end devices (microbursts, slow devices are normal there)
    "drop_pct_crit_edge": 10,
    "drop_min": 1000,               # fewer output drops since the last scan: no finding
    "drop_pct_total_uplink": 1,     # without a previous scan: total counters of an uplink from this share on
    "input_err_ppm_warn": 100,      # input errors without CRC per 1 million received packets
    "resets_grow_warn": 5,          # interface resets since the last scan on an uplink
}
_ENDPOINT_TYPES = ("ap", "phone", "unknown", "server")


def analyze_errors(topo, prev=None, cfg=None):
    """Evaluate error counters per interface. prev: counters of the previous scan {node: {iface: {...}}}.
    The counters of a switch usually run since its last reboot (often years): what counts is the growth since the
    previous scan. Ports that are down only get notes (old counters); CRC errors are always reported on an up port."""
    cfg = cfg or {}
    C = dict(ERR_DEFAULTS)
    if "drop_pct_warn" in cfg and "drop_pct_warn_uplink" not in cfg:    # setting of older versions
        C["drop_pct_warn_uplink"] = cfg["drop_pct_warn"]
    for k in ERR_DEFAULTS:
        try:
            if cfg.get(k) is not None:
                C[k] = float(cfg[k])
        except (TypeError, ValueError):
            pass
    prev = prev or {}
    ntype = {n["id"]: n.get("type") for n in topo["nodes"]}
    port_link = {}
    for l in topo["links"]:
        for side, other in (("a", "b"), ("b", "a")):
            idx = 0 if side == "a" else 1
            port_link[(l[side], l[f"{side}_if"])] = (l["id"], l[other], l[f"{other}_if"])
            for m in l["members"]:
                port_link[(l[side], m[idx])] = (l["id"], l[other], m[1 - idx])
    rows = []
    for n in topo["nodes"]:
        if not n.get("managed"):
            continue
        pv = prev.get(n["id"], {})
        for ifn, c in (n.get("ifstats") or {}).items():
            if ifn.startswith("Port-channel"):
                continue     # port-channel: sum of its members – the members are evaluated
            cnt = {k: c.get(k, 0) or 0 for k in ERR_KEYS}
            if not any(cnt.values()):
                continue
            pin, pout = c.get("packets_in", 0) or 0, c.get("packets_out", 0) or 0
            delta, dpin, dpout = None, 0, 0
            if ifn in pv:
                d = {k: cnt[k] - (pv[ifn].get(k, 0) or 0) for k in ERR_KEYS}
                dpin, dpout = pin - (pv[ifn].get("packets_in", 0) or 0), pout - (pv[ifn].get("packets_out", 0) or 0)
                if any(v < 0 for v in d.values()) or dpin < 0 or dpout < 0:
                    delta = None                                 # negative = counters cleared or reboot
                else:
                    delta = d
            pl = port_link.get((n["id"], ifn))
            uplink = bool(pl and ntype.get(pl[1]) not in _ENDPOINT_TYPES)
            down = str(c.get("status") or "up").lower() != "up"
            issues, lvl = [], "ok"

            def add(level, text):
                nonlocal lvl
                issues.append(text)
                if _ERR_LVL[level] > _ERR_LVL[lvl]:
                    lvl = level
            low = (lambda lv: "ok" if down else lv)      # a port that is down: only a note
            dn = " (port down – old counters)" if down else ""
            growing = not down and bool(delta and any(delta[k] > 0 for k in ("crc", "input_errors", "output_drops",
                                                                              "late_collisions", "runts", "giants")))
            if cnt["crc"]:
                ppm = _ppm(cnt["crc"], pin)
                txt = f"CRC {_fmt(cnt['crc'])} ({ppm:.2f} ppm)"
                if delta and delta["crc"] > 0:
                    txt += f", +{_fmt(delta['crc'])} since last scan"
                crit = ppm >= C["crc_ppm_crit"] or (delta and delta["crc"] >= C["crc_grow_crit"])
                add(low("crit" if crit else "warn"), txt + dn + " – check cabling, SFP/optics, patch panel or duplex")
            elif cnt["input_errors"]:
                ppm = _ppm(cnt["input_errors"], pin)
                add(low("warn" if ppm >= C["input_err_ppm_warn"] else "ok"),
                    f"Input errors {_fmt(cnt['input_errors'])} ({ppm:.1f} ppm; frame {cnt['frame']}, overrun "
                    f"{cnt['overrun']}, ignored {cnt['ignored']})" + dn)
            if cnt["late_collisions"]:
                add(low("crit"), f"Late collisions {_fmt(cnt['late_collisions'])}{dn} – duplex mismatch or cable too long")
            elif cnt["collisions"]:
                add(low("warn"), f"Collisions {_fmt(cnt['collisions'])}{dn} – port is running half duplex (hub/legacy device?)")
            if cnt["runts"] or cnt["giants"]:
                grow = delta and (delta["runts"] + delta["giants"]) > 0
                add(low("warn" if grow else "ok"), f"Runts {_fmt(cnt['runts'])} / Giants {_fmt(cnt['giants'])}"
                    + (" – increasing" if grow else "") + dn + " – duplex or MTU mismatch")
            if cnt["output_drops"]:
                kind = "uplink" if uplink else "edge"
                total = 100 * cnt["output_drops"] / pout if pout else 0
                txt = f"Output drops {_fmt(cnt['output_drops'])} ({total:.3f} % in total)"
                if delta is not None:
                    dd = delta["output_drops"]
                    pct = 100 * dd / dpout if dpout else (100.0 if dd else 0.0)
                    if dd:
                        txt += f", +{_fmt(dd)} since last scan ({pct:.3f} %)"
                    lv = "ok"
                    if dd >= C["drop_min"]:
                        lv = "crit" if pct >= C[f"drop_pct_crit_{kind}"] else "warn" if pct >= C[f"drop_pct_warn_{kind}"] else "ok"
                else:       # no previous scan: total counters since the reboot – only an uplink with many drops
                    lv = "warn" if uplink and total >= C["drop_pct_total_uplink"] else "ok"
                add(low(lv), txt + dn + " – congestion/microbursts, speed mismatch or QoS buffers")
            if cnt["input_drops"]:
                add(low("ok" if cnt["input_drops"] < 1000 else "warn"),
                    f"Input queue drops {_fmt(cnt['input_drops'])}{dn} – traffic punted to the CPU, usually harmless")
            if cnt["output_errors"]:
                grow = delta is None or delta["output_errors"] > 0
                add(low("warn" if grow else "ok"), f"Output errors {_fmt(cnt['output_errors'])}{dn}")
            if cnt["resets"] > 10 or (delta and delta["resets"]):
                grow = delta["resets"] if delta else 0
                lv = "warn" if uplink and grow >= C["resets_grow_warn"] else "ok"
                add(low(lv), f"{cnt['resets']} interface resets" + (f", +{grow} since last scan" if grow else "") +
                    dn + " – link flaps or keepalive problems")
            if not issues:
                continue
            rows.append({"node": n["id"], "interface": ifn, "level": lvl, "issues": issues, "counters": cnt,
                         "delta": delta, "growing": growing, "packets_in": pin, "packets_out": pout,
                         "status": c.get("status"), "speed": c.get("speed"), "duplex": c.get("duplex"),
                         "cleared": c.get("cleared"), "link": pl[0] if pl else None, "uplink": uplink, "down": down,
                         "peer": pl[1] if pl else None, "peer_if": pl[2] if pl else None})
    rows.sort(key=lambda r: (-_ERR_LVL[r["level"]], -r["growing"], -r["counters"]["crc"], -r["counters"]["output_drops"]))
    links, nodes_ = {}, {}
    for r in rows:
        if r["level"] == "ok":
            continue
        if r["link"]:
            cur = links.get(r["link"])
            if not cur or _ERR_LVL[r["level"]] > _ERR_LVL[cur["level"]]:
                links[r["link"]] = {"level": r["level"], "crc": r["counters"]["crc"]}
            else:
                cur["crc"] += r["counters"]["crc"]
        e = nodes_.setdefault(r["node"], {"level": "ok", "count": 0})
        e["count"] += 1
        if _ERR_LVL[r["level"]] > _ERR_LVL[e["level"]]:
            e["level"] = r["level"]
    bad = [r for r in rows if r["level"] != "ok"]
    return {"interfaces": rows, "links": links, "nodes": nodes_, "has_prev": bool(prev),
            "totals": {"interfaces": len(bad), "crit": sum(1 for r in bad if r["level"] == "crit"),
                       "crc": sum(r["counters"]["crc"] for r in rows),
                       "output_drops": sum(r["counters"]["output_drops"] for r in rows),
                       "growing": sum(1 for r in rows if r["growing"])}}
