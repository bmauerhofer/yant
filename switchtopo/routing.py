"""Routing tables (optional scan option 'Read routing tables') and the Routing view.

Collection (only show commands; 'show ip protocols' / NX-OS 'show ip ospf vrf all' are part of every scan):
  IOS/IOS-XE  show ip route summary, show vrf, show ip route [vrf X], show ip ospf database external (filtered)
  NX-OS       show ip route summary vrf all, show ip route vrf all,
              show ip ospf database external detail vrf all (filtered)

Analysis:
  analyze(topo, l3)  -> routing domains (OSPF areas, EIGRP AS, BGP AS, IS-IS), border routers (ABR/ASBR),
                        segments per domain
  trace(topo, q, vrf) -> where a prefix comes from: tree from the origin along the next hops
"""
import ipaddress
import re

from . import parsers as P
from .ifnames import normalize, short

DEFAULT_LIMIT = 5000           # more routes than this: only the summary is kept (e.g. full Internet table)
_IP = r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"

# IOS route codes -> (protocol, subtype)
_CODE = {
    "C": ("connected", ""), "L": ("local", ""), "S": ("static", ""), "O": ("ospf", "intra"),
    "OIA": ("ospf", "inter"), "OE1": ("ospf", "ext1"), "OE2": ("ospf", "ext2"), "ON1": ("ospf", "nssa1"),
    "ON2": ("ospf", "nssa2"), "D": ("eigrp", "internal"), "DEX": ("eigrp", "external"), "B": ("bgp", ""),
    "R": ("rip", ""), "i": ("isis", ""), "iL1": ("isis", "L1"), "iL2": ("isis", "L2"), "iia": ("isis", "inter"),
    "isu": ("isis", "summary"), "o": ("odr", ""), "H": ("nhrp", ""), "l": ("lisp", ""), "a": ("application", ""),
    "m": ("omp", ""), "U": ("static", "per-user"),
}
EXTERNAL = {"OE1", "OE2", "ON1", "ON2", "DEX"}


def code_info(code):
    c = (code or "").replace(" ", "").replace("*", "")
    return _CODE.get(c, (c.lower() or "?", ""))


# ---------------------------------------------------------------- parsers
_ENTRY = re.compile(r"^(?P<c1>[A-Za-z%+&]{1,2})(?P<star>\*)?\s?(?P<c2>E1|E2|N1|N2|IA|EX|L1|L2|ia|su)?\s+"
                    rf"(?P<net>{_IP})(?P<len>/\d{{1,2}})?(?P<rest>.*)$")
_NH = re.compile(rf"\[(?P<ad>\d+)/(?P<metric>\d+)\]\s+via\s+(?P<ip>{_IP})(?P<tail>[^\[]*)")
_AGE = re.compile(r"^(\d+[ywdhms]\d*[ywdhms]?\d*|\d+:\d+:\d+|never)$")


def _iface(tail):
    for part in [x.strip() for x in tail.split(",")]:
        if part and not _AGE.match(part) and re.match(r"^[A-Za-z][\w\-/.:]*\d$", part):
            return normalize(part)
    return None


def parse_route_table(text, vrf="default"):
    """IOS/IOS-XE 'show ip route [vrf X]' -> {vrf: [entries]}.
    Entry: prefix, code ('O E2'), proto, sub, ad, metric, nh [{ip, iface}], iface (connected), default."""
    out = {}
    cur_vrf = vrf
    last = None
    classful_len = {}
    for line in (text or "").splitlines():
        m = re.match(r"^\s*Routing Table:\s*(\S+)", line)
        if m:
            cur_vrf = m.group(1)
            continue
        m = re.match(rf"^\s+({_IP})/(\d+) is subnetted", line)
        if m:
            classful_len[m.group(1)] = int(m.group(2))
            continue
        m = _ENTRY.match(line)
        if m:
            net = m.group("net")
            ln = m.group("len")
            if ln:
                plen = int(ln[1:])
            else:
                plen = next((v for k, v in classful_len.items() if _same_classful(k, net)), None)
                if plen is None:
                    plen = _classful_len(net)
            code = m.group("c1") + (" " + m.group("c2") if m.group("c2") else "")
            proto, sub = code_info(code)
            rest = m.group("rest")
            e = {"prefix": f"{net}/{plen}", "code": code, "proto": proto, "sub": sub, "ad": None, "metric": None,
                 "nh": [], "iface": None, "default": bool(m.group("star"))}
            if "directly connected" in rest:
                e["iface"] = _iface(rest.split("directly connected", 1)[1])
                if proto not in ("connected", "local"):
                    e["nh"].append({"ip": None, "iface": e["iface"]})
            elif "is a summary" in rest:
                e["iface"] = _iface(rest)
            _add_nh(e, rest)
            out.setdefault(cur_vrf, []).append(e)
            last = e
            continue
        if last is not None and line.startswith((" ", "\t")) and "via" in line:
            _add_nh(last, line)
    return out


def _add_nh(e, text):
    for m in _NH.finditer(text):
        if e["ad"] is None:
            e["ad"], e["metric"] = int(m.group("ad")), int(m.group("metric"))
        e["nh"].append({"ip": m.group("ip"), "iface": _iface(m.group("tail"))})


def _classful_len(net):
    o = int(net.split(".")[0])
    return 8 if o < 128 else 16 if o < 192 else 24


def _same_classful(base, net):
    ln = _classful_len(base)
    try:
        return ipaddress.ip_address(net) in ipaddress.ip_network(f"{base}/{ln}", strict=False)
    except ValueError:
        return False


_NX_SRC = {"direct": "C", "local": "L", "static": "S", "bgp": "B", "rip": "R"}


def parse_route_table_nxos(text):
    """NX-OS 'show ip route vrf all' -> {vrf: [entries]} (same entries as parse_route_table)."""
    out = {}
    vrf = "default"
    cur = None
    for line in (text or "").splitlines():
        m = re.match(r'^IP Route Table for VRF "([^"]+)"', line)
        if m:
            vrf = m.group(1)
            cur = None
            continue
        m = re.match(rf"^({_IP}/\d+), ubest/mbest:", line)
        if m:
            cur = {"prefix": m.group(1), "nh": [], "ad": None, "metric": None, "iface": None, "default":
                   m.group(1) == "0.0.0.0/0", "_vrf": vrf, "code": None}
            continue
        m = re.match(rf"^\s+\*via\s+({_IP})?,?\s*(?:([A-Za-z][\w/.\-]*\d),\s*)?\[(\d+)/(\d+)\],\s*[^,]*,\s*(.+)$", line)
        if cur is not None and m:
            nh_ip, ifn, ad, metric, src = m.groups()
            parts = [x.strip() for x in src.split(",")]
            code = _nx_code(parts)
            if code is None:          # hsrp, am, vrrp …: not routing entries
                continue
            if cur["code"] is None:
                cur.update(code=code, ad=int(ad), metric=int(metric))
                cur["proto"], cur["sub"] = code_info(code)
                out.setdefault(cur["_vrf"], []).append(cur)
            if code in ("C", "L"):
                cur["iface"] = normalize(ifn) if ifn else None
            else:
                cur["nh"].append({"ip": nh_ip, "iface": normalize(ifn) if ifn else None})
    for lst in out.values():
        for e in lst:
            e.pop("_vrf", None)
    return out


def _nx_code(parts):
    src = parts[0].lower()
    base = src.split("-")[0]
    rest = " ".join(parts[1:]).lower()
    if base in _NX_SRC:
        return _NX_SRC[base]
    if base == "ospf":
        if "type-1" in rest or "type-2" in rest:
            n = "N" if "nssa" in rest else "E"
            return f"O {n}{'1' if 'type-1' in rest else '2'}"
        return "O IA" if "inter" in rest else "O"
    if base == "eigrp":
        return "D EX" if "external" in rest else "D"
    if base == "isis":
        return "i L1" if "l1" in rest else "i L2" if "l2" in rest else "i"
    return None


def parse_route_summary(text):
    """IOS 'show ip route summary' -> number of routes (networks + subnets) or None."""
    for line in (text or "").splitlines():
        m = re.match(r"^Total\s+(\d+)\s+(\d+)", line.strip())
        if m:
            return int(m.group(1)) + int(m.group(2))
    return None


def parse_route_summary_nxos(text):
    """NX-OS 'show ip route summary vrf all' -> sum of 'Total number of routes' over all VRFs."""
    n = [int(x) for x in re.findall(r"Total number of routes:\s*(\d+)", text or "")]
    return sum(n) if n else None


def parse_vrfs(text):
    """IOS-XE 'show vrf' / IOS 'show ip vrf' -> names of the VRFs with IPv4."""
    out = []
    if P.is_error(text):
        return out
    for line in (text or "").splitlines():
        m = re.match(r"^\s{0,3}(\S+)\s+(<not set>|\S+:\S+|\S+)\s+(\S+)", line)
        if not m or m.group(1) in ("Name", "%"):
            continue
        protos = m.group(3)
        if "," in protos or protos in ("ipv4", "ipv6"):
            if "ipv4" not in protos:
                continue
        out.append(m.group(1))
    return list(dict.fromkeys(out))


MGMT_VRF = re.compile(r"^(mgmt|management)", re.I)       # Cat9k Mgmt-vrf, NX-OS management: no user traffic


def is_mgmt_vrf(v):
    return bool(MGMT_VRF.match(str(v or "")))


def parse_vrf_interfaces(text):
    """IOS-XE 'show vrf' / IOS 'show ip vrf' -> {interface: vrf} (the 'Interfaces' column, one per line)."""
    out = {}
    if P.is_error(text):
        return out
    col, cur = None, None
    for line in (text or "").splitlines():
        if col is None:
            if re.match(r"^\s*Name\s", line) and "Interfaces" in line:
                col = line.index("Interfaces")
            continue
        if not line.strip():
            continue
        head = line[:col]
        if head.strip():
            cur = head.split()[0]
        if cur and len(line) > col:
            for i in line[col:].split():
                if re.match(r"^[A-Za-z][\w\-/.:]*\d$", i):
                    out[normalize(i)] = cur
    return out


def tag_vrfs(d):
    """Every OSPF / EIGRP interface and neighbour gets the VRF of its interface (default if not known)."""
    ifv = d.get("if_vrf") or {}
    r = d.get("routing") or {}
    for k in ("ospf_int", "eigrp_int"):
        for ifn, e in (r.get(k) or {}).items():
            if isinstance(e, dict) and not e.get("vrf"):
                e["vrf"] = ifv.get(ifn, "default")
    for k in ("ospf_nbr", "eigrp_nbr", "isis_nbr"):
        for e in r.get(k) or []:
            if isinstance(e, dict) and not e.get("vrf"):
                e["vrf"] = ifv.get(e.get("interface"), "default")


def _collect_vrf_protocols(d, run, vrfs, prev, skip):
    """IOS: 'show ip protocols' only knows the global table. For every VRF with interfaces: its routing protocols
    (show ip protocols vrf X); for EIGRP and BGP their interfaces / neighbours of this VRF. OSPF of all VRFs is
    already in 'show ip ospf interface brief' / 'neighbor' – they are read if only a VRF runs OSPF."""
    r = d.setdefault("routing", {})
    old = (prev or {}).get("vrf_protos") if prev is not None else None
    found, ipp = {}, d.get("ip_protocols")
    for v in vrfs:
        if old is not None and v in old:
            ps = set(old[v])
        else:
            out = run("ip_protocols_vrf", f"show ip protocols vrf {v}")
            procs = {} if P.is_error(out) else parse_ip_protocols(out)
            ps = {p["proto"] for p in procs.values()} & {"ospf", "eigrp", "bgp"}
            if ipp is not None:
                for key, p in procs.items():
                    if key not in ipp:
                        ipp[key] = dict(p, vrf=v)
                    elif (ipp[key].get("vrf") or "default") != v:
                        ipp[f"{key} vrf {v}"] = dict(p, vrf=v)
        if ps:
            found[v] = sorted(ps)
    d["vrf_protos"] = found
    have = set(d.get("routing_protos") or [])
    if any("ospf" in ps for ps in found.values()) and "ospf" not in have:
        r["ospf_int"] = P.parse_ospf_interface_brief(run("ospf_int", "show ip ospf interface brief"))
        r["ospf_nbr"] = P.parse_ospf_neighbors(run("ospf_nbr", "show ip ospf neighbor"))
    eint, enbr = dict(r.get("eigrp_int") or {}), list(r.get("eigrp_nbr") or [])
    bgp_vrf = {}
    for v, ps in found.items():
        if "eigrp" in ps:
            for ifn, e in P.parse_eigrp_interfaces(run("eigrp_int_vrf", f"show ip eigrp vrf {v} interfaces")).items():
                eint[ifn] = dict(e, vrf=v)
            enbr += [dict(e, vrf=v) for e in P.parse_eigrp_neighbors(run("eigrp_nbr_vrf", f"show ip eigrp vrf {v} neighbors"))]
        if "bgp" in ps:
            b = P.parse_bgp_summary(run("bgp_vrf", f"show ip bgp vpnv4 vrf {v} summary"))
            if b.get("neighbors") or b.get("local_as"):
                bgp_vrf[v] = b
    r["eigrp_int"], r["eigrp_nbr"] = eint, enbr
    if bgp_vrf:
        r["bgp_vrf"] = bgp_vrf
    if found:
        d["routing_protos"] = sorted(have | {p for ps in found.values() for p in ps})
    else:
        skip.append("ip_protocols_vrf")


def parse_ip_protocols(text):
    """IOS 'show ip protocols' -> {"ospf 1": {proto, id, rid, asbr, abr, redistribute: [{proto, id, route_map}],
    passive: [..], distance}}"""
    out = {}
    cur = None
    mode = None
    for raw in (text or "").splitlines():
        line = raw.rstrip()
        m = re.match(r'^\*?\s*Routing Protocol is "(\S+)(?:\s+(\S+))?"', line)
        if m:
            key = (m.group(1) + (" " + m.group(2) if m.group(2) else "")).strip()
            cur = out[key] = {"proto": m.group(1).lower(), "id": m.group(2), "rid": None, "asbr": False,
                              "abr": False, "redistribute": [], "passive": [], "distance": None}
            mode = None
            continue
        if cur is None:
            continue
        s = line.strip()
        m = re.match(rf"^Router[- ]ID:?\s+({_IP})", s)
        if m:
            cur["rid"] = m.group(1)
            continue
        if "autonomous system boundary router" in s:
            cur["asbr"] = True
        if "area border" in s and "router" in s:
            cur["abr"] = True
        if s.startswith("Redistributing External Routes from"):
            mode = "redist"
            continue
        m = re.match(r"^Redistributing:\s*(.*)$", s)
        if m:
            for part in _split_redist(m.group(1)):
                _add_redist(cur, part)
            mode = None
            continue
        if s.startswith("Passive Interface"):
            mode = "passive"
            continue
        m = re.match(r"^Distance:\s*(.*)$", s)
        if m:
            cur["distance"] = m.group(1)
            mode = None
            continue
        if mode == "redist":
            if re.match(r"^(Number of areas|Maximum path|Routing for|Routing Information|Distance|Incoming|"
                        r"Outgoing|Address Summarization|Passive)", s) or not raw.startswith("    "):
                mode = None
            else:
                _add_redist(cur, s.rstrip(","))
                continue
        if mode == "passive":
            if raw.startswith("    ") and re.match(r"^[A-Za-z][\w/.\-]*\d$", s):
                cur["passive"].append(normalize(s))
                continue
            mode = None
    for v in out.values():
        if v["redistribute"]:
            v["asbr"] = v["asbr"] or v["proto"] == "ospf"
    return out


def _split_redist(s):
    parts, depth, buf = [], 0, ""
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(buf)
            buf = ""
        else:
            buf += ch
    parts.append(buf)
    return [p.strip() for p in parts if p.strip()]


def _add_redist(cur, part):
    m = re.match(r"^(connected|static|direct|ospf|eigrp|bgp|rip|isis|odr|lisp|application|nhrp|mobile)\b\s*(\d+)?",
                 part, re.I)
    if not m:
        return
    rm = re.search(r"route-map\s+(\S+)", part)
    e = {"proto": m.group(1).lower().replace("direct", "connected"), "id": m.group(2),
         "route_map": rm.group(1).rstrip(",)") if rm else None}
    if e not in cur["redistribute"]:
        cur["redistribute"].append(e)


def parse_ospf_external(text):
    """'show ip ospf database external' (IOS, also NX-OS 'detail') -> [{prefix, adv_router, metric_type, metric}]"""
    out = []
    cur = None
    for line in (text or "").splitlines():
        s = line.strip()
        m = re.match(rf"^Link State ID:\s*({_IP})", s)
        if m:
            cur = {"net": m.group(1), "len": None, "adv_router": None, "metric_type": None, "metric": None}
            out.append(cur)
            continue
        if cur is None:
            continue
        m = re.match(rf"^Advertising Router:\s*({_IP})", s)
        if m:
            cur["adv_router"] = m.group(1)
        m = re.match(r"^Network Mask:\s*/?(\S+)", s)
        if m:
            v = m.group(1)
            cur["len"] = int(v) if v.isdigit() else ipaddress.ip_network(f"0.0.0.0/{v}").prefixlen
        m = re.match(r"^Metric Type:\s*(\d)", s)
        if m:
            cur["metric_type"] = int(m.group(1))
        m = re.match(r"^Metric:\s*(\d+)", s)
        if m:
            cur["metric"] = int(m.group(1))
    res = []
    for e in out:
        if e["len"] is None:
            continue
        res.append({"prefix": f"{e['net']}/{e['len']}", "adv_router": e["adv_router"],
                    "metric_type": e["metric_type"], "metric": e["metric"]})
    return res


def parse_ospf_nxos(text):
    """NX-OS 'show ip ospf vrf all' -> {"ospf 1": {proto, id, rid, asbr, abr, redistribute, vrf}}"""
    out = {}
    cur = None
    redist = False
    for line in (text or "").splitlines():
        s = line.strip()
        m = re.match(rf"^Routing Process (\S+) with ID ({_IP})(?: VRF (\S+))?", s)
        if m:
            key = f"ospf {m.group(1)}" + (f" vrf {m.group(3)}" if m.group(3) and m.group(3) != "default" else "")
            cur = out[key] = {"proto": "ospf", "id": m.group(1), "rid": m.group(2), "asbr": False, "abr": False,
                              "redistribute": [], "passive": [], "distance": None, "vrf": m.group(3) or "default"}
            redist = False
            continue
        if cur is None:
            continue
        if "autonomous system boundary" in s:
            cur["asbr"] = True
        if "area border" in s:
            cur["abr"] = True
        if s.startswith("Redistributing External Routes from"):
            redist = True
            continue
        if redist:
            if line.startswith("   ") and re.match(r"^(direct|static|eigrp|bgp|rip|isis|ospf|connected)\b", s, re.I):
                _add_redist(cur, s)
                continue
            redist = False
    return out


# ---------------------------------------------------------------- static routes
_ST_IOS = re.compile(rf"^\s*(?P<code>[A-Z][A-Za-z0-9]?)\s+(?P<net>{_IP})/(?P<len>\d+)\s+\[(?P<ad>\d+)/(?P<metric>\d+)\]\s+via\s+(?P<via>.+)$")
_ST_CONT = re.compile(r"^\s+\[(?P<ad>\d+)/(?P<metric>\d+)\]\s+via\s+(?P<via>.+)$")
_IFTOK = re.compile(r"^[A-Za-z][\w\-/.:]*\d$")


def _static_via(via):
    """'GigabitEthernet1/0/1 10.0.5.1 [A] name WAN' -> (nh ip, interface, active, name)."""
    flags = None
    m = re.search(r"\[([A-Za-z ,\-]+)\]", via)
    if m:
        flags = {f.strip() for f in m.group(1).split(",")}
    name = None
    mn = re.search(r"\bname\s+(\S+)", via)
    if mn:
        name = mn.group(1)
    head = via.split("[", 1)[0].split(" name ", 1)[0]
    toks = head.split()
    nh = iface = None
    i = 0
    while i < len(toks):
        t = toks[i]
        if t == "vrf" and i + 1 < len(toks):
            i += 2
            continue
        if re.match(rf"^{_IP}$", t):
            nh = nh or t
        elif _IFTOK.match(t):
            iface = iface or normalize(t)
        i += 1
    active = None
    if flags:
        active = True if "A" in flags else False if "N" in flags else None
    return nh, iface, active, name


def parse_static_ios(text, vrf="default"):
    """IOS/IOS-XE 'show ip static route [vrf X]' -> [{vrf, prefix, ad, nh, iface, active, name}].
    Also lists static routes that are not installed (floating static, next hop unreachable): [N]."""
    out = []
    if P.is_error(text):
        return None
    cur_vrf, last = vrf, None
    for line in (text or "").splitlines():
        m = re.match(r"^\s*Static local RIB for (\S+)", line)
        if m:
            cur_vrf = "default" if m.group(1) == "default" else m.group(1)
            continue
        m = _ST_IOS.match(line)
        if m:
            last = f"{m.group('net')}/{m.group('len')}"
        else:
            m = _ST_CONT.match(line) if last else None
            if not m:
                continue
        nh, iface, active, name = _static_via(m.group("via"))
        out.append({"vrf": cur_vrf, "prefix": str(_net(last) or last), "ad": int(m.group("ad")), "nh": nh,
                    "iface": iface, "active": active, "name": name})
    return out


def statics_from_rib(rib):
    """Installed static routes from 'show ip route static' (fallback, also NX-OS) -> same records."""
    out = []
    for vrf, lst in (rib or {}).items():
        for e in lst:
            if e.get("proto") != "static":
                continue
            hops = e.get("nh") or [{"ip": None, "iface": e.get("iface")}]
            for h in hops:
                out.append({"vrf": vrf, "prefix": e["prefix"], "ad": e.get("ad") if e.get("ad") is not None else 1,
                            "nh": h.get("ip"), "iface": h.get("iface"), "active": True, "name": None})
    return out


def parse_static_nxos(text):
    """NX-OS 'show ip static-route vrf all' -> configured routes incl. not installed ones (same records).
    Tolerant: '  10.9.0.0/16, configured nh: 0.0.0.0/32%default 10.0.0.9  pref:250' + '(not installed in urib)'."""
    if P.is_error(text):
        return None
    out, vrf, cur = [], "default", []
    for line in (text or "").splitlines():
        m = re.match(r'^\s*Static-route for VRF "([^"]+)"', line)
        if m:
            vrf, cur = m.group(1), []
            continue
        m = re.match(rf"^\s+({_IP}/\d+),\s*configured nh:\s*(.*)$", line)
        if m:
            rest = m.group(2)
            ips = [x for x in re.findall(rf"({_IP})(?:/\d+)?(?:%\S+)?", rest) if x != "0.0.0.0"]
            ifs = [normalize(x) for x in re.findall(r"\b([A-Za-z][A-Za-z\-]*\d[\w/.]*)", rest)
                   if not re.match(r"^(pref|tag|name)", x, re.I)]
            pm = re.search(r"pref(?:erence)?\s*:?\s*(\d+)", rest, re.I)
            r = {"vrf": vrf, "prefix": str(_net(m.group(1)) or m.group(1)), "ad": int(pm.group(1)) if pm else None,
                 "nh": ips[0] if ips else None, "iface": ifs[0] if ifs else None, "active": None, "name": None}
            out.append(r)
            cur = [r]
            continue
        if cur and "installed" in line:
            cur[-1]["active"] = "not installed" not in line
    return out


def _merge_statics(installed, configured):
    """Installed routes (with AD) + configured ones that are not installed (floating static, dead next hop)."""
    seen = {(r["vrf"], r["prefix"], r["nh"], r["iface"]) for r in installed}
    seen_nh = {(r["vrf"], r["prefix"], r["nh"]) for r in installed if r["nh"]}
    out = list(installed)
    for r in configured or []:
        if (r["vrf"], r["prefix"], r["nh"], r["iface"]) in seen or (r["nh"] and (r["vrf"], r["prefix"], r["nh"]) in seen_nh):
            continue
        out.append(dict(r, active=False if r["active"] is None else r["active"]))
    return out


def collect_static(d, run, vrfs):
    """Static routes of a routing device (always, independent of 'Read routing tables': a few lines)."""
    if d.get("os") == "nxos":
        installed = statics_from_rib(parse_route_table_nxos(run("static", "show ip route static vrf all")))
        configured = parse_static_nxos(run("static_cfg", "show ip static-route vrf all"))
        return [r for r in _merge_statics(installed, configured) if not is_mgmt_vrf(r.get("vrf"))]
    st = parse_static_ios(run("static", "show ip static route"))
    if st is None:      # older IOS without 'show ip static route': only the installed ones
        st = statics_from_rib(parse_route_table(run("static", "show ip route static")))
        for v in vrfs or []:
            st += statics_from_rib(parse_route_table(run("static", f"show ip route vrf {v} static"), vrf=v))
        return st
    for v in vrfs or []:
        x = parse_static_ios(run("static", f"show ip static route vrf {v}"), vrf=v)
        if x is None:
            x = statics_from_rib(parse_route_table(run("static", f"show ip route vrf {v} static"), vrf=v))
        st += [dict(r, vrf=v) for r in x]
    return st


# ---------------------------------------------------------------- collection
_ROUTING_IF = ("Vlan", "Loopback", "Tunnel", "Port-channel", "port-channel", "Ethernet", "GigabitEthernet",
               "TenGigabitEthernet", "TwentyFiveGigE", "FortyGigabitEthernet", "HundredGigE", "BDI")


def routes_here(d):
    """Is it worth reading the routing table? Routing protocol active or more than one L3 interface."""
    if d.get("routing_protos"):
        return True
    l3 = [i for i, a in (d.get("interfaces_ip") or {}).items() if a and not i.lower().startswith("mgmt")]
    return len(l3) > 1


def collect(disc, d, raw, run, timing, prev):
    """Read the routing table(s) if the scan option 'read_routing' is set. Otherwise keep the data of the
    last scan (quick scan) with its date."""
    inv = disc.inv
    skip = timing["skipped"]
    nx = d.get("os") == "nxos"
    vrfs = None
    if routes_here(d):
        if not nx:
            out = run("vrfs", "show vrf")
            vrfs = [v for v in parse_vrfs(out) if v and not is_mgmt_vrf(v)]     # management ports: not of interest
            d["if_vrf"] = parse_vrf_interfaces(out)
            used = [v for v in vrfs if v in set(d["if_vrf"].values())]
            try:
                _collect_vrf_protocols(d, run, used, prev, skip)
            except Exception:     # never let this break the scan
                pass
        try:
            d["statics"] = collect_static(d, run, vrfs)
        except Exception:     # never let the static routes break the scan
            d["statics"] = None
    tag_vrfs(d)
    if not inv.get("read_routing"):
        skip.append("routing_table")
        if prev is not None and prev.get("rib") is not None:
            d["rib"] = prev.get("rib")
            d["ospf_ext"] = prev.get("ospf_ext")
            info = dict(prev.get("rib_info") or {})
            info.setdefault("from", (disc.previous or {}).get("generated"))
            d["rib_info"] = info
        return
    if not routes_here(d):
        skip.append("routing_table")
        return
    limit = int(inv.get("routing_limit") or DEFAULT_LIMIT)
    protos = set(d.get("routing_protos") or [])
    if nx:
        total = parse_route_summary_nxos(run("route_summary", "show ip route summary vrf all"))
    else:
        total = parse_route_summary(run("route_summary", "show ip route summary"))
        for v in vrfs:
            n = parse_route_summary(run("route_summary", f"show ip route vrf {v} summary"))
            total = (total or 0) + (n or 0)
    info = {"total": total, "read": False, "limit": limit, "vrfs": ["default"] + (vrfs or [])}
    d["rib_info"] = info
    if total is not None and total > limit:
        info["reason"] = f"{total} routes – more than the limit of {limit}; only the summary was read"
        return
    if nx:
        rib = {v: x for v, x in parse_route_table_nxos(run("rib", "show ip route vrf all")).items() if not is_mgmt_vrf(v)}
        info["vrfs"] = sorted(rib) or ["default"]
    else:
        rib = parse_route_table(run("rib", "show ip route"))
        for v in vrfs:
            rib.update(parse_route_table(run("rib", f"show ip route vrf {v}"), vrf=v))
    rib = {v: [e for e in lst if e["proto"] != "local"] for v, lst in rib.items()}
    d["rib"] = rib
    info["read"] = True
    info["total"] = sum(len(x) for x in rib.values()) if total is None else total
    if "ospf" in protos:
        cmd = ("show ip ospf database external detail vrf all" if nx else "show ip ospf database external") + \
              " | include Link State ID|Advertising Router|Network Mask|Metric Type|Metric:"
        d["ospf_ext"] = parse_ospf_external(run("ospf_ext", cmd))
    else:
        d["ospf_ext"] = []


# ---------------------------------------------------------------- analysis
def _net(prefix):
    try:
        return ipaddress.ip_network(prefix, strict=False)
    except ValueError:
        return None


def _if_networks(n):
    """Connected networks of a device: interface -> network (from the routing table, else IP + prefix)."""
    out = {}
    for lst in (n.get("rib") or {}).values():
        for e in lst:
            if e["proto"] == "connected" and e.get("iface"):
                out.setdefault(e["iface"], e["prefix"])
    r = n.get("routing") or {}
    for ifn, ip in (n.get("interfaces_ip") or {}).items():
        if not ip or ifn in out:
            continue
        pre = (n.get("interfaces_prefix") or {}).get(ifn) or ((r.get("ospf_int") or {}).get(ifn) or {}).get("prefix")
        if pre is None and ifn.startswith("Loopback"):
            pre = 32
        if pre is not None:
            try:
                out[ifn] = str(ipaddress.ip_interface(f"{ip}/{pre}").network)
            except ValueError:
                pass
    return out


def node_rids(topo):
    """Router ID -> node id: own router IDs (show ip protocols) and the neighbours' view (OSPF neighbour ID +
    address -> device with this address)."""
    addr = {}
    for n in topo["nodes"]:
        for a in list((n.get("interfaces_ip") or {}).values()) + [n.get("ip")] + list(n.get("routing_ips") or []):
            if a:
                addr.setdefault(a, n["id"])
    rid = {}
    for n in topo["nodes"]:
        for p in (n.get("ip_protocols") or {}).values():
            if p.get("rid"):
                rid[p["rid"]] = n["id"]
        if n.get("router_id"):
            rid.setdefault(n["router_id"], n["id"])
    for n in topo["nodes"]:
        for x in ((n.get("routing") or {}).get("ospf_nbr") or []):
            if x.get("router_id") and x.get("address") in addr:
                rid.setdefault(x["router_id"], addr[x["address"]])
    for a, nid in addr.items():
        rid.setdefault(a, nid)        # router ID often = loopback address
    return rid


def _area_key(a):
    a = str(a)
    if a.isdigit():
        return a
    try:
        return str(int(ipaddress.ip_address(a)))
    except ValueError:
        return a


def analyze(topo, l3=None):
    """Routing domains, border routers and segments for the Routing view."""
    nodes = {n["id"]: n for n in topo["nodes"]}
    l3 = l3 or {}
    adj = l3.get("adjacencies") or {}
    domains = {}

    def dom(key, kind, label, external=False, vrf="default"):
        if vrf != "default":         # the same area / AS in another VRF is a separate routing domain
            key, label = f"{key}@{vrf}", f"{label} · VRF {vrf}"
        d = domains.get(key)
        if d is None:
            d = domains[key] = {"id": key, "kind": kind, "label": label, "routers": [], "external": external,
                                "prefixes": 0, "segments": [], "vrf": vrf}
        return d

    member_if = {}          # (node, interface) -> domain id
    for n in topo["nodes"]:
        if not n.get("managed"):
            continue
        r = n.get("routing") or {}
        for ifn, o in (r.get("ospf_int") or {}).items():
            d = dom(f"ospf:{_area_key(o.get('area'))}", "ospf", f"OSPF area {P.area_dotted(o.get('area'))}",
                    vrf=o.get("vrf") or "default")
            if n["id"] not in d["routers"]:
                d["routers"].append(n["id"])
            member_if[(n["id"], ifn)] = d["id"]
        for ifn, e in (r.get("eigrp_int") or {}).items():
            d = dom(f"eigrp:{e.get('as')}", "eigrp", f"EIGRP {e.get('as')}", vrf=e.get("vrf") or "default")
            if n["id"] not in d["routers"]:
                d["routers"].append(n["id"])
            member_if[(n["id"], ifn)] = d["id"]
        # BGP: one domain per AS – an AS is the same in every VRF; its peers of all VRFs count
        for bgp in [r.get("bgp") or {}] + list((r.get("bgp_vrf") or {}).values()):
            if not bgp.get("local_as"):
                continue
            k = f"bgp:{bgp['local_as']}"
            d = dom(k, "bgp", f"BGP AS {bgp['local_as']}")
            if n["id"] not in d["routers"]:
                d["routers"].append(n["id"])
            for x in bgp.get("neighbors") or []:
                if str(x.get("remote_as")) != str(bgp["local_as"]):
                    ek = f"bgp:{x['remote_as']}"
                    dom(ek, "bgp", f"AS {x['remote_as']}", external=True)
        if r.get("isis_nbr"):
            d = dom("isis", "isis", "IS-IS")
            if n["id"] not in d["routers"]:
                d["routers"].append(n["id"])
    # neighbours that were not polled: member of the domain of the polled side's interface
    unpolled = {}
    for nid, lst in adj.items():
        for e in lst:
            if e.get("remote"):
                continue
            peer = e.get("peer")
            if not peer or (nodes.get(peer) or {}).get("managed"):
                continue
            k = member_if.get((nid, e.get("interface")))
            if e["proto"] == "BGP":
                ra = next((x.get("remote_as") for x in _bgp_peers(nodes[nid]) if x.get("address") == e.get("address")),
                          None)
                k = f"bgp:{ra}" if ra else None
            if k and k in domains and peer not in domains[k]["routers"]:
                domains[k]["routers"].append(peer)
                unpolled.setdefault(peer, set()).add(k)
    # border routers
    in_doms = {}
    for d in domains.values():
        for r in d["routers"]:
            in_doms.setdefault(r, []).append(d["id"])
    rid_map = node_rids(topo)
    asbr_from_lsa = {}
    for n in topo["nodes"]:
        for x in n.get("ospf_ext") or []:
            owner = rid_map.get(x.get("adv_router"))
            if owner:
                asbr_from_lsa.setdefault(owner, set()).add(x["prefix"])
    borders = []
    for nid, ds in in_doms.items():
        n = nodes.get(nid) or {}
        procs = (n.get("ip_protocols") or {}).values()
        redist = []
        for p in procs:
            for r in p.get("redistribute") or []:
                redist.append({"into": f"{p['proto']} {p.get('id') or ''}".strip(), "from":
                               f"{r['proto']} {r.get('id') or ''}".strip(), "route_map": r.get("route_map"),
                               **({"vrf": p["vrf"]} if p.get("vrf") not in (None, "default") else {})})
        areas_per_vrf = {}
        for x in ds:
            if x.startswith("ospf:"):
                areas_per_vrf.setdefault(domains[x]["vrf"], []).append(x)
        roles = []
        if any(len(a) > 1 for a in areas_per_vrf.values()) or any(p.get("abr") for p in procs):
            roles.append("ABR")
        if redist or any(p.get("asbr") for p in procs) or nid in asbr_from_lsa:
            roles.append("ASBR")
        ext = [x for x in ds if domains[x]["external"]]
        if len(ds) > 1 or roles or ext:
            # an eBGP peering makes the router a border to the external AS
            for k in [x for x in ds if x.startswith("bgp:")]:
                for x in _bgp_peers(n):
                    ek = f"bgp:{x.get('remote_as')}"
                    if ek != k and ek in domains and ek not in ds:
                        ds.append(ek)
            if len(ds) > 1 or roles:
                borders.append({"node": nid, "domains": ds, "roles": roles, "redistribute": redist,
                                "external_lsas": len(asbr_from_lsa.get(nid, ())), "managed": bool(n.get("managed"))})
    # segments per domain (for the expanded view): connected networks on the domain's interfaces
    per_net = {}
    for n in topo["nodes"]:
        if not n.get("managed"):
            continue
        ifv = n.get("if_vrf") or {}
        for ifn, pfx in _if_networks(n).items():
            k = member_if.get((n["id"], ifn))
            vrf = ifv.get(ifn, "default")      # the same network in two VRFs: two segments
            s = per_net.setdefault((vrf, pfx), {"prefix": pfx, "routers": [], "ifaces": {}, "domain": None, "vrf": vrf})
            if n["id"] not in s["routers"]:
                s["routers"].append(n["id"])
            s["ifaces"][n["id"]] = ifn
            if k and not s["domain"]:
                s["domain"] = k
    announced = _announced(topo)
    for s in per_net.values():
        s["kind"] = "p2p" if len(s["routers"]) == 2 and (_net(s["prefix"]) or ipaddress.ip_network("0.0.0.0/0")).prefixlen >= 30 \
            else "shared" if len(s["routers"]) > 1 else "stub"
        s["announced"] = announced.get((s["vrf"], s["prefix"]))
        if s["announced"] is None and not s["domain"]:
            # without routing tables: 'redistribute connected' (show ip protocols) on one of the routers?
            known = [nodes[r].get("ip_protocols") for r in s["routers"] if nodes[r].get("ip_protocols") is not None]
            rms = [x.get("route_map") for ip in known for p in ip.values() for x in p.get("redistribute") or []
                   if x["proto"] == "connected"]
            if rms:
                s["redistributed"] = sorted({m for m in rms if m}) or True
            elif known and any(nodes[r].get("routing_protos") for r in s["routers"]):
                s["announced"] = False      # not on a routing interface, no redistribute connected
                s["guess"] = True
        k = s["domain"]
        if not k:   # not in a routing protocol: attach to the domain of the router (passive, redistributed or none)
            k = next((x for r in s["routers"] for x in in_doms.get(r, []) if domains[x]["vrf"] == s["vrf"]), None)
            s["in_protocol"] = False
        else:
            s["in_protocol"] = True
        if k and k in domains:
            domains[k]["segments"].append(s)
    for d in domains.values():
        d["prefixes"] = len(d["segments"])
        d["routers"].sort(key=lambda x: (not (nodes.get(x) or {}).get("managed"), x))
    order = sorted(domains.values(), key=lambda d: (d["external"], d["id"] != "ospf:0", -len(d["routers"]), d["id"]))
    rib_nodes = [n["id"] for n in topo["nodes"] if n.get("rib") is not None]
    stale = sorted({(n.get("rib_info") or {}).get("from") for n in topo["nodes"]
                    if (n.get("rib_info") or {}).get("from")})
    over = [{"node": n["id"], "reason": n["rib_info"]["reason"]} for n in topo["nodes"]
            if (n.get("rib_info") or {}).get("reason")]
    res = {"domains": order, "borders": borders, "unpolled": {k: sorted(v) for k, v in unpolled.items()},
           "rib_nodes": rib_nodes, "rib_from": stale[-1] if stale else None, "rib_skipped": over,
           "vrfs": ["default"] + sorted({v for n in topo["nodes"] for v in (n.get("rib") or {}) if not is_mgmt_vrf(v)} - {"default"})}
    res["statics"] = analyze_static(topo, res)
    res["default"] = default_route(topo)
    return res


def default_route(topo, vrf="default"):
    """Where the default route enters the polled network: router, where from (not polled / external next hop) and
    how (protocol). Needs routing tables; None without them."""
    if not any((n.get("rib") or {}).get(vrf) is not None for n in topo["nodes"]):
        return None
    t = trace(topo, "0.0.0.0/0", vrf)
    if t.get("prefix") != "0.0.0.0/0":
        return {"entries": [], "holders": 0, "missing": t.get("missing", [])}
    tn = {x["id"]: x for x in t["nodes"]}
    entries = []
    for ed in t["edges"]:
        a, b = tn.get(ed["from"]) or {}, tn.get(ed["to"]) or {}
        if b.get("managed") and not a.get("managed"):
            entries.append({"router": ed["to"], "from": a.get("label") or ed["from"],
                            "from_node": ed["from"] if not str(ed["from"]).startswith("nh:") else None,
                            "proto": ed["proto"], "code": ed["code"], "external": bool(a.get("external"))})
    for x in t["nodes"]:      # originated on a polled router (static default to an interface, default-information)
        if x["managed"] and x["origin"] and not any(e["router"] == x["id"] for e in entries):
            entries.append({"router": x["id"], "from": None, "from_node": None, "proto": x.get("proto"),
                            "code": x.get("code"), "external": False})
    return {"entries": entries, "holders": sum(1 for x in t["nodes"] if x.get("code")), "missing": t.get("missing", [])}


# ---------------------------------------------------------------- static routes: analysis
_P2P_IF = ("Tunnel", "Serial", "Dialer", "Virtual-Access", "Cellular", "Multilink", "Null", "Loopback")


def _covering(routes, ip, skip_default=True):
    """Longest prefix match of an address in a list of {prefix, ...}."""
    best = None
    a = ipaddress.ip_address(ip)
    for r in routes:
        p = _net(r["prefix"])
        if p is None or (skip_default and p.prefixlen == 0) or a not in p:
            continue
        if best is None or p.prefixlen > best[0].prefixlen:
            best = (p, r)
    return best[1] if best else None


def _fhrp_peers(topo):
    """Pairs of polled devices that share an HSRP/VRRP/GLBP group."""
    groups = {}
    for n in topo["nodes"]:
        if not n.get("managed"):
            continue
        for e in n.get("fhrp") or []:
            ifn = e.get("interface") or ""
            key = f"{e.get('proto')}|{ifn if ifn.startswith('Vlan') else e.get('vip')}|{e.get('group')}"
            groups.setdefault(key, set()).add(n["id"])
    pairs = set()
    for mem in groups.values():
        m = sorted(mem)
        for i in range(len(m)):
            for j in range(i + 1, len(m)):
                pairs.add((m[i], m[j]))
    return sorted(pairs)


def analyze_static(topo, ra=None):
    """Static routes of all polled devices: where they point to and what is suspicious.

    routes:  [{node, vrf, prefix, ad, nh, iface, active, to, default, floating, discard, notes, level}]
    targets: {id: {label, kind}} for next hops that are not a polled device (nh:<ip>, vip:<ip>, if:<node>|<if>)
    issues:  [{level: crit|warn|info, text, nodes, prefix}]"""
    ra = ra or {}
    nodes = {n["id"]: n for n in topo["nodes"]}
    addr = _addr_map(topo)
    vip = {}
    for n in topo["nodes"]:
        for e in n.get("fhrp") or []:
            if e.get("vip"):
                vip.setdefault(e["vip"], set()).add(n["id"])
    polled = [n for n in topo["nodes"] if n.get("managed") and n.get("statics") is not None]
    nets = {}
    for n in polled:
        nets[n["id"]] = [(p, ifn) for ifn, pfx in _if_networks(n).items() for p in [_net(pfx)] if p is not None]
    own_ips = {n["id"]: {a for a in (n.get("interfaces_ip") or {}).values() if a} for n in polled}
    # networks announced in a routing protocol (segments on routing interfaces) -> domain label and routers
    in_proto = {}
    for d in ra.get("domains") or []:
        for s in d.get("segments") or []:
            if s.get("in_protocol"):
                in_proto.setdefault(s["prefix"], (d["label"], s["routers"]))
    dom_of = {}
    for d in ra.get("domains") or []:
        for r in d.get("routers") or []:
            dom_of.setdefault(r, []).append(d["label"])
    routes, issues, targets = [], [], {}

    def issue(level, text, nids, prefix=None, route=None):
        issues.append({"level": level, "text": text, "nodes": list(nids), "prefix": prefix})
        if route is not None:
            route["notes"].append(text)
            if _LVL[level] > _LVL.get(route["level"], 0):
                route["level"] = level

    for n in polled:
        nid, name = n["id"], n.get("label") or n["id"]
        lst = _statics(n)
        min_ad = {}
        for r in lst:
            if r.get("ad") is not None:
                k = (r["vrf"], r["prefix"])
                min_ad[k] = min(min_ad.get(k, 999), r["ad"])
        dyn = {}       # (vrf, prefix) -> lowest dynamic route in the own routing table
        for v, rl in (n.get("rib") or {}).items():
            for e in rl:
                if e["proto"] not in ("static", "connected", "local") and e.get("ad") is not None:
                    dyn[(v, e["prefix"])] = e
        for r in lst:
            x = dict(r, node=nid, to=None, default=r["prefix"] == "0.0.0.0/0", floating=False, discard=False,
                     notes=[], level=None)
            ad = r.get("ad")
            key = (r["vrf"], r["prefix"])
            lower = [a for a in [min_ad.get(key)] if a is not None and ad is not None and a < ad]
            if dyn.get(key) and ad is not None and dyn[key]["ad"] < ad:
                lower.append(dyn[key]["ad"])
            x["floating"] = bool(ad is not None and ad > 1 and (lower or ad >= 20 or r.get("active") is False))
            if x["floating"]:
                x["notes"].append(f"floating static (AD {ad}) – backup" +
                                  (f" for a route with AD {min(lower)}" if lower else " for a dynamic route"))
            nh, ifn = r.get("nh"), r.get("iface")
            if ifn and ifn.startswith("Null"):
                x["discard"] = True
                x["notes"].append("discard route (Null0) – typically for summarisation or blackholing")
            elif nh:
                if nh in own_ips.get(nid, ()):
                    issue("warn", f"{name}: static route {r['prefix']} points to its own address {nh}", [nid],
                          r["prefix"], x)
                elif nh in addr and addr[nh] != nid:
                    x["to"] = addr[nh]
                elif nh in vip and nid not in vip[nh]:
                    x["to"] = f"vip:{nh}"
                    targets[x["to"]] = {"label": nh, "sub": "FHRP virtual IP", "kind": "vip", "nodes": sorted(vip[nh])}
                else:
                    x["to"] = f"nh:{nh}"
                    targets[x["to"]] = {"label": nh, "sub": "next hop, not polled", "kind": "nh"}
                # is the next hop in a connected network of this router?
                own = nets.get(nid) or []
                hit = [i for p, i in own if ipaddress.ip_address(nh) in p]
                if ifn and own and hit and ifn not in hit:
                    issue("warn", f"{name}: static route {r['prefix']} via {nh} on {short(ifn)} – {nh} is in the network "
                                  f"of {short(hit[0])}, not of {short(ifn)}", [nid], r["prefix"], x)
                elif own and not hit and nh not in own_ips.get(nid, ()):
                    cov = _covering([s for s in lst if s is not r and s.get("active") is not False
                                     and not (s.get("iface") or "").startswith("Null")], nh) or \
                        _covering([e for rl in (n.get("rib") or {}).values() for e in rl if e["proto"] != "static"], nh)
                    if cov:
                        x["notes"].append(f"recursive: next hop {nh} is reached via {cov['prefix']}")
                    elif n.get("rib") is not None:
                        issue("crit" if r.get("active") is not False or not x["floating"] else "warn",
                              f"{name}: next hop {nh} of the static route {r['prefix']} is not reachable – no connected "
                              "network and no route to it", [nid], r["prefix"], x)
                    elif r.get("active") is False and not x["floating"]:
                        issue("crit", f"{name}: next hop {nh} of the static route {r['prefix']} is not reachable – not in "
                                      "a connected network and the route is not installed", [nid], r["prefix"], x)
                    elif n.get("routing_protos"):
                        x["notes"].append(f"next hop {nh} not in a connected network – resolved recursively "
                                          "(via the routing protocol?)")
                    else:
                        issue("warn", f"{name}: next hop {nh} of the static route {r['prefix']} is not in a connected "
                                      "network – unreachable unless resolved recursively", [nid], r["prefix"], x)
            elif ifn:
                x["to"] = f"if:{nid}|{ifn}"
                targets[x["to"]] = {"label": short(ifn), "sub": "interface, no next hop", "kind": "if"}
                if not ifn.startswith(_P2P_IF):
                    issue("warn", f"{name}: static route {r['prefix']} points to {short(ifn)} without a next hop – "
                                  "relies on proxy ARP (an ARP entry per destination); add the next-hop address",
                          [nid], r["prefix"], x)
            if r.get("active") is False and not x["floating"] and not any(i["prefix"] == r["prefix"] and nid in i["nodes"]
                                                                          for i in issues):
                issue("warn", f"{name}: static route {r['prefix']}{' via ' + nh if nh else ''} is configured but not "
                              "installed – next hop unreachable or interface down", [nid], r["prefix"], x)
            # static route over a network that a routing protocol announces: AD 1 wins over OSPF/EIGRP
            ip_ = in_proto.get(r["prefix"])
            if not x["floating"] and not x["discard"] and not x["default"] and ip_ and nid not in ip_[1] \
                    and dom_of.get(nid):
                issue("warn", f"{name}: static route {r['prefix']} (AD {ad if ad is not None else 1}) overrides the route "
                              f"from {ip_[0]} – {', '.join(nodes[i].get('label') or i for i in ip_[1][:2])} announces it "
                              "there; if the path changes, the static route stays", [nid], r["prefix"], x)
            routes.append(x)
    # HSRP/VRRP pairs: static routes should be the same on both
    for a, b in _fhrp_peers(topo):
        if nodes[a].get("statics") is None or nodes[b].get("statics") is None:
            continue

        def key_set(me, peer):
            # a route that points to the peer itself counts as "via peer" on both sides
            return {(x["vrf"], x["prefix"], "the peer" if x["to"] == peer else x.get("nh") or x.get("iface"), x.get("ad"))
                    for x in routes if x["node"] == me}
        sa, sb = key_set(a, b), key_set(b, a)
        if sa == sb:
            continue
        la, lb = nodes[a].get("label") or a, nodes[b].get("label") or b

        def fmt(s):
            return ", ".join(f"{p}{' via ' + str(h) if h else ''}{f' AD {d}' if d and d != 1 else ''}"
                             + (f" (VRF {v})" if v != "default" else "") for v, p, h, d in sorted(s, key=str)[:3]) + \
                (f" +{len(s) - 3} more" if len(s) > 3 else "")
        parts = []
        if sa - sb:
            parts.append(f"only on {la}: {fmt(sa - sb)}")
        if sb - sa:
            parts.append(f"only on {lb}: {fmt(sb - sa)}")
        issue("warn", f"{la} / {lb} (FHRP pair): static routes differ – {'; '.join(parts)}. After a failover the "
                      "other router routes differently", [a, b])
    # loops: follow the static next hops of a prefix across polled devices
    seen_loops = set()
    for x in routes:
        if not x["to"] or x["to"] not in nodes or x["floating"] or x["discard"]:
            continue
        dest = _net(x["prefix"])
        if dest is None or dest.prefixlen == 0:
            continue
        path, cur = [x["node"]], x["to"]
        while cur in nodes and len(path) < 16:
            if cur in path:
                loop = path[path.index(cur):] + [cur]
                k = (x["vrf"], x["prefix"], frozenset(loop))
                if k not in seen_loops:
                    seen_loops.add(k)
                    chain = " → ".join(nodes[i].get("label") or i for i in loop)
                    # routers of the loop that know parts of the network (more specific routes that do not lead
                    # back into the loop): only the unused rest of the network loops – a summary static route to a
                    # router whose default route points back
                    part = {i: _covered(nodes[i], x["vrf"], dest, set(loop), addr) for i in dict.fromkeys(loop[1:-1] or loop)}
                    part = {i: v for i, v in part.items() if v}
                    if part:
                        known = "; ".join(f"{nodes[i].get('label') or i} only knows {', '.join(v[:4])}" +
                                          (f" (+{len(v) - 4})" if len(v) > 4 else "") for i, v in part.items())
                        fix = next(iter(part))
                        issue("warn", f"Routing loop for the unused part of {x['prefix']}: {chain}. {known}; for every other "
                                      f"address in {x['prefix']} the route points back – packets to unused addresses bounce "
                                      f"until the TTL expires. Usual fix: 'ip route {dest.network_address} {dest.netmask} Null0' "
                                      f"on {nodes[fix].get('label') or fix} (discards them), or more specific static routes",
                              loop, x["prefix"])
                    else:
                        issue("crit", f"Routing loop for {x['prefix']}: {chain} – packets bounce until the TTL expires",
                              loop, x["prefix"])
                    for y in routes:
                        if y["node"] in loop and y["vrf"] == x["vrf"] and y["prefix"] == x["prefix"]:
                            y["level"] = "warn" if part and y.get("level") != "crit" else "crit"
                            y["notes"].append(("only the unused part of the network loops: " if part else "part of a routing loop: ") + chain)
                break
            path.append(cur)
            cur = _next_static(nodes[cur], x["vrf"], dest, addr)
    issues.sort(key=lambda i: -_LVL[i["level"]])
    return {"routes": routes, "targets": targets, "issues": issues,
            "polled": [n["id"] for n in polled], "nodes": sorted({x["node"] for x in routes}),
            "counts": {l: sum(1 for i in issues if i["level"] == l) for l in _LVL}}


_LVL = {"info": 1, "warn": 2, "crit": 3}


def _covered(n, vrf, dest, loop, addr):
    """More specific networks inside dest that device n delivers itself (connected) or forwards to a device outside
    the loop – i.e. the part of dest that does not loop."""
    out = []
    rib = (n.get("rib") or {}).get(vrf)
    if rib is not None:
        for e in rib:
            p = _net(e["prefix"])
            if p is None or p.version != dest.version or p == dest or not p.subnet_of(dest) or e["proto"] == "local":
                continue
            nh = next((h["ip"] for h in e["nh"] if h.get("ip")), None)
            if e["proto"] == "connected" or addr.get(nh) not in loop:
                out.append(str(p))
    else:
        for x in _if_networks(n).values():
            p = _net(x)
            if p is not None and p.version == dest.version and p != dest and p.subnet_of(dest):
                out.append(str(p))
    return sorted(set(out), key=lambda t: _net(t))


def _next_static(n, vrf, dest, addr):
    """Next polled device for a destination network on device n: own routing table (if read), else its statics."""
    cand = []
    for e in (n.get("rib") or {}).get(vrf, []):
        p = _net(e["prefix"])
        if p is not None and p.version == dest.version and dest.subnet_of(p):
            if e["proto"] in ("connected", "local"):
                cand.append((p.prefixlen, 0, None))
            else:
                cand.append((p.prefixlen, -(e.get("ad") or 0), next((h["ip"] for h in e["nh"] if h.get("ip")), None)))
    if not cand:
        for r in _statics(n):
            if r["vrf"] != vrf or r.get("active") is False:
                continue
            p = _net(r["prefix"])
            if p is not None and p.version == dest.version and dest.subnet_of(p):
                cand.append((p.prefixlen, -(r.get("ad") or 1), r.get("nh")))
        for p in [_net(x) for x in _if_networks(n).values()]:
            if p is not None and dest.subnet_of(p):
                cand.append((p.prefixlen, 0, None))
    if not cand:
        return None
    best = max(cand, key=lambda c: (c[0], c[1]))
    return addr.get(best[2]) if best[2] else None


def _statics(n):
    """Static routes of a device without those of the management VRF (older scans still have them)."""
    return [r for r in n.get("statics") or [] if not is_mgmt_vrf(r.get("vrf"))]


def _bgp_peers(n):
    """BGP neighbours of a device in all VRFs."""
    r = n.get("routing") or {}
    return [x for b in [r.get("bgp") or {}] + list((r.get("bgp_vrf") or {}).values()) for x in b.get("neighbors") or []]


def _announced(topo):
    """(vrf, prefix) -> True if at least one other polled router has it in its routing table (learned, not connected).
    Only known with routing tables from at least two routers; otherwise None."""
    ribs = [n for n in topo["nodes"] if n.get("rib")]
    if len(ribs) < 2:
        return {}
    learned = set()
    for n in ribs:
        for v, lst in n["rib"].items():
            for e in lst:
                if e["proto"] not in ("connected", "local"):
                    learned.add((v, e["prefix"]))
    out = {}
    for n in ribs:
        for v, lst in n["rib"].items():
            for e in lst:
                if e["proto"] == "connected":
                    out[(v, e["prefix"])] = (v, e["prefix"]) in learned
    return out


# ---------------------------------------------------------------- trace
def _addr_map(topo):
    m = {}
    for n in topo["nodes"]:
        if n.get("managed"):
            for ifn, a in (n.get("interfaces_ip") or {}).items():
                if a:
                    m.setdefault(a, n["id"])
    for n in topo["nodes"]:
        if not n.get("managed"):
            for a in list(n.get("routing_ips") or []) + [n.get("ip")] + list(n.get("ips") or []) + \
                    list(n.get("gateway_ips") or []):
                if a:
                    m.setdefault(a, n["id"])
    return m


def find_prefix(topo, q, vrf="default"):
    """Query (IP or prefix) -> the most specific prefix present in a routing table, or None."""
    q = (q or "").strip()
    try:
        net = ipaddress.ip_network(q, strict=False)
    except ValueError:
        return None
    best = None
    for n in topo["nodes"]:
        for e in (n.get("rib") or {}).get(vrf, []):
            p = _net(e["prefix"])
            if p is None:
                continue
            if "/" in q and p == net:
                return str(p)
            if net.subnet_of(p) if p.version == net.version else False:
                if best is None or p.prefixlen > best.prefixlen:
                    best = p
    return str(best) if best else None


def trace(topo, q, vrf="default"):
    """Where does a prefix come from? Tree along the next hops from the origin to all polled routers.

    nodes: [{id, label, managed, code, proto, ad, metric, nh, depth, origin, redistribution}]
    edges: [{from, to, code, proto}] – from = the router it was learned from (direction of the advertisement)
    """
    nodes = {n["id"]: n for n in topo["nodes"]}
    prefix = find_prefix(topo, q, vrf)
    res = {"query": q, "vrf": vrf, "prefix": prefix, "nodes": [], "edges": [], "missing": [], "covered": [],
           "notes": []}
    if not prefix:
        res["notes"].append("No polled routing table contains this address or network.")
        return res
    pnet = _net(prefix)
    amap = _addr_map(topo)
    rid_map = node_rids(topo)
    lsa = {}
    for n in topo["nodes"]:
        for x in n.get("ospf_ext") or []:
            if x["prefix"] == prefix and x.get("adv_router"):
                lsa[x["adv_router"]] = x
    holders = {}
    for n in topo["nodes"]:
        rib = (n.get("rib") or {}).get(vrf)
        if rib is None:
            continue
        e = next((e for e in rib if e["prefix"] == prefix), None)
        if e:
            holders[n["id"]] = e
        else:
            cover = None
            for x in rib:
                p = _net(x["prefix"])
                if p is not None and p.version == pnet.version and pnet.subnet_of(p) and \
                        (cover is None or p.prefixlen > _net(cover["prefix"]).prefixlen):
                    cover = x
            if cover:
                res["covered"].append({"node": n["id"], "prefix": cover["prefix"], "code": cover["code"]})
            else:
                res["missing"].append(n["id"])
    tn = {}

    def add_node(nid, **kw):
        if nid not in tn:
            n = nodes.get(nid) or {}
            tn[nid] = {"id": nid, "label": n.get("label") or nid, "managed": bool(n.get("managed")), "code": None,
                       "proto": None, "ad": None, "metric": None, "nh": [], "origin": False, "redistribution": None,
                       "depth": None, "external": False}
        tn[nid].update({k: v for k, v in kw.items() if v is not None})
        return tn[nid]

    edges = []
    for nid, e in holders.items():
        add_node(nid, code=e["code"], proto=e["proto"], ad=e["ad"], metric=e["metric"],
                 nh=[dict(h, node=amap.get(h["ip"]) if h.get("ip") else None) for h in e["nh"]])
        if e["proto"] in ("connected", "local") or (e["proto"] == "static" and not any(h.get("ip") for h in e["nh"])):
            tn[nid]["origin"] = True
            continue
        for h in e["nh"]:
            if not h.get("ip"):
                continue
            src = amap.get(h["ip"])
            if src is None:
                src = f"nh:{h['ip']}"
                add_node(src, label=f"{h['ip']}", managed=False)
                if e["proto"] == "bgp":
                    tn[src]["label"] = f"eBGP peer {h['ip']}"
                    tn[src]["external"] = True
                elif e["proto"] == "static":
                    tn[src]["label"] = f"{h['ip']} (static next hop)"
            elif src not in holders:
                add_node(src)
            edges.append({"from": src, "to": nid, "code": e["code"], "proto": e["proto"],
                          "via": h.get("iface")})
    # roots: nodes without an incoming edge (origin, unpolled next hop or a BGP peer)
    incoming = {}
    for ed in edges:
        incoming.setdefault(ed["to"], []).append(ed["from"])
    for nid, t in tn.items():
        if not incoming.get(nid) and not t["origin"] and not t["managed"]:
            t["origin"] = True     # not polled: the trail ends here – origin or further away
            t["beyond"] = True
    # redistribution: the router passes the prefix on with another protocol than it learned it with
    for ed in edges:
        a, b = tn.get(ed["from"]), tn.get(ed["to"])
        if not a or not b or not a.get("proto"):
            continue
        bn = (b.get("code") or "").replace(" ", "").replace("*", "")
        if bn.startswith("O") and lsa:
            continue        # OSPF external: the ASBR is known from the LSA (below), not necessarily the next hop
        if (bn in EXTERNAL and a["proto"] != b["proto"]) or (b["proto"] == "bgp" and a["proto"] != "bgp"):
            a["redistribution"] = f"{_pname(a)} → {b['code']}"
    for rid, x in lsa.items():
        owner = rid_map.get(rid)
        if owner and owner in tn and not tn[owner].get("redistribution"):
            t = tn[owner]
            t["redistribution"] = f"{_pname(t) if t.get('proto') else '?'} → O E{x.get('metric_type') or 2}"
        elif owner is None:
            res["notes"].append(f"External LSA from router ID {rid} (ASBR not polled).")
    # depth: longest path from a root (BFS over edges)
    children = {}
    for ed in edges:
        children.setdefault(ed["from"], []).append(ed["to"])
    roots = [nid for nid in tn if not incoming.get(nid)]
    depth = {r: 0 for r in roots}
    queue = list(roots)
    seen_steps = 0
    while queue and seen_steps < 10000:
        seen_steps += 1
        x = queue.pop(0)
        for c in children.get(x, []):
            if depth.get(c, -1) < depth[x] + 1 and depth[x] + 1 < len(tn) + 1:
                depth[c] = depth[x] + 1
                queue.append(c)
    for nid, t in tn.items():
        t["depth"] = depth.get(nid, 0)
    res["nodes"] = sorted(tn.values(), key=lambda t: (t["depth"], t["id"]))
    res["edges"] = edges
    res["origin"] = [t["id"] for t in res["nodes"] if t["origin"]]
    res["steps"] = max([t["depth"] for t in res["nodes"]] or [0])
    if not holders:
        res["notes"].append("Not in any polled routing table.")
    return res


def _pname(t):
    return {"connected": "C", "static": "S", "local": "L"}.get(t.get("proto"), t.get("code") or t.get("proto") or "?")


def strip_for_ui(n):
    """Node without the routing tables (large) – the UI loads a trace on demand."""
    if n.get("rib") is None:
        if "rib" not in n:
            return n
        m = dict(n)
        m.pop("rib")
        return m
    m = dict(n)
    rib = m.pop("rib") or {}
    m["rib_count"] = sum(len(x) for x in rib.values())
    m["rib_connected"] = sorted({e["prefix"] for x in rib.values() for e in x if e["proto"] == "connected"})
    m["rib_codes"] = _code_counts(rib)
    return m


def _code_counts(rib):
    c = {}
    for lst in rib.values():
        for e in lst:
            c[e["code"]] = c.get(e["code"], 0) + 1
    return dict(sorted(c.items(), key=lambda x: -x[1]))


def short_if(i):
    return short(i) if i else ""


# ---------------------------------------------------------------- packet path (hop by hop)
def _lpm(n, vrf, addr):
    """Route used for an address on device n: longest match in its routing table (default route included);
    without a routing table its static routes and connected networks. -> (entry, source) or (None, source)"""
    rib = (n.get("rib") or {}).get(vrf)
    cand = []
    if rib is not None:
        for e in rib:
            p = _net(e["prefix"])
            if p is not None and p.version == addr.version and addr in p:
                cand.append((p.prefixlen, -(e.get("ad") or 0), e))
        src = "routing table"
    else:
        src = "static routes and connected networks (routing table not read)"
        for ifn, pfx in _if_networks(n).items():
            p = _net(pfx)
            if p is not None and p.version == addr.version and addr in p:
                cand.append((p.prefixlen, 0, {"prefix": str(p), "code": "C", "proto": "connected", "ad": None,
                                              "metric": None, "nh": [], "iface": ifn}))
        for r in _statics(n):
            if r.get("vrf", "default") != vrf or r.get("active") is False:
                continue
            p = _net(r["prefix"])
            if p is not None and p.version == addr.version and addr in p:
                nh = [{"ip": r.get("nh"), "iface": r.get("iface")}] if (r.get("nh") or r.get("iface")) else []
                if r.get("discard"):
                    nh = [{"ip": None, "iface": "Null0"}]
                cand.append((p.prefixlen, -(r.get("ad") or 1), {"prefix": str(p), "code": "S", "proto": "static",
                                                                  "ad": r.get("ad") or 1, "metric": 0, "nh": nh,
                                                                  "iface": r.get("iface")}))
    if not cand:
        return None, src
    return max(cand, key=lambda c: (c[0], c[1]))[2], src


def _learned_domain(n, e):
    """Routing domain (id as in analyze()) in which device n learned route e."""
    r = n.get("routing") or {}
    proto = e.get("proto")
    ifs = [h.get("iface") for h in e.get("nh") or [] if h.get("iface")] + ([e["iface"]] if e.get("iface") else [])
    if proto == "ospf":
        for i in ifs:
            o = (r.get("ospf_int") or {}).get(i)
            if o:
                return f"ospf:{_area_key(o.get('area'))}"
        areas = sorted({_area_key(o.get("area")) for o in (r.get("ospf_int") or {}).values()})
        return f"ospf:{areas[0]}" if areas else None
    if proto == "eigrp":
        for i in ifs:
            x = (r.get("eigrp_int") or {}).get(i)
            if x:
                return f"eigrp:{x.get('as')}"
        ases = sorted({str(x.get("as")) for x in (r.get("eigrp_int") or {}).values()})
        return f"eigrp:{ases[0]}" if ases else None
    if proto == "bgp":
        bgp = r.get("bgp") or {}
        nh = next((h.get("ip") for h in e.get("nh") or [] if h.get("ip")), None)
        peer = next((x for x in bgp.get("neighbors") or [] if x.get("address") == nh), None)
        if peer and str(peer.get("remote_as")) != str(bgp.get("local_as")):
            return f"bgp:{peer['remote_as']}"
        return f"bgp:{bgp['local_as']}" if bgp.get("local_as") else None
    if proto == "isis":
        return "isis"
    return None


def _start_of(topo, src, amap):
    """Source of a packet path: device name, 'VLAN n' or an IP address -> (device id, note) or (None, error)."""
    nodes = {n["id"]: n for n in topo["nodes"]}
    s = (src or "").strip()
    if not s:
        return None, "No source given."
    low = s.lower()
    by_name = next((n for n in topo["nodes"] if str(n["id"]).lower() == low or str(n.get("label") or "").lower() == low), None)
    if by_name:
        n = by_name
        routes = n.get("rib") is not None or n.get("statics") or n.get("routing_protos")
        if n.get("managed") and not routes and n.get("gateways"):
            gw = n["gateways"][0]
            g = amap.get(gw)
            if g:
                return g, f"{n.get('label') or n['id']} sends via its default gateway {gw} ({nodes[g].get('label') or g})"
            return None, f"{n.get('label') or n['id']}: default gateway {gw} is not a known device"
        return n["id"], f"Start: {n.get('label') or n['id']}"

    def gw_for_iface(ifname):
        cands = [n for n in topo["nodes"] if n.get("managed") and (n.get("interfaces_ip") or {}).get(ifname)]
        act = [n for n in cands if any(g.get("interface") == ifname and str(g.get("state", "")).lower() in ("active", "master")
                                       for g in n.get("fhrp") or [])]
        return (act or cands or [None])[0], bool(act)

    m = re.match(r"^(?:vlan|vl)\s*(\d+)$", low)
    if m:
        n, act = gw_for_iface(f"Vlan{m.group(1)}")
        if not n:
            return None, f"No polled device has an interface in VLAN {m.group(1)}."
        return n["id"], f"Gateway of VLAN {m.group(1)}: {n.get('label') or n['id']}" + (" (FHRP active)" if act else "")
    try:
        a = ipaddress.ip_address(s.split("/")[0])
    except ValueError:
        return None, f"Unknown source: {s} – a device name, 'VLAN 10' or an IP address."
    if amap.get(str(a)) and (nodes.get(amap[str(a)]) or {}).get("managed"):
        return amap[str(a)], f"Start: {nodes[amap[str(a)]].get('label') or amap[str(a)]} ({a})"
    best = None
    for n in topo["nodes"]:
        if not n.get("managed"):
            continue
        for ifn, pfx in _if_networks(n).items():
            p = _net(pfx)
            if p is not None and p.version == a.version and a in p and (best is None or p.prefixlen > best[0]):
                best = (p.prefixlen, ifn)
    if best:
        n, act = gw_for_iface(best[1])
        if n:
            return n["id"], f"Gateway of {a}: {n.get('label') or n['id']} {short_if(best[1])}" + (" (FHRP active)" if act else "")
    if amap.get(str(a)):
        return amap[str(a)], f"Start: {nodes[amap[str(a)]].get('label') or amap[str(a)]} ({a})"
    return None, f"{a} is not in a network of a polled device."


def path(topo, src, dst, vrf="default", statics=None):
    """Packet path from a source (device, VLAN or IP) to a destination address, hop by hop along the routing
    tables: per hop the route used (prefix, protocol, next hop, interface) and the domain it was learned in.
    status: reached | left (leaves the polled area) | loop | no_route | dropped | unknown | error"""
    nodes = {n["id"]: n for n in topo["nodes"]}
    amap = _addr_map(topo)
    res = {"src": src, "dst": dst, "vrf": vrf, "status": "error", "hops": [], "notes": [], "start": None}
    try:
        addr = ipaddress.ip_address(str(dst or "").strip().split("/")[0])
    except ValueError:
        res["notes"].append(f"Invalid destination: {dst} – an IP address is needed.")
        return res
    cur, note = _start_of(topo, src, amap)
    res["start"] = note
    if cur is None:
        res["notes"].append(note)
        return res
    st_issues = (statics or {}).get("issues") or []
    seen = []
    for _ in range(32):
        n = nodes.get(cur) or {"id": cur}
        hop = {"node": cur, "label": n.get("label") or cur, "managed": bool(n.get("managed")), "route": None,
               "domain": None, "issues": [], "note": None}
        res["hops"].append(hop)
        if cur in seen:
            hop["note"] = f"back at {hop['label']} – routing loop"
            res["status"] = "loop"
            break
        seen.append(cur)
        if not n.get("managed"):
            hop["note"] = "not polled – the path cannot be followed further"
            res["status"] = "left"
            break
        e, how = _lpm(n, vrf, addr)
        if n.get("rib") is None:
            hop["note"] = f"route from {how}"
        if e is None:
            hop["note"] = f"no route to {addr}" + (f" ({how})" if n.get("rib") is None else "")
            res["status"] = "no_route"
            break
        hop["route"] = {"prefix": e["prefix"], "code": e.get("code"), "proto": e.get("proto"), "ad": e.get("ad"),
                        "metric": e.get("metric"), "nh": [h.get("ip") for h in e.get("nh") or [] if h.get("ip")],
                        "iface": next((h.get("iface") for h in e.get("nh") or [] if h.get("iface")), None) or e.get("iface")}
        hop["domain"] = _learned_domain(n, e)
        def hits(i):    # problems of static routes on this device for the destination
            p = _net(i.get("prefix") or "")
            return p is not None and p.version == addr.version and addr in p and (i.get("prefix") == e["prefix"] or p.prefixlen > 0)
        hop["issues"] = [{"level": i["level"], "text": i["text"]} for i in st_issues
                         if i.get("level") in ("crit", "warn") and cur in (i.get("nodes") or [])[:1] and hits(i)]
        for r in (statics or {}).get("routes") or []:     # notes on the static route that is used here
            if r.get("node") == cur and r.get("prefix") == e["prefix"] and r.get("level") in ("crit", "warn"):
                for t in r.get("notes") or []:
                    if not any(t in x["text"] for x in hop["issues"]):
                        hop["issues"].append({"level": r["level"], "text": t})
        if e.get("proto") in ("connected", "local"):
            own = str(addr) in (n.get("interfaces_ip") or {}).values()
            if own:
                hop["note"] = f"{addr} is an address of this device"
            else:
                tgt = amap.get(str(addr))
                if tgt and tgt != cur:
                    t = nodes.get(tgt) or {}
                    res["hops"].append({"node": tgt, "label": t.get("label") or tgt, "managed": bool(t.get("managed")),
                                        "route": None, "domain": None, "issues": [],
                                        "note": f"directly connected on {short_if(hop['route']['iface'] or '')}"})
                else:
                    hop["note"] = f"{addr} is directly connected ({short_if(hop['route']['iface'] or '')}) – a host in this network"
            res["status"] = "reached"
            break
        ips = hop["route"]["nh"]
        if not ips:
            if any(str(h.get("iface") or "").lower().startswith("null") for h in e.get("nh") or []):
                hop["note"] = "discarded (Null0)"
                res["status"] = "dropped"
            else:
                hop["note"] = f"route to an interface ({short_if(hop['route']['iface'] or '?')}) – next hop by ARP, not followed"
                res["status"] = "unknown"
            break
        if len(ips) > 1:
            hop["note"] = f"{len(ips)} equal paths (ECMP) – following the first"
        nxt = amap.get(ips[0])
        if nxt is None:
            ext = hop["domain"] if hop["domain"] and hop["domain"].startswith("bgp:") else None
            res["hops"].append({"node": None, "label": ips[0], "managed": False, "route": None, "domain": ext,
                                "issues": [], "note": "next hop is not a known device – leaves the polled network"})
            res["status"] = "left"
            break
        cur = nxt
    else:
        res["status"] = "loop"
        res["notes"].append("More than 32 hops – stopped.")
    return res
