"""Cisco NX-OS (Nexus): command set and parsers for outputs that differ from IOS/IOS-XE.

The result of collect() has the same structure as for IOS, so analysis, diagram and exports work unchanged.
Additionally: vPC (show vpc brief). Only show commands are executed.
"""
import re

from . import parsers as P
from . import hardware
from .ifnames import normalize

MAC_RE, IP_RE, is_error = P.MAC_RE, P.IP_RE, P.is_error

COMMANDS = {
    "version": "show version",
    "cdp": "show cdp neighbors detail",
    "lldp": "show lldp neighbors detail",
    "ip_brief": "show ip interface brief vrf all",
    "ipv6_brief": "show ipv6 interface brief vrf all",
    "ip_detail": "show ip interface vrf all",
    "features": "show feature",
    "etherchannel": "show port-channel summary",
    "stp_summary": "show spanning-tree summary",
    "stp_detail": "show spanning-tree detail",
    "stp_log": "show logging last 1000",
    "cpu": "show system resources",
    "vtp": "show vtp status",
    "vlan_brief": "show vlan brief",
    "default_route": "show ip route 0.0.0.0/0",
    "mac_table": "show mac address-table dynamic",
    "interfaces": "show interface",
    "int_status": "show interface status",
    "trunk": "show interface trunk",
    "int_errors": "show interface counters errors",
    "clock": "show clock",
    "ntp_peers": "show ntp peer-status",      # NX-OS has no sync prefix in 'show clock': '*' = peer selected for sync
    "inconsistent": "show spanning-tree inconsistentports",
    "vpc": "show vpc brief",
    "hsrp": "show hsrp",
    "vrrp": "show vrrp",
    "ospf_int": "show ip ospf interface brief vrf all",
    "ospf_nbr": "show ip ospf neighbors vrf all",
    "eigrp_int": "show ip eigrp interfaces vrf all",
    "eigrp_nbr": "show ip eigrp neighbors vrf all",
    "bgp": "show ip bgp summary vrf all",
    "isis_nbr": "show isis adjacency",
}
NAMES = {"stp_log": "show logging last 1000", "ip_detail": "show ip interface vrf all"}


def is_nxos(version_text: str) -> bool:
    return bool(re.search(r"Cisco Nexus Operating System|\bNX-OS\b|^\s*NXOS: version", version_text or "", re.M))


# ---------------------------------------------------------------- show version
_FAMILY = re.compile(r"cisco\s+Nexus\s?(\d)\d*\s+(\S+)(?:\s+\(.*?\))?\s+[Cc]hassis", re.I)


def parse_version(text: str) -> dict:
    out = {"os": "nxos"}
    if is_error(text):
        return out
    m = re.search(r"Device name:\s*(\S+)", text)
    if m:
        out["hostname"] = m.group(1)
    m = re.search(r"(?:Kernel|System) uptime is (.+)$", text, re.M)
    if m:
        out["uptime"] = m.group(1).strip()
    m = re.search(r"(?:NXOS|system):\s+version\s+(\S+)", text)
    if m:
        out["version"] = m.group(1)
    m = _FAMILY.search(text)
    if m:
        model = m.group(2)
        out["model"] = model if re.match(r"N\dK-", model) else f"N{m.group(1)}K-{model}"
    m = re.search(r"Processor [Bb]oard ID\s+(\S+)", text)
    if m:
        out["serial"] = m.group(1)
    m = re.search(r"Last reset(?: at \d+ usecs after)?\s+(.+?)\s*$", text, re.M)
    if m and m.group(1).strip():
        out["restarted_at"] = re.sub(r"\s+", " ", m.group(1).strip())
    m = re.search(r"^\s*Reason:\s*(.+)$", text, re.M)
    if m:
        out["reload_reason"] = m.group(1).strip()
    out["kind"] = "switch"
    return out


# ---------------------------------------------------------------- LLDP (NX-OS format)
def parse_lldp(text: str) -> list:
    res = []
    if is_error(text):
        return res
    for b in re.split(r"(?=^Chassis id:)", text, flags=re.M):
        m = re.search(r"^Local Port id:\s*(\S+)", b, re.M)
        if not m:
            continue
        n = {"protocol": "lldp", "local_if": normalize(m.group(1))}
        m = re.search(r"^Chassis id:\s*(\S+)", b, re.M)
        n["chassis_id"] = m.group(1) if m else ""
        m = re.search(r"^System Name:\s*(.+)$", b, re.M)
        n["device_id"] = (m.group(1).strip() if m else "") or n["chassis_id"]
        if n["device_id"].lower() in ("null", "not advertised"):
            n["device_id"] = n["chassis_id"]
        n["hostname"] = P.strip_domain(n["device_id"])
        m = re.search(r"^Port id:\s*(\S+)", b, re.M)
        n["remote_if"] = normalize(m.group(1)) if m else ""
        m = re.search(r"^System Description:\s*(.*)$", b, re.M)
        n["description"] = m.group(1).strip() if m else ""
        n["platform"] = n["description"][:60]
        m = re.search(r"^Enabled Capabilities:\s*(.+)$", b, re.M)
        caps = [P._LLDP_CAPS.get(c.strip(), c.strip()) for c in (m.group(1).split(",") if m else []) if c.strip()]
        n["capabilities"] = ["Switch" if c == "Bridge" else c for c in caps if c.lower() != "not advertised"]
        n["ips"] = list(dict.fromkeys(re.findall(r"^Management Address:\s*(" + IP_RE + r")\s*$", b, re.M)))
        n["mgmt_ips"] = list(n["ips"])
        n["ip"] = n["ips"][0] if n["ips"] else None
        res.append(n)
    return res


# ---------------------------------------------------------------- IP interfaces
def parse_ip_brief(text: str) -> dict:
    """'show ip interface brief vrf all' -> {iface: ip} (all VRFs)."""
    res = {}
    if is_error(text):
        return res
    for line in text.splitlines():
        m = re.match(r"^(\S+)\s+(" + IP_RE + r")\s+\S*(?:protocol|link|admin)", line)
        if m:
            res[normalize(m.group(1))] = m.group(2)
    return res


def parse_ip_detail(text: str) -> dict:
    """'show ip interface vrf all' -> {iface: prefix length} (primary address only)."""
    res, cur = {}, None
    if is_error(text):
        return res
    for line in text.splitlines():
        m = re.match(r"^(\S+), Interface status:", line)
        if m:
            cur = normalize(m.group(1))
            continue
        m = re.search(r"IP address:\s*(" + IP_RE + r"), IP subnet:\s*" + IP_RE + r"/(\d+)(?!.*secondary)", line)
        if m and cur and cur not in res:
            res[cur] = int(m.group(2))
    return res


def parse_ip_vrf(text: str) -> dict:
    """'show ip interface vrf all' -> {iface: vrf} for the interfaces outside the default VRF."""
    res, vrf = {}, "default"
    if is_error(text):
        return res
    for line in text.splitlines():
        m = re.match(r'^IP Interface Status for VRF "([^"]+)"', line)
        if m:
            vrf = m.group(1)
            continue
        m = re.match(r"^(\S+), Interface status:", line)
        if m and vrf != "default":
            res[normalize(m.group(1))] = vrf
    return res


def parse_bgp_summary_vrfs(text: str):
    """'show ip bgp summary vrf all' -> (summary of the default VRF, {vrf: summary} of the others)."""
    parts, cur = {}, "default"
    for line in (text or "").splitlines():
        m = re.match(r"^\s*BGP summary information for VRF (\S+?),", line)
        if m:
            cur = m.group(1)
        parts.setdefault(cur, []).append(line)
    if not parts or is_error(text):
        return P.parse_bgp_summary(text), {}
    out = {v: P.parse_bgp_summary("\n".join(lines)) for v, lines in parts.items()}
    glob = out.pop("default", None) or P.parse_bgp_summary("")
    return glob, {v: b for v, b in out.items() if b.get("neighbors") or b.get("local_as")}


def parse_features(text: str):
    """'show feature' -> set of enabled features (None if not readable: then everything is polled)."""
    if is_error(text):
        return None
    out = set()
    for line in text.splitlines():
        m = re.match(r"^(\S+)\s+\d+\s+(enabled|disabled)", line.strip())
        if m and m.group(2) == "enabled":
            out.add(m.group(1).lower())
    return out if out else None


# ---------------------------------------------------------------- show interface
_ERRDIS = [("bpdu", "bpduguard"), ("loop", "loopback"), ("storm", "storm-control"), ("udld", "udld"),
           ("link flap", "link-flap"), ("psecure", "psecure-violation"), ("port security", "psecure-violation")]


def parse_interfaces(text: str):
    """'show interface' -> ({iface: counters like the IOS parser}, {iface: err-disable reason})"""
    res, errd = {}, {}
    if is_error(text):
        return res, errd
    cur = None
    num = lambda x: int(x.replace(",", ""))   # noqa: E731
    for line in text.splitlines():
        m = re.match(r"^(\S+) is (up|down|administratively down)(?:\s*\((.*?)\))?(?:, line protocol is (\w+))?", line)
        if m:
            name = normalize(m.group(1))
            st = "up" if m.group(2) == "up" else m.group(2)
            cur = {"status": st, "protocol": m.group(4) or ("up" if st == "up" else "down")}
            res[name] = cur
            why = (m.group(3) or "").lower()
            if "errdisable" in why or "error disabled" in why or "err-disabled" in why:
                errd[name] = next((v for k, v in _ERRDIS if k in why), why.replace("errdisable", "").strip() or "errdisable")
            continue
        if cur is None:
            continue
        l = line.strip()
        m = re.search(r"address(?: is)?:?\s*(" + MAC_RE + ")", l)
        if m and "mac" not in cur and l.startswith("Hardware"):
            cur["mac"] = P.norm_mac(m.group(1))
        m = re.search(r"Last clearing of \"show interface\" counters (\S+)", l)
        if m:
            cur["cleared"] = m.group(1)
        m = re.match(r"(full|half|auto)-duplex, ([\d\.]+ [GMK]b/s|[\w/]+)", l, re.I)
        if m:
            cur["duplex"], cur["speed"] = m.group(1).lower(), m.group(2).replace(" ", "")
        m = re.match(r"(\d+) interface resets", l)
        if m:
            cur["resets"] = num(m.group(1))
        m = re.match(r"\d+ (?:seconds|minute) input rate (\d+) bits/sec", l)
        if m:
            cur["in_bps"] = num(m.group(1))
        m = re.match(r"\d+ (?:seconds|minute) output rate (\d+) bits/sec", l)
        if m:
            cur["out_bps"] = num(m.group(1))
        m = re.match(r"([\d,]+) input packets", l)
        if m:
            cur["packets_in"] = num(m.group(1))
        m = re.match(r"([\d,]+) output packets", l)
        if m:
            cur["packets_out"] = num(m.group(1))
        m = re.match(r"([\d,]+) runts\s+([\d,]+) giants\s+([\d,]+) CRC", l)
        if m:
            cur["runts"], cur["giants"], cur["crc"] = num(m.group(1)), num(m.group(2)), num(m.group(3))
        m = re.match(r"([\d,]+) input error\s+([\d,]+) short frame\s+([\d,]+) overrun\s+([\d,]+) underrun\s+([\d,]+) ignored", l)
        if m:
            cur.update(input_errors=num(m.group(1)), frame=num(m.group(2)), overrun=num(m.group(3)),
                       ignored=num(m.group(5)))
        m = re.search(r"([\d,]+) input discard", l)
        if m:
            cur["input_drops"] = num(m.group(1))
        m = re.match(r"([\d,]+) output error\s+([\d,]+) collision\s+([\d,]+) deferred\s+([\d,]+) late collision", l)
        if m:
            cur.update(output_errors=num(m.group(1)), collisions=num(m.group(2)), late_collisions=num(m.group(4)))
        m = re.search(r"([\d,]+) output discard", l)
        if m:
            cur["output_drops"] = num(m.group(1))
    return res, errd


# ---------------------------------------------------------------- CPU
def parse_cpu(text: str) -> dict:
    """'show system resources': 'CPU states  :   5.20% user,   2.10% kernel,   92.70% idle'"""
    m = re.search(r"CPU states\s*:\s*([\d\.]+)% user,\s*([\d\.]+)% kernel,\s*([\d\.]+)% idle", text or "")
    if not m:
        return {}
    busy = round(100 - float(m.group(3)))
    return {"5s": busy, "5s_irq": round(float(m.group(2))), "1m": busy, "5m": busy}


# ---------------------------------------------------------------- HSRP / VRRP
def parse_hsrp(text: str) -> list:
    """'show hsrp' (detailed) -> same entries as the IOS parsers incl. version, timers, authentication."""
    res = []
    if is_error(text):
        return res
    cur = None
    for line in text.splitlines():
        m = re.match(r"^(\S+)\s+-\s+Group\s+(\d+)\s+\(HSRP-V(\d)\)\s+\((IPv\d)\)", line.strip())
        if m:
            cur = None
            if m.group(4) != "IPv4":
                continue
            cur = {"proto": "HSRP", "interface": normalize(m.group(1)), "group": int(m.group(2)),
                   "version": int(m.group(3)), "priority": None, "preempt": False, "state": "init",
                   "active": None, "standby": None, "vip": None}
            res.append(cur)
            continue
        if cur is None:
            continue
        l = line.strip()
        m = re.match(r"Local state is (\w+), priority (\d+)", l)
        if m:
            cur["state"] = P._FHRP_STATE.get(m.group(1).lower(), m.group(1).lower())
            cur["priority"] = int(m.group(2))
            cur["preempt"] = "may preempt" in l
        m = re.match(r"Hellotime (\d+) (m?sec), holdtime (\d+) (m?sec)", l)
        if m:
            f = lambda v, u: int(v) if u == "sec" else round(int(v) / 1000, 3)   # noqa: E731
            cur["hello"], cur["hold"] = f(m.group(1), m.group(2)), f(m.group(3), m.group(4))
        m = re.match(r"Virtual IP address is (" + IP_RE + ")", l)
        if m:
            cur["vip"] = m.group(1)
        m = re.match(r"Active router is (local|" + IP_RE + ")", l)
        if m:
            cur["active"] = P._fhrp_addr(m.group(1))
        m = re.match(r"Standby router is (local|unknown|" + IP_RE + ")", l)
        if m:
            cur["standby"] = P._fhrp_addr(m.group(1))
        m = re.match(r"Authentication (MD5|text)", l)
        if m:
            cur["auth"] = m.group(1)
    return [e for e in res if e["vip"]]


# ---------------------------------------------------------------- vPC
def parse_vpc(text: str) -> dict:
    """'show vpc brief' -> {enabled, domain, peer_status, keepalive, consistency, type2, role,
                            peer_link: {port, status, vlans}, vpcs: [{id, port, status, consistency, reason}]}"""
    out = {"enabled": False, "domain": None, "vpcs": [], "peer_link": None}
    if is_error(text) or "vPC domain id" not in (text or ""):
        return out
    out["enabled"] = True

    def field(name):
        m = re.search(r"^" + name + r"\s*:\s*(.+?)\s*$", text, re.M | re.I)
        return m.group(1) if m else None
    d = field(r"vPC domain id")
    out["domain"] = int(d) if d and d.isdigit() else d
    out["peer_status"] = field(r"Peer status")
    out["keepalive"] = field(r"vPC keep-alive status")
    out["consistency"] = field(r"Configuration consistency status")
    out["type2"] = field(r"Type-2 (?:inconsistency reason|consistency status)")
    out["role"] = field(r"vPC role")
    section = None
    rows = []
    for line in text.splitlines():
        if re.match(r"^vPC Peer-link status", line):
            section = "pl"
            continue
        if re.match(r"^vPC status", line):
            section = "vpc"
            continue
        if section == "pl":
            m = re.match(r"^(\d+)\s+(Po\d+)\s+(\S+)\s*(\S*)", line)
            if m:
                out["peer_link"] = {"port": normalize(m.group(2)), "status": m.group(3).lower(), "vlans": m.group(4)}
        elif section == "vpc":
            m = re.match(r"^(\d+)\s+(Po\d+)\s+(\S+)\s+(\S+)\s+(.*?)(?:\s+(-|\d[\d,\-]*))?\s*$", line)
            if m:
                rows.append({"id": int(m.group(1)), "port": normalize(m.group(2)),
                             "status": m.group(3).lower().rstrip("*"), "local_down": m.group(3).endswith("*"),
                             "consistency": m.group(4).lower(), "reason": m.group(5).strip()})
            elif rows and re.match(r"^\s{20,}\S", line):     # continuation of the reason
                rows[-1]["reason"] = (rows[-1]["reason"] + " " + line.strip()).strip()
    out["vpcs"] = rows
    return out


# ---------------------------------------------------------------- Log
_LOG_RX = re.compile(r"^(?P<y>\d{4})\s+(?P<mon>[A-Z][a-z]{2})\s+(?P<d>\d{1,2})\s+(?P<t>[\d:\.]+)\s+(?:\S+\s+)?"
                     r"%(?P<fac>[A-Z][\w_]*)-(?:\w+-)?(?P<sev>\d)-(?P<mn>\w+):\s*(?P<msg>.*)$")


def _ifn(x):
    return normalize(x.strip().rstrip(".,"))


def log_to_ios(text: str) -> str:
    """NX-OS syslog -> IOS-style lines, so that the loop and FHRP evaluation can use them unchanged.
    '2026 Nov 24 08:12:01 N9K %STP-2-BLOCK_BPDUGUARD: …' -> 'Nov 24 2026 08:12:01: %SPANTREE-2-BLOCK_BPDUGUARD: …'"""
    out = []
    for line in (text or "").splitlines():
        m = _LOG_RX.match(line.strip())
        if not m:
            continue
        ts = f"{m.group('mon')} {m.group('d')} {m.group('y')} {m.group('t')}"
        fac, sev, mn, msg = m.group("fac"), m.group("sev"), m.group("mn"), m.group("msg")
        if fac == "STP":
            out.append(f"{ts}: %SPANTREE-{sev}-{mn}: {msg}")
        elif fac == "L2FM" and re.search(r"has moved from", msg):
            mm = re.search(r"Mac (" + MAC_RE + r") in vlan (\d+) has moved from (\S+) to (\S+)", msg, re.I)
            if mm:
                out.append(f"{ts}: %SW_MATM-4-MACFLAP_NOTIF: Host {mm.group(1)} in vlan {mm.group(2)} is flapping "
                           f"between port {_ifn(mm.group(3))} and port {_ifn(mm.group(4))}")
        elif fac == "ETHPORT" and "ERROR_DISABLED" in mn:
            mm = re.search(r"Interface (\S+) is down \(Error disabled\. Reason:\s*(.+?)\)", msg)
            if mm:
                why = mm.group(2).lower()
                reason = next((v for k, v in _ERRDIS if k in why), why)
                ifn = _ifn(mm.group(1))
                out.append(f"{ts}: %PM-4-ERR_DISABLE: {reason} error detected on {ifn}, putting {ifn} in err-disable state")
        elif fac == "ETHPORT" and mn in ("IF_DUPLEX",):
            continue
        elif fac == "HSRP_ENGINE" or fac == "VRRP_ENG":
            mm = re.search(r"Interface (\S+) .*?[Gg]roup (\d+) state changed? from (\w+) to (\w+)", msg) or \
                re.search(r"(\S+) Grp (\d+) state (\w+) -> (\w+)", msg)
            if mm:
                out.append(f"{ts}: %HSRP-5-STATECHANGE: {mm.group(1)} Grp {mm.group(2)} state "
                           f"{mm.group(3).capitalize()} -> {mm.group(4).capitalize()}")
        elif fac in ("STORM_CONTROL", "ETH_PORT_CHANNEL") or "STORM" in mn:
            out.append(f"{ts}: %STORM_CONTROL-3-FILTERED: {msg}")
    return "\n".join(out) + ("\n" if out else "")


# ---------------------------------------------------------------- NTP
def parse_ntp_peers(text: str):
    """'show ntp peer-status' -> [{'peer', 'selected', 'stratum', 'reach'}] or None (command failed).
    '*' in front of the address = peer selected for synchronisation."""
    if P.is_error(text) or not (text or "").strip():
        return None
    out = []
    for line in text.splitlines():
        m = re.match(r"^\s*([*+=-]?)\s*(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+:[0-9a-fA-F:]*|[A-Za-z][\w.-]*\.[A-Za-z][\w.-]*)"
                     r"\s+\S+\s+(\d+)\s+\d+\s+(\d+)", line)
        if m:
            out.append({"peer": m.group(2), "selected": m.group(1) == "*", "stratum": int(m.group(3)),
                        "reach": m.group(4)})
    return out


def ntp_status(clock_text, peers_text):
    """NX-OS: sync status from 'show ntp peer-status' (+ time source from 'show clock').
    selected peer -> ok, peers but none selected -> lost, no peers -> never, command failed -> None."""
    peers = parse_ntp_peers(peers_text)
    if peers is None:
        return None
    src = re.search(r"^[ \t]*Time source is ([^,\n]+?)[ \t]*$", clock_text or "", re.M)
    status = "ok" if any(p["selected"] for p in peers) else "lost" if peers else "never"
    return {"status": status, "source": src.group(1) if src else None,
            "peers": [p["peer"] for p in peers], "sync_peer": next((p["peer"] for p in peers if p["selected"]), None)}


# ---------------------------------------------------------------- collect
def collect(disc, s, d, raw, run, timing):
    """NX-OS polling. 'd' already contains version/CDP/LLDP/ip_brief; fills the same keys as the IOS path."""
    skip = timing["skipped"]
    feats = parse_features(run("features"))
    has = (lambda f: feats is None or any(x.startswith(f) for x in feats))   # noqa: E731
    for k in ("etherchannel", "stp_summary", "stp_log", "cpu", "interfaces", "int_status", "int_errors",
              "clock", "ntp_peers", "inconsistent", "vlan_brief", "default_route", "mac_table", "ip_detail", "trunk",
              "ipv6_brief"):
        run(k)
    d["ipv6"] = P.parse_ipv6_brief(raw["ipv6_brief"])
    if has("vtp"):
        run("vtp")
    else:
        skip.append("vtp")
    summ = P.parse_stp_summary(raw["stp_summary"])
    mode = summ.get("mode", "unknown")
    mst_cfg = None
    if mode == "mst":
        inst = P.parse_stp_mst_detail(run("stp_detail", "show spanning-tree mst detail"))
        mst_cfg = P.parse_mst_configuration(run("mst_config", "show spanning-tree mst configuration"))
    else:
        inst = P.parse_stp_detail(run("stp_detail"))
    if has("vpc"):
        run("vpc")
    else:
        skip.append("vpc")
    fhrp = []
    if has("hsrp"):
        fhrp += parse_hsrp(run("hsrp"))
    else:
        skip.append("hsrp")
    if has("vrrp"):
        fhrp += P.parse_vrrp_brief(run("vrrp"))
    else:
        skip.append("vrrp")
    protos = None if feats is None else {p for p in ("ospf", "eigrp", "bgp", "isis") if has(p)}
    d["routing_protos"] = sorted(protos) if protos is not None else None
    for k, proto in {"ospf_int": "ospf", "ospf_nbr": "ospf", "eigrp_int": "eigrp", "eigrp_nbr": "eigrp",
                     "bgp": "bgp", "isis_nbr": "isis"}.items():
        if protos is not None and proto not in protos:
            skip.append(k)
        else:
            run(k)
    # router ID, ASBR/ABR and redistribution (NX-OS has no 'show ip protocols')
    if protos is None or "ospf" in protos:
        from . import routing
        d["ip_protocols"] = routing.parse_ospf_nxos(run("ospf_proc", "show ip ospf vrf all"))
    else:
        d["ip_protocols"] = {}
        skip.append("ospf_proc")
    allif, errd = parse_interfaces(raw["interfaces"])
    d["po"] = P.parse_etherchannel_summary(raw["etherchannel"])
    d["stp"] = {"mode": mode, "summary": summ, "instances": {str(k): v for k, v in inst.items()}, "mst_config": mst_cfg}
    d["stp_log"] = P.parse_stp_log(log_to_ios(raw["stp_log"]))
    d["vtp"] = P.parse_vtp_status(raw["vtp"]) if "vtp" in raw else {}
    d["vlans"] = P.parse_vlan_brief(raw["vlan_brief"])
    d["macs"] = P.mac_by_port(P.parse_mac_table(raw["mac_table"]))
    d["int_status"] = P.parse_interfaces_status(raw["int_status"])
    d["trunks"] = P.parse_interfaces_trunk(raw["trunk"])
    d["int_errors"] = P.parse_counters_errors(raw["int_errors"])
    d["errdisabled"] = errd
    d["stack"] = None
    d["vpc"] = parse_vpc(raw["vpc"]) if "vpc" in raw else {"enabled": False}
    d["ifstats"] = {k: v for k, v in allif.items()
                    if not k.startswith(("Vlan", "Loopback", "Null", "Tunnel", "mgmt", "Nve"))}
    d["own_macs"] = sorted({v["mac"] for v in allif.values() if v.get("mac")})
    clk = P.parse_show_clock(raw["clock"])
    d["clock"] = clk.isoformat() if clk else None
    d["ntp"] = ntp_status(raw["clock"], raw["ntp_peers"])
    d["inconsistent"] = P.parse_inconsistent_ports(raw["inconsistent"])
    d["fhrp"] = fhrp
    d["cpu"] = parse_cpu(raw["cpu"])
    hardware.collect(d, run, nxos=True, cpu_text=raw["cpu"])
    d["poe"] = {"supported": False, "modules": [], "ports": []}
    skip.append("poe")
    d["routing"] = {
        "ospf_int": parse_ospf_interface_brief(raw["ospf_int"]),
        "ospf_nbr": P.parse_ospf_neighbors(raw["ospf_nbr"]),
        "eigrp_int": P.parse_eigrp_interfaces(raw["eigrp_int"]),
        "eigrp_nbr": P.parse_eigrp_neighbors(raw["eigrp_nbr"]),
        "isis_nbr": P.parse_isis_neighbors(raw["isis_nbr"]),
    }
    d["routing"]["bgp"], bgp_vrf = parse_bgp_summary_vrfs(raw["bgp"])
    if bgp_vrf:
        d["routing"]["bgp_vrf"] = bgp_vrf
    d["if_vrf"] = parse_ip_vrf(raw["ip_detail"])
    ips = d["interfaces_ip"]
    pre = parse_ip_detail(raw["ip_detail"])
    mgmt_if = next((i for i, a in ips.items() if a == d["ip"]), None)
    d["mgmt"] = {"interface": mgmt_if, "ip": d["ip"], "prefix": pre.get(mgmt_if)}
    d["interfaces_prefix"] = {i: p for i, p in pre.items() if i in ips}
    d["gateways"] = P.parse_default_route(raw["default_route"])
    return d


def parse_ospf_interface_brief(text: str) -> dict:
    """NX-OS 'show ip ospf interface brief' -> same keys as the IOS parser (ip/prefix come from 'show ip interface')."""
    res = {}
    if is_error(text):
        return res
    pid, vrf = None, "default"
    for line in text.splitlines():
        m = re.search(r"OSPF Process ID (\S+)(?: VRF (\S+))?", line)
        if m:
            pid, vrf = m.group(1), m.group(2) or "default"
            continue
        m = re.match(r"^\s*(\S+)\s+(\d+)\s+(" + IP_RE + r"|\d+)\s+(\d+)\s+(\S+)\s+(\d+)\s+(\S+)\s*$", line)
        if m:
            res[normalize(m.group(1))] = {"pid": pid, "vrf": vrf, "area": P.ospf_area(m.group(3)), "ip": None, "prefix": None,
                                          "cost": int(m.group(4)), "state": m.group(5), "full": int(m.group(6)),
                                          "count": int(m.group(6))}
    return res
