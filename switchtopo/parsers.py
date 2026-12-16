"""Parsers for Cisco IOS / IOS-XE show commands.

Intentionally without external dependencies (no TextFSM/Genie), so that the tool
runs everywhere. Every parser is tolerant: unknown lines are ignored,
error messages ('% Invalid input') return empty results.
"""
import ipaddress
import re
from .ifnames import normalize

MAC_RE = r"[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}"
IP_RE = r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"


def is_error(text: str) -> bool:
    t = (text or "").strip()
    return (not t) or t.startswith("%") or "Invalid input" in t or "not enabled" in t.lower()


def norm_mac(mac: str) -> str:
    """Beliebige MAC-Schreibweise -> xxxx.xxxx.xxxx (klein)."""
    h = re.sub(r"[^0-9a-fA-F]", "", mac or "").lower()
    if len(h) != 12:
        return (mac or "").lower()
    return f"{h[0:4]}.{h[4:8]}.{h[8:12]}"


def strip_domain(name: str) -> str:
    """ACC-SW1.corp.local -> ACC-SW1, NX-OS 'SW(FOX123)' -> SW."""
    name = (name or "").strip()
    name = re.sub(r"\(.*\)$", "", name)
    if re.match(IP_RE + "$", name):
        return name
    return name.split(".")[0]


def parse_age(s: str):
    """Cisco time values in seconds: '00:02:14', '1d02h', '5w2d', '2y10w'."""
    if not s:
        return None
    s = s.strip()
    m = re.match(r"^(\d+):(\d+):(\d+)$", s)
    if m:
        h, mi, se = map(int, m.groups())
        return h * 3600 + mi * 60 + se
    units = {"y": 31536000, "w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}
    total, found = 0, False
    for num, unit in re.findall(r"(\d+)([ywdhms])", s):
        total += int(num) * units[unit]
        found = True
    return total if found else None


def fmt_age(sec):
    """Seconds -> '2 min ago' etc. (compact)."""
    if sec is None:
        return "unknown"
    if sec < 60:
        return f"{sec} s ago"
    if sec < 3600:
        return f"{sec // 60} min ago"
    if sec < 86400:
        return f"{sec // 3600} h ago"
    return f"{sec // 86400} days ago"


# ---------------------------------------------------------------- show version
_VENDORS = [(r"ArubaOS-CX|AOS-CX", "ArubaOS-CX"), (r"ArubaOS|Aruba", "Aruba"), (r"JUNOS|Junos", "Juniper JUNOS"),
            (r"Arista", "Arista EOS"), (r"Huawei|\bVRP\b", "Huawei VRP"), (r"Comware|H3C", "HPE Comware"),
            (r"ProCurve|ProVision", "HPE ProCurve"), (r"Dell|\bOS10\b|PowerSwitch", "Dell"),
            (r"ExtremeXOS|Extreme Networks|\bEXOS\b", "Extreme Networks"), (r"MikroTik|RouterOS", "MikroTik RouterOS"),
            (r"FortiOS|FortiSwitch|Fortinet", "Fortinet"), (r"Ubiquiti|EdgeOS|UniFi", "Ubiquiti"),
            (r"Ruckus|Brocade|FastIron", "Ruckus / Brocade"), (r"Zyxel", "Zyxel"), (r"Netgear", "Netgear")]


def version_vendor(version: str, cdp: str = ""):
    """'cisco' if the outputs are from a Cisco device, else the vendor (or the first line of the answer);
    None if there is no usable answer (no output, timeout) – then nothing can be said."""
    t = version or ""
    if not t.strip() or t.lstrip().startswith("% Error:"):
        return None
    if re.search(r"cisco|\bNX-OS\b|\bIOS\b", t, re.I) or "Device ID" in (cdp or ""):
        return "cisco"
    for rx, name in _VENDORS:
        if re.search(rx, t):
            return name
    first = next((ln.strip() for ln in t.splitlines() if ln.strip()), "")
    return f"unknown output '{first[:60]}'"


def parse_show_version(text: str) -> dict:
    out = {}
    if is_error(text):
        return out
    from . import nxos
    if nxos.is_nxos(text):
        return nxos.parse_version(text)
    m = re.search(r"^(\S+) uptime is (.+)$", text, re.M)
    if m:
        out["hostname"] = m.group(1)
        out["uptime"] = m.group(2).strip()
    m = re.search(r"Cisco IOS.*?Version ([\w\.\(\):-]+)", text)
    if m:
        out["version"] = m.group(1).rstrip(",")
    # "cisco WS-C2960X-24PS-L (APM86XXX) processor", "Cisco C897VAG-LTE-GA-K9 (revision 1.0) with …"
    m = re.search(r"Model [Nn]umber\s*:\s*(\S+)", text) or re.search(r"^cisco (\S+) \(", text, re.M | re.I) \
        or re.search(r"^cisco (\S+) .*(?:processor|with \d+K)", text, re.M | re.I)
    if m:
        out["model"] = m.group(1)
    out["kind"] = device_kind(out.get("model"), text)
    m = re.search(r"System [Ss]erial [Nn]umber\s*:\s*(\S+)", text) or re.search(r"Processor board ID (\S+)", text)
    if m:
        out["serial"] = m.group(1)
    out.update(parse_reload_info(text))
    return out


def parse_reload_info(text):
    """Last reload reason, restart time and INSTALL/BUNDLE mode from IOS / IOS-XE 'show version'."""
    out = {}
    m = re.search(r"^Last reload reason\s*:\s*(.+)$", text, re.M) or \
        re.search(r"^System returned to ROM by (.+?)(?:\s+at\s+\d.*)?$", text, re.M)
    if m:
        out["reload_reason"] = m.group(1).strip()
    m = re.search(r"^System restarted at (.+)$", text, re.M)
    if m:
        out["restarted_at"] = m.group(1).strip()
    if re.search(r"IOS[ -]XE", text):
        # member table: "*    1 65    C9300-48P   17.09.04a   CAT9K_IOSXE   INSTALL"
        m = re.search(r"^\s*\*?\s+\d+\s+\d+\s+\S+\s+\S+\s+\S+\s+(INSTALL|BUNDLE)\s*$", text, re.M)
        if m:
            out["sw_mode"] = m.group(1)
        else:
            m = re.search(r'^System image file is "([^"]+)"', text, re.M)
            if m:
                out["sw_mode"] = "INSTALL" if m.group(1).lower().endswith(".conf") else "BUNDLE"
    return out


# Access points (CDP/LLDP platform or description, show version of the AP)
AP_RX = re.compile(r"Cisco AP Software|AP Running Image|\bap\dg\d|AireOS|\bAIR-(?:AP|CAP|LAP|SAP)|\bC91\d\d|\bCW91\d\d|\bIW\d{4}", re.I)
# Router: ISR 8xx/9xx, ISR1100, ISR4k, Catalyst 8000 Edge, IR, ASR, CSR
ROUTER_RX = re.compile(r"^(?:C8\d\d(?!\d)|C9\d\d(?!\d)|C11\d\d|ISR|C8[2-5]\d\d|C8000|CISCO\d{4}|IR\d{3,4}|ASR|CSR|C11\d)", re.I)
ROUTER_SW_RX = re.compile(r"Software \((?:C800|C900|c1100|isr|C1900|C2900|C3900)|ISR Software|c800-universal|isr4", re.I)


WLC_RX = re.compile(r"\bC98\d\d|\bCW98\d\d|\bAIR-CT\d|Wireless LAN Controller|Cisco Controller", re.I)


def device_kind(model, text=""):
    """'ap', 'wlc', 'router' or 'switch' from the model or show version."""
    if AP_RX.search(text or "") or (model and AP_RX.search(model)):
        return "ap"
    if (model and WLC_RX.search(model)) or WLC_RX.search((text or "")[:3000]):
        return "wlc"
    if (model and ROUTER_RX.search(model)) or ROUTER_SW_RX.search(text or ""):
        return "router"
    return "switch"


# ---------------------------------------------------------------- CDP
def parse_cdp_neighbors_detail(text: str) -> list:
    """List of neighbours from 'show cdp neighbors detail'."""
    res = []
    if is_error(text):
        return res
    blocks = re.split(r"^-{5,}\s*$", text, flags=re.M)
    for b in blocks:
        m = re.search(r"Device ID:\s*(.+)$", b, re.M)
        if not m:
            continue
        n = {"device_id": m.group(1).strip(), "protocol": "cdp"}
        n["hostname"] = strip_domain(n["device_id"])
        ips = re.findall(r"IP(?:v4)? [Aa]ddress:\s*(" + IP_RE + ")", b)
        mgmt = re.search(r"(?:Management|Mgmt) address\(es\):\s*\n((?:\s*IP(?:v4)? [Aa]ddress:\s*" + IP_RE + r"\s*\n?)+)", b)
        n["mgmt_ips"] = re.findall(IP_RE, mgmt.group(1)) if mgmt else []
        # all addresses: management first, then entry addresses (on routed links often the transit network)
        n["ips"] = list(dict.fromkeys(n["mgmt_ips"] + ips))
        n["ip"] = n["ips"][0] if n["ips"] else None
        m = re.search(r"Platform:\s*([^,]+),\s*Capabilities:\s*(.*)$", b, re.M)
        if m:
            n["platform"] = m.group(1).replace("cisco ", "").replace("Cisco ", "").strip()
            n["capabilities"] = m.group(2).split()
        m = re.search(r"Interface:\s*([^,]+),\s*Port ID \(outgoing port\):\s*(\S+)", b)
        if m:
            n["local_if"] = normalize(m.group(1).strip())
            n["remote_if"] = normalize(m.group(2).strip())
        m = re.search(r"Native VLAN:\s*(\d+)", b)
        if m:
            n["native_vlan"] = int(m.group(1))
        m = re.search(r"Duplex:\s*(\S+)", b)
        if m:
            n["duplex"] = m.group(1)
        m = re.search(r"Version\s*:\s*\n(.+)$", b, re.M)
        if m:
            n["sw_version"] = m.group(1).strip()
        if n.get("local_if"):
            res.append(n)
    return res


# ---------------------------------------------------------------- LLDP
_LLDP_CAPS = {"B": "Bridge", "R": "Router", "W": "WLAN", "T": "Telephone", "S": "Station",
              "P": "Repeater", "C": "Cable", "O": "Other"}


def parse_lldp_neighbors_detail(text: str) -> list:
    res = []
    if is_error(text):
        return res
    if re.search(r"^Local Port id:", text, re.M):      # NX-OS format
        from . import nxos
        return nxos.parse_lldp(text)
    blocks = re.split(r"^-{5,}\s*$", text, flags=re.M)
    for b in blocks:
        m = re.search(r"Local Intf:\s*(\S+)", b)
        if not m:
            continue
        n = {"protocol": "lldp", "local_if": normalize(m.group(1))}
        m = re.search(r"System Name:\s*(.+)$", b, re.M)
        n["device_id"] = m.group(1).strip() if m else ""
        m = re.search(r"Chassis id:\s*(\S+)", b)
        n["chassis_id"] = m.group(1) if m else ""
        if not n["device_id"]:
            n["device_id"] = n["chassis_id"]
        n["hostname"] = strip_domain(n["device_id"])
        m = re.search(r"Port id:\s*(\S+)", b)
        n["remote_if"] = normalize(m.group(1)) if m else ""
        m = re.search(r"System Description:\s*\n(.+)$", b, re.M)
        n["description"] = m.group(1).strip() if m else ""
        n["platform"] = n["description"][:60]
        m = re.search(r"Enabled Capabilities:\s*(\S+)", b)
        caps = []
        if m:
            caps = [_LLDP_CAPS.get(c.strip(), c.strip()) for c in m.group(1).split(",") if c.strip()]
        n["capabilities"] = ["Switch" if c == "Bridge" else c for c in caps]
        m = re.search(r"Management Addresses:\s*\n((?:\s*(?:IP(?:v4)?|IPV6|Other):?\s*\S+\s*\n?)+)", b)
        n["ips"] = list(dict.fromkeys(re.findall(r"IP(?:v4)?:\s*(" + IP_RE + ")", m.group(1)))) if m else []
        n["mgmt_ips"] = list(n["ips"])
        n["ip"] = n["ips"][0] if n["ips"] else None
        res.append(n)
    return res


# ---------------------------------------------------------------- Etherchannel
def parse_etherchannel_summary(text: str) -> dict:
    """{'Port-channel1': ['TenGigabitEthernet1/0/15', ...]}"""
    res = {}
    if is_error(text):
        return res
    for line in text.splitlines():
        m = re.match(r"^\s*(\d+)\s+(Po\d+)\(\w+\)\s+(\S+)\s+(.*)$", line)
        if not m:
            continue
        po = normalize(m.group(2))
        members = re.findall(r"([A-Za-z]+[\d/]+)\(\w+\)", m.group(4))
        res[po] = [normalize(x) for x in members]
    # continuation lines (more members on the next line) – append to the last port-channel
    last = None
    for line in text.splitlines():
        m = re.match(r"^\s*(\d+)\s+(Po\d+)\(", line)
        if m:
            last = normalize(m.group(2))
            continue
        if last and re.match(r"^\s{20,}([A-Za-z]+[\d/]+)\(\w+\)", line):
            for x in re.findall(r"([A-Za-z]+[\d/]+)\(\w+\)", line):
                if normalize(x) not in res[last]:
                    res[last].append(normalize(x))
    return res


# ---------------------------------------------------------------- Spanning Tree
def parse_stp_summary(text: str) -> dict:
    out = {}
    if is_error(text):
        return out
    m = re.search(r"Switch is in ([\w-]+) mode", text)
    if m:
        out["mode"] = m.group(1).lower()
    for key, rx in (("portfast_default", r"Portfast Default\s+is (\w+)"),
                    ("bpduguard_default", r"Portfast Edge BPDU Guard Default\s+is (\w+)|PortFast BPDU Guard Default\s+is (\w+)"),
                    ("loopguard_default", r"Loopguard Default\s+is (\w+)")):
        m = re.search(rx, text, re.I)
        if m:
            out[key] = next(g for g in m.groups() if g)
    # NX-OS: 'vPC peer-switch                          is enabled (operational)'
    m = re.search(r"peer-switch\s+is\s+(enabled|disabled)(?:\s*\(([^)]*)\))?", text, re.I)
    if m:
        out["peer_switch"] = m.group(1).lower() + (f" ({m.group(2).strip().lower()})" if m.group(2) else "")
    return out


def _vlan_id(name: str) -> int:
    return int(re.sub(r"\D", "", name))


def parse_stp_detail(text: str) -> dict:
    """'show spanning-tree detail' (PVST+ / Rapid-PVST) -> {vlan_id: {...}}"""
    res = {}
    if is_error(text):
        return res
    cur = None
    port = None
    lines = text.splitlines()
    for i, line in enumerate(lines):
        m = re.match(r"^\s*(VLAN\d+) is executing the (\S+) compatible Spanning Tree protocol", line)
        if m:
            vid = _vlan_id(m.group(1))
            cur = {"vlan": vid, "protocol": m.group(2), "ports": {}, "is_root": False,
                   "root_port": None, "root_cost": 0, "tc_count": 0, "tc_age": None, "tc_from": None}
            res[vid] = cur
            port = None
            continue
        if cur is None:
            continue
        m = re.search(r"Bridge Identifier has priority (\d+), sysid (\d+), address (" + MAC_RE + ")", line)
        if m:
            cur["priority"] = int(m.group(1))
            cur["sysid"] = int(m.group(2))
            cur["bridge_mac"] = norm_mac(m.group(3))
            continue
        if "We are the root of the spanning tree" in line:
            cur["is_root"] = True
            continue
        m = re.search(r"Current root has priority (\d+), address (" + MAC_RE + ")", line)
        if m:
            cur["root_priority"] = int(m.group(1))
            cur["root_mac"] = norm_mac(m.group(2))
            continue
        m = re.search(r"Root port is (\d+) \(([^),]+)[^)]*\), cost of root path (?:is )?(\d+)", line)
        if m:
            cur["root_port"] = normalize(m.group(2))
            cur["root_cost"] = int(m.group(3))
            continue
        m = re.search(r"Number of topology changes (\d+) last change occurred (\S+) ago", line)
        if m:
            cur["tc_count"] = int(m.group(1))
            cur["tc_age"] = parse_age(m.group(2))
            if i + 1 < len(lines):
                m2 = re.match(r"^\s+from (\S+)", lines[i + 1])
                if m2:
                    cur["tc_from"] = normalize(m2.group(1))
            continue
        # NX-OS: 'Port 4096 (port-channel1, vPC Peer-link) of VLAN0100 is root forwarding'
        m = re.match(r"^\s*Port (\d+) \(([^),]+)[^)]*\) of (VLAN\d+) is (\w+)(?: (\w+))?", line)
        if m:
            name = normalize(m.group(2))
            w1, w2 = m.group(4).lower(), (m.group(5) or "").lower()
            if w2:
                role, state = w1, w2
            else:
                role, state = None, w1   # classic PVST: state only
            port = {"role": role, "state": state, "cost": None, "portfast": False, "bpduguard": False,
                    "number": int(m.group(1)), "bpdu_sent": None, "bpdu_received": None,
                    "designated_bridge_mac": None, "designated_bridge_prio": None, "designated_port_id": None}
            cur["ports"][name] = port
            continue
        if port is not None:
            m = re.search(r"Port path cost (\d+)", line)
            if m:
                port["cost"] = int(m.group(1))
            m = re.search(r"Designated bridge has priority (\d+), address (" + MAC_RE + ")", line)
            if m:
                port["designated_bridge_prio"] = int(m.group(1))
                port["designated_bridge_mac"] = norm_mac(m.group(2))
            m = re.search(r"Designated port id is ([\d\.]+)", line)
            if m:
                port["designated_port_id"] = m.group(1)
            m = re.search(r"BPDU: sent (\d+), received (\d+)", line)
            if m:
                port["bpdu_sent"], port["bpdu_received"] = int(m.group(1)), int(m.group(2))
            if ("The port is in the portfast" in line) or re.search(r"port type is edge", line, re.I):
                port["portfast"] = True
            if re.search(r"Bpdu guard is enabled", line, re.I):
                port["bpduguard"] = True
            if re.search(r"Bpdu filter is enabled", line, re.I):
                port["bpdufilter"] = True

    # derive roles for classic PVST, complete root data
    for v in res.values():
        if v["is_root"]:
            v["root_priority"] = v.get("priority")
            v["root_mac"] = v.get("bridge_mac")
        for pname, p in v["ports"].items():
            if p["role"] is None:
                if pname == v["root_port"]:
                    p["role"] = "root"
                elif p["state"] == "blocking":
                    p["role"] = "alternate"
                else:
                    p["role"] = "designated"
    return res


def parse_stp_mst_detail(text: str) -> dict:
    """'show spanning-tree mst detail' -> {'MST1': {...}} inkl. zugeordneter VLANs."""
    res = {}
    if is_error(text):
        return res
    cur = None
    port = None
    for line in text.splitlines():
        m = re.match(r"^#+\s*(MST\d+)\s+vlans mapped:\s*(\S+)", line)
        if m:
            cur = {"vlan": m.group(1), "vlans": expand_ranges(m.group(2)), "ports": {}, "is_root": False,
                   "root_port": None, "root_cost": 0, "tc_count": 0, "tc_age": None, "tc_from": None,
                   "protocol": "mstp"}
            res[m.group(1)] = cur
            port = None
            continue
        if cur is None:
            continue
        m = re.match(r"^Bridge\s+address (" + MAC_RE + r")\s+priority\s+(\d+)\s*\((\d+) sysid (\d+)\)", line)
        if m:
            cur["bridge_mac"] = norm_mac(m.group(1))
            cur["priority"] = int(m.group(3))
            cur["sysid"] = int(m.group(4))
            continue
        if re.match(r"^Root\s+this switch", line):
            cur["is_root"] = True
            continue
        m = re.match(r"^Root\s+address (" + MAC_RE + r")\s+priority\s+(\d+)", line)
        if m:
            cur["root_mac"] = norm_mac(m.group(1))
            cur["root_priority"] = int(m.group(2))
            continue
        m = re.match(r"^\s+port\s+(\S+)\s+(?:path )?cost\s+(\d+)", line)
        if m and cur.get("root_mac") and not cur["root_port"]:
            cur["root_port"] = normalize(m.group(1))
            cur["root_cost"] = int(m.group(2))
            continue
        m = re.match(r"^(\S+) of (MST\d+) is (\w+) (\w+)", line)
        if m:
            port = {"role": m.group(3).lower(), "state": m.group(4).lower(), "cost": None,
                    "portfast": False, "bpduguard": False}
            cur["ports"][normalize(m.group(1))] = port
            continue
        if port is not None:
            m = re.search(r"^Port info.*cost\s+(\d+)", line)
            if m:
                port["cost"] = int(m.group(1))
    for v in res.values():
        if v["is_root"]:
            v["root_priority"] = v.get("priority")
            v["root_mac"] = v.get("bridge_mac")
    return res


def parse_stp_log(text: str) -> list:
    """Syslog messages (%SPANTREE, %SW_MATM, %PM, %HSRP …) from 'show logging | include …'."""
    res = []
    if is_error(text):
        return res
    rx = re.compile(r"^(?:\d+:\s*)?\*?(?P<ts>[A-Z][a-z]{2}\s+\d+\s+(?:\d{4}\s+)?[\d:\.]+)(?:\s+\w+)?:\s*"
                    r"%(?P<fac>[A-Z][\w_]*)-(?P<sev>\d)-(?P<mn>\w+):\s*(?P<msg>.*)$")
    for line in text.splitlines():
        m = rx.match(line.strip())
        if m:
            res.append({"timestamp": m.group("ts"), "severity": int(m.group("sev")), "facility": m.group("fac"),
                        "mnemonic": m.group("mn"), "message": m.group("msg").strip()})
    return res


# ---------------------------------------------------------------- VTP
def parse_vtp_status(text: str) -> dict:
    out = {}
    if is_error(text):
        return out
    keys = {
        "VTP version running": "version", "VTP Version": "version",
        "VTP Domain Name": "domain", "VTP Pruning Mode": "pruning",
        "VTP Operating Mode": "mode", "Configuration Revision": "revision",
        "Number of existing VLANs": "vlan_count", "Primary ID": "primary_id",
        "Primary Description": "primary_description", "Device ID": "device_id",
    }
    for line in text.splitlines():
        if ":" not in line:
            continue
        k, _, v = line.partition(":")
        k, v = k.strip(), v.strip()
        for prefix, key in keys.items():
            if k.lower() == prefix.lower() and key not in out:
                out[key] = v
    m = re.search(r"Configuration last modified by (" + IP_RE + r") at (.+)$", text, re.M)
    if m:
        out["last_modified_by"] = m.group(1)
        out["last_modified_at"] = m.group(2).strip()
    for k in ("revision", "vlan_count"):
        if k in out:
            try:
                out[k] = int(re.sub(r"\D", "", out[k]))
            except ValueError:
                pass
    if "mode" in out:
        out["mode"] = out["mode"].lower()
    return out


def parse_vlan_brief(text: str) -> list:
    """'show vlan brief' -> [{id, name, status}] incl. 1002-1005 (filtered in the analysis)."""
    res = []
    if is_error(text):
        return res
    for line in text.splitlines():
        m = re.match(r"^(\d{1,4})\s+(\S+)\s+(active|act/unsup|suspended|act/lshut|sus/lshut|act/ishut|sus/ishut)\b", line)
        if m:
            res.append({"id": int(m.group(1)), "name": m.group(2), "status": m.group(3)})
    return res


# ---------------------------------------------------------------- L3 / Gateway
def parse_ip_int_brief(text: str) -> dict:
    """{'Vlan69': '10.0.0.2', ...} (only interfaces with an IP)."""
    res = {}
    if is_error(text):
        return res
    for line in text.splitlines():
        m = re.match(r"^(\S+)\s+(" + IP_RE + r")\s+\w+\s+\w+\s+", line)
        if m:
            res[normalize(m.group(1))] = m.group(2)
    return res


def parse_ipv6_brief(text: str) -> dict:
    """'show ipv6 interface brief' (IOS/IOS-XE: address lines below 'Vlan10 [up/up]') and NX-OS '… vrf all'
    (interface, address and status in one line, further addresses below).
    -> {'ok': True, 'interfaces': [{'name', 'ips', 'up'}], 'link_local': number of interfaces with FE80:: only}
    or {'ok': False} if the device rejects the command. Interfaces without an IPv6 address are left out."""
    if (text or "").strip() and is_error(text):          # empty output = no IPv6 interface
        return {"ok": False}
    found, cur = [], None

    def address(tok):
        try:
            a = ipaddress.ip_address(tok.split("/")[0].split("%")[0])
        except ValueError:
            return None
        return a if a.version == 6 else None

    for line in (text or "").splitlines():
        tok = line.split()
        if not tok:
            continue
        if not line[0].isspace():
            cur = None
            m = re.match(r"^(\S+)\s+\[([^\]]+)\]\s*$", line)                # IOS
            nx = address(tok[1]) if len(tok) > 1 else None               # NX-OS
            if not m and nx is None:
                continue
            state = m.group(2) if m else " ".join(tok[2:])
            cur = {"name": normalize(tok[0]), "all": [nx] if nx else [], "up": "down" not in state.lower()}
            found.append(cur)
        elif cur is not None:
            a = address(tok[0])
            if a:
                cur["all"].append(a)
    out, local = [], 0
    for x in found:
        ips = [str(a) for a in x["all"] if not a.is_link_local]
        if ips:
            out.append({"name": x["name"], "ips": ips, "up": x["up"]})
        elif x["all"]:
            local += 1
    return {"ok": True, "interfaces": out, "link_local": local}


def parse_ip_interface_prefix(text: str):
    m = re.search(r"Internet address is (" + IP_RE + r")/(\d+)", text or "")
    return (m.group(1), int(m.group(2))) if m else None


def ios_regex(rx: str):
    """IOS CLI regex -> compiled Python regex ('_' = blank, comma, brace, parenthesis, start or end of line)."""
    py = re.sub(r"(?<!\\)_", r"(?:^|$|[\\s,(){}])", rx)
    return re.compile(py)


def parse_ip_interface_all(text: str) -> dict:
    """'show ip interface | include line protocol|Internet address' -> {interface: prefix length}
    (all interfaces with an IP address, SVIs included – one command instead of one per interface)."""
    out, cur = {}, None
    if is_error(text):
        return out
    for line in (text or "").splitlines():
        m = re.match(r"^(\S+) is (?:up|down|administratively down|deleted)", line)
        if m:
            cur = normalize(m.group(1))
            continue
        m = re.search(r"Internet address is " + IP_RE + r"/(\d+)", line)
        if m and cur and cur not in out:
            out[cur] = int(m.group(1))
    return out


def parse_default_gateway(text: str):
    if is_error(text):
        return None
    for ip in re.findall(IP_RE, text):
        if ip != "0.0.0.0":
            return ip
    return None


def parse_default_route(text: str) -> list:
    """Next hops from 'show ip route 0.0.0.0'."""
    if is_error(text) or "not in table" in text:
        return []
    hops = re.findall(r"^\s*\*?\s*(" + IP_RE + r")(?:,|\s*$)", text, re.M)
    hops += re.findall(r"via (" + IP_RE + r")", text)
    out = []
    for h in hops:
        if h not in out and h != "0.0.0.0":
            out.append(h)
    return out


def parse_arp(text: str) -> list:
    res = []
    if is_error(text):
        return res
    for line in text.splitlines():
        m = re.match(r"^Internet\s+(" + IP_RE + r")\s+\S+\s+(" + MAC_RE + r")\s+\S+\s+(\S+)", line) or \
            re.match(r"^(" + IP_RE + r")\s+\S+\s+(" + MAC_RE + r")\s+(\S+)", line)     # NX-OS
        if m:
            res.append({"ip": m.group(1), "mac": norm_mac(m.group(2)), "interface": normalize(m.group(3))})
    return res


def parse_mac_table(text: str) -> list:
    res = []
    if is_error(text):
        return res
    for line in text.splitlines():
        m = re.match(r"^\s*\*?\s*(\d+|All)\s+(" + MAC_RE + r")\s+(\S+)\s+(.*)$", line)
        if m:
            ports = m.group(4).split()
            if ports:
                res.append({"vlan": m.group(1), "mac": norm_mac(m.group(2)), "type": m.group(3).lower(),
                            "port": normalize(ports[-1])})
    return res


# ---------------------------------------------------------------- Stacks
def parse_show_switch(text: str) -> list:
    """'show switch' -> [{num, role, mac, priority, hw, state, current}]"""
    res = []
    if is_error(text):
        return res
    for line in text.splitlines():
        m = re.match(r"^\s*(\*?)\s*(\d+)\s+(Active|Standby|Member|Master|Slave)\s+(" + MAC_RE +
                     r")\s+(\d+)\s+(\S+)\s+(.+?)\s*$", line)
        if m:
            role = {"Master": "Active", "Slave": "Member"}.get(m.group(3), m.group(3))
            res.append({"num": int(m.group(2)), "role": role, "mac": norm_mac(m.group(4)),
                        "priority": int(m.group(5)), "hw": m.group(6), "state": m.group(7).strip(),
                        "current": bool(m.group(1))})
    return res


def parse_stack_ports(text: str) -> list:
    """'show switch stack-ports summary' -> [{member, port, status, neighbor}]"""
    res = []
    if is_error(text):
        return res
    for line in text.splitlines():
        # "1/1  OK  2  50cm  Yes Yes Yes 1 No" or on older platforms "1/1  Ok  3  50 cm ..."
        m = re.match(r"^\s*(\d+)/(\d+)\s+(\S+)\s+(\S+)(.*)$", line)
        if not m:
            continue
        nb = m.group(4)
        yn = re.findall(r"\b(Yes|No)\b", m.group(5))   # Link OK, Link Active, Sync OK, In Loopback
        res.append({"member": int(m.group(1)), "port": int(m.group(2)), "status": m.group(3).upper(),
                    "neighbor": int(re.sub(r"\D", "", nb)) if re.search(r"\d", nb) else None,
                    "neighbor_raw": nb,
                    "link_ok": yn[0] == "Yes" if len(yn) > 0 else None,
                    "link_active": yn[1] == "Yes" if len(yn) > 1 else None})
    return res


def parse_version_members(text: str) -> dict:
    """Member table and serial numbers from 'show version' of a stack -> {num: {model, version, ports, serial}}"""
    res = {}
    if is_error(text):
        return res
    for line in text.splitlines():
        m = re.match(r"^\s*\*?\s+(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s*$", line)
        if m and re.match(r"[A-Z]", m.group(3)):
            res[int(m.group(1))] = {"ports": int(m.group(2)), "model": m.group(3), "version": m.group(4)}
    # serial numbers: the first one belongs to member 1 (or the active one), then sections "Switch 02"
    cur = min(res) if res else 1
    for line in text.splitlines():
        m = re.match(r"^Switch\s+0*(\d+)\s*$", line.strip())
        if m:
            cur = int(m.group(1))
            continue
        m = re.match(r"^\s*System [Ss]erial [Nn]umber\s*:\s*(\S+)", line)
        if m:
            res.setdefault(cur, {})["serial"] = m.group(1)
        m = re.match(r"^\s*Model [Nn]umber\s*:\s*(\S+)", line)
        if m:
            res.setdefault(cur, {}).setdefault("model", m.group(1))
    return res


def parse_stackwise_virtual(text: str) -> dict:
    """'show stackwise-virtual' -> {enabled, domain, links: {member: [ports]}}"""
    out = {"enabled": False, "domain": None, "links": {}}
    if is_error(text):
        return out
    m = re.search(r"Stackwise Virtual\s*:\s*(\w+)", text, re.I)
    out["enabled"] = bool(m and m.group(1).lower() == "enabled")
    m = re.search(r"Domain Number\s*:\s*(\d+)", text, re.I)
    if m:
        out["domain"] = int(m.group(1))
    cur = None
    for line in text.splitlines():
        m = re.match(r"^\s*(\d+)\s+(\d+)\s+(\S+)\s*$", line)
        if m:
            cur = int(m.group(1))
            out["links"].setdefault(cur, []).append(normalize(m.group(3)))
            continue
        m = re.match(r"^\s{10,}([A-Za-z][\w\-]*\d[\d/]*)\s*$", line)
        if m and cur is not None:
            out["links"][cur].append(normalize(m.group(1)))
    return out


def parse_svl_dad(text: str) -> list:
    """'show stackwise-virtual dual-active-detection' -> [{member, port, status}]"""
    res = []
    if is_error(text):
        return res
    cur = None
    for line in text.splitlines():
        m = re.match(r"^\s*(\d+)\s+([A-Za-z][\w\-]*\d[\d/]*)\s+(\w+)", line)
        if m:
            cur = int(m.group(1))
            res.append({"member": cur, "port": normalize(m.group(2)), "status": m.group(3).lower()})
            continue
        m = re.match(r"^\s{6,}([A-Za-z][\w\-]*\d[\d/]*)\s+(\w+)", line)
        if m and cur is not None:
            res.append({"member": cur, "port": normalize(m.group(1)), "status": m.group(2).lower()})
    return res


def member_of(ifname):
    """Stack member from the interface name: Te2/1/1 -> 2 (only for three-part names)."""
    m = re.search(r"(\d+)/\d+/\d+$", ifname or "")
    return int(m.group(1)) if m else None


# ---------------------------------------------------------------- show interfaces (error counters)
def parse_show_interfaces(text: str) -> dict:
    """'show interfaces' -> {iface: {status, protocol, ..., crc, input_errors, output_drops, ...}}"""
    res = {}
    if is_error(text):
        return res
    cur = None
    num = lambda x: int(x.replace(",", ""))   # noqa: E731
    for line in text.splitlines():
        m = re.match(r"^(\S+) is ([\w ]+?), line protocol is (\w+)", line)
        if m:
            cur = {"status": m.group(2).strip(), "protocol": m.group(3)}
            res[normalize(m.group(1))] = cur
            continue
        if cur is None:
            continue
        l = line.strip()
        m = re.search(r"address is (" + MAC_RE + ")", l)
        if m and "mac" not in cur:
            cur["mac"] = norm_mac(m.group(1))
        m = re.search(r"Last clearing of \"show interface\" counters (\S+)", l)
        if m:
            cur["cleared"] = m.group(1)
        m = re.search(r"(Full|Half|Auto)[- ]duplex, ([\w/]+)", l, re.I)
        if m:
            cur["duplex"], cur["speed"] = m.group(1).lower(), m.group(2)
        m = re.search(r"Input queue: \d+/\d+/(\d+)/\d+.*Total output drops: (\d+)", l)
        if m:
            cur["input_drops"], cur["output_drops"] = num(m.group(1)), num(m.group(2))
        m = re.search(r"(\d+) minute input rate (\d+) bits/sec", l)
        if m:
            cur["in_bps"] = num(m.group(2))
        m = re.search(r"(\d+) minute output rate (\d+) bits/sec", l)
        if m:
            cur["out_bps"] = num(m.group(2))
        m = re.match(r"([\d,]+) packets input", l)
        if m:
            cur["packets_in"] = num(m.group(1))
        m = re.match(r"([\d,]+) packets output", l)
        if m:
            cur["packets_out"] = num(m.group(1))
        m = re.search(r"([\d,]+) runts, ([\d,]+) giants", l)
        if m:
            cur["runts"], cur["giants"] = num(m.group(1)), num(m.group(2))
        m = re.match(r"([\d,]+) input errors, ([\d,]+) CRC, ([\d,]+) frame, ([\d,]+) overrun, ([\d,]+) ignored", l)
        if m:
            cur.update(input_errors=num(m.group(1)), crc=num(m.group(2)), frame=num(m.group(3)),
                       overrun=num(m.group(4)), ignored=num(m.group(5)))
        m = re.match(r"([\d,]+) output errors, ([\d,]+) collisions, ([\d,]+) interface resets", l)
        if m:
            cur.update(output_errors=num(m.group(1)), collisions=num(m.group(2)), resets=num(m.group(3)))
        m = re.search(r"([\d,]+) late collision", l)
        if m:
            cur["late_collisions"] = num(m.group(1))
        m = re.search(r"([\d,]+) unknown protocol drops", l)
        if m:
            cur["unknown_proto_drops"] = num(m.group(1))
    return res


# ---------------------------------------------------------------- Ports / MAC / WLC
_STATUS = (r"(connected|notconnect|notconnec|disabled|err-disabled|err-disab|inactive|monitoring|suspended|suspnd|"
           r"sfpAbsent|xcvrAbsen|noOperMem|linkFlapE|channelDo)")
_STATUS_FIX = {"notconnec": "notconnect", "err-disab": "err-disabled", "suspnd": "suspended"}


def parse_interfaces_status(text: str) -> dict:
    """'show interfaces status' -> {iface: {name, status, vlan, duplex, speed, type}}"""
    res = {}
    if is_error(text):
        return res
    for line in text.splitlines():
        m = re.match(r"^([A-Za-z][\w\-]*\d[\d/\.]*)\s+(.*?)\s*" + _STATUS + r"\s+(\S+)\s+(\S+)\s+(\S+)\s*(.*)$", line)
        if m:
            res[normalize(m.group(1))] = {"name": "" if m.group(2).strip() == "--" else m.group(2).strip(),
                                          "status": _STATUS_FIX.get(m.group(3), m.group(3)), "vlan": m.group(4),
                                          "duplex": m.group(5).lower(), "speed": m.group(6), "type": m.group(7).strip()}
    return res


def parse_counters_errors(text: str) -> dict:
    """'show interfaces counters errors' -> {iface: {collisions, late_collisions, fcs, ...}}"""
    res = {}
    if is_error(text):
        return res
    table = None
    for line in text.splitlines():
        if re.match(r"^Port\s+Align-Err", line):
            table = 1
            continue
        if re.match(r"^Port\s+Single-Col", line):
            table = 2
            continue
        if re.match(r"^Port\s+\S", line):      # further tables (NX-OS: Giants/SQETest …) are not evaluated
            table = None
            continue
        m = re.match(r"^([A-Za-z][\w\-]*\d[\d/\.]*)\s+([\d\s]+)$", line)
        if not m or not table:
            continue
        nums = [int(x) for x in m.group(2).split()]
        e = res.setdefault(normalize(m.group(1)), {})
        if table == 1 and len(nums) >= 4:
            e.update(align=nums[0], fcs=nums[1], xmit=nums[2], rcv=nums[3])
        if table == 2 and len(nums) >= 4:
            e.update(single_col=nums[0], multi_col=nums[1], late_col=nums[2], excess_col=nums[3],
                     collisions=sum(nums[:4]))
    return res


def parse_errdisabled(text: str) -> dict:
    """'show interfaces status err-disabled' -> {iface: reason}"""
    res = {}
    if is_error(text):
        return res
    for line in text.splitlines():
        m = re.match(r"^([A-Za-z][\w\-]*\d[\d/\.]*)\s+(.*?)\s*err-disabled\s+(\S+)", line)
        if m:
            res[normalize(m.group(1))] = m.group(3)
    return res


def parse_cpu(text: str) -> dict:
    """'CPU utilization for five seconds: 97%/12%; one minute: 88%; five minutes: 75%'"""
    m = re.search(r"five seconds:\s*(\d+)%(?:/(\d+)%)?;\s*one minute:\s*(\d+)%;\s*five minutes:\s*(\d+)%", text or "")
    if not m:
        return {}
    return {"5s": int(m.group(1)), "5s_irq": int(m.group(2) or 0), "1m": int(m.group(3)), "5m": int(m.group(4))}


def mac_by_port(entries: list) -> dict:
    """MAC address table -> {port: [(mac, vlan), ...]} only dynamic entries on real ports."""
    res = {}
    for e in entries:
        if e["type"] not in ("dynamic", "secure", "sticky") or e["port"].upper() in ("CPU", "DROP", "ROUTER", "SWITCH"):
            continue
        res.setdefault(e["port"], []).append([e["mac"], e["vlan"]])
    return res


def parse_ap_summary(text: str) -> list:
    """C9800/AireOS 'show ap summary' -> [{name, model, mac, ip, state}]"""
    res = []
    if is_error(text):
        return res
    for line in text.splitlines():
        m = re.match(r"^(\S+)\s+(\d+)\s+(\S+)\s+(" + MAC_RE + r")\s+(" + MAC_RE + r")\s+.*?(" + IP_RE + r")\s+(\w+)", line)
        if m:
            res.append({"name": m.group(1), "model": m.group(3), "mac": norm_mac(m.group(4)),
                        "radio_mac": norm_mac(m.group(5)), "ip": m.group(6), "state": m.group(7)})
            continue
        # AireOS: AP Name  Slots  AP Model  Ethernet MAC (xx:xx:..)  Location  Country  IP Address  Clients
        m = re.match(r"^(\S+)\s+(\d+)\s+(\S+)\s+([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\s+.*?(" + IP_RE + r")", line)
        if m:
            res.append({"name": m.group(1), "model": m.group(3), "mac": norm_mac(m.group(4)), "radio_mac": None,
                        "ip": m.group(5), "state": "Registered"})
    return res


# ---------------------------------------------------------------- Routing
def area_dotted(a) -> str:
    """OSPF area for display: as an IP address (0 -> 0.0.0.0), if it is a number that fits; else unchanged."""
    a = str(a if a is not None else "").strip()
    if a.isdigit() and int(a) < 2 ** 32:
        v = int(a)
        return ".".join(str((v >> sh) & 255) for sh in (24, 16, 8, 0))
    return a


def ospf_area(a: str) -> str:
    """OSPF area in decimal notation, so that '0' and '0.0.0.0' compare equal."""
    a = (a or "").strip()
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)\.(\d+)$", a)
    if m:
        return str(sum(int(x) << s for x, s in zip(m.groups(), (24, 16, 8, 0))))
    return a


def parse_ospf_interface_brief(text: str) -> dict:
    """'show ip ospf interface brief' -> {iface: {pid, area, ip, prefix, cost, state, full, count}}"""
    res = {}
    if is_error(text):
        return res
    for line in text.splitlines():
        m = re.match(r"^(\S+)\s+(\d+)\s+(\S+)\s+(" + IP_RE + r")/(\d+)\s+(\d+)\s+(\S+)\s+(\d+)/(\d+)\s*$", line)
        if m:
            res[normalize(m.group(1))] = {"pid": m.group(2), "area": ospf_area(m.group(3)), "ip": m.group(4),
                                          "prefix": int(m.group(5)), "cost": int(m.group(6)),
                                          "state": m.group(7), "full": int(m.group(8)), "count": int(m.group(9))}
    return res


def parse_ospf_neighbors(text: str) -> list:
    """'show ip ospf neighbor' -> [{router_id, state, role, address, interface}]"""
    res = []
    if is_error(text):
        return res
    for line in text.splitlines():
        m = re.match(r"^\s*(" + IP_RE + r")\s+(\d+)\s+([\w-]+)/\s*(\S+)\s+(\S+)\s+(" + IP_RE + r")\s+(\S+)\s*$", line)
        if m:
            res.append({"router_id": m.group(1), "state": m.group(3).upper(), "role": m.group(4),
                        "address": m.group(6), "interface": normalize(m.group(7))})
    return res


def parse_eigrp_interfaces(text: str) -> dict:
    """'show ip eigrp interfaces' -> {iface: {as, peers}}"""
    res = {}
    if is_error(text):
        return res
    asn = None
    for line in text.splitlines():
        m = re.search(r"AS\((\d+)\)", line)
        if m:
            asn = m.group(1)
            continue
        m = re.match(r"^([A-Za-z][\w\-/\.]*\d)\s+(\d+)\s+\d+/\d+", line)
        if m and asn:
            res[normalize(m.group(1))] = {"as": asn, "peers": int(m.group(2))}
    return res


def parse_eigrp_neighbors(text: str) -> list:
    res = []
    if is_error(text):
        return res
    asn = None
    for line in text.splitlines():
        m = re.search(r"AS\((\d+)\)", line)
        if m:
            asn = m.group(1)
            continue
        m = re.match(r"^\s*\d+\s+(" + IP_RE + r")\s+(\S+)\s+\d+\s+(\S+)", line)
        if m:
            res.append({"as": asn, "address": m.group(1), "interface": normalize(m.group(2)), "uptime": m.group(3)})
    return res


def parse_bgp_summary(text: str) -> dict:
    """'show ip bgp summary' -> {local_as, router_id, neighbors: [{address, remote_as, updown, state, prefixes}]}"""
    out = {"local_as": None, "router_id": None, "neighbors": []}
    if is_error(text):
        return out
    m = re.search(r"BGP router identifier (" + IP_RE + r"), local AS number ([\d\.]+)", text)
    if m:
        out["router_id"], out["local_as"] = m.group(1), m.group(2)
    for line in text.splitlines():
        m = re.match(r"^(" + IP_RE + r")\s+4\s+([\d\.]+)\s+\d+\s+\d+\s+\d+\s+\d+\s+\d+\s+(\S+)\s+(\S+)\s*$", line)
        if m:
            st = m.group(4)
            est = st.isdigit()
            out["neighbors"].append({"address": m.group(1), "remote_as": m.group(2), "updown": m.group(3),
                                     "state": "Established" if est else st, "prefixes": int(st) if est else None})
    return out


def parse_isis_neighbors(text: str) -> list:
    res = []
    if is_error(text):
        return res
    for line in text.splitlines():
        m = re.match(r"^(\S+)\s+(L1L2|L1|L2)\s+(\S+)\s+(" + IP_RE + r")\s+(\w+)", line)
        if m:
            res.append({"system_id": m.group(1), "level": m.group(2), "interface": normalize(m.group(3)),
                        "address": m.group(4), "state": m.group(5).upper()})
    return res


# ---------------------------------------------------------------- PoE
def parse_power_inline(text: str) -> dict:
    """'show power inline' (IOS-XE incl. stacks, and classic IOS).

    -> {"supported": bool, "modules": [{module, available, used, remaining}],
        "ports": [{interface, admin, oper, power, device, poe_class, max}]}
    """
    out = {"supported": False, "modules": [], "ports": []}
    if is_error(text) or "not supported" in (text or "").lower():
        return out
    num = r"(\d+(?:\.\d+)?)"
    for line in text.splitlines():
        # IOS-XE: "1          1100.0       84.5      1015.5"
        m = re.match(r"^\s*(\d+)\s+" + num + r"\s+" + num + r"\s+" + num + r"\s*$", line)
        if m:
            out["modules"].append({"module": m.group(1), "available": float(m.group(2)),
                                   "used": float(m.group(3)), "remaining": float(m.group(4))})
            continue
        # Klassisch: "Available:370.0(w)  Used:15.4(w)  Remaining:354.6(w)"
        m = re.search(r"Available:\s*" + num + r"\s*\(w\)\s+Used:\s*" + num + r"\s*\(w\)\s+Remaining:\s*" + num, line)
        if m:
            out["modules"].append({"module": str(len(out["modules"]) + 1), "available": float(m.group(1)),
                                   "used": float(m.group(2)), "remaining": float(m.group(3))})
            continue
        m = re.match(r"^([A-Za-z][\w\-]*\d[\d/\.]*)\s+(auto|static|off|never|consumption)\s+(\S+)\s+" + num +
                     r"\s+(.*?)\s+(\S+)\s+" + num + r"\s*$", line)
        if m:
            dev = m.group(5).strip()
            out["ports"].append({"interface": normalize(m.group(1)), "admin": m.group(2), "oper": m.group(3).lower(),
                                 "power": float(m.group(4)), "device": "" if dev.lower() == "n/a" else dev,
                                 "poe_class": m.group(6), "max": float(m.group(7))})
    out["supported"] = bool(out["modules"] or out["ports"])
    return out


# ---------------------------------------------------------------- Hilfen
def expand_ranges(s: str) -> list:
    """'1-3,10' -> [1,2,3,10]"""
    out = []
    for part in (s or "").split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            if a.isdigit() and b.isdigit():
                out.extend(range(int(a), int(b) + 1))
        elif part.isdigit():
            out.append(int(part))
    return out


def compress_ranges(nums) -> str:
    """[1,2,3,10] -> '1-3,10'"""
    nums = sorted(set(int(n) for n in nums))
    if not nums:
        return ""
    parts, start, prev = [], nums[0], nums[0]
    for n in nums[1:]:
        if n == prev + 1:
            prev = n
            continue
        parts.append(f"{start}-{prev}" if prev != start else str(start))
        start = prev = n
    parts.append(f"{start}-{prev}" if prev != start else str(start))
    return ",".join(parts)


# ---------------------------------------------------------------- clock / log age
_MON = {m: i for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}


_CLOCK_RX = r"(\d{1,2}):(\d{2}):(\d{2})(?:\.\d+)?\s+\S+\s+\w{3}\s+([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{4})"


def _clock_line(text):
    """The clock line itself ('[*.]hh:mm:ss … yyyy' at the start of a line) – not the header that
    'exec prompt timestamp' puts in front of every output ('Time source is NTP, 22:04:01.028 CET …')."""
    return re.search(r"^[ \t]*([*.]?)" + _CLOCK_RX, text or "", re.M)


def parse_show_clock(text: str):
    """'*13:56:01.123 CET Tue Nov 24 2026' -> datetime (switch clock, without time zone) or None."""
    import datetime
    if is_error(text):
        return None
    m = _clock_line(text)
    g = m.groups()[1:] if m else None
    if not m:
        m = re.search(_CLOCK_RX, text or "")
        g = m.groups() if m else None
    if not g or g[3] not in _MON:
        return None
    h, mi, se, mon, d, y = g
    try:
        return datetime.datetime(int(y), _MON[mon], int(d), int(h), int(mi), int(se))
    except ValueError:
        return None


# status of the clock from the prefix of 'show clock' (IOS / IOS-XE)
NTP_PREFIX = {"": "ok", "*": "never", ".": "lost"}


def parse_clock_detail(text: str):
    """'show clock detail' (IOS / IOS-XE) -> {'status': 'ok'|'never'|'lost', 'source': 'NTP'|…|None} or None.
    No prefix = time is authoritative (synchronised), '*' = not authoritative (never set / synchronised),
    '.' = was synchronised, but the synchronisation has been lost."""
    if is_error(text):
        return None
    m = _clock_line(text)
    if not m:
        return None
    src = re.search(r"^[ \t]*Time source is ([^,\n]+?)[ \t]*$", text, re.M)   # not the 'exec prompt timestamp' header
    return {"status": NTP_PREFIX[m.group(1)], "source": src.group(1) if src else None}


def log_time(ts: str, clock):
    """Timestamp of a log line ('Nov 24 07:58:11.218', optionally with year) relative to the switch clock.
    Without a year: if the month lies after the current one, the previous year is meant."""
    import datetime
    if not ts or clock is None:
        return None
    m = re.match(r"([A-Z][a-z]{2})\s+(\d{1,2})\s+(?:(\d{4})\s+)?(\d{1,2}):(\d{2}):(\d{2})", ts.strip())
    if not m or m.group(1) not in _MON:
        return None
    mon, d, y, h, mi, se = m.groups()
    year = int(y) if y else clock.year
    try:
        t = datetime.datetime(year, _MON[mon], int(d), int(h), int(mi), int(se))
    except ValueError:
        return None
    if not y and t > clock + datetime.timedelta(days=1):
        t = t.replace(year=year - 1)
    return t


def parse_inconsistent_ports(text: str) -> list:
    """'show spanning-tree inconsistentports' -> [{vlan, interface, type}]"""
    res = []
    if is_error(text):
        return res
    for line in text.splitlines():
        m = re.match(r"^\s*(VLAN\d+|MST\d+)\s+(\S+)\s+(.+?)\s*$", line)
        if m and not m.group(3).startswith("-"):
            res.append({"vlan": m.group(1), "interface": normalize(m.group(2)), "type": m.group(3).strip()})
    return res


# ---------------------------------------------------------------- First-Hop-Redundanz (HSRP / VRRP / GLBP)
_FHRP_STATE = {"active": "active", "master": "active", "standby": "standby", "backup": "standby",
               "listen": "listen", "speak": "speak", "learn": "learn", "init": "init", "initial": "init",
               "disabled": "init"}
_IP4 = r"\d+\.\d+\.\d+\.\d+"


def _fhrp_addr(x):
    """'local', '10.0.0.2', '10.0.0.2(local)', 'unknown', '-' -> 'local' | IP | None"""
    if not x:
        return None
    if "local" in x.lower():
        return "local"
    m = re.match(_IP4, x)
    return m.group(0) if m else None


def parse_standby_brief(text: str) -> list:
    """'show standby brief' -> [{proto, interface, group, priority, preempt, state, active, standby, vip}]"""
    res = []
    if is_error(text):
        return res
    rx = re.compile(r"^(\S+)\s+(\d+)\s+(\d+)\s+(P\s+)?(\w+)\s+(\S+)\s+(\S+)\s+(\S+)\s*$")
    for line in text.splitlines():
        m = rx.match(line.strip())
        if not m or m.group(5).lower() not in _FHRP_STATE:
            continue
        vip = m.group(8)
        if not re.match(_IP4, vip):          # skip IPv6 groups (FE80::…)
            continue
        res.append({"proto": "HSRP", "interface": normalize(m.group(1)), "group": int(m.group(2)),
                    "priority": int(m.group(3)), "preempt": bool(m.group(4)),
                    "state": _FHRP_STATE[m.group(5).lower()], "active": _fhrp_addr(m.group(6)),
                    "standby": _fhrp_addr(m.group(7)), "vip": vip})
    return res


def parse_vrrp_brief(text: str) -> list:
    """'show vrrp brief' – classic (Grp Pri Time Own Pre State Master Group) and IOS-XE (with A-F/IPv4)."""
    res = []
    if is_error(text):
        return res
    for line in text.splitlines():
        t = line.split()
        if len(t) < 6 or not re.match(r"^[A-Za-z]", t[0]) or not t[1].isdigit():
            continue
        st = next((i for i, x in enumerate(t) if x.lower() in ("master", "backup", "init")), None)
        if st is None or st + 2 >= len(t) + 1:
            continue
        nums = [x for x in t[2:st] if x.isdigit()]
        flags = [x for x in t[2:st] if x in ("Y", "N")]
        addrs = [_fhrp_addr(x) for x in t[st + 1:]]
        ips = [re.match(_IP4, x).group(0) for x in t[st + 1:] if re.match(_IP4, x)]
        if not ips:
            continue
        master = "local" if "local" in " ".join(t[st + 1:]).lower() and t[st].lower() == "master" else addrs[0]
        res.append({"proto": "VRRP", "interface": normalize(t[0]), "group": int(t[1]),
                    "priority": int(nums[0]) if nums else None, "preempt": flags[-1] == "Y" if flags else None,
                    "state": _FHRP_STATE[t[st].lower()], "active": master, "standby": None, "vip": ips[-1]})
    return res


def parse_glbp_brief(text: str) -> list:
    """'show glbp brief' – only the group lines (Fwd '-'), not the individual forwarders."""
    res = []
    if is_error(text):
        return res
    rx = re.compile(r"^(\S+)\s+(\d+)\s+-\s+(\d+|-)\s+(\w+)\s+(" + _IP4 + r")\s+(\S+)\s+(\S+)\s*$")
    for line in text.splitlines():
        m = rx.match(line.strip())
        if not m or m.group(4).lower() not in _FHRP_STATE:
            continue
        res.append({"proto": "GLBP", "interface": normalize(m.group(1)), "group": int(m.group(2)),
                    "priority": int(m.group(3)) if m.group(3).isdigit() else None, "preempt": None,
                    "state": _FHRP_STATE[m.group(4).lower()], "active": _fhrp_addr(m.group(6)),
                    "standby": _fhrp_addr(m.group(7)), "vip": m.group(5)})
    return res


def parse_standby_detail(text: str) -> dict:
    """'show standby | include - Group|Hello time|Authentication' -> {(interface, group): {version, hello, hold, auth}}"""
    res, cur = {}, None
    if is_error(text):
        return res
    for line in text.splitlines():
        m = re.match(r"^(\S+)\s+-\s+Group\s+(\d+)(?:\s+\(version\s+(\d)\))?", line.strip())
        if m:
            cur = res.setdefault(f"{normalize(m.group(1))}|{m.group(2)}", {"version": int(m.group(3) or 1)})
            continue
        if cur is None:
            continue
        m = re.search(r"Hello time (\d+) (m?sec), hold time (\d+) (m?sec)", line)
        if m:
            f = lambda v, u: int(v) if u == "sec" else round(int(v) / 1000, 3)
            cur["hello"], cur["hold"] = f(m.group(1), m.group(2)), f(m.group(3), m.group(4))
        m = re.search(r"Authentication (MD5|text)", line)
        if m:
            cur["auth"] = m.group(1)
    return res


def parse_ip_protocols_summary(text: str):
    """'show ip protocols summary' -> set of routing protocols {'ospf','eigrp','bgp','isis','rip'}
    or None if the command is not supported (then all routing commands are run)."""
    if is_error(text) or not (text or "").strip():
        return None
    out = set()
    for line in text.splitlines():
        m = re.match(r"^\s*\d+\s+(ospfv3|ospf|eigrp|bgp|isis|rip)\b", line, re.I)
        if m:
            out.add({"ospfv3": "ospf"}.get(m.group(1).lower(), m.group(1).lower()))
    return out


_NO_POE_FAMILY = re.compile(r"^(?:C95\d\d|C96\d\d|N\dK|ASR|CSR)", re.I)


def _no_poe(model):
    if _NO_POE_FAMILY.search(model):
        return True
    # the first port block decides: C9300-48T / WS-C2960X-48TS-L -> no PoE; -48P/-48U/-48LPS/-48FPD/-48H -> PoE
    m = re.search(r"-(\d+)([A-Z]+)", model.upper())
    return bool(m and m.group(2)[0] in "TSXYQ")


def maybe_poe(models) -> bool:
    """False only if all known models certainly have no PoE (e.g. C9300-48T, C9500-16X, WS-C2960X-48TS-L).
    Unknown model: better query it."""
    models = [m for m in models if m]
    if not models:
        return True
    return not all(_no_poe(m) for m in models)


def uptime_seconds(text):
    """'1 year, 23 weeks, 4 days, 2 hours, 11 minutes' -> seconds (None if not readable)."""
    if not text:
        return None
    unit = {"year": 365 * 86400, "week": 7 * 86400, "day": 86400, "hour": 3600, "minute": 60, "second": 1}
    total, found = 0, False
    for n, u in re.findall(r"(\d+)\s+(year|week|day|hour|minute|second)s?", text):
        total += int(n) * unit[u]
        found = True
    return total if found else None


def parse_mst_configuration(text: str):
    """'show spanning-tree mst configuration' -> {name, revision, mapping: {instance: 'vlan-ranges'}} or None.
    All switches of one MST region must have identical name, revision and VLAN-to-instance mapping."""
    if is_error(text) or not (text or "").strip():
        return None
    out = {"name": None, "revision": None, "mapping": {}}
    m = re.search(r"^Name\s+\[(.*)\]", text, re.M)
    if m:
        out["name"] = m.group(1)
    m = re.search(r"^Revision\s+(\d+)", text, re.M)
    if m:
        out["revision"] = int(m.group(1))
    for line in text.splitlines():
        m = re.match(r"^\s*(\d+)\s+([\d,\-\s]+)$", line)
        if m:
            out["mapping"][int(m.group(1))] = re.sub(r"\s+", "", m.group(2))
    return out


# ---------------------------------------------------------------- trunks
def parse_interfaces_trunk(text: str) -> dict:
    """IOS 'show interfaces trunk' / NX-OS 'show interface trunk' ->
    {port: {native, status, allowed, active, forwarding}} with VLAN lists as range strings ('1,10-42').
    Long VLAN lists wrap onto indented continuation lines. Members bundled in a port-channel (trnk-bndl) are
    left out – the port-channel itself is listed."""
    res = {}
    if is_error(text):
        return res
    sec, last = None, None
    for line in text.splitlines():
        s = line.strip()
        if not s or set(s) <= {"-"}:
            continue
        if s.startswith("Port"):
            low = s.lower()
            sec = ("native" if ("native" in low or "mode" in low) else
                   "allowed" if "allowed on trunk" in low else
                   "active" if "allowed and active" in low else
                   "forwarding" if ("forwarding" in low) else
                   "skip")
            last = None
            continue
        if s.startswith(("Vlan ", "Channel")) or "Feature VTP" in s:
            continue
        if sec is None or sec == "skip":
            continue
        m = re.match(r"^(\S+)\s+(.*)$", s)
        if line[:1].isspace() and last and re.match(r"^[\d,\-]+$", s):
            res[last][sec] = (res[last].get(sec) or "") + s          # continuation line
            continue
        if not m:
            continue
        port, rest = normalize(m.group(1)), m.group(2).strip()
        if sec == "native":
            parts = rest.split()
            if "trnk-bndl" in parts or "trunk-bundle" in parts:
                continue
            e = res.setdefault(port, {})
            if parts and parts[0].isdigit():                  # NX-OS: Native Status Port-channel
                e["native"], e["status"] = int(parts[0]), parts[1] if len(parts) > 1 else ""
            else:                                             # IOS: Mode Encapsulation Status Native
                e["status"] = parts[2] if len(parts) > 2 else ""
                e["native"] = int(parts[-1]) if parts and parts[-1].isdigit() else None
        else:
            res.setdefault(port, {})[sec] = "" if rest.lower() == "none" else rest
            last = port
    return res


def vlan_set(spec):
    """'1,10-42,99' -> {1, 10, …, 42, 99}; None for an unknown list."""
    if spec is None:
        return None
    out = set()
    for part in str(spec).replace(" ", "").split(","):
        if not part or part.lower() == "none":
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            if a.isdigit() and b.isdigit():
                out |= set(range(int(a), int(b) + 1))
        elif part.isdigit():
            out.add(int(part))
    return out


def vlan_ranges(vs):
    """{1, 10, 11, 12} -> '1,10-12'"""
    vs = sorted(set(vs or ()))
    out, i = [], 0
    while i < len(vs):
        j = i
        while j + 1 < len(vs) and vs[j + 1] == vs[j] + 1:
            j += 1
        out.append(str(vs[i]) if i == j else f"{vs[i]}-{vs[j]}")
        i = j + 1
    return ",".join(out)


# ---------------------------------------------------------------- Catalyst 9800 wireless controller (IOS-XE)
C9800_RX = re.compile(r"\bC98\d\d|\bCW98\d\d", re.I)


def is_c9800(model, text=""):
    """C9800 / CW9800 (IOS-XE) – polled like a switch. AireOS controllers (AIR-CT…) are not."""
    return bool((model and C9800_RX.search(model)) or C9800_RX.search((text or "")[:3000]))


def parse_show_chassis(text: str) -> list:
    """C9800 HA 'show chassis' -> [{num, role, mac, priority, state, local}] ('*' marks the chassis logged in to).

    Chassis#   Role    Mac Address     Priority Version  State                 IP
    *1       Active   001e.f6f8.4b00     2      V02     Ready                169.254.10.11
     2       Standby  001e.f6f8.4c00     1      V02     Ready                169.254.10.12"""
    res = []
    if is_error(text):
        return res
    for line in text.splitlines():
        m = re.match(r"^\s*(\*)?\s*(\d+)\s+(Active|Standby|Member|Init|Unknown)\s+(" + MAC_RE + r")\s+(\d+)\s+(\S+)\s+(.+?)\s*$",
                     line, re.I)
        if not m:
            continue
        rest = m.group(7)
        state = re.sub(r"\s+" + IP_RE + r".*$", "", rest).strip() or "?"
        res.append({"num": int(m.group(2)), "role": m.group(3).capitalize(), "mac": norm_mac(m.group(4)),
                    "priority": int(m.group(5)), "hw": m.group(6), "state": state, "local": bool(m.group(1))})
    return res


def parse_redundancy(text: str) -> dict:
    """'show redundancy' -> {mode, my_state, peer_state, uptime}. mode e.g. 'sso', peer_state e.g. 'STANDBY HOT'
    or 'DISABLED' (no HA peer)."""
    out = {}
    if is_error(text):
        return out
    # C9800 / IOS-XE: 'Operating Redundancy Mode = sso'; older IOS: 'Redundancy Mode (Operational) = SSO'
    parts = re.split(r"Peer Processor Information", text, maxsplit=1, flags=re.I)
    own, peer = parts[0], (parts[1] if len(parts) > 1 else "")
    for key, rx, src in (("mode", r"(?:Operating Redundancy Mode|Redundancy Mode \(Operational\))\s*=\s*(.+)", text),
                         ("my_state", r"Current Software state\s*=\s*(.+)", own),
                         ("peer_state", r"(?:Peer State|Current Software state)\s*=\s*(.+)", peer or own),
                         ("uptime", r"Uptime in current state\s*=\s*(.+)", own)):
        if key == "peer_state" and not peer:
            m = re.search(r"Peer State\s*=\s*(.+)", own, re.I)
        else:
            m = re.search(rx, src, re.I)
        if m:
            v = m.group(1).strip()
            out[key] = v.lower() if key == "mode" else v
    if out.get("peer_state"):
        out["peer_state"] = re.sub(r"^\d+\s*-\s*", "", out["peer_state"]).strip()     # IOS: "8  -STANDBY HOT"
    return out


def parse_inventory_chassis(text: str) -> dict:
    """'show inventory' -> {chassis number: {model, serial}} – 'Chassis 1', 'Chassis 2' (HA pair) or 'Chassis' (single)."""
    out = {}
    if is_error(text):
        return out
    for m in re.finditer(r'NAME:\s*"Chassis\s*(\d*)".*?\n\s*PID:\s*(\S*)\s*,.*?SN:\s*(\S*)', text, re.I):
        out[int(m.group(1) or 1)] = {"model": m.group(2) or None, "serial": m.group(3) or None}
    return out


def wlc_ha(chassis, red, inv):
    """HA SSO state of a C9800 as a stack-like structure for the plan and the inventory (None: no HA pair)."""
    if len(chassis) < 2:
        return None
    peer = (red.get("peer_state") or "").upper()
    mode = red.get("mode") or ""
    members = []
    for c in sorted(chassis, key=lambda c: c["num"]):
        i = inv.get(c["num"]) or {}
        st = c["state"]
        if c["role"] == "Standby" and peer:
            st = "Ready" if peer == "STANDBY HOT" and st.lower() == "ready" else f"{st} / {peer.title()}"
        members.append({"num": c["num"], "role": c["role"], "priority": c["priority"], "state": st,
                        "model": i.get("model"), "serial": i.get("serial"), "mac": c["mac"]})
    ok = mode == "sso" and peer == "STANDBY HOT"
    return {"type": "ha", "members": members, "ha": {"mode": mode or None, "peer_state": peer or None, "ok": ok}}
