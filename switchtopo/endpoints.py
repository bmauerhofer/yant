"""End devices (PCs, printers, cameras …) that report themselves via LLDP/CDP: left out of the plan, the analysis and
the exports. Servers and storage systems are kept as type 'server' (own layer toggle in the UI).

The decision uses what the device reports about itself, never its name:
- infrastructure capabilities (Switch, Bridge, Router, WLAN, Phone …) -> always kept (not touched here)
- server / storage: platform or description of a server, storage system or server network card, or CDP/LLDP
  capability 'Host' only -> kept as type 'server'
- end device: capabilities only 'Station' / 'Other' or none, at most `max_macs` MAC addresses on each of its switch
  ports (PC, docking station, a few VMs) and – without the explicit capability 'Station' – at most 2 switch ports
  -> left out
- several end devices on the same switch port: a switch or hub must be in between -> left out, and the port is
  handed to the inference, which shows an unmanaged switch there
Everything else stays as it is (type 'unknown'), e.g. a device without capabilities on 35 ports.
Kept anyway: devices listed under 'devices:' in inventory.yaml (hostname or IP) and devices with a manual type.
The scan file is not changed: the filter is applied when the data is prepared, so it can be switched off
(inventory.yaml: endpoints: {filter: false}).
UCS fabric interconnects report themselves as switches and stay type 'switch' (uplink checks, notes, SSH), but get the
mark 'server_side': the UI and the exports show and hide them together with the servers."""
import re

from .ifnames import normalize

# capabilities an end device may report (LLDP 'Station only' is parsed as 'Station')
END_CAPS = {"Station", "Other", "Host", "Station-only", "Station only"}
SERVER_RX = re.compile(
    r"NetApp|\bAFF-[ACX]?\d|\bFAS\d{3,4}\b|ProLiant|PowerEdge|\bUCS[ -]?C\d|Nutanix|Synology|QNAP|Isilon|PowerStore|"
    r"PowerScale|PowerVault|Pure ?Storage|FlashArray|StoreOnce|Data ?Domain|HPE? Nimble|\bESXi?\b|VMware|Hyper-V|"
    # server network cards only – desktop chips (Intel I219/I225/I226, Broadcom BCM5762/57780 …) are PCs
    r"Proxmox|BCM ?57[45]\d\d|NetXtreme[- ](E|II|C)\b|ConnectX|Mellanox|"
    r"\b(X710|XXV710|XL710|E810|X550|X540|X520|I350|82599)\b|"
    r"QLogic|Emulex|OCP3? Adapter|SFP28|\bSFP\+ .*Adapter", re.I)


# UCS fabric interconnect: platform, e.g. UCS-FI-6454, UCS 6332
UCS_FI_RX = re.compile(r"\bUCS-FI-|\bUCS[- ]?6[1-9]\d\d\b|Fabric Interconnect", re.I)


def is_fabric_interconnect(n):
    return not n.get("managed") and ((n.get("access") or {}).get("status") == "ucs" or
                                     bool(UCS_FI_RX.search(str(n.get("platform") or ""))))


def is_server(n):
    """Belongs to the layer 'Servers / storage'."""
    return n.get("type") == "server" or bool(n.get("server_side"))


def _keep_names(inv):
    keep = set()
    for d in (inv or {}).get("devices") or []:
        for k in ("hostname", "ip", "name"):
            if d.get(k):
                keep.add(str(d[k]).lower())
    return keep


def classify(topo, inv=None, overrides=None):
    """-> {"servers": [ids], "endpoints": [ids], "ports": {(switch, port): [ids]}} – ports: switch ports with several
    end devices (a switch or hub in between)."""
    cfg = (inv or {}).get("endpoints") or {}
    max_macs = int(cfg.get("max_macs", 3))
    keep = _keep_names(inv)
    overrides = overrides or {}
    nodes = {n["id"]: n for n in topo["nodes"]}
    links = {}
    for l in topo["links"]:
        links.setdefault(l["a"], []).append((l, "a"))
        links.setdefault(l["b"], []).append((l, "b"))
    macs = {}
    for n in topo["nodes"]:
        if n.get("managed"):
            macs[n["id"]] = {normalize(p): len({m for m, _ in v}) for p, v in (n.get("macs") or {}).items()}

    servers, cands = [], {}
    for n in topo["nodes"]:
        if n.get("managed") or n.get("inferred") or n.get("type") not in ("unknown", "server"):
            continue
        nid = n["id"]
        if nid in overrides or str(nid).lower() in keep or str(n.get("ip") or "").lower() in keep:
            continue
        caps = set(n.get("caps") or [])
        if caps - END_CAPS:
            continue                       # reports something else (unusual for 'unknown') – leave it
        plat = f"{nid} {n.get('platform') or ''} {n.get('description') or ''} {n.get('label') or ''}"
        if n.get("type") == "server" or SERVER_RX.search(plat) or caps == {"Host"}:
            servers.append(nid)
            continue
        ports = set()
        for l, side in links.get(nid, []):
            other = "b" if side == "a" else "a"
            sw = l[other]
            if not (nodes.get(sw) or {}).get("managed"):
                ports = None
                break
            ports.add((sw, normalize(l[f"{other}_if"] or "")))
        if not ports or (len(ports) > 2 and "Station" not in caps):
            continue
        cands[nid] = sorted(ports)

    by_port = {}
    for nid, ports in cands.items():
        for p in ports:
            by_port.setdefault(p, set()).add(nid)
    multi = {p: sorted(ids) for p, ids in by_port.items() if len(ids) >= 2}
    endpoints = []
    for nid, ports in cands.items():
        if any(p in multi for p in ports) or all(macs.get(sw, {}).get(p, 0) <= max_macs for sw, p in ports):
            endpoints.append(nid)
    return {"servers": sorted(servers), "endpoints": sorted(endpoints), "ports": multi}


def apply(topo, inv=None, overrides=None):
    """The topology without the end devices (a new dict, the input stays as it is); servers get type 'server'.
    Adds 'endpoints': {count, names, ports} for the UI and 'endpoint_ports' for the inference."""
    if any(is_fabric_interconnect(n) for n in topo["nodes"]):
        topo = dict(topo, nodes=[dict(n, server_side=True) if is_fabric_interconnect(n) else n for n in topo["nodes"]])
    if ((inv or {}).get("endpoints") or {}).get("filter", True) is False:
        return topo
    c = classify(topo, inv, overrides)
    drop, srv = set(c["endpoints"]), set(c["servers"])
    if not drop and not srv:
        return topo
    nodes = []
    for n in topo["nodes"]:
        if n["id"] in drop:
            continue
        nodes.append(dict(n, type="server") if n["id"] in srv and n.get("type") != "server" else n)
    out = dict(topo, nodes=nodes, links=[l for l in topo["links"] if l["a"] not in drop and l["b"] not in drop])
    out["endpoints"] = {"count": len(drop), "names": sorted(drop)[:2000], "servers": len(srv),
                        "ports": [{"switch": sw, "port": p, "devices": ids} for (sw, p), ids in sorted(c["ports"].items())]}
    out["endpoint_ports"] = {f"{sw}\t{p}": ids for (sw, p), ids in c["ports"].items()}
    # single end devices: their port stays 'known' for the inference (no unmanaged switch from 2-3 MACs of a PC)
    single = {}
    for nid in drop:
        for l in topo["links"]:
            for me, other in (("a", "b"), ("b", "a")):
                if l[me] == nid:
                    single.setdefault(f"{l[other]}\t{normalize(l[other + '_if'] or '')}", []).append(nid)
    out["endpoint_known"] = {k: v for k, v in single.items() if k not in out["endpoint_ports"]}
    return out
