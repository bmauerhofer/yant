"""SecureCRT sessions for the devices of a scan (Export -> SecureCRT sessions).

Which devices: the polled ones (managed) except APs; optionally also switches / routers / WLCs / firewalls that were
seen but not polled (with an IP address). Never APs, phones or end devices.

Formats:
- XML for SecureCRT 'File -> Import Settings' (the format SecureCRT writes with 'Export Settings'):
  <VanDyke version="3.0"><key name="Sessions"><key name="<folder>"> … <key name="<session>"> with Hostname,
  Protocol Name, [SSH2] Port and optionally Username. All other settings come from SecureCRT's default session.
- CSV for VanDyke's script 'ImportArbitraryDataFromFileToSecureCRTSessions' (header: session_name, hostname,
  protocol, port, username, folder; folders separated by '/').
No passwords: YANT does not store any.
"""
import csv
import io
import re
from xml.sax.saxutils import quoteattr, escape

TIER_FOLDER = {0: "Firewall - WAN", 0.5: "Datacenter core", 0.75: "Datacenter access", 1: "Core", 2: "Distribution",
               3: "Access", 3.5: "Not polled", 4: "Other"}
TYPE_FOLDER = {"wlc": "WLC", "firewall": "Firewall", "router": "Router"}
NP_TYPES = {"switch", "router", "wlc", "firewall", "stp_switch"}
BAD = re.compile(r'[\\/:*?"<>|\x00-\x1f]+')

DEFAULTS = {"folders": "tier", "name": "host", "host": "ip", "user": "", "np": False, "top": "YANT"}


def clean(s, fallback="device"):
    """A name SecureCRT accepts as session or folder name (no \\ / : * ? \" < > |)."""
    s = BAD.sub("_", str(s or "")).strip(" .")
    return s[:80] or fallback


def model_family(platform):
    """'C9300-48P' -> 'C9300', 'N9K-C93180YC-FX' -> 'N9K', 'WS-C2960X-48FPD-L' -> 'C2960X'."""
    p = str(platform or "").upper().replace("CISCO", "").strip()
    p = re.sub(r"^WS-", "", p)
    m = re.match(r"^(N\dK|C\d{3,4}[A-Z]{0,2}|ISR\d{3,4}|ASR\d{3,4}|IE-?\d{4}|AIR-[A-Z]+\d*|[A-Z]+\d+)", p)
    return m.group(1) if m else (p.split("-")[0] or "Other")


def options(q):
    """Request parameters -> options (only known values; anything else falls back to the default)."""
    o = dict(DEFAULTS)
    if q.get("folders") in ("tier", "model", "flat"):
        o["folders"] = q["folders"]
    if q.get("name") in ("host", "host_ip"):
        o["name"] = q["name"]
    if q.get("host") in ("ip", "dns"):
        o["host"] = q["host"]
    o["user"] = str(q.get("user") or "").strip()[:64]
    o["np"] = str(q.get("np") or "").lower() in ("1", "true", "yes", "on")
    o["top"] = clean(q.get("top") or "YANT", "YANT")
    return o


def sessions(topo, opts=None):
    """-> {"sessions": [{"path": [folders], "name", "host", "user", "port", "id"}], "excluded": {...}}"""
    o = dict(DEFAULTS, **(opts or {}))
    info = topo.get("tier_info") or {}
    two_tier = bool(topo.get("two_tier"))
    out, excl = [], {"aps": 0, "phones": 0, "not_polled": 0, "no_ip": 0}
    for n in topo.get("nodes") or []:
        t = n.get("type")
        if t == "ap":
            excl["aps"] += 1
            continue
        if t == "phone":
            excl["phones"] += 1
            continue
        managed = bool(n.get("managed"))
        if not managed:
            if not (n.get("access") and t in NP_TYPES):
                continue                     # end devices, inferred devices …
            if not o["np"]:
                excl["not_polled"] += 1
                continue
        host = n.get("ip") if o["host"] == "ip" else (n.get("hostname") or n.get("label") or n["id"])
        if not host or not n.get("ip"):
            excl["no_ip"] += 1
            continue
        label = n.get("hostname") or n.get("label") or n["id"]
        name = clean(label if o["name"] == "host" else f"{label} ({n['ip']})")
        if o["folders"] == "flat":
            sub = []
        elif o["folders"] == "model":
            sub = [clean(model_family(n.get("platform")), "Other")]
        elif not managed:
            sub = ["Not polled"]
        elif t in TYPE_FOLDER:
            sub = [TYPE_FOLDER[t]]
        else:
            tier = (info.get(n["id"]) or {}).get("tier", n.get("tier") if isinstance(n.get("tier"), (int, float)) else None)
            f = TIER_FOLDER.get(tier, "Other")
            sub = ["Core - Distribution" if (two_tier and tier == 1) else f]
        out.append({"id": n["id"], "path": [o["top"]] + sub, "name": name, "host": str(host),
                    "user": o["user"], "port": 22})
    # the same name twice in one folder: SecureCRT would merge them -> add the IP
    seen = {}
    for s in sorted(out, key=lambda s: (s["path"], s["name"].lower())):
        k = (tuple(s["path"]), s["name"].lower())
        if k in seen:
            s["name"] = clean(f"{s['name']} ({s['host']})")
        seen[k] = True
    out.sort(key=lambda s: ([x.lower() for x in s["path"]], s["name"].lower()))
    return {"sessions": out, "excluded": excl}


def preview(topo, opts=None):
    r = sessions(topo, opts)
    folders = {}
    for s in r["sessions"]:
        folders.setdefault(" / ".join(s["path"]), []).append({"name": s["name"], "host": s["host"]})
    return {"count": len(r["sessions"]), "folders": [{"path": k, "sessions": v} for k, v in folders.items()],
            "excluded": r["excluded"]}


def to_xml(sess):
    """SecureCRT 'Import Settings' XML: nested <key> elements Sessions / folder / … / session."""
    tree = {}
    for s in sess:
        node = tree
        for f in s["path"]:
            node = node.setdefault(("dir", f), {})
        node[("ses", s["name"])] = s
    lines = ['<?xml version="1.0" encoding="UTF-8"?>', '<VanDyke version="3.0">', '\t<key name="Sessions">']

    def walk(node, depth):
        ind = "\t" * depth
        for (kind, name), v in sorted(node.items(), key=lambda kv: (kv[0][0] != "dir", kv[0][1].lower())):
            lines.append(f"{ind}<key name={quoteattr(name)}>")
            if kind == "dir":
                walk(v, depth + 1)
            else:
                i2 = ind + "\t"
                lines.append(f'{i2}<string name="Hostname">{escape(v["host"])}</string>')
                lines.append(f'{i2}<string name="Protocol Name">SSH2</string>')
                lines.append(f'{i2}<dword name="[SSH2] Port">{int(v["port"])}</dword>')
                if v.get("user"):
                    lines.append(f'{i2}<string name="Username">{escape(v["user"])}</string>')
            lines.append(f"{ind}</key>")
    walk(tree, 2)
    lines += ["\t</key>", "</VanDyke>", ""]
    return "\r\n".join(lines).encode("utf-8")


def to_csv(sess):
    """CSV for VanDyke's import script (ImportArbitraryDataFromFileToSecureCRTSessions)."""
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow(["session_name", "hostname", "protocol", "port", "username", "folder"])
    for s in sess:
        w.writerow([s["name"], s["host"], "SSH2", s["port"], s["user"], "/".join(s["path"])])
    return buf.getvalue().encode("utf-8")
