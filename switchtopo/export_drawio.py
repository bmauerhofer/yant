"""Export as a .drawio file (uncompressed XML, opens directly in draw.io / diagrams.net).

Pages: Topology, STP (one page per VLAN group), VTP, Errors.
Every device carries its data (IP, platform, serial number …) as properties
(in draw.io: right-click -> 'Edit Data').
"""
import datetime
import xml.etree.ElementTree as ET
from html import escape

from .endpoints import is_server
from .ifnames import short
from .layout import NODE_W, NODE_H

ROOT_GLOW = {"root": "#1D9E75", "backup": "#7F56D9", "vtp": "#1D9E75"}
PRIMARY_COL = "#D97706"
CLOUD_W, CLOUD_H = 106, 57      # internet exit, as in the web UI
ROLE = {"root": ("R", "#1D9E75"), "designated": ("D", "#378ADD"), "alternate": ("A", "#E24B4A"),
        "backup": ("B", "#BA7517"), "disabled": ("X", "#888780"), "master": ("M", "#7F77DD")}

FILL = {  # draw.io-Standardfarben
    "blue": ("#dae8fc", "#6c8ebf"), "green": ("#d5e8d4", "#82b366"), "purple": ("#e1d5e7", "#9673a6"),
    "orange": ("#ffe6cc", "#d79b00"), "red": ("#f8cecc", "#b85450"), "gray": ("#f5f5f5", "#666666"),
    "yellow": ("#fff2cc", "#d6b656"),
}
CISCO_SHAPES = {"sw": "mxgraph.cisco.switches.workgroup_switch", "l3": "mxgraph.cisco.switches.layer_3_switch",
                "fw": "mxgraph.cisco.security.firewall", "router": "mxgraph.cisco.routers.router"}
# same shapes as in the web UI: router = capsule, firewall = bars on both sides, L3 switch = double frame
KIND_SHAPE = {"router": "rounded=1;arcSize=50;", "fw": "shape=process;size=0.07;backgroundOutline=1;",
              "l3": "shape=ext;double=1;rounded=1;arcSize=10;", "ap": "ellipse;", "phone": "ellipse;"}


def _style(color, kind, dashed=False, icons=False):
    """kind: device kind from analysis.device_kind (sw, l3, router, fw, ap, phone, unm, hub, other)."""
    f, s = FILL[color]
    if icons and kind in CISCO_SHAPES:
        return (f"shape={CISCO_SHAPES[kind]};html=1;pointerEvents=1;dashed=0;fillColor=#036897;strokeColor=#ffffff;"
                "strokeWidth=2;verticalLabelPosition=bottom;verticalAlign=top;align=center;outlineConnect=0;"
                f"labelBackgroundColor={f};")
    shape = KIND_SHAPE.get(kind, "rounded=1;arcSize=10;")
    return (f"{shape}whiteSpace=wrap;html=1;fillColor={f};strokeColor={s};fontFamily=Helvetica;fontSize=11;"
            + ("dashed=1;" if dashed else ""))


class Page:
    def __init__(self, mxfile, name, pid):
        self.pid = pid
        d = ET.SubElement(mxfile, "diagram", id=pid, name=name)
        m = ET.SubElement(d, "mxGraphModel", dx="1200", dy="800", grid="1", gridSize="10", guides="1",
                          tooltips="1", connect="1", arrows="1", fold="1", page="1", pageScale="1",
                          pageWidth="1654", pageHeight="1169", math="0", shadow="0")
        self.root = ET.SubElement(m, "root")
        ET.SubElement(self.root, "mxCell", id=f"{pid}-0")
        ET.SubElement(self.root, "mxCell", id=f"{pid}-1", parent=f"{pid}-0")
        self.n = 0

    def nid(self, k):
        return f"{self.pid}-{k}"

    def node(self, key, label_html, style, x, y, w=NODE_W, h=NODE_H, data=None):
        obj = ET.SubElement(self.root, "object", id=self.nid(key), label=label_html,
                            **{k: str(v) for k, v in (data or {}).items() if v not in (None, "")})
        c = ET.SubElement(obj, "mxCell", style=style, vertex="1", parent=f"{self.pid}-1")
        ET.SubElement(c, "mxGeometry", x=str(x), y=str(y), width=str(w), height=str(h), **{"as": "geometry"})

    def edge(self, key, src, dst, style, label=None, end_labels=(), ends=None):
        """end_labels: (position -1..1, text, style). With ends=((x, y) centre of src, (x, y) centre of dst) a label
        at -1/1 is anchored to that end of the line (draw.io: x=±1 plus a pixel offset along the line), so it moves
        together with its device; without, it sits at that fraction of the line length."""
        self.n += 1
        eid = self.nid(f"e{key}")
        c = ET.SubElement(self.root, "mxCell", id=eid, style="endArrow=none;html=1;rounded=0;" + style,
                          edge="1", parent=f"{self.pid}-1", source=self.nid(src), target=self.nid(dst),
                          value=label or "")
        ET.SubElement(c, "mxGeometry", relative="1", **{"as": "geometry"})
        for i, (pos, text, lstyle) in enumerate(end_labels):
            lc = ET.SubElement(self.root, "mxCell", id=f"{eid}-l{i}", value=text,
                               style="edgeLabel;html=1;align=center;verticalAlign=middle;resizable=0;points=[];"
                                     "fontSize=10;" + lstyle,
                               vertex="1", connectable="0", parent=eid)
            off = {}
            if ends and abs(pos) == 1:
                off = _end_offset(ends, pos, text)
            g = ET.SubElement(lc, "mxGeometry", x=str(pos), relative="1", **{"as": "geometry"})
            ET.SubElement(g, "mxPoint", **off, **{"as": "offset"})

    def text(self, key, html, x, y, w=600, h=40):
        c = ET.SubElement(self.root, "mxCell", id=self.nid(key), value=html,
                          style="text;html=1;align=left;verticalAlign=top;whiteSpace=wrap;fontSize=11;",
                          vertex="1", parent=f"{self.pid}-1")
        ET.SubElement(c, "mxGeometry", x=str(x), y=str(y), width=str(w), height=str(h), **{"as": "geometry"})


def _end_offset(ends, pos, text):
    """Pixel offset of an end label from the end of the line (where it leaves the device), pointing along the line
    towards the other device – far enough that the label does not cover the device."""
    import re
    (ax, ay), (bx, by) = ends
    dx, dy = (bx - ax, by - ay) if pos < 0 else (ax - bx, ay - by)
    d = (dx * dx + dy * dy) ** 0.5
    if d < 1:                       # both ends on the same device (loop): above the line
        return {"x": "0", "y": "-12"}
    ux, uy = dx / d, dy / d
    lines = re.split(r"<br\s*/?>", text)
    w = max(len(re.sub(r"<[^>]+>", "", s)) for s in lines) * 6 + 8      # fontSize 10: about 6 px per character
    h = 13 * len(lines) + 4
    dist = abs(ux) * w / 2 + abs(uy) * h / 2 + 6
    return {"x": str(round(ux * dist)), "y": str(round(uy * dist))}


def _label(n, sub=""):
    name = escape(n.get("label") or n["id"])
    ip = escape(n.get("ip") or "")
    s = f"<b>{name}</b>"
    if ip:
        s += f"<br>{ip}"
    for line in ([sub] if isinstance(sub, str) else sub or []):
        if line:
            s += f"<br><font color=\"#555555\">{escape(line)}</font>"
    return s


_KIND_NAME = {"sw": "Switch (L2)", "l3": "L3 switch", "router": "Router", "fw": "Firewall / gateway", "ap": "Access point",
              "wlc": "Wireless controller",
              "phone": "IP phone", "unm": "Unmanaged switch", "hub": "Hub"}


def _kind(n):
    from .analysis import device_kind
    return n.get("_kind") or device_kind(n)


def _data(n):
    return {"hostname": n["id"], "ip": n.get("ip"), "platform": n.get("platform"), "version": n.get("version"),
            "serial": n.get("serial"), "type": n.get("type"), "kind": _KIND_NAME.get(_kind(n)), "detected_via": n.get("detected_via"),
            "vendor": n.get("vendor"), "os": {"nxos": "NX-OS", "ios": "IOS/IOS-XE"}.get(n.get("os")) if n.get("managed") else None,
            "vpc_domain": (n.get("vpc") or {}).get("domain") if (n.get("vpc") or {}).get("enabled") else None,
            "vpc_role": (n.get("vpc") or {}).get("role") if (n.get("vpc") or {}).get("enabled") else None}


INFERRED = ("unmanaged", "hub", "stp_switch")
ACCESS_COLOR = {"auth": "#E24B4A", "enable": "#E24B4A", "refused": "#D85A30", "timeout": "#888780",
                "no_ip": "#888780", "out_of_scope": "#B4B2A9", "hop_limit": "#B4B2A9", "not_crawled": "#B4B2A9", "excluded": "#B4B2A9", "ucs": "#B4B2A9", "closed": "#D85A30", "kex": "#D85A30", "algo": "#D85A30", "dns": "#888780",
                "error": "#E24B4A", "jump": "#E24B4A", "hostkey": "#E24B4A", "forwarding": "#D85A30"}


def _visible(full, include_endpoints, include_aps=True, include_inferred=True):
    out = []
    for n in full["nodes"]:
        t = n.get("type")
        if t == "ap" and not include_aps:
            continue
        if t in INFERRED and not include_inferred:
            continue
        if (t in ("phone", "unknown") or is_server(n)) and not include_endpoints:
            continue
        out.append(n)
    return out


def build(full, include_endpoints=False, icons=False, include_aps=True, include_inferred=True,
          loops=True, loops_potential=True) -> str:
    mx = ET.Element("mxfile", host="YANT", modified=datetime.datetime.now().isoformat(timespec="seconds"),
                    agent="YANT", version="24.0.0")
    pos = full["positions"]
    nodes = _visible(full, include_endpoints, include_aps, include_inferred)
    ids = {n["id"] for n in nodes}
    links = []
    for l in full["links"]:
        bh = l.get("behind")
        if bh and bh["node"] not in ids:       # gateway behind an inferred switch that is left out
            l = dict(l, a=bh["switch"], a_if=bh["port"], members=[[bh["port"], "?"]])
        if l["a"] in ids and l["b"] in ids:
            links.append(l)
    keymap = {n["id"]: f"n{i}" for i, n in enumerate(nodes)}
    stacks = full["analysis"].get("stacks") or {}
    kinds = full["analysis"].get("kinds") or {}
    nodes = [dict(n, _kind=kinds.get(n["id"])) for n in nodes]
    full_nodes = {n["id"]: n for n in nodes}
    from .parsers import member_of
    from .layout import node_width

    def ep(nid, ifn):
        """End point of an edge: the matching member for StackWise Virtual."""
        st = stacks.get(nid)
        m = member_of(ifn)
        if st and st["type"] == "svl" and m in (1, 2):
            return f"{keymap[nid]}m{m}"
        return keymap[nid]

    def centre(nid, ifn):
        """Centre of the end point (device or StackWise Virtual member) – for the interface labels."""
        x, y = pos[nid]["x"], pos[nid]["y"]
        st = stacks.get(nid)
        m = member_of(ifn)
        if st and st["type"] == "svl" and m in (1, 2):
            return x + 18 + (m - 1) * (NODE_W + 34) + NODE_W / 2, y + 28 + NODE_H / 2
        w = node_width(dict(full_nodes.get(nid) or {}, id=nid)) if st and st["type"] == "svl" else NODE_W
        return x + w / 2, y + NODE_H / 2

    def link_ends(l):
        return centre(l["a"], l["a_if"]), centre(l["b"], l["b_if"])

    def place(p, n, label_html, style, x, y, w=NODE_W, h=NODE_H, data=None):
        st = stacks.get(n["id"])
        if not st or st["type"] != "svl":
            if st:   # access stack: collapsed, shadow as a "stack", member count in the text
                style += "shadow=1;"
                label_html += f"<br><font color=\"#185FA5\">Stack · {len(st['members'])} members" + \
                              (" ⚠" if st["status"] != "ok" else "") + "</font>"
                data = dict(data or {}, stack=" | ".join(f"{m['num']} {m['role']} {m.get('model', '')} {m.get('serial', '')} "
                                                          f"{m['state']}" for m in st["members"]))
                h = h + 14
            p.node(keymap[n["id"]], label_html, style, x, y, w, h, data)
            return
        # StackWise Virtual: container + two members side by side + SVL/DAD
        cw = node_width(n)
        key = keymap[n["id"]]
        p.text(key, "", x, y, cw, NODE_H + 38)
        p.root[-1].set("style", "rounded=1;arcSize=8;dashed=1;fillColor=#fbfdff;strokeColor=#6c8ebf;html=1;")
        title = f"<b>{escape(n.get('label') or n['id'])}</b> {escape(n.get('ip') or '')} · StackWise Virtual" + \
                (f" {st.get('domain')}" if st.get("domain") else "")
        p.text(key + "t", title, x + 10, y + 2, cw - 20, 22)
        roles = {"Active": FILL["green"], "Standby": FILL["purple"]}
        for m in st["members"][:2]:
            mx = x + 18 + (m["num"] - 1) * (NODE_W + 34)
            f_, s_ = roles.get(m["role"], FILL["blue"])
            p.node(f"{key}m{m['num']}", f"<b>Member {m['num']} · {escape(m['role'])}</b><br>{escape(m.get('model') or '')}"
                                        f"<br><font color=\"#555555\">{escape(m.get('serial') or '')}</font>",
                   f"rounded=1;arcSize=10;whiteSpace=wrap;html=1;fillColor={f_};strokeColor={s_};fontSize=11;",
                   mx, y + 28, NODE_W, NODE_H, data={"member": m["num"], "state": m["state"]})
        nl = max((len(v) for v in (st.get("svl_links") or {}).values()), default=0)
        p.edge(f"svl-{key}", f"{key}m1", f"{key}m2", "strokeWidth=5;strokeColor=#378ADD;", label=f"SVL {nl}×" if nl else "SVL")
        if st.get("dad"):
            p.edge(f"dad-{key}", f"{key}m1", f"{key}m2", "dashed=1;strokeColor=#378ADD;exitY=0.8;entryY=0.8;", label="DAD")

    def base_color(n):
        t = n.get("type")
        if t == "ap":
            return "blue", bool(n.get("inferred"))
        if t in INFERRED:
            return {"unmanaged": "gray", "hub": "orange", "stp_switch": "blue"}[t], True
        if t in ("firewall", "gateway"):
            return "red", True
        if not n.get("managed"):
            return "gray", True
        return "blue", False

    # ---------------- Topology
    p = Page(mx, "Topology", "topo")
    lp_on = loops   # keep the switch (bool) before 'loops' becomes the analysis data below
    loops = full["analysis"].get("loops") or {"areas": [], "links": {}}
    loops = {"areas": [a for a in loops["areas"] if (lp_on if a["level"] == "loop" else loops_potential)],
             "links": {k: v for k, v in loops["links"].items() if (lp_on if v == "loop" else loops_potential)}}
    LCOL = {"loop": ("#f8cecc", "#E24B4A"), "protect": ("#ffe6cc", "#D85A30")}
    for a in loops["areas"]:   # halos first -> they lie behind the devices
        f, c = LCOL.get(a["level"], LCOL["protect"])
        shown = [x for x in a["nodes"] if x in keymap]
        for x in shown:
            p.text(f"halo-{a['id']}-{keymap[x]}", "", pos[x]["x"] - 12, pos[x]["y"] - 12, NODE_W + 24, NODE_H + 24)
            p.root[-1].set("style", f"rounded=1;arcSize=20;fillColor={f};strokeColor={c};dashed=1;opacity=60;")
        if shown:
            top = sorted(shown, key=lambda x: (pos[x]["y"], pos[x]["x"]))[0]
            pre = "LOOP" if a["level"] == "loop" else "Loop protection"
            p.text(f"title-{a['id']}", f"<b>{pre}: {escape(a['title'])}</b>", pos[top]["x"] - 20, pos[top]["y"] - 40,
                   NODE_W + 160, 22)
            p.root[-1].set("style", f"text;html=1;fontColor=#ffffff;labelBackgroundColor={c};fontSize=11;align=left;"
                                    "verticalAlign=middle;")
    for n in nodes:
        c, dashed = base_color(n)
        sub = n.get("platform") or n.get("detected_via") or ""
        if n.get("type") in INFERRED:
            sub = n.get("sub") or []
        if n.get("ap", {}).get("flex"):
            sub = f"FlexConnect · {n['ap']['clients']} Clients"
        data = _data(n)
        gg = n.get("gw_group")
        if gg:
            sub = [sub, f"{gg['proto']} {gg['group']}" + (f" · {len(gg['members'])} members" if gg["members"] else "")]
            data["members_presumed"] = ", ".join(m["ip"] for m in gg["members"]) or None
        if n.get("evidence"):
            data["evidence"] = " | ".join(n["evidence"])
        st = _style(c, _kind(n), dashed, icons)
        if n.get("access") and not n.get("managed"):
            a = n["access"]
            sub = [n.get("platform") or "", f"⚠ {a['text']}"]
            col = ACCESS_COLOR.get(a["status"], "#888780")
            st += f"strokeColor={col};strokeWidth=2;"
            data["zugriff"] = f"{a['text']}: {a['hint']}"
            if a.get("detail"):
                data["meldung"] = a["detail"]
        place(p, n, _label(n, sub), st, pos[n["id"]]["x"], pos[n["id"]]["y"], data=data)
    l3 = (full["analysis"].get("l3") or {}).get("links", {})
    svi = (full["analysis"].get("l3") or {}).get("svi_links", {})
    for l in links:
        po = len(l["members"]) > 1
        warn = bool(l.get("warnings"))
        x = l3.get(l["id"])
        style = ("strokeWidth=3;" if po else "") + ("strokeColor=#E24B4A;" if warn else "")
        if l.get("inferred"):
            style = "dashed=1;strokeColor=#666666;"
        lp = loops["links"].get(l["id"])
        if lp:
            style = ("strokeWidth=3;" if lp == "loop" else "strokeWidth=2;") + \
                    f"strokeColor={'#E24B4A' if lp == 'loop' else '#D85A30'};" + ("dashed=1;" if lp == "loop" else "")
        mid = f"{short(l['a_if'])} ({len(l['members'])}x)" if po else ""
        if warn:
            mid += " ⚠ " + ", ".join(l["warnings"])
        ends = [(-1, short(l["a_if"]), "labelBackgroundColor=#ffffff;"),
                (1, short(l["b_if"]), "labelBackgroundColor=#ffffff;")]
        if x:   # Layer 3: purple line, protocol as label, IPs at the ends
            bad = x["status"] == "warn"
            style = ("strokeWidth=3;" if po else "strokeWidth=2;") + "strokeColor=#7F77DD;" + \
                    f"labelBackgroundColor={'#E24B4A' if bad else '#7F77DD'};fontColor=#ffffff;fontStyle=1;"
            mid = ("⚠ " if bad else "") + "<br>".join(escape(t["text"]) for t in x["tags"])
            ipmap = {e["node"]: e for e in x["ends"]}
            for i, nid in enumerate((l["a"], l["b"])):
                e = ipmap.get(nid)
                if e and e.get("ip"):
                    pos_, txt, st = ends[i]
                    ends[i] = (pos_, f"{txt}<br>{escape(e['ip'])}{'/' + str(e['prefix']) if e.get('prefix') is not None else ''}", st)
        sv = svi.get(l["id"])
        if sv and not x:    # routing adjacency via SVI over this Layer 2 link
            bad = sv["status"] == "warn"
            mid = (mid + "<br>" if mid else "") + ("⚠ " if bad else "") + "<br>".join(escape(t["text"]) for t in sv["tags"])
            style += f"labelBackgroundColor={'#E24B4A' if bad else '#7F77DD'};fontColor=#ffffff;fontStyle=1;"
        p.edge(l["id"], ep(l["a"], l["a_if"]), ep(l["b"], l["b_if"]), style, label=mid, end_labels=ends,
               ends=link_ends(l))
    ids = {n["id"] for n in nodes}
    for v in (full["analysis"].get("l3") or {}).get("virtual", []):
        if v["a"] not in ids or v["b"] not in ids:
            continue
        bad = v["status"] == "warn"
        # routing adjacency without a physical link (SVI behind other switches, tunnel): dashed purple
        p.edge(v["id"], ep(v["a"], ""), ep(v["b"], ""),
               f"dashed=1;dashPattern=6 4;strokeWidth=2;strokeColor=#7F77DD;labelBackgroundColor="
               f"{'#E24B4A' if bad else '#7F77DD'};fontColor=#ffffff;fontStyle=1;",
               label=("⚠ " if bad else "") + "<br>".join(escape(t["text"]) for t in v["tags"]))
    above = 0       # the info text lies above the clouds
    for i, e in enumerate((full.get("internet") or {}).get("exits") or []):      # internet exit (internet.py)
        if e["node"] not in ids:
            continue
        x, y = pos[e["node"]]["x"], pos[e["node"]]["y"]
        q = e.get("pos") or {"x": (NODE_W - CLOUD_W) / 2, "y": -110}
        above = min(above, y + q["y"])
        sure = e["status"] != "presumed"
        f_, s_ = ("#e8f2fc", "#2a7ab0") if sure else ("#f8fafc", "#98a2b3")
        dash = "" if sure else "dashed=1;"
        p.node(f"inet{i}", f"<b>{'Internet' if sure else 'Internet?'}</b><br>"
                           + {"presumed": "presumed", "confirmed": "confirmed", "manual": "set by you"}[e["status"]],
               f"ellipse;shape=cloud;whiteSpace=wrap;html=1;fontSize=11;strokeWidth=2;fillColor={f_};strokeColor={s_};{dash}",
               x + q["x"], y + q["y"], CLOUD_W, CLOUD_H, data={"found_by": e["title"], "details": " | ".join(e["text"])})
        p.edge(f"inet{i}", f"inet{i}", ep(e["node"], ""), f"strokeWidth=2;strokeColor={s_};{dash}")
    for i, e in enumerate((full.get("internet") or {}).get("firewalls") or []):  # internet firewall: frame and title
        if e["node"] not in ids:
            continue
        x, y = pos[e["node"]]["x"], pos[e["node"]]["y"]
        sure = e["status"] != "presumed"
        p.text(f"inetfw{i}", "", x - 10, y - 10, NODE_W + 20, NODE_H + 20)
        p.root[-1].set("style", "rounded=1;arcSize=16;fillColor=none;strokeColor=#D97706;strokeWidth=2;html=1;pointerEvents=0;"
                       + ("" if sure else "dashed=1;"))
        p.text(f"inetfwl{i}", "<b>Internet firewall" + ("" if sure else "?") + "</b>", x + NODE_W / 2 - 59, y - 21, 118, 20)
        p.root[-1].set("style", "rounded=1;arcSize=50;fillColor=#854F0B;strokeColor=none;fontColor=#ffffff;fontSize=11;"
                                "align=center;verticalAlign=middle;html=1;")
    l3w = (full["analysis"].get("l3") or {}).get("warnings", [])
    info = [f"Created with YANT · {escape(full.get('generated', ''))} · Source: {escape(full.get('source', ''))}"
            " · <font color=\"#7F77DD\"><b>purple</b></font> = Layer 3 link with routing protocol, dashed = routing adjacency without a direct link"]
    info += [f"<font color=\"#b85450\">⚠ {escape(w['text'])}</font>" for w in l3w]
    for a in loops["areas"]:
        info.append(f"<font color=\"{'#E24B4A' if a['level'] == 'loop' else '#D85A30'}\">"
                    f"{'LOOP' if a['level'] == 'loop' else 'Loop protection'}: {escape(a['title'])} – "
                    f"{escape('; '.join(a['evidence'][:3]))}</font>")
    noacc = [n for n in nodes if n.get("access") and not n.get("managed")]
    if noacc:
        info.append("Not polled: " + ", ".join(f"{escape(n.get('label') or n['id'])} ({escape(n['access']['text'])})"
                                                    for n in noacc))
    long = sum(1 + len(x) // 150 for x in info) if above else len(info)       # wrapped lines
    p.text("info", "<br>".join(info), 10, above - (30 + 16 * long), 900, 20 + 16 * long)

    # ---------------- STP per group
    stp = full["analysis"]["stp"]
    for gi, g in enumerate(stp["groups"]):
        p = Page(mx, f"STP {g['label']}"[:60], f"stp{gi}")
        for n in nodes:
            c, dashed = base_color(n)
            sub = ""
            if n["id"] in g["priorities"]:
                pr = g["priorities"][n["id"]]
                if n["id"] == g["root"]:
                    c, sub = "green", f"Priority {pr}"
                elif n["id"] == g["backup"] and g["backup_configured"]:
                    c, sub = "purple", f"Priority {pr}"
                else:
                    sub = str(pr)
                if n["id"] in g["hot"]:
                    c = "orange"
                    sub += f" · {g['hot'][n['id']]['count']} TC"
            vi = (full["analysis"].get("vlans") or {}).get(n["id"])
            subs = [sub]
            if vi and vi.get("configured") is not None:
                subs.append(f"{vi['configured']} VLANs" +
                            (f" · {vi['stp_active']} with STP" if vi["configured"] != vi["stp_active"] else ""))
            kind = "root" if n["id"] == g["root"] else \
                "backup" if (n["id"] == g["backup"] and g["backup_configured"]) else None
            x, y = pos[n["id"]]["x"], pos[n["id"]]["y"]
            st_ = stacks.get(n["id"]) or {}
            w_ = node_width(n) if st_.get("type") == "svl" else NODE_W
            h_ = NODE_H + 38 if st_.get("type") == "svl" else NODE_H + 16 + (14 if st_ else 0)
            if kind:      # glow behind the root bridge / backup root
                col = ROOT_GLOW[kind]
                p.text(f"glow{n['id']}", "", x - 12, y - 12, w_ + 24, h_ + 24)
                p.root[-1].set("style", f"rounded=1;arcSize=16;fillColor={col};opacity=22;strokeColor={col};"
                                        "strokeWidth=2;html=1;")
            place(p, n, _label(n, subs), _style(c, _kind(n), dashed, icons), x, y, h=NODE_H + 16, data=_data(n))
            if kind:
                txt = "Root bridge" if kind == "root" else "Backup root"
                lw = len(txt) * 7 + 16
                p.text(f"glowl{n['id']}", f"<b>{txt}</b>", x - 6, y - 10, lw, 18)
                p.root[-1].set("style", f"rounded=1;arcSize=50;fillColor={ROOT_GLOW[kind]};strokeColor=none;"
                                        "fontColor=#ffffff;fontSize=10;align=center;verticalAlign=middle;html=1;")
        for l in links:
            ra = g["roles"].get(l["a"], {}).get(l["a_if"])
            rb = g["roles"].get(l["b"], {}).get(l["b_if"])
            blocked = any(r and r["state"] in ("blocking", "discarding") for r in (ra, rb))
            style = ("strokeWidth=3;" if len(l["members"]) > 1 else "") + \
                    ("strokeColor=#E24B4A;dashed=1;" if blocked else "")
            ends = []
            for pos_, r, ifn in ((-1, ra, l["a_if"]), (1, rb, l["b_if"])):
                if r:
                    letter, col = ROLE.get(r["role"], ("?", "#888780"))
                    ends.append((pos_, f"{short(ifn)} <b>{letter}</b>",
                                 f"labelBackgroundColor={col};fontColor=#ffffff;"))
                else:
                    ends.append((pos_, short(ifn), "labelBackgroundColor=#ffffff;"))
            p.edge(l["id"], ep(l["a"], l["a_if"]), ep(l["b"], l["b_if"]), style, end_labels=ends, ends=link_ends(l))
        info = [f"<b>VLAN {escape(g['label'])}</b> · Mode {escape(str(stp['mode']))} · Root: {escape(str(g['root']))}"
                f" · Backup root: {escape(str(g['backup'] if g['backup_configured'] else 'not defined'))}",
                "R = root port, D = designated port, A = alternate port (blocking), B = backup port, M = master port (MST region boundary)"]
        info += [f"<font color=\"#b85450\">⚠ {escape(w)}</font>" for w in g["warnings"]]
        p.text("info", "<br>".join(info), 10, -(30 + 16 * len(info)), 900, 20 + 16 * len(info))

    # ---------------- VTP
    p = Page(mx, "VTP", "vtp")
    vtp = full["analysis"]["vtp"]
    colors = {"server": "green", "primary server": "green", "client": "blue", "transparent": "yellow",
              "off": "gray"}
    for n in nodes:
        v = vtp["nodes"].get(n["id"])
        c, dashed = base_color(n)
        sub = ""
        if v:
            c = "orange" if n["id"] in vtp.get("risky", []) else colors.get(v.get("mode"), "gray")
            mode = {"server": "Server", "client": "Client", "transparent": "Transparent", "off": "Off",
                    "primary server": "Primary Server"}.get(v.get("mode"), v.get("mode", "?"))
            sub = [f"{mode} · {v.get('domain', '-')}",
                   f"Rev {v.get('revision', '?')} · VTP v{v.get('version', '?')}" +
                   (" ⚠" if n["id"] in vtp.get("risky", []) else "")]
        x, y = pos[n["id"]]["x"], pos[n["id"]]["y"]
        server = v and v.get("mode") in ("server", "primary server")
        if server:   # glow like the STP root bridge
            st_ = stacks.get(n["id"]) or {}
            w_ = node_width(n) if st_.get("type") == "svl" else NODE_W
            h_ = NODE_H + 38 if st_.get("type") == "svl" else NODE_H + 16 + (14 if st_ else 0)
            p.text(f"glow{n['id']}", "", x - 12, y - 12, w_ + 24, h_ + 24)
            p.root[-1].set("style", f"rounded=1;arcSize=16;fillColor={ROOT_GLOW['vtp']};opacity=22;"
                                    f"strokeColor={ROOT_GLOW['vtp']};strokeWidth=2;html=1;")
        place(p, n, _label(n, sub), _style(c, _kind(n), dashed, icons), x, y, h=NODE_H + 16, data=_data(n))
        if server:
            lw = len("VTP server") * 7 + 16
            p.text(f"glowl{n['id']}", "<b>VTP server</b>", x - 6, y - 10, lw, 18)
            p.root[-1].set("style", f"rounded=1;arcSize=50;fillColor={ROOT_GLOW['vtp']};strokeColor=none;"
                                    "fontColor=#ffffff;fontSize=10;align=center;verticalAlign=middle;html=1;")
            if v.get("primary"):
                p.text(f"prim{n['id']}", "<b>★ Primary</b>", x - 6 + lw + 3, y - 10, 9 * 7 + 16, 18)
                p.root[-1].set("style", f"rounded=1;arcSize=50;fillColor={PRIMARY_COL};strokeColor=none;"
                                        "fontColor=#ffffff;fontSize=10;align=center;verticalAlign=middle;html=1;")
    for l in links:
        p.edge(l["id"], ep(l["a"], l["a_if"]), ep(l["b"], l["b_if"]), "strokeColor=#888888;")
    info = ["<b>VTP</b> · glow = server, ★ Primary = VTPv3 primary server, blue = client, yellow = transparent"] + \
           [f"<font color=\"#b85450\">⚠ {escape(w)}</font>" for w in vtp["warnings"]]
    p.text("info", "<br>".join(info), 10, -(30 + 16 * len(info)), 900, 20 + 16 * len(info))

    # ---------------- Interface errors
    E = full["analysis"].get("errors") or {"interfaces": [], "links": {}, "nodes": {}}
    if E["interfaces"]:
        p = Page(mx, "Interface Errors", "err")
        ecol = {"crit": "#E24B4A", "warn": "#EF9F27"}
        for n in nodes:
            c, dashed = base_color(n)
            ev = E["nodes"].get(n["id"])
            sub = ""
            if n.get("managed"):
                c = ("red" if ev["level"] == "crit" else "orange") if ev else "green"
                sub = f"{ev['count']} interface(s) with errors" if ev else "no errors"
            place(p, n, _label(n, sub), _style(c, _kind(n), dashed, icons), pos[n["id"]]["x"], pos[n["id"]]["y"],
                  data=_data(n))
        rows = {(r["node"], r["interface"]): r for r in E["interfaces"] if r["level"] != "ok"}
        for l in links:
            e = E["links"].get(l["id"])
            style = (f"strokeWidth=3;strokeColor={ecol[e['level']]};" if e else "strokeColor=#b8b8b8;")
            ends = []
            for pos_, nid, idx, ifn in ((-1, l["a"], 0, l["a_if"]), (1, l["b"], 1, l["b_if"])):
                rr = [rows[(nid, m[idx])] for m in l["members"] if (nid, m[idx]) in rows]
                if rr:
                    r = rr[0]
                    ends.append((pos_, f"{short(r['interface'])}: {escape('; '.join(i.split(' – ')[0] for i in r['issues']))}",
                                 f"labelBackgroundColor={ecol[r['level']]};fontColor=#ffffff;"))
                else:
                    ends.append((pos_, short(ifn), "labelBackgroundColor=#ffffff;"))
            p.edge(l["id"], ep(l["a"], l["a_if"]), ep(l["b"], l["b_if"]), style, end_labels=ends, ends=link_ends(l))
        info = ["<b>Interface errors</b> (show interfaces) · red = critical, orange = warning"] + \
               [f"<font color=\"{ecol[r['level']]}\">{escape(r['node'])} {escape(short(r['interface']))}: "
                f"{escape('; '.join(r['issues']))}</font>" for r in E["interfaces"] if r["level"] != "ok"][:25]
        p.text("info", "<br>".join(info), 10, -(30 + 16 * len(info)), 1100, 20 + 16 * len(info))

    ET.indent(mx)
    return ET.tostring(mx, encoding="unicode", xml_declaration=False)
