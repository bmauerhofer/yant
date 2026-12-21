"""Network map as one HTML file – for people who do not have YANT (Export ▸ HTML file).

The file is the normal web UI with everything inside: style, scripts, icons and the data of the last scan. It opens
with a double click, needs no server and no internet connection, and is read only: web/share.js answers the requests
of the UI from the embedded data and refuses everything that would change or scan something.

Not in the file: running configurations, passwords, user names, the jumphost and the raw log lines.
A Content-Security-Policy keeps the page from contacting any other computer.
"""
import base64
import datetime
import gzip
import json
import os
import re

from . import RELEASED, __version__
from . import locate, routing

WEB = os.path.join(os.path.dirname(__file__), "web")
CSP = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; base-uri 'none'; form-action 'none'"
# large or internal node data the UI does not read (log lines, MAC and ARP tables, raw counters); the endpoint search
# gets its own index
NODE_DROP = {"stp_log", "own_macs", "macs", "arp", "ospf_ext", "int_errors", "errdisabled", "rib", "driver", "hw"}
# what the route trace and the packet path need of a polled device
ROUTE_KEYS = ("rib", "rib_info", "ip_protocols", "statics", "routing_protos", "gateways", "interfaces_ip",
              "interfaces_prefix", "routing", "fhrp", "ospf_ext", "if_vrf")


def _read(name, mode="r"):
    with open(os.path.join(WEB, name), mode, **({} if "b" in mode else {"encoding": "utf-8"})) as f:
        return f.read()


def _login_words(inv):
    """User names and jumphost of inventory.yaml: login errors can contain them."""
    words = {}
    j = inv.get("jumphost") or {}
    j = {"host": j} if isinstance(j, str) else j
    host = str(j.get("host") or "")
    for h in (host, host.rsplit(":", 1)[0] if host.count(":") == 1 else host):
        words[h] = "(jumphost)"
    for c in (inv.get("credentials") or []) + [j]:
        if isinstance(c, dict):
            words[str(c.get("username") or "")] = "(user)"
    return {w: r for w, r in words.items() if len(w) > 2}


def _masker(inv):
    words = _login_words(inv)
    if not words:
        return lambda t: t
    rx = re.compile(r"(?<![\w.-])(" + "|".join(re.escape(w) for w in sorted(words, key=len, reverse=True)) + r")(?![\w-])", re.I)
    low = {w.lower(): r for w, r in words.items()}
    return lambda t: rx.sub(lambda m: low[m.group(1).lower()], t) if isinstance(t, str) else t


def payload(full, topo, inv, data_dir="data", now=None):
    """Data of the file. full = Store.full() (what the UI shows), topo = Store.topology() (with routing tables)."""
    mask = _masker(inv or {})
    ui = {k: v for k, v in full.items() if k != "fixed_ips"}
    nodes = []
    for n in full["nodes"]:
        m = {k: v for k, v in routing.strip_for_ui(n).items() if k not in NODE_DROP}
        if isinstance(m.get("access"), dict) and m["access"].get("detail"):
            m["access"] = dict(m["access"], detail=mask(m["access"]["detail"]))
        nodes.append(m)
    ui["nodes"] = nodes
    ui["errors"] = [dict(e, error=mask(e.get("error"))) if isinstance(e, dict) else mask(e) for e in full.get("errors") or []]
    ui["new_nodes"] = []           # "new since the last scan – confirm" is a task for the owner of the map
    rt = [dict({"id": n["id"], "label": n.get("label"), "managed": bool(n.get("managed"))},
               **({k: n[k] for k in ROUTE_KEYS if n.get(k) is not None} if n.get("managed") else {})) for n in topo["nodes"]]
    ix = locate.build(topo, data_dir)
    return {"about": {"name": "YANT", "version": __version__, "released": RELEASED},
            "created": (now or datetime.datetime.now()).isoformat(timespec="minutes"),
            "topology": ui,
            "routing": {"nodes": rt, "addr": routing._addr_map(topo), "rids": routing.node_rids(topo)},
            "endpoints": {"items": ix["items"], "arp": ix["arp"], "generated": ix["generated"]}}


def _script(js):
    """Script text for an inline <script>: nothing in it may end the element or open a comment."""
    js = re.sub(r"</(script)", r"<\\/\1", js, flags=re.I)
    return js.replace("<!--", "<\\!--")


def page(data):
    """The HTML document around the data (text)."""
    svg = "data:image/svg+xml;base64," + base64.b64encode(_read("yant.svg", "rb")).decode("ascii")
    raw = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    blob = base64.b64encode(gzip.compress(raw, 9, mtime=0)).decode("ascii")
    html = _read("index.html")
    day = str(data["topology"].get("generated") or "")[:10]
    html = html.replace("<title>YANT</title>", f"<title>YANT – network map{' ' + day if re.fullmatch(r'[0-9-]{10}', day) else ''}</title>")
    html = html.replace('<meta charset="utf-8">', f'<meta charset="utf-8">\n<meta http-equiv="Content-Security-Policy" content="{CSP}">', 1)
    html = re.sub(r'<link rel="(?:icon" type="image/png|apple-touch-icon)"[^>]*>\n?', "", html)
    html = html.replace('<link rel="stylesheet" href="/static/style.css">', "<style>\n" + _read("style.css") + "\n</style>")

    def inline(m):
        return "<script>\n" + _script(_read(m.group(1))) + "\n</script>"
    first = f'<script type="text/plain" id="yant-data">{blob}</script>\n<script>\n{_script(_read("share.js"))}\n</script>\n'
    head, sep, tail = html.partition('<script src="/static/')
    html = head + first + re.sub(r'<script src="/static/([a-z]+\.js)"></script>', inline, sep + tail)
    return html.replace("/static/yant.svg", svg)


def build(full, topo, inv, data_dir="data"):
    return page(payload(full, topo, inv, data_dir)).encode("utf-8")


def filename(full):
    day = str(full.get("generated") or "")[:10]
    return f"network-map-{day}.html" if re.fullmatch(r"\d{4}-\d\d-\d\d", day) else "network-map.html"
